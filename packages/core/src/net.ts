import { lookup } from "node:dns/promises";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { Agent, fetch as undiciFetch } from "undici";
import { OpenConnectError, Refusal } from "./errors.js";
import { PROVIDER_TIMEOUT_MS } from "./provider-http.js";

// Loopback: RFC 1122 §3.2.1.3 (127/8) and RFC 4291 §2.5.3 (::1).
const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");
// Addresses never called unless allowed: loopback, unspecified (RFC 1122, RFC 4291 §2.5.2), private (RFC 1918,
// RFC 4193 fc00::/7), link-local (RFC 3927 169.254/16, RFC 4291 fe80::/10) and CGNAT (RFC 6598 100.64/10).
// IPv4 rules also match IPv4-mapped IPv6 addresses.
const INTERNAL = new BlockList();
for (const [net, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  // IANA special-purpose (RFC 6890): IETF protocol assignments 192.0.0/24, benchmarking 198.18/15 (RFC 2544),
  // multicast 224/4 (RFC 5771) and reserved 240/4 (RFC 1112), which includes broadcast 255.255.255.255.
  ["192.0.0.0", 24],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const)
  INTERNAL.addSubnet(net, bits, "ipv4");
// IPv6: unspecified and IPv4-compatible ::/96 (RFC 4291 §2.5.5.1), loopback, IPv4-translated ::ffff:0:0:0/96
// (RFC 2765), NAT64 64:ff9b::/96 (RFC 6052), 6to4 2002::/16 (RFC 3056), unique local fc00::/7 (RFC 4193),
// link-local fe80::/10 and site-local fec0::/10 (RFC 3879), multicast ff00::/8 (RFC 4291 §2.7). The embedded
// forms can reach an IPv4 host the IPv4 rules would refuse, so they're refused outright.
INTERNAL.addSubnet("::", 96, "ipv6");
INTERNAL.addAddress("::1", "ipv6");
INTERNAL.addSubnet("::ffff:0:0:0", 96, "ipv6");
INTERNAL.addSubnet("64:ff9b::", 96, "ipv6");
INTERNAL.addSubnet("2002::", 16, "ipv6");
INTERNAL.addSubnet("fc00::", 7, "ipv6");
INTERNAL.addSubnet("fe80::", 10, "ipv6");
INTERNAL.addSubnet("fec0::", 10, "ipv6");
INTERNAL.addSubnet("ff00::", 8, "ipv6");

const INTERNAL_REASON = "is a loopback, private or link-local address";
const RESOLVES_INTERNAL = "resolves to a loopback, private or link-local address";

/** A URL's host, lower-cased, without IPv6 brackets or a trailing root dot. */
export function hostOf(url: URL): string {
  return url.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "")
    .toLowerCase();
}

function inList(list: BlockList, host: string): boolean {
  const version = isIP(host);
  return version !== 0 && list.check(host, version === 4 ? "ipv4" : "ipv6");
}

function localName(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost");
}

/** `localhost`, `*.localhost`, or a loopback IP literal. */
export function isLoopbackHost(host: string): boolean {
  return localName(host) || inList(LOOPBACK, host);
}

/** `localhost`, `*.localhost`, or an IP literal in the internal ranges. */
export function isInternalHost(host: string): boolean {
  return localName(host) || inList(INTERNAL, host);
}

/** Which hosts may be internal and may use plain http. */
export interface HostAllowance {
  /** The URL's host may use http and may be an internal name or IP literal. */
  host(host: string): boolean;
  /** A name may connect to this resolved address. */
  address(address: string, host: string): boolean;
}

export const NO_ALLOWANCE: HostAllowance = { host: () => false, address: () => false };

/** Dev mode for code-defined MCP servers on loopback: http only to internal hosts, no address check. */
export const DEV_ALLOWANCE: HostAllowance = { host: isInternalHost, address: () => true };

/** An allowance from exact host names, IP addresses and CIDR ranges ("10.0.0.0/8", "fd00::/8"). */
export function hostAllowance(entries: readonly string[]): HostAllowance {
  const names = new Set<string>();
  const ips = new BlockList();
  for (const raw of entries) {
    const entry = raw
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, "");
    const [ip, bits, extra] = entry.split("/");
    const version = isIP(ip ?? "");
    if (version !== 0 && extra === undefined) {
      const type = version === 4 ? "ipv4" : "ipv6";
      if (bits === undefined) {
        ips.addAddress(ip!, type);
        continue;
      }
      const prefix = Number(bits);
      if (/^\d+$/.test(bits) && prefix <= (version === 4 ? 32 : 128)) {
        ips.addSubnet(ip!, prefix, type);
        continue;
      }
    } else if (/^[a-z0-9.-]+$/.test(entry) && !entry.includes("/")) {
      names.add(entry.replace(/\.$/, ""));
      continue;
    }
    throw new OpenConnectError(
      "config_error",
      `allowHosts has an entry that isn't a host name, an IP address or a CIDR range: "${raw}".`,
    );
  }
  return {
    host: (host) => names.has(host) || inList(ips, host),
    address: (address, host) => names.has(host) || inList(ips, address),
  };
}

/** Why the URL is refused before any connect, or undefined when it may be fetched. Never names the URL. */
export function unsafeUrl(url: string, allow: HostAllowance): string | undefined {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return "isn't a valid URL";
  }
  if (parsed.username !== "" || parsed.password !== "") return "has a user name or password in it";
  const host = hostOf(parsed);
  const allowed = allow.host(host);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && allowed)) return "isn't https";
  if (!allowed && isInternalHost(host)) return INTERNAL_REASON;
  return undefined;
}

/** Looks the host up and refuses it if any address is internal. Only for fetches that can't be pinned. */
export async function unsafeAddress(url: string, allow: HostAllowance): Promise<string | undefined> {
  const host = hostOf(new URL(url));
  if (isIP(host)) return undefined;
  let addresses: { address: string }[];
  try {
    addresses = await lookup(host, { all: true, verbatim: true });
  } catch {
    return "didn't resolve";
  }
  if (addresses.length === 0) return "didn't resolve";
  return addresses.some(({ address }) => inList(INTERNAL, address) && !allow.address(address, host))
    ? RESOLVES_INTERNAL
    : undefined;
}

/** A refused fetch. `reason` completes "it …" and never names the URL, a header or a query. */
export class BlockedUrl extends Refusal {
  readonly reason: string;
  constructor(reason: string) {
    super("provider_error", `open-connect won't fetch this URL: it ${reason}.`);
    this.reason = reason;
  }
}

/**
 * The socket's lookup: resolves every address, refuses the name if any is internal, and hands the
 * vetted addresses to the connect, so the address checked is the address connected to.
 */
function pinnedLookup(allow: HostAllowance): LookupFunction {
  return (hostname, options, callback) => {
    const host = hostname.replace(/\.$/, "").toLowerCase();
    lookup(host, { all: true, verbatim: true }).then(
      (addresses) => {
        // Every address is checked, not only the family asked for, so a mixed answer is refused whole.
        if (addresses.some(({ address }) => inList(INTERNAL, address) && !allow.address(address, host))) {
          callback(new BlockedUrl(RESOLVES_INTERNAL), "", 0);
          return;
        }
        const family =
          options.family === 4 || options.family === "IPv4"
            ? 4
            : options.family === 6 || options.family === "IPv6"
              ? 6
              : 0;
        const usable = addresses.filter((a) => family === 0 || a.family === family);
        if (usable.length === 0) {
          callback(new BlockedUrl("didn't resolve"), "", 0);
          return;
        }
        if (options.all) callback(null, usable);
        else callback(null, usable[0]!.address, usable[0]!.family);
      },
      () => callback(new BlockedUrl("didn't resolve"), "", 0),
    );
  };
}

export interface GuardedFetchOptions {
  /**
   * Hosts that may be internal and may use plain http: exact host names, IP addresses, or CIDR ranges
   * ("10.0.0.0/8"). A range also lets an unlisted name resolve into it, over https only. Empty by default.
   */
  allowHosts?: readonly string[];
  /** Refuse a response whose body is longer than this many bytes. */
  maxBytes?: number;
}

// Statuses whose response can't carry a body (WHATWG Fetch, "null body status").
const NULL_BODY = new Set([101, 103, 204, 205, 304]);

function capped(body: ReadableStream<Uint8Array>, maxBytes: number): ReadableStream<Uint8Array> {
  let seen = 0;
  return body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        seen += chunk.byteLength;
        if (seen > maxBytes) controller.error(new BlockedUrl(`answered with more than ${maxBytes} bytes`));
        else controller.enqueue(chunk);
      },
    }),
  );
}

/** Finds a BlockedUrl in a fetch error's cause chain (undici wraps lookup errors in "fetch failed"). */
function blockedCause(error: unknown): BlockedUrl | undefined {
  for (let e = error, depth = 0; e && depth < 5; e = (e as { cause?: unknown }).cause, depth++) {
    if (e instanceof BlockedUrl) return e;
  }
  return undefined;
}

interface Hop {
  url: string;
  method: string;
  headers: Headers;
  body: ArrayBuffer | undefined;
  signal: AbortSignal;
}

/**
 * The redirect loop shared by every guarded fetch: checks each hop before it's sent, follows only
 * same-origin redirects (so Authorization or Cookie never reach another origin), at most 20, under the
 * provider timeout, and caps the body when asked.
 */
function guarded(
  send: (hop: Hop) => Promise<Response>,
  check: (url: string) => Promise<string | undefined>,
  maxBytes: number | undefined,
): typeof fetch {
  return async (input, init) => {
    // Checked before `new Request`, whose errors repeat the URL, user info and query included.
    const why = await check(input instanceof Request ? input.url : String(input));
    if (why) throw new BlockedUrl(why);
    const first = new Request(input, init);
    const mode = first.redirect;
    const signal = AbortSignal.any([AbortSignal.timeout(PROVIDER_TIMEOUT_MS), first.signal]);
    // Buffered so a 307 or 308 can send it again.
    const body = first.body ? await first.arrayBuffer() : undefined;
    let hop: Hop = { url: first.url, method: first.method, headers: first.headers, body, signal };
    for (let hops = 0; ; hops++) {
      const response = await send(hop);
      const location = response.headers.get("location");
      if (response.status < 300 || response.status > 399 || location === null || mode === "manual") {
        return maxBytes === undefined ? response : await limited(response, maxBytes);
      }
      await response.body?.cancel();
      if (mode === "error") throw new BlockedUrl("redirected, and redirects weren't allowed");
      // The Fetch standard's redirect limit (WHATWG Fetch, HTTP-redirect fetch: "If request's redirect
      // count is 20, then return a network error").
      if (hops >= 20) throw new BlockedUrl("redirected too many times");
      let next: URL;
      try {
        next = new URL(location, hop.url);
      } catch {
        throw new BlockedUrl("redirected to something that isn't a valid URL");
      }
      if (next.origin !== new URL(hop.url).origin) {
        throw new BlockedUrl("redirected to another origin, which open-connect doesn't follow");
      }
      const refused = await check(next.href);
      if (refused) throw new BlockedUrl(refused);
      // Method rules from the Fetch standard: 303, and 301/302 after a POST, become a GET without a body.
      const toGet =
        (response.status === 303 && hop.method !== "GET" && hop.method !== "HEAD") ||
        ((response.status === 301 || response.status === 302) && hop.method === "POST");
      hop = toGet
        ? { ...hop, url: next.href, method: "GET", headers: withoutBodyHeaders(hop.headers), body: undefined }
        : { ...hop, url: next.href };
    }
  };
}

function withUrl(response: Response, url: string): Response {
  Object.defineProperty(response, "url", { value: url });
  return response;
}

async function limited(response: Response, maxBytes: number): Promise<Response> {
  const length = Number(response.headers.get("content-length") ?? Number.NaN);
  if (Number.isFinite(length) && length > maxBytes) {
    await response.body?.cancel();
    throw new BlockedUrl(`answered with more than ${maxBytes} bytes`);
  }
  if (!response.body) return response;
  const { status, statusText, headers, url } = response;
  return withUrl(new Response(capped(response.body, maxBytes), { status, statusText, headers }), url);
}

/** The pinned fetch behind createGuardedFetch, for an allowance built in code (MCP dev mode). */
export function pinnedFetch(allow: HostAllowance, maxBytes?: number): typeof fetch {
  const dispatcher = new Agent({ connect: { lookup: pinnedLookup(allow) } });
  const send = async (hop: Hop): Promise<Response> => {
    let response: Awaited<ReturnType<typeof undiciFetch>>;
    try {
      // undici's own fetch with its own Agent: a global fetch is a different undici build, and its
      // Request isn't one undici's fetch recognises, so only plain values cross over.
      response = await undiciFetch(hop.url, {
        method: hop.method,
        headers: [...hop.headers],
        ...(hop.body !== undefined ? { body: hop.body } : {}),
        redirect: "manual",
        signal: hop.signal,
        dispatcher,
      });
    } catch (error) {
      throw blockedCause(error) ?? error;
    }
    const body = NULL_BODY.has(response.status) ? null : (response.body as ReadableStream<Uint8Array> | null);
    // Rebuilt as a global Response: callers (the MCP SDK among them) check `instanceof Response`.
    const out = new Response(body, {
      status: response.status,
      statusText: response.statusText,
      headers: [...response.headers],
    });
    return withUrl(out, response.url);
  };
  return guarded(send, async (url) => unsafeUrl(url, allow), maxBytes);
}

/**
 * The same rules around an injected fetch, which can't be pinned: the host is looked up before each hop
 * (unless `lookup` is false), and the injected fetch resolves again, so DNS rebinding isn't stopped.
 */
export function checkedFetch(fetchImpl: typeof fetch, allow: HostAllowance, lookup: boolean): typeof fetch {
  const send = (hop: Hop) =>
    fetchImpl(hop.url, {
      method: hop.method,
      headers: hop.headers,
      body: hop.body ?? null,
      redirect: "manual",
      signal: hop.signal,
    });
  return guarded(
    send,
    async (url) => unsafeUrl(url, allow) ?? (lookup ? await unsafeAddress(url, allow) : undefined),
    undefined,
  );
}

function withoutBodyHeaders(headers: Headers): Headers {
  const out = new Headers(headers);
  for (const name of ["content-type", "content-length", "content-encoding", "content-language"])
    out.delete(name);
  return out;
}

/**
 * A fetch for URLs that come from outside the code: an admin's settings or a provider's metadata.
 * https only, no user info, no internal address (literal or resolved; the address checked is the one
 * connected to), same-origin redirects only and at most 20, the provider timeout, and an optional body cap.
 * Refusals are `BlockedUrl` (a `provider_error` Refusal) whose message never names the URL.
 */
export function createGuardedFetch(options: GuardedFetchOptions = {}): typeof fetch {
  const allow = options.allowHosts?.length ? hostAllowance(options.allowHosts) : NO_ALLOWANCE;
  return pinnedFetch(allow, options.maxBytes);
}
