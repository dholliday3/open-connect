import { lookup } from "node:dns/promises";
import { BlockList, isIP, type LookupFunction } from "node:net";
import { Agent, fetch as undiciFetch } from "undici";
import { OpenConnectError, Refusal } from "./errors.js";
import { PROVIDER_TIMEOUT_MS } from "./provider-http.js";

type Range = readonly [network: string, prefix: number];

// Loopback: RFC 1122 §3.2.1.3 (127/8) and RFC 4291 §2.5.3 (::1).
const LOOPBACK = new BlockList();
LOOPBACK.addSubnet("127.0.0.0", 8, "ipv4");
LOOPBACK.addAddress("::1", "ipv6");
// Addresses never called unless allowed: loopback, unspecified (RFC 1122, RFC 4291 §2.5.2), private (RFC 1918,
// RFC 4193 fc00::/7), link-local (RFC 3927 169.254/16, RFC 4291 fe80::/10) and CGNAT (RFC 6598 100.64/10).
// IPv4 rules also match IPv4-mapped IPv6 addresses.
const INTERNAL_V4: readonly Range[] = [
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
];
// IPv6: unspecified and IPv4-compatible ::/96 (RFC 4291 §2.5.5.1), loopback, IPv4-translated ::ffff:0:0:0/96
// (RFC 2765), NAT64 64:ff9b::/96 (RFC 6052) and local-use NAT64 64:ff9b:1::/48 (RFC 8215), discard-only
// 100::/64 (RFC 6666), Teredo 2001::/32 (RFC 4380), 6to4 2002::/16 (RFC 3056), unique local fc00::/7 (RFC 4193),
// link-local fe80::/10 and site-local fec0::/10 (RFC 3879), multicast ff00::/8 (RFC 4291 §2.7). The embedded
// forms can reach an IPv4 host the IPv4 rules would refuse, so they're refused outright.
const INTERNAL_V6: readonly Range[] = [
  ["::", 96],
  ["::1", 128],
  ["::ffff:0:0:0", 96],
  ["64:ff9b::", 96],
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001::", 32],
  ["2002::", 16],
  ["fc00::", 7],
  ["fe80::", 10],
  ["fec0::", 10],
  ["ff00::", 8],
];
const INTERNAL = new BlockList();
for (const [net, bits] of INTERNAL_V4) INTERNAL.addSubnet(net, bits, "ipv4");
for (const [net, bits] of INTERNAL_V6) INTERNAL.addSubnet(net, bits, "ipv6");

const INTERNAL_REASON = "is a loopback, private or link-local address";
const UNRESOLVED = "didn't resolve";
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

/** An IP address (one `isIP` accepted, without a zone) as a number. */
function ipValue(ip: string, version: 4 | 6): bigint {
  if (version === 4) return ip.split(".").reduce((n, part) => (n << 8n) | BigInt(part), 0n);
  let text = ip;
  const embedded = /(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (embedded) {
    const v4 = ipValue(embedded[1]!, 4);
    text = `${text.slice(0, embedded.index)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const [head = "", tail] = text.split("::");
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const parts =
    tail === undefined
      ? groups(head)
      : [
          ...groups(head),
          ...Array<string>(8 - groups(head).length - groups(tail).length).fill("0"),
          ...groups(tail),
        ];
  return parts.reduce((n, group) => (n << 16n) | BigInt(`0x${group}`), 0n);
}

/** Whether the range lies wholly inside one internal range of its own family. */
function insideInternal(value: bigint, prefix: number, version: 4 | 6): boolean {
  const width = version === 4 ? 32 : 128;
  return (version === 4 ? INTERNAL_V4 : INTERNAL_V6).some(([net, bits]) => {
    const shift = BigInt(width - bits);
    return prefix >= bits && value >> shift === ipValue(net, version) >> shift;
  });
}

/** Which hosts may be internal and may use plain http. */
export interface HostAllowance {
  /** The URL's host may use http and may be an internal name or IP literal. */
  host(host: string): boolean;
  /** A name may connect to this resolved address. */
  address(address: string, host: string): boolean;
}

export const NO_ALLOWANCE: HostAllowance = { host: () => false, address: () => false };

/**
 * Dev mode, for MCP servers on loopback named in code: http only to internal hosts, no address check.
 * Never for a URL supplied at runtime; nothing in this module chooses it from a URL.
 */
export const DEV_ALLOWANCE: HostAllowance = { host: isInternalHost, address: () => true };

function badEntry(raw: string, why: string): OpenConnectError {
  return new OpenConnectError("config_error", `allowHosts entry "${raw}" ${why}`);
}

/**
 * An allowance from exact host names, IP addresses and CIDR ranges ("10.0.0.0/8", "fd00::/8" or
 * "[fd00::]/8"). A range must be a network address inside one internal range, so it can't open public ones.
 */
export function hostAllowance(entries: readonly string[]): HostAllowance {
  const names = new Set<string>();
  const ips = new BlockList();
  for (const raw of entries) {
    const entry = raw.trim().toLowerCase();
    if (entry.includes("%")) {
      throw badEntry(raw, "names an IPv6 zone. Zones aren't supported; list the address without its %zone.");
    }
    const bracketed = /^\[([^\]]*)\](?:\/(.*))?$/.exec(entry);
    const [ip = "", bits, extra] = bracketed ? [bracketed[1], bracketed[2]] : entry.split("/");
    const version = isIP(ip) as 0 | 4 | 6;
    if (version !== 0 && extra === undefined) {
      const type = version === 4 ? "ipv4" : "ipv6";
      if (bits === undefined) {
        ips.addAddress(ip, type);
        continue;
      }
      const prefix = Number(bits);
      if (/^\d+$/.test(bits) && prefix <= (version === 4 ? 32 : 128)) {
        const value = ipValue(ip, version);
        const hostBits = BigInt((version === 4 ? 32 : 128) - prefix);
        if ((value & ((1n << hostBits) - 1n)) !== 0n) {
          throw badEntry(raw, `isn't a network address: every bit past /${prefix} must be zero.`);
        }
        if (!insideInternal(value, prefix, version)) {
          throw badEntry(
            raw,
            "isn't inside a loopback, private or link-local range. A range may only open internal addresses; list a public host by its name or address.",
          );
        }
        ips.addSubnet(ip, prefix, type);
        continue;
      }
    } else if (!bracketed && /^[a-z0-9.-]+$/.test(entry)) {
      names.add(entry.replace(/\.$/, ""));
      continue;
    }
    throw badEntry(raw, "isn't a host name, an IP address or a CIDR range.");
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
    return UNRESOLVED;
  }
  if (addresses.length === 0) return UNRESOLVED;
  return addresses.some(({ address }) => inList(INTERNAL, address) && !allow.address(address, host))
    ? RESOLVES_INTERNAL
    : undefined;
}

/** A refused fetch. `reason` completes "it …" and never names the URL, a header or a query. */
export class BlockedUrl extends Refusal {
  readonly reason: string;
  constructor(reason: string, message = `open-connect won't fetch this URL: it ${reason}.`) {
    super("provider_error", message);
    this.reason = reason;
  }

  /** The name didn't resolve: a DNS outage looks like this, so it may pass. Every other reason is a rule. */
  get unresolved(): boolean {
    return this.reason === UNRESOLVED;
  }
}

/**
 * A guarded fetch that failed for a reason other than a refusal or an abort: a malformed request, a
 * network or TLS error. A TypeError, as fetch's own network errors are. Its message names the error
 * classes and codes along the cause chain, never a URL, a header value or a host, and it has no cause.
 */
export class GuardedFetchError extends TypeError {
  override readonly name = "GuardedFetchError";
}

const ERROR_NAME = /^[A-Za-z][A-Za-z0-9]{0,39}$/;
const ERROR_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

/** "TypeError, caused by Error ECONNREFUSED": classes and codes only, since messages carry values. */
function describeError(error: unknown): string {
  const parts: string[] = [];
  for (let e = error, depth = 0; e != null && depth < 5; e = (e as { cause?: unknown }).cause, depth++) {
    const name = e instanceof Error && ERROR_NAME.test(e.name) ? e.name : typeof e;
    const code = (e as { code?: unknown }).code;
    parts.push(typeof code === "string" && ERROR_CODE.test(code) ? `${name} ${code}` : name);
  }
  return parts.join(", caused by ");
}

/** Finds a BlockedUrl in a fetch error's cause chain (undici wraps lookup errors in "fetch failed"). */
function blockedCause(error: unknown): BlockedUrl | undefined {
  for (let e = error, depth = 0; e && depth < 5; e = (e as { cause?: unknown }).cause, depth++) {
    if (e instanceof BlockedUrl) return e;
  }
  return undefined;
}

/** The error a guarded fetch throws: a refusal, the abort's own reason, or a GuardedFetchError. */
function failure(error: unknown, signal: AbortSignal | undefined, what: string): unknown {
  const blocked = blockedCause(error);
  if (blocked) return blocked;
  if (error instanceof GuardedFetchError) return error;
  if (signal?.aborted) return signal.reason;
  return new GuardedFetchError(`open-connect's guarded fetch failed: ${what} (${describeError(error)}).`);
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
          callback(new BlockedUrl(UNRESOLVED), "", 0);
          return;
        }
        if (options.all) callback(null, usable);
        else callback(null, usable[0]!.address, usable[0]!.family);
      },
      () => callback(new BlockedUrl(UNRESOLVED), "", 0),
    );
  };
}

export interface GuardedFetchOptions {
  /**
   * Hosts that may be internal and may use plain http: exact host names, IP addresses, or CIDR ranges
   * inside the internal ranges ("10.0.0.0/8", "[fd00::]/8"). A range also lets an unlisted name resolve
   * into it, over https only. Empty by default.
   */
  allowHosts?: readonly string[];
  /** Refuse a response whose body, after decompression, is longer than this many bytes. */
  maxBytes?: number;
}

// Statuses whose response can't carry a body (WHATWG Fetch, "null body status").
const NULL_BODY = new Set([101, 103, 204, 205, 304]);
// The redirects fetch follows (WHATWG Fetch, "redirect status"); any other 3xx is the answer.
const REDIRECT = new Set([301, 302, 303, 307, 308]);

/**
 * The response body, read only as the caller reads it: refused past `maxBytes` (counted after undici
 * decompresses, so a small gzip can't inflate past it), and read errors carry no values.
 */
function guardedBody(
  body: ReadableStream<Uint8Array>,
  maxBytes: number | undefined,
  signal: AbortSignal,
): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  let seen = 0;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      let chunk: Awaited<ReturnType<typeof reader.read>>;
      try {
        chunk = await reader.read();
      } catch (error) {
        controller.error(failure(error, signal, "reading the response body failed"));
        return;
      }
      if (chunk.done) {
        controller.close();
        return;
      }
      seen += chunk.value.byteLength;
      if (maxBytes !== undefined && seen > maxBytes) {
        controller.error(new BlockedUrl(`answered with more than ${maxBytes} bytes`));
        await reader.cancel().catch(() => {});
        return;
      }
      controller.enqueue(chunk.value);
    },
    cancel: (reason) => reader.cancel(reason).catch(() => {}),
  });
}

function withUrl(response: Response, url: string): Response {
  Object.defineProperty(response, "url", { value: url });
  return response;
}

async function answer(
  response: Response,
  maxBytes: number | undefined,
  signal: AbortSignal,
): Promise<Response> {
  const length = Number(response.headers.get("content-length") ?? Number.NaN);
  if (maxBytes !== undefined && Number.isFinite(length) && length > maxBytes) {
    await response.body?.cancel().catch(() => {});
    throw new BlockedUrl(`answered with more than ${maxBytes} bytes`);
  }
  if (!response.body) return response;
  const { status, statusText, headers, url } = response;
  return withUrl(
    new Response(guardedBody(response.body, maxBytes, signal), { status, statusText, headers }),
    url,
  );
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
 * provider timeout, and caps the body when asked. `send` is called with the URL as a string, never a Request.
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
    let first: Request;
    try {
      first = new Request(input, init);
    } catch (error) {
      // A bad header value's TypeError repeats the value, which may be a token.
      throw failure(error, undefined, "the request couldn't be built");
    }
    const mode = first.redirect;
    const signal = AbortSignal.any([AbortSignal.timeout(PROVIDER_TIMEOUT_MS), first.signal]);
    let body: ArrayBuffer | undefined;
    try {
      // Buffered so a 307 or 308 can send it again.
      body = first.body ? await first.arrayBuffer() : undefined;
    } catch (error) {
      throw failure(error, signal, "the request body couldn't be read");
    }
    let hop: Hop = { url: first.url, method: first.method, headers: first.headers, body, signal };
    for (let hops = 0; ; hops++) {
      let response: Response;
      try {
        response = await send(hop);
      } catch (error) {
        throw failure(error, signal, "the request failed");
      }
      const location = response.headers.get("location");
      if (!REDIRECT.has(response.status) || location === null || mode === "manual") {
        return answer(response, maxBytes, signal);
      }
      await response.body?.cancel().catch(() => {});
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

/** The pinned fetch behind createGuardedFetch, for an allowance built in code (MCP dev mode). */
export function pinnedFetch(allow: HostAllowance, maxBytes?: number): typeof fetch {
  const dispatcher = new Agent({ connect: { lookup: pinnedLookup(allow) } });
  const send = async (hop: Hop): Promise<Response> => {
    // undici's own fetch with its own Agent: a global fetch is a different undici build, and its
    // Request isn't one undici's fetch recognises, so only plain values cross over.
    const response = await undiciFetch(hop.url, {
      method: hop.method,
      headers: [...hop.headers],
      ...(hop.body !== undefined ? { body: hop.body } : {}),
      redirect: "manual",
      signal: hop.signal,
      dispatcher,
    });
    // A Response can only hold 200 to 599 (WHATWG Fetch, Response constructor); undici passes others through.
    if (response.status < 200 || response.status > 599) {
      await response.body?.cancel().catch(() => {});
      throw new BlockedUrl(`answered with HTTP status ${response.status}, which a response can't have`);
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
 * The injected fetch is called with the URL as a string and an init, never a Request.
 */
export function checkedFetch(
  fetchImpl: typeof fetch,
  allow: HostAllowance,
  lookup: boolean,
  maxBytes?: number,
): typeof fetch {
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
    maxBytes,
  );
}

function withoutBodyHeaders(headers: Headers): Headers {
  const out = new Headers(headers);
  // The request-body header names the Fetch standard drops when a redirect turns a request into a GET.
  for (const name of [
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-location",
  ])
    out.delete(name);
  return out;
}

/**
 * A fetch for URLs that come from outside the code: an admin's settings or a provider's metadata.
 * https only, no user info, no internal address (literal or resolved; the address checked is the one
 * connected to), same-origin redirects only and at most 20, the provider timeout, and an optional body cap.
 * Refusals are `BlockedUrl` (a `provider_error` Refusal) whose message never names the URL; other failures
 * are `GuardedFetchError`, which names no value either. Each call makes its own connection pool (an undici
 * Agent), so create one guarded fetch and reuse it.
 */
export function createGuardedFetch(options: GuardedFetchOptions = {}): typeof fetch {
  const { maxBytes } = options;
  if (maxBytes !== undefined && !(Number.isSafeInteger(maxBytes) && maxBytes >= 0)) {
    throw new OpenConnectError(
      "config_error",
      `maxBytes must be a whole number of bytes, 0 or more: got ${maxBytes}.`,
    );
  }
  const allow = options.allowHosts?.length ? hostAllowance(options.allowHosts) : NO_ALLOWANCE;
  return pinnedFetch(allow, maxBytes);
}
