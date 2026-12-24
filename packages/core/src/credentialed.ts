import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { FieldSchema, JwtTemplate, ProviderSpec, ResolvedProvider } from "./catalog.js";
import { isRefusal, OpenConnectError } from "./errors.js";
import { JWS_ALGORITHMS, jwtExpiry, signJwt } from "./jwt.js";
import { misplacedKeyMessage } from "./key-placement.js";
import { PROVIDER_TIMEOUT_MS, ProviderCallError, readMetadata, readPath } from "./provider-http.js";
import { fillUrl } from "./template.js";

/**
 * Catalog auth modes whose token is made from fields a person or admin enters, the way Nango's runtime
 * reads their entries: TWO_STEP (a declared token request), JWT (a declared JWT), SIGNATURE (WSSE)
 * and BILL (Bill's session login).
 */

/**
 * BILL entries name only the login URL; the rest is Bill's v3 API. Login body and `sessionId`:
 * developer.bill.com/reference/login. "If your API session is inactive or idle for 35 minutes, the
 * session expires": developer.bill.com/docs/api-login-best-practices. v3 calls send `sessionId` and
 * `devKey` headers: developer.bill.com/docs/bill-v3-api-in-postman.
 */
const BILL: Partial<ProviderSpec> = {
  body_format: "json",
  credentials: {
    username: { title: "Username", secret: false },
    password: { title: "Password", secret: true },
    organizationId: { title: "Organization ID", secret: false },
    devKey: { title: "Developer key", secret: true },
  },
  token_params: {
    username: "${credentials.username}",
    password: "${credentials.password}",
    organizationId: "${credentials.organizationId}",
    devKey: "${credentials.devKey}",
  },
  token_response: { token: "sessionId" },
  token_expires_in_ms: 35 * 60 * 1000,
};
const BILL_HEADERS = { sessionId: "${accessToken}", devKey: "${credentials.devKey}" };

/** TBA (NetSuite token-based auth): the access token pair a person creates in NetSuite. */
const TBA_FIELDS: Record<string, FieldSchema> = {
  tokenId: { title: "Token ID", secret: false },
  tokenSecret: { title: "Token secret", secret: true },
};

/** SIGNATURE entries without a credentials schema take the WSSE pair. */
const WSSE_FIELDS: Record<string, FieldSchema> = {
  username: { title: "Username", secret: false },
  password: { title: "Password", secret: true },
};

/** The entry as the runtime reads it: a BILL entry gets Bill's login request. */
export function effective<T extends ProviderSpec>(spec: T): T {
  if (spec.auth_mode !== "BILL") return spec;
  return {
    ...BILL,
    ...spec,
    proxy: { ...spec.proxy, headers: { ...BILL_HEADERS, ...spec.proxy?.headers } },
  } as T;
}

/** The fields a person or admin enters for a credentialed or TBA entry, in the catalog's order. */
export function enteredFields(spec: ProviderSpec): Record<string, FieldSchema> {
  if (spec.auth_mode === "TBA") return TBA_FIELDS;
  const source = effective(spec);
  const out: Record<string, FieldSchema> = {};
  const add = (schema: Record<string, FieldSchema> | undefined) => {
    for (const [name, field] of Object.entries(schema ?? {})) {
      // Filled by the runtime (TWO_STEP's assertion), never typed.
      if (field?.automated === true) continue;
      out[name] ??= field;
    }
  };
  add(source.credentials);
  add(source.assertion_option);
  add(source.integration_config);
  if (spec.auth_mode === "SIGNATURE" && Object.keys(out).length === 0) return WSSE_FIELDS;
  return out;
}

const KNOWN_FUNCTIONS: Record<string, (value: string) => string> = {
  base64: (value) => Buffer.from(value).toString("base64"),
  sha256Hex: (value) => createHash("sha256").update(value).digest("hex"),
  sha256Base64: (value) => createHash("sha256").update(value).digest("base64"),
};

/** dayjs' units, as the catalog's `${now+N:unit:FORMAT}` uses them, in milliseconds where fixed. */
const UNITS: Record<string, number | "month" | "year"> = {
  ms: 1,
  millisecond: 1,
  milliseconds: 1,
  s: 1000,
  second: 1000,
  seconds: 1000,
  m: 60_000,
  minute: 60_000,
  minutes: 60_000,
  h: 3_600_000,
  hour: 3_600_000,
  hours: 3_600_000,
  d: 86_400_000,
  day: 86_400_000,
  days: 86_400_000,
  w: 604_800_000,
  week: 604_800_000,
  weeks: 604_800_000,
  M: "month",
  month: "month",
  months: "month",
  y: "year",
  year: "year",
  years: "year",
};

const NOW_OFFSET = /^now([+-]\d+):([A-Za-z]+):(.+)$/;
const NOW_FORMAT = /^now:(.+)$/;
const FUNCTION = /^([A-Za-z0-9]+)\(([\s\S]*)\)$/;

function pad(value: number, width = 2): string {
  return String(value).padStart(width, "0");
}

/** dayjs' format tokens the catalog uses, in UTC as Nango formats them. */
function formatDate(date: Date, format: string): string {
  return format.replace(/YYYY|SSS|MM|DD|HH|mm|ss/g, (token) => {
    switch (token) {
      case "YYYY":
        return String(date.getUTCFullYear());
      case "MM":
        return pad(date.getUTCMonth() + 1);
      case "DD":
        return pad(date.getUTCDate());
      case "HH":
        return pad(date.getUTCHours());
      case "mm":
        return pad(date.getUTCMinutes());
      case "ss":
        return pad(date.getUTCSeconds());
      default:
        return pad(date.getUTCMilliseconds(), 3);
    }
  });
}

function shifted(date: Date, amount: number, unit: string): Date | undefined {
  const step = Object.hasOwn(UNITS, unit) ? UNITS[unit] : undefined;
  if (step === undefined) return undefined;
  const out = new Date(date.getTime());
  if (step === "month") out.setUTCMonth(out.getUTCMonth() + amount);
  else if (step === "year") out.setUTCFullYear(out.getUTCFullYear() + amount);
  else out.setTime(out.getTime() + amount * step);
  return out;
}

/** The index of the `}` that closes the `${` before `from`, or -1. */
function closing(text: string, from: number): number {
  let depth = 1;
  for (let i = from; i < text.length; i++) {
    if (text[i] === "$" && text[i + 1] === "{") {
      depth++;
      i++;
    } else if (text[i] === "}" && --depth === 0) return i;
  }
  return -1;
}

/** Each top-level `${...}` expression in a template, in order. */
function expressions(text: string): { start: number; end: number; expr: string }[] {
  const out: { start: number; end: number; expr: string }[] = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== "$" || text[i + 1] !== "{") continue;
    const end = closing(text, i + 2);
    if (end < 0) {
      out.push({ start: i, end: text.length - 1, expr: "" });
      break;
    }
    out.push({ start: i, end, expr: text.slice(i + 2, end) });
    i = end;
  }
  return out;
}

/** Splits on ` || ` outside `${...}`: each alternative is tried in turn. */
function alternatives(template: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let last = 0;
  for (let i = 0; i < template.length; i++) {
    if (template[i] === "$" && template[i + 1] === "{") {
      depth++;
      i++;
    } else if (template[i] === "}" && depth > 0) depth--;
    else if (depth === 0 && template.startsWith(" || ", i)) {
      out.push(template.slice(last, i));
      last = i + 4;
      i += 3;
    }
  }
  out.push(template.slice(last));
  return out;
}

/**
 * Why a template can't be filled here, or undefined: an expression that is neither a value, `random`,
 * a `now` form nor one of base64, sha256Hex and sha256Base64. `endpoint` passes where `perRequest`.
 */
export function templateProblem(template: string, perRequest = false): string | undefined {
  for (const { expr } of expressions(template)) {
    if (expr === "") return "has an unclosed ${";
    const call = FUNCTION.exec(expr);
    if (call) {
      if (!Object.hasOwn(KNOWN_FUNCTIONS, call[1]!))
        return `uses the function ${call[1]}(), which open-connect doesn't run`;
      const inner = templateProblem(call[2]!, perRequest);
      if (inner) return inner;
      continue;
    }
    if (expr.includes("${")) return "nests a value in a value";
    const offset = NOW_OFFSET.exec(expr);
    if (offset && !Object.hasOwn(UNITS, offset[2]!))
      return `uses the time unit ${offset[2]}, which open-connect doesn't know`;
    if (expr === "endpoint" && !perRequest)
      return "reads the request's endpoint, which only a request header can";
  }
  return undefined;
}

/** A value that isn't there: the template's next alternative is tried, or the value is left out. */
class Missing extends Error {
  constructor(readonly path: string) {
    super(path);
  }
}

/** One request's values: `random` and `now` stay the same in every template of the request. */
export interface Scope {
  vars: Record<string, unknown>;
  random: string;
  now: Date;
}

export function scope(vars: Record<string, unknown>, now: number): Scope {
  return { vars, random: randomUUID(), now: new Date(now) };
}

function lookup(vars: Record<string, unknown>, path: string): string | undefined {
  const parts = path.split(".");
  let value: unknown = vars;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    // Ghost's admin key is one "id:secret" field the catalog reads as credentials.privateKey.id and .secret.
    if (typeof value === "string" && i === parts.length - 1 && (part === "id" || part === "secret")) {
      const split = value.indexOf(":");
      if (split < 0) return undefined;
      value = part === "id" ? value.slice(0, split) : value.slice(split + 1);
      break;
    }
    if (value === null || typeof value !== "object" || !Object.hasOwn(value, part)) {
      value = undefined;
      break;
    }
    value = (value as Record<string, unknown>)[part];
  }
  if (value === undefined && Object.hasOwn(vars, path)) value = vars[path];
  if (typeof value === "string" && value !== "") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return undefined;
}

function evaluate(expr: string, at: Scope): string {
  const call = FUNCTION.exec(expr);
  if (call) {
    const fn = Object.hasOwn(KNOWN_FUNCTIONS, call[1]!) ? KNOWN_FUNCTIONS[call[1]!] : undefined;
    if (!fn)
      throw new OpenConnectError("config_error", `the function ${call[1]}() isn't one open-connect runs`);
    return fn(expand(call[2]!, at));
  }
  if (expr === "random") return at.random;
  if (expr === "now") return at.now.toISOString();
  const offset = NOW_OFFSET.exec(expr);
  if (offset) {
    const date = shifted(at.now, Number(offset[1]), offset[2]!);
    if (!date)
      throw new OpenConnectError("config_error", `the time unit ${offset[2]} isn't one open-connect knows`);
    return formatDate(date, offset[3]!);
  }
  const format = NOW_FORMAT.exec(expr);
  if (format) return formatDate(at.now, format[1]!);
  const value = lookup(at.vars, expr);
  if (value === undefined) throw new Missing(expr);
  return value;
}

function expand(text: string, at: Scope): string {
  let out = "";
  let last = 0;
  for (const { start, end, expr } of expressions(text)) {
    out += text.slice(last, start) + evaluate(expr, at);
    last = end + 1;
  }
  return out + text.slice(last);
}

/** Fills a template, trying each ` || ` alternative; undefined when none has all its values. */
export function fill(template: string, at: Scope): string | undefined {
  for (const alternative of alternatives(template)) {
    try {
      return expand(alternative, at);
    } catch (error) {
      if (!(error instanceof Missing)) throw error;
    }
  }
  return undefined;
}

/** Like fill, but a value that isn't there is a config_error naming the field (never a value). */
function required(template: string, at: Scope, where: string): string {
  try {
    const filled = fill(template, at);
    if (filled !== undefined) return filled;
  } catch (error) {
    if (error instanceof OpenConnectError)
      throw new OpenConnectError("config_error", `${where}: ${error.message}.`);
    throw error;
  }
  const first = expressions(alternatives(template)[0] ?? "").find(({ expr }) => {
    try {
      evaluate(expr, at);
      return false;
    } catch {
      return true;
    }
  });
  throw new OpenConnectError(
    "config_error",
    `${where} needs \`${first?.expr ?? "a value"}\`, which neither the credential nor the connection's connectionConfig has.`,
  );
}

/** Fills a parameter value: text is filled (left out when a value isn't there), lists and objects member by member. */
function fillValue(value: unknown, at: Scope, where: string): unknown {
  if (typeof value === "string") {
    try {
      return fill(value, at);
    } catch (error) {
      if (error instanceof OpenConnectError)
        throw new OpenConnectError("config_error", `${where}: ${error.message}.`);
      throw error;
    }
  }
  if (Array.isArray(value)) {
    return value
      .map((item, index) => fillValue(item, at, `${where}.${index}`))
      .filter((item) => item !== undefined);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      const filled = fillValue(item, at, `${where}.${key}`);
      if (filled !== undefined) out[key] = filled;
    }
    return out;
  }
  return value;
}

/** Every template string under a value, with where it sits. */
export function strings(value: unknown, where: string, out: [string, string][] = []): [string, string][] {
  if (typeof value === "string") out.push([where, value]);
  else if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) strings(item, `${where}.${index}`, out);
  } else if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) strings(item, `${where}.${key}`, out);
  }
  return out;
}

/** Whether the proxy headers need the request (`${endpoint}`), so token() must be told it. */
export function headersPerRequest(spec: ProviderSpec): boolean {
  return Object.values(spec.proxy?.headers ?? {}).some(
    (value) => typeof value === "string" && expressions(value).some(({ expr }) => expr.includes("endpoint")),
  );
}

/**
 * Why open-connect can't run this credentialed entry as the catalog declares it, or undefined. Names
 * the field, never a value: a shape open-connect doesn't run is refused before any credential is
 * entered, never half-worked.
 */
export function credentialedProblem(
  spec: ProviderSpec,
  config: Record<string, string> = {},
): string | undefined {
  const entry = effective(spec);
  const mode = entry.auth_mode;
  const where = (field: string) => `the catalog's ${field}`;
  if (mode === "TWO_STEP" || mode === "BILL") {
    const token = entry.token_url;
    if (typeof token !== "string" || token === "")
      return `${where("token_url")} is missing, so there's no token request to make.`;
    if (entry.body_format === "xml") {
      return `${where("body_format")} is xml; open-connect sends token requests as JSON or a form, and reads JSON or text.`;
    }
    if (entry.body_format !== undefined && entry.body_format !== "json" && entry.body_format !== "form") {
      return `${where("body_format")} is ${String(entry.body_format).slice(0, 16)}; open-connect sends JSON or a form.`;
    }
    for (const [index, step] of (entry.additional_steps ?? []).entries()) {
      if (step.body_format !== undefined && step.body_format !== "json" && step.body_format !== "form") {
        return `${where(`additional_steps.${index}.body_format`)} is ${String(step.body_format).slice(0, 16)}; open-connect sends JSON or a form.`;
      }
    }
    if (entry.assertion && entry.assertion.type !== "jwt") {
      return `${where("assertion.type")} is ${String(entry.assertion.type).slice(0, 16)}; open-connect signs JWT assertions only (a SAML assertion needs XML signing).`;
    }
    if (entry.assertion && typeof entry.assertion.key !== "string")
      return `${where("assertion.key")} is missing.`;
    if (entry.assertion && typeof entry.assertion.header?.alg !== "string")
      return `${where("assertion.header.alg")} is missing.`;
    if (entry.assertion && typeof entry.assertion.lifetimeInSeconds !== "number") {
      return `${where("assertion.lifetimeInSeconds")} is missing, so the assertion's lifetime isn't known.`;
    }
    if (entry.body_format === "form") {
      for (const field of ["token_params", "refresh_token_params"] as const) {
        for (const [name, value] of Object.entries(entry[field] ?? {})) {
          if (value !== null && typeof value === "object") {
            return `${where(`${field}.${name}`)} is an object, which a form body can't carry.`;
          }
        }
      }
    }
    for (const header of entry.token_response_headers ?? []) {
      if (!/^[A-Za-z0-9-]{1,64}$/.test(header))
        return `${where("token_response_headers")} names a header open-connect can't read.`;
    }
  }
  if (mode === "JWT" || (mode === "TWO_STEP" && entry.signature)) {
    const token = entry.token as JwtTemplate | undefined;
    if (
      !token ||
      typeof token.signing_key !== "string" ||
      !token.header ||
      typeof token.header.alg !== "string"
    ) {
      return `${where("token")} isn't a JWT template (signing_key, header.alg, payload).`;
    }
    if (!JWS_ALGORITHMS.includes(token.header.alg)) {
      return `${where("token.header.alg")} is ${token.header.alg.slice(0, 16)}; open-connect signs ${JWS_ALGORITHMS.join(", ")}.`;
    }
    if (typeof token.expires_in_ms !== "number" || token.expires_in_ms <= 0) {
      return `${where("token.expires_in_ms")} is missing, so the JWT's lifetime isn't known.`;
    }
  }
  if (mode === "SIGNATURE") {
    if (entry.signature?.protocol !== "WSSE") {
      return `${where("signature.protocol")} is ${String(entry.signature?.protocol).slice(0, 16)}; open-connect makes WSSE signatures only.`;
    }
    if (typeof entry.token?.expires_in_ms !== "number")
      return `${where("token.expires_in_ms")} is missing, so the signature's lifetime isn't known.`;
  }
  if (config.allowSelfSignedCert === "true") {
    return "connectionConfig.allowSelfSignedCert is true, but open-connect always checks the provider's TLS certificate.";
  }
  if (entry.proxy?.query && Object.keys(entry.proxy.query).length > 0) {
    return misplacedKeyMessage(`proxy.query.${Object.keys(entry.proxy.query)[0]}`, "the request's URL");
  }
  const templates: [string, string][] = [
    ...strings(entry.token_url, "token_url"),
    ...strings(entry.refresh_url, "refresh_url"),
    ...strings(entry.token_params, "token_params"),
    ...strings(entry.token_headers, "token_headers"),
    ...strings(entry.refresh_token_params, "refresh_token_params"),
    ...strings(entry.refresh_token_headers, "refresh_token_headers"),
    ...strings(entry.additional_steps, "additional_steps"),
    ...strings(entry.assertion, "assertion"),
    ...(mode === "JWT" || mode === "TWO_STEP" ? strings(entry.token, "token") : []),
    ...strings(entry.proxy?.base_url, "proxy.base_url"),
  ];
  for (const [field, template] of templates) {
    const problem = templateProblem(template);
    if (problem) return `${where(field)} ${problem}.`;
  }
  for (const [field, template] of strings(entry.proxy?.headers, "proxy.headers")) {
    const problem = templateProblem(template, true);
    if (problem) return `${where(field)} ${problem}.`;
    if (template.includes("credentials.raw.")) {
      return `${where(field)} reads the raw token answer, which open-connect doesn't keep.`;
    }
  }
  return undefined;
}

/** The values a credentialed template reads: the entered fields (also as `credentials.*`) and connectionConfig. */
export function varsOf(
  spec: ProviderSpec,
  fields: Record<string, string>,
  connectionConfig: Record<string, string>,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  const options: Record<string, string> = {};
  for (const name of Object.keys(spec.assertion_option ?? {})) {
    if (Object.hasOwn(fields, name)) options[name] = fields[name]!;
  }
  const credentials: Record<string, unknown> = { ...fields };
  for (const [name, value] of Object.entries(extra)) {
    if (typeof value === "string") credentials[name] = value;
  }
  return { ...fields, ...extra, credentials, connectionConfig, assertionOption: options };
}

/** Signs the entry's JWT template (JWT mode, or TWO_STEP's `token`) from the credential's values. */
function signTemplate(
  provider: ResolvedProvider,
  template: JwtTemplate,
  at: Scope,
): { token: string; expiresAt: number } {
  const where = `Provider "${provider.name}" field token`;
  const header: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(template.header ?? {})) {
    const filled = typeof value === "string" ? fill(value, at) : value;
    if (filled !== undefined) header[name] = filled;
  }
  const payload: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(template.payload ?? {})) {
    if (Array.isArray(value)) {
      // An unset value drops out of a list, and a value may hold several, comma-separated.
      const items = value.flatMap((item) => {
        const filled = typeof item === "string" ? fill(item, at) : undefined;
        return filled === undefined
          ? []
          : filled
              .split(",")
              .map((part) => part.trim())
              .filter((part) => part !== "");
      });
      if (items.length > 0) payload[name] = items;
      continue;
    }
    const filled = typeof value === "string" ? fill(value, at) : value;
    if (filled !== undefined) payload[name] = filled;
  }
  const issued = Math.floor(at.now.getTime() / 1000);
  payload.iat = issued;
  payload.exp = issued + Math.floor(template.expires_in_ms / 1000);
  const secret = required(template.signing_key, at, `${where}.signing_key`);
  const alg = String(header.alg ?? template.header.alg);
  let key: string | Buffer = secret;
  if (alg.startsWith("HS") && (provider.signature?.hmac_secret_encoding ?? "hex") === "hex") {
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(secret)) {
      throw new OpenConnectError(
        "bad_request",
        `The ${provider.display_name} signing key must be hexadecimal.`,
      );
    }
    key = Buffer.from(secret, "hex");
  }
  return {
    token: signJwt(alg, key, header, payload, where),
    expiresAt: at.now.getTime() + template.expires_in_ms,
  };
}

/** TWO_STEP's `assertion`: a JWT signed from the credential's values, made fresh for each token request. */
function signAssertion(provider: ResolvedProvider, at: Scope): string {
  const assertion = provider.assertion!;
  const where = `Provider "${provider.name}" field assertion`;
  const header: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(assertion.header ?? {}))
    header[name] = required(value, at, `${where}.header.${name}`);
  const issued = Math.floor(at.now.getTime() / 1000);
  const payload: Record<string, unknown> = { iat: issued, exp: issued + assertion.lifetimeInSeconds! };
  for (const [name, value] of Object.entries(assertion.payload ?? {})) {
    const filled = fill(value, at);
    if (filled !== undefined) payload[name] = filled;
  }
  return signJwt(String(header.alg), required(assertion.key!, at, `${where}.key`), header, payload, where);
}

/** WSSE UsernameToken (the X-WSSE header): a SHA-1 digest of a nonce, the time and the password. */
function wsse(fields: Record<string, string>, now: number): string {
  const username = fields.username ?? "";
  const password = fields.password ?? "";
  if (!/^[\x20-\x7E]+$/.test(username) || username.includes('"')) {
    throw new OpenConnectError("bad_request", "The username must be printable text without quotes.");
  }
  const nonce = randomBytes(16).toString("hex");
  const created = new Date(now).toISOString();
  // As Nango's runtime makes it: the hex SHA-1 digest, then base64.
  const digest = Buffer.from(
    createHash("sha1")
      .update(nonce + created + password)
      .digest("hex"),
  ).toString("base64");
  return `UsernameToken Username="${username}", PasswordDigest="${digest}", Nonce="${nonce}", Created="${created}"`;
}

export interface Derived {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number | null;
  metadata: Record<string, unknown>;
  secretMetadata: Record<string, unknown>;
  /** Values read from the token answer's headers (`_cookies`), kept sealed with the credential. */
  saved: Record<string, string>;
}

export interface DeriveInput {
  provider: ResolvedProvider;
  fields: Record<string, string>;
  connectionConfig: Record<string, string>;
  refreshToken?: string | undefined;
  fetch: typeof fetch;
  /** The pinned, guarded fetch, for a URL whose host comes from a credential value or an earlier answer. */
  guardedFetch: typeof fetch;
  now: number;
  /** Checks a URL whose host comes from a credential value or an earlier answer, before it is fetched. */
  checkUrl: (url: string, field: string) => Promise<void>;
}

const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

/** Whether the URL template's host comes from something other than the catalog and connectionConfig. */
function hostFromValue(template: string): boolean {
  const scheme = template.indexOf("://");
  const authority = scheme < 0 ? template : template.slice(scheme + 3).split(/[/?#]/)[0]!;
  if (scheme < 0 && template.startsWith("${") && !template.startsWith("${connectionConfig.")) return true;
  return expressions(authority).some(({ expr }) => !expr.startsWith("connectionConfig."));
}

interface Step {
  url: string;
  method: "GET" | "POST";
  params: Record<string, unknown> | undefined;
  headers: Record<string, string> | undefined;
  bodyFormat: "json" | "form";
}

async function send(
  input: DeriveInput,
  step: Step,
  at: Scope,
  where: string,
  check: boolean,
): Promise<{ body: unknown; headers: Headers }> {
  const { provider } = input;
  const url = fillUrl(step.url, at.vars, `Provider "${provider.name}" field ${where}`);
  if (check) await input.checkUrl(url, where);
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(step.headers ?? {})) {
    const filled = typeof value === "string" ? fill(value, at) : undefined;
    if (filled !== undefined) headers[name.toLowerCase()] = filled;
  }
  const params = (fillValue(step.params ?? {}, at, `Provider "${provider.name}" field ${where} params`) ??
    {}) as Record<string, unknown>;
  let body: string | undefined;
  if (step.method === "POST") {
    if (step.bodyFormat === "form") {
      headers["content-type"] ??= "application/x-www-form-urlencoded";
      body = new URLSearchParams(
        Object.entries(params).map(([name, value]) => [name, String(value)]),
      ).toString();
    } else {
      headers["content-type"] ??= "application/json";
      body = JSON.stringify(params);
    }
  }
  let response: Response;
  try {
    // A checked host is fetched pinned to the address checked: DNS may answer differently the second time.
    response = await (check ? input.guardedFetch : input.fetch)(url, {
      method: step.method,
      headers,
      body: body ?? null,
      redirect: "manual",
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    });
  } catch (error) {
    if (isRefusal(error)) throw error;
    throw new ProviderCallError(0, undefined);
  }
  const text = await response.text().catch(() => "");
  let parsed: unknown = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // Some providers answer the token as plain text (the catalog's token path "").
  }
  const record =
    parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
  if (response.status !== 200 && response.status !== 201) {
    const code = record.error;
    throw new ProviderCallError(
      response.status,
      typeof code === "string" && ERROR_CODE.test(code) ? code : undefined,
    );
  }
  return { body: parsed, headers: response.headers };
}

/** A lifetime the catalog reads from an answer: whole seconds, or an ms-style text such as "1h". */
function lifetimeMs(value: unknown): number | undefined {
  const number =
    typeof value === "number"
      ? value
      : typeof value === "string" && /^\d+$/.test(value)
        ? Number(value)
        : undefined;
  if (number !== undefined) return Number.isSafeInteger(number) ? number * 1000 : undefined;
  if (typeof value !== "string") return undefined;
  const match = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w|y)$/.exec(value.trim());
  if (!match) return undefined;
  const unit = { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000, w: 604_800_000, y: 31_557_600_000 }[
    match[2]! as "ms"
  ];
  return Number(match[1]) * unit;
}

/** An expiry the catalog reads as a date: a Date-like text, epoch seconds or milliseconds, or Tableau's "D:HH:MM". */
function expiryDate(value: unknown, now: number): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) {
    // As Nango reads it: a number past 1971 as milliseconds is milliseconds, else seconds.
    return new Date(value).getUTCFullYear() > 1971 ? value : value * 1000;
  }
  if (typeof value !== "string" || value === "") return undefined;
  const parsed = Date.parse(value);
  if (Number.isFinite(parsed)) return parsed;
  const duration = /^(\d+):(\d{2}):(\d{2})$/.exec(value);
  if (duration)
    return now + ((Number(duration[1]) * 24 + Number(duration[2])) * 60 + Number(duration[3])) * 60_000;
  return undefined;
}

function expiryOf(provider: ResolvedProvider, source: unknown, token: string, now: number): number | null {
  const path = provider.token_response?.token_expiration;
  const raw = path ? readPath(source, path) : undefined;
  const strategy = provider.token_response?.token_expiration_strategy ?? "expireAt";
  let expiresAt: number | null = null;
  if (raw !== undefined && raw !== null && raw !== "") {
    const at =
      strategy === "expireIn"
        ? (() => {
            const ms = lifetimeMs(raw);
            return ms === undefined ? undefined : now + ms;
          })()
        : expiryDate(raw, now);
    if (at === undefined) {
      throw new ProviderCallError(200, "unreadable_expiry");
    }
    expiresAt = at;
  } else if (provider.token_expires_in_ms !== undefined) {
    // The catalog's 0 means no fixed lifetime.
    expiresAt = provider.token_expires_in_ms > 0 ? now + provider.token_expires_in_ms : null;
  }
  if (raw === undefined) {
    // A JWT token says when it expires.
    const exp = jwtExpiry(token);
    if (exp !== undefined && (expiresAt === null || exp < expiresAt)) expiresAt = exp;
  }
  const max = provider.token_max_age_ms;
  if (typeof max === "number" && max > 0 && (expiresAt === null || expiresAt > now + max))
    expiresAt = now + max;
  return expiresAt;
}

/** The cookies a Set-Cookie answer sets, as one Cookie header value. */
function cookiesOf(headers: Headers): string | undefined {
  const set = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : [];
  const pairs = set.map((cookie) => cookie.split(";")[0]!.trim()).filter((pair) => pair.includes("="));
  return pairs.length > 0 ? pairs.join("; ") : undefined;
}

/**
 * Makes the credential's token as the catalog declares it: signs a JWT (JWT), builds a WSSE header
 * (SIGNATURE), or runs the token request and its additional steps (TWO_STEP, BILL). Refusals and
 * provider errors carry statuses and field names, never a value or an answer's body.
 */
export async function derive(input: DeriveInput): Promise<Derived> {
  const provider = effective(input.provider);
  const empty = { metadata: {}, secretMetadata: {}, saved: {} };
  if (provider.auth_mode === "SIGNATURE") {
    return {
      accessToken: wsse(input.fields, input.now),
      expiresAt: input.now + provider.token!.expires_in_ms,
      ...empty,
    };
  }
  const extra: Record<string, unknown> = {};
  if (input.refreshToken) extra.refresh_token = input.refreshToken;
  let at = scope(varsOf(provider, input.fields, input.connectionConfig, extra), input.now);
  if (provider.auth_mode === "JWT") {
    const { token, expiresAt } = signTemplate(provider, provider.token!, at);
    return { accessToken: token, expiresAt, ...empty };
  }
  if (provider.signature && provider.token) extra.token = signTemplate(provider, provider.token, at).token;
  const isRefresh =
    input.refreshToken !== undefined &&
    (provider.refresh_token_params !== undefined || provider.refresh_token_headers !== undefined);
  if (provider.assertion && !isRefresh) extra.assertion = signAssertion(provider, at);
  at = { ...at, vars: varsOf(provider, input.fields, input.connectionConfig, extra) };
  const urlField =
    isRefresh && (provider.refresh_url ?? provider.atUse?.refresh_url) ? "refresh_url" : "token_url";
  const template = provider.atUse?.[urlField] ?? provider[urlField];
  if (typeof template !== "string") {
    throw new OpenConnectError("config_error", `Provider "${provider.name}" has no ${urlField}.`);
  }
  const bodyFormat = provider.body_format === "form" ? "form" : "json";
  const first = await send(
    input,
    {
      url: template,
      method: provider.token_request_method === "GET" ? "GET" : "POST",
      params: (isRefresh ? provider.refresh_token_params : provider.token_params) as
        | Record<string, unknown>
        | undefined,
      headers: isRefresh
        ? (provider.refresh_token_headers ?? provider.token_headers)
        : provider.token_headers,
      bodyFormat,
    },
    at,
    urlField,
    hostFromValue(template),
  );
  const answers: unknown[] = [first.body];
  const saved: Record<string, string> = {};
  const keep = (headers: Headers) => {
    for (const name of provider.token_response_headers ?? []) {
      if (name.toLowerCase() === "set-cookie") {
        const cookies = cookiesOf(headers);
        if (cookies) saved._cookies = saved._cookies ? `${saved._cookies}; ${cookies}` : cookies;
      } else {
        const value = headers.get(name);
        if (value) saved[name] = value;
      }
    }
  };
  keep(first.headers);
  for (const [index, step] of (provider.additional_steps ?? []).entries()) {
    const stepVars: Record<string, unknown> = { ...at.vars };
    answers.forEach((answer, n) => {
      stepVars[`step${n + 1}`] = answer;
    });
    const next = await send(
      input,
      {
        url: step.token_url,
        method: step.token_request_method === "GET" ? "GET" : "POST",
        params: step.token_params,
        headers: step.token_headers,
        bodyFormat: (step.body_format ?? bodyFormat) === "form" ? "form" : "json",
      },
      { ...at, vars: stepVars },
      `additional_steps.${index}`,
      true,
    );
    answers.push(next.body);
    keep(next.headers);
  }
  const last = answers.at(-1);
  const path = provider.token_response?.token ?? "access_token";
  const raw = path === "" ? last : readPath(last, path);
  const accessToken = typeof raw === "string" ? raw.trim() : typeof raw === "number" ? String(raw) : "";
  if (accessToken === "" || /[\r\n]/.test(accessToken)) throw new ProviderCallError(200, "no_token");
  const refreshPath = provider.token_response?.refresh_token;
  const refresh = refreshPath ? readPath(last, refreshPath) : undefined;
  const record = last && typeof last === "object" ? (last as Record<string, unknown>) : {};
  const { metadata, secretMetadata } = readMetadata(provider, record);
  return {
    accessToken,
    ...(typeof refresh === "string" && refresh !== "" ? { refreshToken: refresh } : {}),
    expiresAt: expiryOf(provider, last, accessToken, input.now),
    metadata,
    secretMetadata,
    saved,
  };
}

/** Whether the default `Authorization: Bearer` goes with the token, as Nango's proxy decides. */
function defaultBearer(spec: ProviderSpec): boolean {
  if (spec.auth_mode === "BILL") return false;
  const headers = Object.entries(spec.proxy?.headers ?? {});
  const usesToken = headers.some(
    ([, value]) => typeof value === "string" && value.includes("${accessToken}"),
  );
  const cookie = headers.some(
    ([name, value]) => name.toLowerCase() === "cookie" && String(value).includes("_cookies"),
  );
  return !usesToken && !cookie;
}

/**
 * The API headers for a credentialed token: `Authorization: Bearer` unless the catalog's headers carry
 * the token themselves, then the catalog's headers filled from the credential. `endpoint` is the
 * request's path under the API base, for headers that sign each request.
 */
export function credentialedHeaders(
  spec: ProviderSpec,
  fields: Record<string, string>,
  saved: Record<string, string>,
  accessToken: string,
  connectionConfig: Record<string, string>,
  now: number,
  endpoint?: string,
): Record<string, string> {
  const entry = effective(spec);
  const headers: Record<string, string> = {};
  if (defaultBearer(entry)) headers.authorization = `Bearer ${accessToken}`;
  const extra: Record<string, unknown> = { ...saved, token: accessToken, accessToken };
  if (endpoint !== undefined) extra.endpoint = endpoint;
  const at = scope(varsOf(entry, fields, connectionConfig, extra), now);
  for (const [name, template] of Object.entries(entry.proxy?.headers ?? {})) {
    if (typeof template !== "string") continue;
    const filled = fill(template, at);
    if (filled !== undefined) headers[name.toLowerCase()] = filled;
  }
  return headers;
}
