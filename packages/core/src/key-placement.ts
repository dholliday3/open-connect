import { CREDENTIAL_MODES, type ProviderSpec } from "./catalog.js";
import { CREDENTIAL_NAME, SECRET_NAME } from "./connection-config.js";
import type { SendAs } from "./connectors.js";
import { strings } from "./credentialed.js";

const PLACEHOLDER = /\$\{([^{}]+)\}/g;
const CONFIG_PREFIX = "connectionConfig.";
/** A placeholder an API key's or a login's header is filled from (the engine's headersFor). */
const CREDENTIAL_VALUE = /^(apiKey|accessToken|credentials\.[A-Za-z0-9_-]+)$/;

/** Whether a template carries a credential: a value entered with it, or a secret from connectionConfig. */
function carriesCredential(name: string, template: string): boolean {
  return [...template.matchAll(PLACEHOLDER)].some(([, path]) => {
    if (!path!.startsWith(CONFIG_PREFIX)) return true;
    return SECRET_NAME.test(path!.slice(CONFIG_PREFIX.length)) || CREDENTIAL_NAME.test(name);
  });
}

/** Whether open-connect can fill this header and it then holds the credential (not a catalog function's output). */
function fillableCredential(template: string): boolean {
  const rest = template.replaceAll(PLACEHOLDER, (whole, path: string) =>
    path.startsWith(CONFIG_PREFIX) || CREDENTIAL_VALUE.test(path) ? "" : whole,
  );
  return (
    !rest.includes("${") &&
    [...template.matchAll(PLACEHOLDER)].some(([, path]) => CREDENTIAL_VALUE.test(path!))
  );
}

function headersOf(spec: ProviderSpec): string[] {
  return Object.values(spec.proxy?.headers ?? {}).filter((value) => typeof value === "string");
}

/** Where a request's body or query string holds the credential, as the catalog declares it. */
function elsewhere(spec: ProviderSpec): { field: string; place: string } | undefined {
  for (const [part, place] of [
    ["query", "the request's URL"],
    ["body", "the request's body"],
  ] as const) {
    for (const [field, value] of strings(spec.proxy?.[part], `proxy.${part}`)) {
      if (carriesCredential(field.split(".").at(-1)!, value)) return { field, place };
    }
  }
  return undefined;
}

/**
 * Why a key saved for this provider would never reach its API, or undefined: the catalog puts it in the
 * URL or the body, and in no header. open-connect hands out headers and runs no request itself. It
 * doesn't hand out a URL with the key in it, because redirects, "next page" links and errors repeat the
 * URL, and the model reads those.
 */
export function misplacedKeyProblem(spec: ProviderSpec): string | undefined {
  if (spec.auth_mode !== "API_KEY" && spec.auth_mode !== "BASIC") return undefined;
  if (headersOf(spec).some(fillableCredential)) return undefined;
  const found = elsewhere(spec);
  return found ? misplacedKeyMessage(found.field, found.place) : undefined;
}

export function misplacedKeyMessage(field: string, place: string): string {
  const part = field.split(".")[1];
  return `the catalog's ${field} puts this provider's key in ${place}, and open-connect hands out keys for headers only: redirects, next-page links and errors repeat the rest of a request, and a model can read those. A connector can't use this provider. A connection in code can, when your own code adds the key: set overrides: { proxy: { ${part}: {} } } and place token() yourself, where no model reads the request.`;
}

/** How a request carries the credential token() returns for this provider. */
export function sendAsOf(spec: ProviderSpec): SendAs {
  if (spec.auth_mode === "NONE") return "none";
  if (spec.auth_mode === "BASIC" || spec.auth_mode === "OAUTH1" || spec.auth_mode === "TBA") {
    return "authorization";
  }
  if (spec.auth_mode !== "API_KEY" && !CREDENTIAL_MODES.has(spec.auth_mode)) return "bearer";
  const carrying = Object.entries(spec.proxy?.headers ?? {}).filter(
    ([, value]) =>
      typeof value === "string" &&
      [...value.matchAll(PLACEHOLDER)].some(([, path]) => !path!.startsWith(CONFIG_PREFIX)),
  );
  // Nothing in a header: a credentialed token is a bearer token by default; a key is the caller's to place.
  if (carrying.length === 0) return "bearer";
  const authorization = carrying.find(([name]) => name.toLowerCase() === "authorization");
  if (!authorization) return "headers";
  const bearer = carrying.length === 1 && /^bearer \$\{[^{}]+\}$/i.test(authorization[1]);
  return bearer ? "bearer" : "authorization";
}
