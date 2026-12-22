import type { AvailableConnector } from "./connectors.js";
import type { createEngine } from "./engine.js";
import { FLOW_TARGET, FLOW_TTL_MS, type FlowTarget, type FormField, stateCookieKey } from "./engine.js";
import { isRefusal, OpenConnectError } from "./errors.js";
import type { Principal } from "./types.js";

type Engine = ReturnType<typeof createEngine>;

// The cookie lives as long as the OAuth state it belongs to.
const COOKIE_MAX_AGE_S = FLOW_TTL_MS / 1000;

const SECURITY_HEADERS: Record<string, string> = {
  "cache-control": "no-store",
  // Connect links and callbacks carry single-use secrets in the URL; never send them on as a Referer.
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
};

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function readCookie(request: Request, name: string): string | undefined {
  for (const part of (request.headers.get("cookie") ?? "").split(";")) {
    const index = part.indexOf("=");
    if (index > 0 && part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return undefined;
}

/** Appends query parameters to a URL that already passed the return_to origin check. */
function withParams(url: string, params: Record<string, string>): string {
  const target = new URL(url);
  for (const [key, value] of Object.entries(params)) target.searchParams.set(key, value);
  return target.toString();
}

/**
 * The connect routes, as one `(Request) => Promise<Response>` to mount at `baseUrl`:
 *
 * - `GET  {base}/:connection?session=…` starts a connect: a redirect to the provider, or a form
 *   for API-key and basic-auth providers.
 * - `GET  {base}/callback` finishes an OAuth connect.
 * - `POST {base}/form` stores what a connect form posted.
 * - `GET  {base}/connections` lists the signed-in principal's connections (needs `authenticate`).
 * - `DELETE {base}/connections/:connection` disconnects one (needs `authenticate`).
 *
 * When the flow ends it redirects to `returnTo` with `connected=<connection>`, or with
 * `connect_error=<code>&connection=<connection>` when the provider or the exchange failed. Without
 * a `returnTo` it shows a short page.
 */
/**
 * `available` lists the self-serve connectors a principal may use, so the settings list shows only
 * those: listing every connector would show people others' personal connectors.
 */
export function createHandler(
  engine: Engine,
  available: (principal: Principal) => Promise<AvailableConnector[]> = async () => [],
) {
  const { options } = engine;
  if (!options.authenticate && options.allowBearerLinks !== true) {
    throw new OpenConnectError(
      "config_error",
      "The connect routes need an authenticate option, so a link only works for the person it was made for. To serve bearer links instead, set allowBearerLinks: true.",
    );
  }
  const base = new URL(options.baseUrl.replace(/\/+$/, ""));
  const basePath = base.pathname === "/" ? "" : base.pathname;
  const secure = base.protocol === "https:";
  const formOrigins = [
    ...new Set([base.origin, ...(options.allowedReturnOrigins ?? []).map((o) => new URL(o).origin)]),
  ];

  function report(error: unknown) {
    if (error instanceof Error) options.onError?.(error);
  }

  function page(
    status: number,
    title: string,
    body: string,
    extra: Record<string, string> = {},
    head = "",
  ): Response {
    const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">${head}<meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem}label{display:block;margin:1rem 0 .25rem}input{width:100%;padding:.5rem;font:inherit}button{margin-top:1.5rem;padding:.5rem 1rem;font:inherit}.error{color:#b00020}</style></head><body><h1>${escapeHtml(title)}</h1>${body}</body></html>`;
    return new Response(html, {
      status,
      headers: {
        ...SECURITY_HEADERS,
        "content-type": "text/html; charset=utf-8",
        "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; form-action ${formOrigins.join(" ")}; frame-ancestors 'none'; base-uri 'none'`,
        ...extra,
      },
    });
  }

  function json(status: number, value: unknown): Response {
    return new Response(JSON.stringify(value), {
      status,
      headers: { ...SECURITY_HEADERS, "content-type": "application/json" },
    });
  }

  /**
   * Sends the browser to the provider after the Continue form's POST. Chrome and Safari apply the
   * page's CSP form-action to every redirect that follows a form submit, and the provider's origin
   * isn't one we can list ahead of time (MCP servers find theirs by discovery), so this answers with
   * a page that navigates on its own instead of a 303. CSP doesn't govern a meta refresh.
   */
  function forward(location: string, cookies: string[]): Response {
    const href = escapeHtml(location);
    const response = page(
      200,
      "Connecting…",
      `<p>Taking you to sign in. <a href="${href}">Continue</a> if nothing happens.</p>`,
      {},
      `<meta http-equiv="refresh" content="0;url=${href}">`,
    );
    for (const cookie of cookies) response.headers.append("set-cookie", cookie);
    return response;
  }

  /**
   * A POST that changes state must come from one of our own pages, not a page on another site.
   * Our pages send Referrer-Policy: no-referrer, and under it browsers send `Origin: null` on a form
   * post, so a null origin is accepted only when Sec-Fetch-Site says the post came from this origin.
   */
  function crossSite(request: Request): boolean {
    const origin = request.headers.get("origin");
    const site = request.headers.get("sec-fetch-site");
    if (site === "cross-site") return true;
    if (origin === "null") return site !== "same-origin";
    return origin !== null && !formOrigins.includes(origin);
  }

  function redirect(location: string, cookies: string[] = []): Response {
    const headers = new Headers(SECURITY_HEADERS);
    headers.set("location", location);
    for (const cookie of cookies) headers.append("set-cookie", cookie);
    return new Response(null, { status: 303, headers });
  }

  // Over https the cookie takes the __Host- prefix: browsers then refuse it from a sibling
  // subdomain or plain http, so nobody can plant their own flow's cookie in someone's browser.
  // The prefix requires Path=/. Plain http (local development) gets no prefix and the callback path.
  const cookieName = (key: string) => (secure ? `__Host-oc_${key}` : `oc_${key}`);
  function cookie(name: string, value: string, maxAge: number): string {
    const path = secure ? "/" : `${basePath}/callback`;
    return `${name}=${value}; Path=${path}; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
  }

  /** A page for a failed flow. Only messages written for people are shown; anything else is generic. */
  function failure(error: unknown): Response {
    if (error instanceof OpenConnectError && (error.code === "flow_error" || error.code === "bad_request")) {
      return page(400, "Couldn't connect", `<p>${escapeHtml(error.message)}</p>`);
    }
    if (isRefusal(error) && error.code === "provider_error") {
      return page(502, "Couldn't connect", `<p>${escapeHtml(error.message)}</p>`);
    }
    report(error);
    return page(
      500,
      "Couldn't connect",
      "<p>Something went wrong on our side while connecting. Try again, and if it keeps happening, tell the app's operator.</p>",
    );
  }

  async function signedIn(request: Request): Promise<{ principal: Principal | null } | undefined> {
    if (!options.authenticate) return undefined;
    return { principal: await options.authenticate(request) };
  }

  function formPage(connection: string, formToken: string, fields: FormField[], message?: string): Response {
    const inputs = fields
      .map((field) => {
        const id = `f_${field.name}`;
        return `<label for="${escapeHtml(id)}">${escapeHtml(field.title)}${field.optional ? " (optional)" : ""}</label><input id="${escapeHtml(id)}" name="${escapeHtml(`field.${field.name}`)}" type="${field.secret ? "password" : "text"}" autocomplete="off"${field.optional ? "" : " required"}${field.pattern ? ` pattern="${escapeHtml(field.pattern)}"` : ""}>`;
      })
      .join("");
    return page(
      message ? 400 : 200,
      `Connect ${connection}`,
      `${message ? `<p class="error">${escapeHtml(message)}</p>` : ""}<form method="post" action="${escapeHtml(`${base.origin}${basePath}/form`)}"><input type="hidden" name="form" value="${escapeHtml(formToken)}">${inputs}<button type="submit">Connect</button></form>`,
    );
  }

  function finished(connection: string, returnTo: string | undefined, cookies: string[] = []): Response {
    if (returnTo) return redirect(withParams(returnTo, { connected: connection }), cookies);
    const response = page(
      200,
      "Connected",
      `<p>${escapeHtml(connection)} is connected. You can close this tab.</p>`,
    );
    for (const c of cookies) response.headers.append("set-cookie", c);
    return response;
  }

  /**
   * A GET of a connect link only shows a Continue button. Link previews, mail scanners and
   * frameworks that fetch a redirect target on the server all send GETs, and must not use the link up.
   */
  function continuePage(url: URL, connection: string): Response {
    const session = url.searchParams.get("session");
    if (!session) {
      return page(
        400,
        "Couldn't connect",
        "<p>This link is missing its session. Ask the app for a new link.</p>",
      );
    }
    return page(
      200,
      `Connect ${connection}`,
      `<form method="post" action="${escapeHtml(`${base.origin}${basePath}/${encodeURIComponent(connection)}`)}"><input type="hidden" name="session" value="${escapeHtml(session)}"><button type="submit">Continue</button></form>`,
    );
  }

  function refuseCrossSite(): Response {
    return page(403, "Couldn't connect", "<p>This form can only be sent from this app's own pages.</p>");
  }

  async function startConnect(request: Request, connection: string): Promise<Response> {
    if (crossSite(request)) return refuseCrossSite();
    const form = await readForm(request);
    if (form instanceof Response) return form;
    const session = form.get("session");
    if (typeof session !== "string" || session === "") {
      return page(
        400,
        "Couldn't connect",
        "<p>This link is missing its session. Ask the app for a new link.</p>",
      );
    }
    try {
      const begun = await engine.beginConnect(session, await signedIn(request), connection);
      if (begun.kind === "form") {
        return formPage(begun.connection, begun.formToken, begun.fields);
      }
      return forward(begun.url, [cookie(cookieName(begun.cookieKey), begun.browserNonce, COOKIE_MAX_AGE_S)]);
    } catch (error) {
      return failure(error);
    }
  }

  async function readForm(request: Request): Promise<FormData | Response> {
    const type = request.headers.get("content-type") ?? "";
    if (!type.startsWith("application/x-www-form-urlencoded") && !type.startsWith("multipart/form-data")) {
      return page(415, "Couldn't connect", "<p>Send the connect form as a form.</p>");
    }
    try {
      return await request.formData();
    } catch {
      return page(400, "Couldn't connect", "<p>The form couldn't be read. Start the connect flow again.</p>");
    }
  }

  async function callback(request: Request, url: URL): Promise<Response> {
    const state = url.searchParams.get("state");
    const name = state ? cookieName(stateCookieKey(state)) : undefined;
    const clear = name ? [cookie(name, "", 0)] : [];
    try {
      const result = await engine.finishConnect(
        url.searchParams,
        name ? readCookie(request, name) : undefined,
        await signedIn(request),
      );
      return finished(result.connection, result.returnTo, clear);
    } catch (error) {
      const target = (error as { [FLOW_TARGET]?: FlowTarget } | null)?.[FLOW_TARGET];
      if (target?.returnTo) {
        const code =
          target.reason ??
          (isRefusal(error) || error instanceof OpenConnectError ? error.code : "unavailable");
        if (!(error instanceof OpenConnectError && error.code === "flow_error") && !isRefusal(error))
          report(error);
        return redirect(
          withParams(target.returnTo, { connect_error: code, connection: target.connection }),
          clear,
        );
      }
      const response = failure(error);
      for (const c of clear) response.headers.append("set-cookie", c);
      return response;
    }
  }

  async function submit(request: Request): Promise<Response> {
    if (crossSite(request)) return refuseCrossSite();
    const form = await readForm(request);
    if (form instanceof Response) return form;
    const formToken = form.get("form");
    if (typeof formToken !== "string" || formToken === "") {
      return page(
        400,
        "Couldn't connect",
        "<p>The form has expired or was already sent. Start the connect flow again.</p>",
      );
    }
    const values: Record<string, string> = {};
    for (const [key, value] of form) {
      if (key.startsWith("field.") && typeof value === "string" && value !== "") values[key.slice(6)] = value;
    }
    try {
      const result = await engine.submitForm(formToken, values);
      return finished(result.connection, result.returnTo);
    } catch (error) {
      // A value the provider's schema rejects: show the form again, with the same single-use token.
      const target = (error as { [FLOW_TARGET]?: FlowTarget } | null)?.[FLOW_TARGET];
      if (error instanceof OpenConnectError && error.code === "bad_request" && target) {
        return formPage(target.connection, formToken, engine.formFieldsFor(target.connection), error.message);
      }
      return failure(error);
    }
  }

  async function connections(request: Request, rest: string[]): Promise<Response> {
    if (!options.authenticate) {
      return json(404, {
        error: "not_found",
        message: "Set the authenticate option to list or disconnect connections here.",
      });
    }
    let principal: Principal | null;
    try {
      principal = await options.authenticate(request);
    } catch (error) {
      report(error);
      return json(500, { error: "unavailable", message: "Couldn't check who is signed in." });
    }
    if (!principal) return json(401, { error: "unauthenticated", message: "Sign in first." });
    // A cross-site page can't send DELETE without a CORS preflight these routes never approve, and
    // a request that names its origin must name an allowed one.
    const origin = request.headers.get("origin");
    if (request.method !== "GET" && origin !== null && !formOrigins.includes(origin)) {
      return json(403, { error: "forbidden", message: "This origin may not change connections." });
    }
    try {
      if (request.method === "GET" && rest.length === 0) {
        const rows = new Map(
          (await engine.storage.listCredentials({ principal })).map((row) => [row.connection, row]),
        );
        // Every connection in code and every connector this principal may use, so a settings page
        // can offer Connect for the missing ones.
        const connectors = (await available(principal)).map((connector) => connector.slug);
        return json(200, {
          connections: [...Object.keys(options.connections), ...connectors].map((connection) => {
            const stored = rows.get(connection);
            // A row an earlier connector of this name left behind isn't this connection's.
            const row = stored && engine.rowBelongs(connection, stored) ? stored : undefined;
            return {
              connection,
              provider: engine.definition(connection).provider,
              connected: row?.status === "active" && row.provider === engine.definition(connection).provider,
              ...(row
                ? {
                    status: row.status,
                    scopes: row.scopes,
                    expiresAt: row.expiresAt,
                    connectedAt: row.createdAt,
                    updatedAt: row.updatedAt,
                  }
                : {}),
            };
          }),
        });
      }
      if (request.method === "DELETE" && rest.length === 1) {
        const connection = rest[0]!;
        await engine.ensureDefinitions();
        if (!engine.hasConnection(connection)) {
          return json(404, { error: "not_found", message: `There is no connection named "${connection}".` });
        }
        return json(200, await engine.disconnect(connection, principal));
      }
      return json(405, { error: "method_not_allowed", message: "Use GET to list or DELETE to disconnect." });
    } catch (error) {
      report(error);
      return json(500, {
        error: "unavailable",
        message: "Couldn't reach storage or the provider. Try again.",
      });
    }
  }

  return async function handler(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== basePath && !url.pathname.startsWith(`${basePath}/`)) {
      return json(404, { error: "not_found", message: "Not a connect route." });
    }
    let segments: string[];
    try {
      segments = url.pathname.slice(basePath.length).split("/").filter(Boolean).map(decodeURIComponent);
    } catch {
      return json(400, { error: "bad_request", message: "The path isn't valid." });
    }
    const [first, ...rest] = segments;
    if (first === "callback" && rest.length === 0 && request.method === "GET") return callback(request, url);
    if (first === "form" && rest.length === 0 && request.method === "POST") return submit(request);
    if (first === "connections") return connections(request, rest);
    if (first && rest.length === 0 && (request.method === "GET" || request.method === "POST")) {
      try {
        await engine.ensureDefinitions();
      } catch (error) {
        report(error);
        return json(503, { error: "unavailable", message: "Couldn't reach storage. Try again." });
      }
      if (engine.hasConnection(first)) {
        if (request.method === "GET") return continuePage(url, first);
        return startConnect(request, first);
      }
    }
    return json(404, { error: "not_found", message: "Not a connect route." });
  };
}
