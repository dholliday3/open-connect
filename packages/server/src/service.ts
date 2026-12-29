import {
  type AuditEvent,
  CONNECTOR_SLUG,
  type ConnectionInfo,
  type GroupResolver,
  isRefusal,
  type OpenConnect,
  OpenConnectError,
  type OpenConnectOptions,
  openConnect,
  type Principal,
  parsePrincipal,
  principalKey,
  Refusal,
  type RefusalCode,
  type TokenRequest,
  toolSourcesSnapshot,
} from "@dholliday3/open-connect";
import { type Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { type Caller, callerTable } from "./callers.ts";
import type { ServiceConfig } from "./config.ts";
import { adminBodyLimit, formBodyLimit, jsonBodyLimit } from "./limits.ts";

/** The service's options: its config file, plus what the process supplies (storage, keys, URL). */
export interface ServiceOptions
  extends ServiceConfig,
    Pick<
      OpenConnectOptions,
      "storage" | "encryptionKeys" | "fetch" | "now" | "onError" | "emailOf" | "verifyConnect"
    > {
  /** The origin the service is reachable at, for example `https://connect.example.com`. */
  publicUrl: string;
}

/** How each refusal code maps to an HTTP status. Stable: clients may rely on it. */
export const REFUSAL_STATUS: Readonly<Record<RefusalCode, 403 | 409 | 502 | 503>> = Object.freeze({
  not_granted: 403,
  missing_scope: 403,
  not_connected: 409,
  reconsent_required: 409,
  provider_error: 502,
  unavailable: 503,
});

function validPrincipal(value: unknown): value is Principal {
  if (typeof value !== "object" || value === null) return false;
  const { type, id } = value as Record<string, unknown>;
  return (type === "user" || type === "agent" || type === "app") && typeof id === "string" && id !== "";
}

function groupResolver(groups: ServiceConfig["groups"]): GroupResolver | undefined {
  if (groups === undefined || typeof groups === "function") return groups;
  return (principal) => {
    const key = principalKey(principal);
    return Object.hasOwn(groups, key) ? (groups[key] ?? []) : [];
  };
}

/** The public URL must be a bare origin: the connect routes are mounted at `/connect` under it. */
function originOf(publicUrl: string): string {
  let url: URL;
  try {
    url = new URL(publicUrl);
  } catch {
    throw new OpenConnectError("config_error", `PUBLIC_URL "${publicUrl}" isn't a URL.`);
  }
  if (
    (url.protocol !== "https:" && url.protocol !== "http:") ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new OpenConnectError(
      "config_error",
      `PUBLIC_URL must be an http(s) origin with no path, like https://connect.example.com; got "${publicUrl}".`,
    );
  }
  return url.origin;
}

type Env = { Variables: { caller: Caller } };

/** A connection as /v1/connections lists it: no secret, and no provider metadata, which can hold one. */
export type ServiceConnectionInfo = Omit<ConnectionInfo, "metadata">;

export interface Service {
  /** The whole service as a Web `Request → Response` handler. */
  fetch(request: Request): Promise<Response>;
  /** The engine behind the service, for tests and operators (audit, rotation). */
  connect: OpenConnect;
}

/**
 * The open-connect service: the same engine as the library, behind HTTP (design §7). Callers
 * authenticate with a service token scoped to named connections; every token request is audited
 * with the caller's name. Connect links are bearer links: a trusted caller makes one for a
 * principal and sends it to that person privately. Refusals carry one only for callers with
 * `refusalLinks`.
 */
export function createService(options: ServiceOptions): Service {
  const origin = originOf(options.publicUrl);
  const { callers, groups, publicUrl: _publicUrl, onError, ...engineOptions } = options;
  const resolver = groupResolver(groups);
  const connect = openConnect({
    ...engineOptions,
    ...(resolver ? { groups: resolver } : {}),
    ...(onError ? { onError } : {}),
    baseUrl: `${origin}/connect`,
    allowBearerLinks: true,
  });
  // Configs come from files, so check every provider now rather than on the first request.
  for (const name of Object.keys(engineOptions.connections)) connect.engine.providerFor(name);
  // Only hashes of the service tokens outlive this call: nothing below refers to `options` or `callers`.
  const identify = callerTable(callers, engineOptions.connections);
  const jsonLimit = jsonBodyLimit(engineOptions, connect);
  const adminLimit = adminBodyLimit();
  const formLimit = formBodyLimit(engineOptions, connect);
  const handler = connect.handler;

  function report(error: unknown): void {
    if (!(error instanceof Error)) return;
    try {
      onError?.(error);
    } catch {
      // A failing error hook must not change the answer.
    }
  }

  function refuse(c: Context<Env>, refusal: Refusal): Response {
    return c.json(refusal.toJSON(), REFUSAL_STATUS[refusal.code]);
  }

  function badRequest(c: Context<Env>, message: string): Response {
    return c.json({ error: "bad_request", message }, 400);
  }

  /** Anything but a Refusal, a bad request or a conflict is `unavailable`; the error goes to onError only. */
  function failed(c: Context<Env>, error: unknown): Response {
    if (isRefusal(error)) return refuse(c, error);
    if (error instanceof OpenConnectError && error.code === "bad_request")
      return badRequest(c, error.message);
    if (error instanceof OpenConnectError && error.code === "conflict")
      return c.json({ error: "conflict", message: error.message }, 409);
    report(error);
    return refuse(c, new Refusal("unavailable", "The open-connect service couldn't do that. Try again."));
  }

  async function audit(event: Omit<AuditEvent, "at">): Promise<void> {
    try {
      await connect.engine.audit(event);
    } catch (error) {
      report(error);
    }
  }

  /** Refuses, and audits, a request for a connection outside the caller's service token. */
  async function outOfScope(
    c: Context<Env>,
    action: string,
    connection: unknown,
    principal: unknown,
    tool?: unknown,
  ): Promise<Response> {
    const caller = c.get("caller");
    await audit({
      action,
      decision: "refused",
      code: "not_granted",
      connection: String(connection),
      ...(validPrincipal(principal) ? { principal } : {}),
      ...(tool !== undefined ? { tool: String(tool) } : {}),
      caller: caller.name,
    });
    return refuse(
      c,
      new Refusal(
        "not_granted",
        `This service token isn't allowed connection "${String(connection)}". Add it to caller "${caller.name}"'s connections in the service config.`,
      ),
    );
  }

  async function jsonBody(c: Context<Env>): Promise<Record<string, unknown> | Response> {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return badRequest(c, "Send a JSON object.");
    }
    if (typeof body !== "object" || body === null || Array.isArray(body))
      return badRequest(c, "Send a JSON object.");
    return body as Record<string, unknown>;
  }

  /**
   * Whether the caller may use this connection: one its config names, or, for a caller with
   * `connectors`, a self-serve connector the engine uses now. Names in the config never collide
   * with connectors (code wins), so one check can't mistake the other.
   */
  async function inScope(c: Context<Env>, connection: unknown): Promise<boolean> {
    if (typeof connection !== "string") return false;
    const caller = c.get("caller");
    if (caller.connections.has(connection)) return true;
    if (!caller.connectors) return false;
    await connect.engine.ensureDefinitions();
    return connect.engine.connectorIdOf(connection) !== undefined;
  }

  /** Refuses, and audits, a link or revoke for the shared app credential by a caller without manageShared. */
  async function sharedRefused(
    c: Context<Env>,
    action: string,
    connection: string,
    principal: Principal,
  ): Promise<Response> {
    const caller = c.get("caller");
    await audit({
      action,
      decision: "refused",
      code: "not_granted",
      connection,
      principal,
      caller: caller.name,
    });
    return refuse(
      c,
      new Refusal(
        "not_granted",
        `This service token can't manage the shared ${principal.type} credential. Set manageShared on caller "${caller.name}" in the service config.`,
      ),
    );
  }

  const tooLarge = (c: Context) =>
    c.json(
      { error: "payload_too_large", message: "The request body is larger than any valid request." },
      413,
    );

  const app = new Hono<Env>();

  app.get("/healthz", (c) => c.json({ ok: true }));

  // The same connect routes as the library. The link names the principal; whoever opens it connects.
  app.use("/connect/*", bodyLimit({ maxSize: formLimit, onError: tooLarge }));
  app.all("/connect/*", (c) => handler(c.req.raw));

  // The admin routes carry a whole connector, so they get their own, larger bound (limits.ts).
  const jsonBodies = bodyLimit({ maxSize: jsonLimit, onError: tooLarge });
  const adminBodies = bodyLimit({ maxSize: adminLimit, onError: tooLarge });
  app.use("/v1/*", (c, next) =>
    c.req.method === "PUT" && c.req.path.startsWith("/v1/connectors/")
      ? adminBodies(c, next)
      : jsonBodies(c, next),
  );
  app.use("/v1/*", async (c, next) => {
    c.header("cache-control", "no-store");
    const caller = identify(c.req.header("authorization"));
    if (!caller) {
      c.header("www-authenticate", "Bearer");
      return c.json(
        { error: "unauthenticated", message: "Send a valid service token as a Bearer token." },
        401,
      );
    }
    c.set("caller", caller);
    await next();
  });

  app.post("/v1/token", async (c) => {
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    if (body.alsoFor !== undefined) {
      return badRequest(c, "The service doesn't check alsoFor. Ask for each person's token by itself.");
    }
    if (!(await inScope(c, body.connection)))
      return outOfScope(c, "token", body.connection, body.principal, body.tool);
    const caller = c.get("caller");
    const request = {
      connection: body.connection,
      principal: body.principal,
      tool: body.tool,
      ...(body.remoteTool !== undefined ? { remoteTool: body.remoteTool } : {}),
      ...(body.repositories !== undefined ? { repositories: body.repositories } : {}),
      ...(body.permissions !== undefined ? { permissions: body.permissions } : {}),
      ...(body.request !== undefined ? { request: body.request } : {}),
      ...(body.rejectedToken !== undefined ? { rejectedToken: body.rejectedToken } : {}),
      caller: caller.name,
      refusalLinks: caller.refusalLinks,
    } as TokenRequest;
    try {
      return c.json(await connect.token(request));
    } catch (error) {
      await auditRefusalLink(error, request.connection, request.principal, caller.name);
      return failed(c, error);
    }
  });

  /** A refusal that carries a live connect link is audited as one, like a link made on request. */
  async function auditRefusalLink(
    error: unknown,
    connection: string,
    principal: Principal,
    callerName: string,
  ): Promise<void> {
    if (!isRefusal(error) || error.connectUrl === undefined) return;
    await audit({ action: "connect_url", decision: "allowed", connection, principal, caller: callerName });
  }

  app.post("/v1/tools/list", async (c) => {
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    if (!validPrincipal(body.principal)) {
      return badRequest(c, "A principal needs a type (user, agent or app) and an id.");
    }
    try {
      const names = await connect.listTools(body.principal as Principal);
      const tools = connect.engine.tools();
      const visible: string[] = [];
      for (const name of names) {
        if (Object.hasOwn(tools, name) && (await inScope(c, tools[name]?.connection))) visible.push(name);
      }
      return c.json({ tools: visible });
    } catch (error) {
      return failed(c, error);
    }
  });

  app.post("/v1/connect-url", async (c) => {
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    if (typeof body.connection !== "string" || !(await inScope(c, body.connection)))
      return outOfScope(c, "connect_url", body.connection, body.principal);
    if (!validPrincipal(body.principal)) {
      return badRequest(c, "A principal needs a type (user, agent or app) and an id.");
    }
    const { returnTo, scopes } = body;
    if (returnTo !== undefined && typeof returnTo !== "string")
      return badRequest(c, "returnTo must be a URL.");
    if (scopes !== undefined && !(Array.isArray(scopes) && scopes.every((s) => typeof s === "string"))) {
      return badRequest(c, "scopes must be a list of scope names.");
    }
    if (body.principal.type === "app" && !c.get("caller").manageShared) {
      return sharedRefused(c, "connect_url", body.connection, body.principal);
    }
    try {
      const url = await connect.connectUrl({
        connection: body.connection,
        principal: body.principal,
        ...(returnTo !== undefined ? { returnTo } : {}),
        ...(scopes !== undefined ? { scopes: scopes as string[] } : {}),
      });
      await audit({
        action: "connect_url",
        decision: "allowed",
        connection: body.connection,
        principal: body.principal,
        caller: c.get("caller").name,
      });
      return c.json({ url });
    } catch (error) {
      return failed(c, error);
    }
  });

  function principalParam(c: Context<Env>): Principal | null | undefined {
    const raw = c.req.query("principal");
    return raw === undefined ? undefined : parsePrincipal(raw);
  }

  app.get("/v1/connections", async (c) => {
    const principal = principalParam(c);
    if (principal === null) return badRequest(c, 'principal must look like "user:alice".');
    const connection = c.req.query("connection");
    if (connection !== undefined && !(await inScope(c, connection))) {
      return outOfScope(c, "list_connections", connection, principal);
    }
    try {
      const rows = await connect.connections.list({
        ...(principal ? { principal } : {}),
        ...(connection !== undefined ? { connection } : {}),
      });
      const connections: ServiceConnectionInfo[] = [];
      for (const { metadata: _metadata, ...row } of rows) {
        if (await inScope(c, row.connection)) connections.push(row);
      }
      return c.json({ connections });
    } catch (error) {
      return failed(c, error);
    }
  });

  app.delete("/v1/connections/:connection", async (c) => {
    const connection = c.req.param("connection");
    const principal = principalParam(c);
    if (!(await inScope(c, connection))) return outOfScope(c, "revoke", connection, principal);
    if (!principal) return badRequest(c, "Name whose connection to revoke with ?principal=user:alice.");
    if (principal.type === "app" && !c.get("caller").manageShared) {
      return sharedRefused(c, "revoke", connection, principal);
    }
    try {
      const result = await connect.connections.revoke(connection, principal);
      await audit({
        action: "revoke",
        decision: "allowed",
        connection,
        principal,
        caller: c.get("caller").name,
      });
      return c.json(result);
    } catch (error) {
      return failed(c, error);
    }
  });

  /** Refuses, and audits, a connector route a caller's config doesn't allow. */
  async function connectorsRefused(
    c: Context<Env>,
    action: string,
    connection: string | undefined,
    principal: unknown,
    flag: "connectors" | "manageConnectors",
  ): Promise<Response> {
    const caller = c.get("caller");
    await audit({
      action,
      decision: "refused",
      code: "not_granted",
      ...(connection !== undefined ? { connection } : {}),
      ...(validPrincipal(principal) ? { principal } : {}),
      caller: caller.name,
    });
    return refuse(
      c,
      new Refusal(
        "not_granted",
        `This service token can't do that. Set ${flag} on caller "${caller.name}" in the service config.`,
      ),
    );
  }

  /** The actor of an admin call: its query parameter, or the body's `actor`. */
  function actorParam(c: Context<Env>): Principal | null {
    const raw = c.req.query("actor");
    return raw === undefined ? null : parsePrincipal(raw);
  }

  /**
   * Admin reads: the actor must hold open-connect:admin, or own the personal connector it reads.
   * Refusals are audited; reads that pass are not, like the other list routes.
   */
  async function adminRead(c: Context<Env>, action: string, slug: string | undefined) {
    const caller = c.get("caller");
    const actor = actorParam(c);
    if (!caller.manageConnectors) return connectorsRefused(c, action, slug, actor, "manageConnectors");
    if (!actor) return badRequest(c, "Name who is asking with ?actor=user:alice.");
    try {
      if (await connect.admin.isAdmin(actor)) return actor;
      // A slug that can't be one is refused below like someone else's, so the two look the same.
      if (slug !== undefined && CONNECTOR_SLUG.test(slug)) {
        const found = await connect.admin.getConnector(slug);
        if (
          found?.ownerScope === "user" &&
          found.owner &&
          principalKey(found.owner) === principalKey(actor)
        ) {
          return actor;
        }
      }
    } catch (error) {
      return failed(c, error);
    }
    await audit({
      action,
      decision: "refused",
      code: "not_granted",
      ...(slug !== undefined ? { connection: slug } : {}),
      principal: actor,
      caller: caller.name,
    });
    return refuse(
      c,
      new Refusal(
        "not_granted",
        `This ${actor.type} doesn't hold "open-connect:admin", which reading connectors needs.`,
      ),
    );
  }

  app.get("/v1/connectors", async (c) => {
    const actor = await adminRead(c, "connector_list", undefined);
    if (actor instanceof Response) return actor;
    try {
      return c.json(await connect.admin.listConnectors());
    } catch (error) {
      return failed(c, error);
    }
  });

  app.post("/v1/connectors/available", async (c) => {
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    if (!c.get("caller").connectors) {
      return connectorsRefused(c, "list_connectors", undefined, body.principal, "connectors");
    }
    if (!validPrincipal(body.principal)) {
      return badRequest(c, "A principal needs a type (user, agent or app) and an id.");
    }
    try {
      return c.json({ connectors: await connect.listAvailableConnectors(body.principal) });
    } catch (error) {
      return failed(c, error);
    }
  });

  app.post("/v1/connectors/probe", async (c) => {
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    const caller = c.get("caller");
    if (!caller.manageConnectors) {
      return connectorsRefused(c, "connector_probe", undefined, body.actor, "manageConnectors");
    }
    if (!validPrincipal(body.actor))
      return badRequest(c, "actor needs a type (user, agent or app) and an id.");
    const { ownerScope } = body;
    if (ownerScope !== undefined && ownerScope !== "org" && ownerScope !== "user") {
      return badRequest(c, 'ownerScope must be "org" or "user".');
    }
    try {
      // Refused not_granted unless the actor is an admin, or may make a personal connector.
      return c.json(
        await connect.admin.probeMcp(body.url, {
          actor: body.actor,
          caller: caller.name,
          ...(ownerScope !== undefined ? { ownerScope } : {}),
        }),
      );
    } catch (error) {
      return failed(c, error);
    }
  });

  // Admin reads of the provider catalog and its tool-source index: what a connector could call.
  app.get("/v1/providers", async (c) => {
    const actor = await adminRead(c, "provider_list", undefined);
    if (actor instanceof Response) return actor;
    try {
      return c.json({ snapshot: toolSourcesSnapshot, providers: connect.admin.listProviders() });
    } catch (error) {
      return failed(c, error);
    }
  });

  app.get("/v1/providers/:name/tool-sources", async (c) => {
    const actor = await adminRead(c, "provider_tool_sources", undefined);
    if (actor instanceof Response) return actor;
    try {
      const found = connect.admin.toolSources(c.req.param("name"));
      if (!found) return c.json({ error: "provider_not_found", message: "No provider of that name." }, 404);
      return c.json(found);
    } catch (error) {
      return failed(c, error);
    }
  });

  app.post("/v1/connectors/:slug/tools", async (c) => {
    const slug = c.req.param("slug");
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    const caller = c.get("caller");
    if (!caller.connectors) {
      return connectorsRefused(c, "list_remote_tools", slug, body.principal, "connectors");
    }
    if (!validPrincipal(body.principal)) {
      return badRequest(c, "A principal needs a type (user, agent or app) and an id.");
    }
    try {
      // Refused not_granted unless the principal may use it, whether or not it exists.
      return c.json(
        await connect.listRemoteTools(slug, body.principal, {
          caller: caller.name,
          refusalLinks: caller.refusalLinks,
        }),
      );
    } catch (error) {
      await auditRefusalLink(error, slug, body.principal, caller.name);
      return failed(c, error);
    }
  });

  app.get("/v1/connectors/:slug/policy", async (c) => {
    const slug = c.req.param("slug");
    const raw = c.req.query("principal");
    const principal = raw === undefined ? null : parsePrincipal(raw);
    if (!c.get("caller").connectors)
      return connectorsRefused(c, "connector_policy", slug, principal, "connectors");
    if (!principal) return badRequest(c, "Name whose policy this is with ?principal=user:alice.");
    const name = c.req.query("remoteTool");
    const readOnly = c.req.query("readOnly");
    if (readOnly !== undefined && ((readOnly !== "true" && readOnly !== "false") || name === undefined)) {
      return badRequest(c, "readOnly must be true or false, and says it of the remoteTool you name.");
    }
    const tool = name === undefined ? undefined : { name, readOnly: readOnly === "true" };
    try {
      // Refused not_granted unless the principal may use it, whether or not it exists.
      return c.json(await connect.connectorPolicy(slug, principal, tool));
    } catch (error) {
      return failed(c, error);
    }
  });

  app.get("/v1/connectors/:slug", async (c) => {
    const slug = c.req.param("slug");
    const actor = await adminRead(c, "connector_get", slug);
    if (actor instanceof Response) return actor;
    try {
      const connector = await connect.admin.getConnector(slug);
      // Its own error code, so a client can tell it from a server's catch-all 404.
      if (!connector)
        return c.json({ error: "connector_not_found", message: "No connector of that name." }, 404);
      return c.json({ connector });
    } catch (error) {
      return failed(c, error);
    }
  });

  app.put("/v1/connectors/:slug", async (c) => {
    const slug = c.req.param("slug");
    const body = await jsonBody(c);
    if (body instanceof Response) return body;
    const caller = c.get("caller");
    if (!caller.manageConnectors) {
      return connectorsRefused(c, "connector_save", slug, body.actor, "manageConnectors");
    }
    if (!validPrincipal(body.actor))
      return badRequest(c, "actor needs a type (user, agent or app) and an id.");
    const connector = body.connector;
    if (typeof connector !== "object" || connector === null || Array.isArray(connector)) {
      return badRequest(c, "connector must be an object.");
    }
    if ((connector as { slug?: unknown }).slug !== slug) {
      return badRequest(c, "connector.slug must match the slug in the path.");
    }
    const { expectedRevision } = body;
    if (expectedRevision !== undefined && typeof expectedRevision !== "number") {
      return badRequest(c, "expectedRevision must be a number.");
    }
    try {
      return c.json(
        await connect.admin.saveConnector(connector, body.actor, {
          caller: caller.name,
          ...(expectedRevision !== undefined ? { expectedRevision } : {}),
        }),
      );
    } catch (error) {
      return failed(c, error);
    }
  });

  app.delete("/v1/connectors/:slug", async (c) => {
    const slug = c.req.param("slug");
    const caller = c.get("caller");
    const actor = actorParam(c);
    if (!caller.manageConnectors)
      return connectorsRefused(c, "connector_delete", slug, actor, "manageConnectors");
    if (!actor) return badRequest(c, "Name who is asking with ?actor=user:alice.");
    try {
      return c.json(await connect.admin.deleteConnector(slug, actor, { caller: caller.name }));
    } catch (error) {
      return failed(c, error);
    }
  });

  app.notFound((c) =>
    c.json({ error: "not_found", message: "No such endpoint. See docs/design.md §7." }, 404),
  );
  app.onError((error, c) => failed(c as Context<Env>, error));

  return {
    fetch: async (request) => app.fetch(request),
    connect,
  };
}
