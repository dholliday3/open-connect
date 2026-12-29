import { generateKeyPairSync } from "node:crypto";
import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeGitHub,
  type FakeProvider,
  type FakeSlack,
  GITHUB_APP_ID,
  SLACK_CLIENT_ID,
  SLACK_CLIENT_SECRET,
  SLACK_TEAM_ID,
  snowflakeJwtProblem,
  startFakeGitHub,
  startFakeProvider,
  startFakeRare,
  startFakeSlack,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { catalog, type ProviderSpec, type ResolvedProvider } from "../src/catalog.js";
import {
  connectionConfigProblem,
  filledHostProblem,
  filledUrlProblem,
  secretConfigKeys,
} from "../src/connection-config.js";
import type { ConnectorInput } from "../src/connectors.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { rotateKeys } from "../src/rotate.js";
import { fillRecord } from "../src/template.js";
import { toolSourcesFor } from "../src/tool-sources.js";
import { APP_PRINCIPAL } from "../src/types.js";
import { root, SECRET, type Setup, setup } from "./connector-helpers.js";
import { alice, key } from "./helpers.js";

// Every host resolves to a documentation address (RFC 5737) unless a test names another, so the
// guarded fetch's DNS check passes without a network; the routing fetch below never connects there.
const dns = vi.hoisted(() => ({ answers: new Map<string, string>() }));
vi.mock("node:dns/promises", () => {
  const lookup = async (host: string) => {
    const answer = dns.answers.get(host) ?? "203.0.113.10";
    return [{ address: answer, family: answer.includes(":") ? 6 : 4 }];
  };
  return { lookup, default: { lookup } };
});
beforeEach(() => dns.answers.clear());

const CALENDAR = "https://www.googleapis.com/auth/calendar.readonly";
const SERVICE_ACCOUNT = "agent@acme-prod.iam.gserviceaccount.com";
// A marker that must never come back from a read, an error, the audit log or the error hook.
const PLANTED = "PLANTED-private-key-material";

function rsaPem(): { privateKey: string; publicKey: string } {
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

/** One line from inside a PEM's base64 body, to look for in places the key must never reach. */
function keyLine(pem: string): string {
  return pem.split("\n")[3]!;
}

/** Catalog URLs (public https) answered by local fakes, as if they were the real hosts. */
function router(routes: Record<string, string>): typeof fetch {
  return async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    for (const [from, to] of Object.entries(routes)) {
      if (url.startsWith(from)) return fetch(to + url.slice(from.length), init);
    }
    return new Response(JSON.stringify({ error: "no_route" }), { status: 404 });
  };
}

const fakes: { close(): Promise<void> }[] = [];
afterEach(async () => {
  await Promise.all(fakes.splice(0).map((fake) => fake.close()));
});

async function provider(quirks: Parameters<typeof startFakeProvider>[0] = {}): Promise<FakeProvider> {
  const fake = await startFakeProvider(quirks);
  fakes.push(fake);
  return fake;
}

async function badRequest(promise: Promise<unknown>): Promise<OpenConnectError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof OpenConnectError && error.code === "bad_request") return error;
    throw error;
  }
  throw new Error("expected a bad_request");
}

async function refusal(promise: Promise<unknown>): Promise<Refusal> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof Refusal) return error;
    throw error;
  }
  throw new Error("expected a refusal");
}

/** An openapi connector input with the fields every test shares. */
function connector(extra: Partial<ConnectorInput> & Pick<ConnectorInput, "provider">): ConnectorInput {
  return {
    slug: "svc",
    name: "Service",
    protocol: "openapi",
    specUrl: "https://specs.example.com/openapi.json",
    authMode: "app",
    allowedGroups: ["support"],
    ...extra,
  };
}

const ZENDESK = { subdomain: "acme" };
const AUTH0 = { hostname: "acme.us.auth0.com", audience: "https://api.acme.com", organization: "org_123" };

/** Nothing the admin sent as a secret shows in a read, an error, the audit log or the error hook. */
async function expectNoLeak(s: Setup, ...secrets: string[]) {
  const reads = JSON.stringify([
    await s.connect.admin.listConnectors(),
    await s.connect.listAvailableConnectors(alice),
    await s.connect.audit.list({ limit: 100 }),
    s.errors.map((error) => `${error.message} ${String(error.cause ?? "")}`),
  ]);
  for (const secret of secrets) expect(reads).not.toContain(secret);
}

describe("connectionConfig on a connector: refusals", () => {
  it.each([
    ["an unknown key", { subdomain: "acme", region: "eu" }, /"region", which provider "zendesk" doesn't use/],
    ["a missing key", {}, /connectionConfig needs subdomain/],
    ["a host value with a dot", { subdomain: "evil.com" }, /one label/],
    ["a host value with a slash", { subdomain: "acme/x" }, /one label/],
    ["a host value with an at sign", { subdomain: "x@evil" }, /one label/],
    ["a host value with a colon", { subdomain: "acme:8443" }, /one label/],
    ["a host value with a percent sign", { subdomain: "acme%2e" }, /one label/],
    ["a host value with a space", { subdomain: "ac me" }, /one label/],
    ["a host value with a query", { subdomain: "acme?x" }, /one label/],
    ["a control character", { subdomain: "ac\u0001me" }, /printable ASCII/],
  ])("refuses %s, naming the field and never the value", async (_name, connectionConfig, why) => {
    const s = setup();
    const input = connector({
      provider: "zendesk",
      authMode: "user",
      clientId: CLIENT_ID,
      clientSecret: SECRET,
      ...(Object.keys(connectionConfig).length > 0 ? { connectionConfig } : {}),
    });
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(why);
    for (const value of Object.values(connectionConfig))
      if (value.length > 4) expect(refused.message).not.toContain(value);
    expect(refused.message).not.toContain(SECRET);
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("refuses a value the catalog's pattern refuses, naming the field and never the value", async () => {
    // open-connect's zendesk entry has no pattern; Salesforce's hostname refuses a Lightning host.
    const s = setup();
    const input = connector({
      provider: "salesforce",
      authMode: "user",
      clientId: CLIENT_ID,
      clientSecret: SECRET,
      connectionConfig: { hostname: "acme.lightning.force.com" },
    });
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(/connectionConfig\.hostname doesn't match the catalog's pattern/);
    expect(refused.message).not.toContain("acme");
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("refuses a key the catalog marks as learned per credential", async () => {
    // open-connect's github-app entry reads installation_id in code, not a template; Salesforce's
    // API base is the learned instance_url.
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "salesforce",
          authMode: "user",
          clientId: CLIENT_ID,
          clientSecret: SECRET,
          connectionConfig: { instance_url: "https://acme.my.salesforce.com" },
        }),
        root,
      ),
    );
    expect(refused.message).toMatch(
      /instance_url can.t be set on a connector: the provider learns it per credential/,
    );
  });

  it("refuses a whole-host value at an internal address, and one that isn't a host name", async () => {
    const s = setup();
    for (const [hostname, why] of [
      ["169.254.169.254", /loopback, private or link-local address/],
      ["localhost", /loopback, private or link-local address/],
      ["acme.example.com:8443", /host name/],
      ["user@acme.example.com", /host name/],
    ] as const) {
      const refused = await badRequest(
        s.connect.admin.saveConnector(
          connector({
            provider: "auth0-cc",
            clientId: CLIENT_ID,
            clientSecret: SECRET,
            connectionConfig: { ...AUTH0, hostname },
          }),
          root,
        ),
      );
      expect(refused.message).toMatch(why);
      expect(refused.message).not.toContain(hostname);
    }
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("checks a filled host against the template's fixed suffix", () => {
    const spec = catalog.spec("zendesk")!;
    // Values that pass the value rules always stay under the suffix; this is the check behind them.
    const escaped = { ...catalog.get("zendesk", { connectionConfig: ZENDESK }) };
    escaped.token_url = "https://acme.zendesk.com.evil.example/oauth/tokens";
    expect(filledHostProblem(spec, escaped, ZENDESK)).toMatch(
      /token_url must stay on a host ending in "\.zendesk\.com"/,
    );
    const fine = catalog.get("zendesk", { connectionConfig: ZENDESK });
    expect(filledHostProblem(spec, fine, ZENDESK)).toBeUndefined();
    // A host that is all placeholder fixes nothing: the admin names it.
    const auth0 = catalog.spec("auth0-cc")!;
    expect(
      filledHostProblem(auth0, catalog.get("auth0-cc", { connectionConfig: AUTH0 }), AUTH0),
    ).toBeUndefined();
    // A dotted value is allowed only where the catalog says the value is a host name.
    expect(connectionConfigProblem(spec, "zendesk", { subdomain: "a.b" })).toMatch(/one label/);
    expect(connectionConfigProblem(auth0, "auth0-cc", AUTH0)).toBeUndefined();
  });

  it("refuses a provider whose token request open-connect can't make as declared", async () => {
    const s = setup();
    // Sage Intacct's TWO_STEP login is an XML body.
    const refused = await badRequest(
      s.connect.admin.saveConnector(connector({ provider: "sage-intacct", authMode: "app" }), root),
    );
    expect(refused.message).toMatch(/body_format is xml/);
    // Any other TWO_STEP entry saves, its host from connectionConfig.
    await s.connect.admin.saveConnector(
      connector({
        provider: "tableau",
        authMode: "app",
        connectionConfig: { hostname: "tableau.acme.com", version: "3.24" },
      }),
      root,
    );
  });

  it("refuses a secret connectionConfig key the catalog also puts where reads or callers see it", () => {
    // A credential-named query parameter in the API base: the base goes back in reads and token().
    const spec = {
      display_name: "Signed",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.example.com/v1?signature=${connectionConfig.sig}" },
    } as ProviderSpec;
    expect(secretConfigKeys(spec, "signed")).toEqual(new Set(["sig"]));
    expect(connectionConfigProblem(spec, "signed", { sig: "abc" })).toMatch(
      /connectionConfig\.sig is a secret \(it goes into proxy\.base_url query parameter signature\), but the catalog also puts it in proxy\.base_url/,
    );
  });

  it("refuses null for a connectionConfig key that isn't a secret, and never repeats a value", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "datadog",
          authMode: "user",
          connectionConfig: { siteParameter: null, applicationKey: "PLANTED_dd_app_key_0123456789abcdef" },
        } as unknown as ConnectorInput),
        root,
      ),
    );
    expect(refused.message).toMatch(
      /connectionConfig\.siteParameter is null, which removes a stored secret value/,
    );
    expect(refused.message).not.toContain("PLANTED");
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("takes a catalog enum value wherever it lands, and nothing off the list", () => {
    const datadog = catalog.spec("datadog")!;
    expect(
      connectionConfigProblem(datadog, "datadog", { siteParameter: "evil.com", applicationKey: "abc" }),
    ).toMatch(/siteParameter must be one of datadoghq\.com/);
    expect(
      connectionConfigProblem(datadog, "datadog", {
        siteParameter: "us5.datadoghq.com",
        applicationKey: "abc",
      }),
    ).toBeUndefined();
  });

  it("lets a host part hold dots only where the catalog shows dotted values, or where it ends the host", () => {
    // Zuora's example is "rest.test", in front of the fixed ".zuora.com".
    const zuora = catalog.spec("zuora")!;
    expect(connectionConfigProblem(zuora, "zuora", { subdomain: "rest.test" })).toBeUndefined();
    expect(connectionConfigProblem(zuora, "zuora", { subdomain: "rest.test:1" })).toMatch(/host name/);
    // A value that ends the host names the domain, like a whole host; still only host characters.
    const ending = {
      display_name: "Ending",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.${connectionConfig.domain}/v1" },
    } as ProviderSpec;
    expect(connectionConfigProblem(ending, "ending", { domain: "acme.example.com" })).toBeUndefined();
    for (const domain of ["acme.example.com/x", "acme.example.com:8443", "x@acme.example.com", "acme..com"]) {
      expect(connectionConfigProblem(ending, "ending", { domain })).toMatch(/ends a host name/);
    }
  });

  it("takes a whole host with a port and a plain path, and nothing that could change the URL", () => {
    const splunk = catalog.spec("splunk")!;
    expect(
      connectionConfigProblem(splunk, "splunk", { hostname: "splunk.acme.example.com:8089" }),
    ).toBeUndefined();
    const eway = catalog.spec("eway-crm")!;
    expect(
      connectionConfigProblem(eway, "eway-crm", { serviceUrl: "free.eway-crm.com/31994" }),
    ).toBeUndefined();
    for (const [spec, name, key, value] of [
      [splunk, "splunk", "hostname", "splunk.acme.example.com:0"],
      [splunk, "splunk", "hostname", "splunk.acme.example.com:65536"],
      [eway, "eway-crm", "serviceUrl", "free.eway-crm.com/../admin"],
      [eway, "eway-crm", "serviceUrl", "free.eway-crm.com/a?b=1"],
      [eway, "eway-crm", "serviceUrl", "free.eway-crm.com/a#b"],
      [eway, "eway-crm", "serviceUrl", "free.eway-crm.com/a%2f"],
      [eway, "eway-crm", "serviceUrl", "https://free.eway-crm.com"],
    ] as const) {
      expect(connectionConfigProblem(spec, name, { [key]: value })).toMatch(/is the host name/);
    }
  });

  it("treats a fixed tail with no registrable domain as a whole host: only the address rules apply", async () => {
    // ".com" or "example" can't be a provider's domain: the value names the domain, like a whole host.
    for (const token_url of [
      "https://${connectionConfig.x}example/token",
      "https://${connectionConfig.x}.com/token",
    ]) {
      const spec = { display_name: "Joined", auth_mode: "OAUTH2", token_url } as ProviderSpec;
      const filled = {
        ...spec,
        name: "joined",
        token_url: token_url.replace("${connectionConfig.x}", "attacker"),
      } as ResolvedProvider;
      expect(filledHostProblem(spec, filled, { x: "attacker" })).toBeUndefined();
    }
    // A registrable suffix is held to: a host off it is refused.
    const zendesk = catalog.spec("zendesk")!;
    expect(
      filledUrlProblem(
        zendesk,
        "token_url",
        zendesk.token_url!,
        "https://acme.zendesk.com.evil.example/oauth/tokens",
        { subdomain: "acme" },
      ),
    ).toMatch(/must stay on a host ending in "\.zendesk\.com"/);
  });

  it("takes the suffix from the host, not from a port placeholder after it", () => {
    const unipile = catalog.spec("unipile")!;
    const base = unipile.proxy!.base_url!;
    expect(
      filledUrlProblem(unipile, "proxy.base_url", base, "https://api1.evil.example:13113", {
        subdomain: "api1",
        port: "13113",
      }),
    ).toMatch(/must stay on a host ending in "\.unipile\.com"/);
    expect(
      filledUrlProblem(unipile, "proxy.base_url", base, "https://api1.unipile.com:13113", {
        subdomain: "api1",
        port: "13113",
      }),
    ).toBeUndefined();
    for (const port of ["0", "65536", "80a", "-1", "1.5"]) {
      expect(connectionConfigProblem(unipile, "unipile", { subdomain: "api1", port })).toMatch(
        /connectionConfig\.port is a port, so it must be a number from 1 to 65535/,
      );
    }
    expect(connectionConfigProblem(unipile, "unipile", { subdomain: "api1", port: "13113" })).toBeUndefined();
  });

  it("holds a filled host to the catalog's allowed_hosts", () => {
    const pipedrive = catalog.spec("pipedrive")!;
    const template = pipedrive.proxy!.base_url!;
    expect(
      filledUrlProblem(pipedrive, "proxy.base_url", template, "https://evil.example.com/api", {
        api_domain: "https://evil.example.com",
      }),
    ).toMatch(/must be on one of the provider's domains \(pipedrive\.com\)/);
    expect(
      filledUrlProblem(pipedrive, "proxy.base_url", template, "https://acme.pipedrive.com/api", {
        api_domain: "https://acme.pipedrive.com",
      }),
    ).toBeUndefined();
  });

  it("refuses a provider whose token or authorization URL needs a value learned per credential", async () => {
    const s = setup();
    for (const provider of ["lightspeed-retail", "sharefile"]) {
      const refused = await badRequest(
        s.connect.admin.saveConnector(
          connector({ provider, authMode: "user", clientId: "id", clientSecret: SECRET }),
          root,
        ),
      );
      expect(refused.message).toMatch(
        /needs (connectionConfig\.\S+|a value), which the provider learns per credential/,
      );
    }
    // A provider the catalog gives no authorization URL at all (Sentry's is an install link).
    const sentry = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "sentry-oauth",
          authMode: "user",
          clientId: "id",
          clientSecret: SECRET,
          connectionConfig: { hostname: "sentry.io" },
        }),
        root,
      ),
    );
    expect(sentry.message).toMatch(
      /token_url needs connectionConfig\.installation\.uuid, which the provider learns per credential/,
    );
    // A parameter that needs one is refused the same way, naming the key.
    const bigcommerce = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "bigcommerce",
          authMode: "user",
          clientId: "id",
          clientSecret: SECRET,
          connectionConfig: { storeHash: "hpj4hvw2bb" },
        }),
        root,
      ),
    );
    expect(bigcommerce.message).toMatch(
      /needs connectionConfig\.accountUuid, which a connector can't set \(the provider learns it per credential\)/,
    );
  });

  it("gives a connector a new id when its connectionConfig changes", async () => {
    const s = setup();
    const input = connector({
      provider: "zendesk",
      authMode: "user",
      clientId: CLIENT_ID,
      clientSecret: SECRET,
      connectionConfig: ZENDESK,
    });
    const first = await s.connect.admin.saveConnector(input, root);
    const same = await s.connect.admin.saveConnector(input, root);
    expect(same.connector.id).toBe(first.connector.id);
    const moved = await s.connect.admin.saveConnector(
      { ...input, clientSecret: SECRET, connectionConfig: { subdomain: "other" } },
      root,
    );
    expect(moved.connector.id).not.toBe(first.connector.id);
    expect(moved.connector.connectionConfig).toEqual({ subdomain: "other" });
  });
});

describe("connectionConfig on a connector: at use", () => {
  it("connects a Zendesk connector whose URLs come from its subdomain", async () => {
    const fake = await provider();
    const routes = {
      "https://acme.zendesk.com/oauth/tokens": `${fake.url}/token`,
    };
    const s = setup({ fetch: router(routes) });
    await s.connect.admin.saveConnector(
      connector({
        provider: "zendesk",
        authMode: "user",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        connectionConfig: ZENDESK,
        scopes: ["read"],
      }),
      root,
    );
    const link = await s.connect.connectUrl({ connection: "svc", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    expect(begun.url.startsWith("https://acme.zendesk.com/oauth/authorizations/new?")).toBe(true);
    const local = begun.url.replace(
      "https://acme.zendesk.com/oauth/authorizations/new",
      `${fake.url}/authorize`,
    );
    const callback = new URL(await fake.approve(local));
    await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.accessTokens.has(token.token)).toBe(true);
    expect(token.baseUrl).toBe("https://acme.zendesk.com");
  });

  it("saves a connector whose API base the provider learns per credential, with no base until then", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      connector({ provider: "salesforce", authMode: "user", clientId: "id", clientSecret: SECRET }),
      root,
    );
    const [listed] = await s.connect.listAvailableConnectors(alice);
    expect(listed).toMatchObject({ slug: "svc", status: "not_connected" });
    expect(listed?.baseUrl).toBeUndefined();
  });

  it("refuses at use a host whose DNS answer turned internal, before any request reaches it", async () => {
    const fake = await provider();
    const s = setup({ fetch: router({ "https://acme.zendesk.com/oauth/tokens": `${fake.url}/token` }) });
    await s.connect.admin.saveConnector(
      connector({
        provider: "zendesk",
        authMode: "user",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        connectionConfig: ZENDESK,
      }),
      root,
    );
    const link = await s.connect.connectUrl({ connection: "svc", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const callback = new URL(
      await fake.approve(
        begun.url.replace("https://acme.zendesk.com/oauth/authorizations/new", `${fake.url}/authorize`),
      ),
    );
    dns.answers.set("acme.zendesk.com", "10.0.0.7");
    const refused = await refusal(s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce));
    expect(refused.message).toMatch(/won't fetch this URL/);
    expect(refused.message).not.toContain("acme");
    expect(fake.calls.authorization_code).toBe(0);
    expect(await s.storage.listCredentials({})).toEqual([]);
  });
});

describe("catalog MCP entries that sign in with the provider's own OAuth", () => {
  const MCP_URL = "https://calendarmcp.googleapis.com/mcp/v1";
  const calendar = (extra: Partial<ConnectorInput> = {}): ConnectorInput => ({
    slug: "svc",
    name: "Calendar",
    protocol: "mcp",
    provider: "google-calendar-mcp",
    authMode: "user",
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    scopes: [CALENDAR],
    allowedGroups: ["support"],
    ...extra,
  });

  it("signs in at Google and sends the token to the entry's own MCP server", async () => {
    const fake = await provider({ google: true });
    const google = router({ "https://oauth2.googleapis.com/token": `${fake.url}/token` });
    const sent: (string | null)[] = [];
    const fetchFn: typeof fetch = async (input, init) => {
      if (String(input) !== MCP_URL) return google(input, init);
      const request = new Request(MCP_URL, init);
      sent.push(request.headers.get("authorization"));
      const message = (await request.json()) as { id?: number; method: string };
      if (message.id === undefined) return new Response(null, { status: 202 });
      const result =
        message.method === "tools/list"
          ? { tools: [{ name: "list_events", inputSchema: { type: "object" } }] }
          : {
              protocolVersion: "2025-06-18",
              capabilities: {},
              serverInfo: { name: "calendar", version: "1" },
            };
      return Response.json({ jsonrpc: "2.0", id: message.id, result });
    };
    const s = setup({ fetch: fetchFn });
    await s.connect.admin.saveConnector(calendar(), root);
    const link = await s.connect.connectUrl({ connection: "svc", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const authorize = new URL(begun.url);
    expect(authorize.origin + authorize.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    // Without it Google sends no refresh token, and the person would sign in again every hour.
    expect(authorize.searchParams.get("access_type")).toBe("offline");
    const callback = new URL(await fake.approve(`${fake.url}/authorize${authorize.search}`));
    await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);

    const [listed] = await s.connect.listAvailableConnectors(alice);
    expect(listed).toMatchObject({ url: MCP_URL, sendAs: "bearer", status: "connected" });
    const { tools } = await s.connect.listRemoteTools("svc", alice);
    expect(tools.map((tool) => tool.name)).toEqual(["list_events"]);
    const { token } = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.accessTokens.has(token)).toBe(true);
    expect(new Set(sent)).toEqual(new Set([`Bearer ${token}`]));
  });

  it.each([
    // The provider's token must never go to a server the admin names.
    ["a url of the admin's", { url: "https://mcp.example.com/mcp" }, /Leave url out/],
    [
      "an authorizationServer",
      { authorizationServer: "https://accounts.google.com" },
      /leave authorizationServer out/,
    ],
    ["no scopes, which would connect and reach no tool", { scopes: undefined }, /needs scopes/],
    ["no client", { clientId: undefined, clientSecret: undefined }, /needs clientId and clientSecret/],
  ])("refuses %s", async (_name, change, why) => {
    const s = setup();
    const input = Object.fromEntries(
      Object.entries(calendar(change)).filter(([, value]) => value !== undefined),
    );
    expect((await badRequest(s.connect.admin.saveConnector(input as ConnectorInput, root))).message).toMatch(
      why,
    );
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("saves the connector every suggested catalog MCP server fills", async () => {
    const s = setup();
    const refused: string[] = [];
    const tried = new Set<string>();
    for (const name of catalog.names()) {
      for (const source of toolSourcesFor(name, catalog.spec(name))) {
        if (source.kind !== "mcp" || !source.provider || tried.has(source.provider)) continue;
        tried.add(source.provider);
        const client =
          catalog.spec(source.provider)!.auth_mode === "OAUTH2"
            ? { clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, scopes: ["read"] }
            : {};
        await s.connect.admin
          .saveConnector({ slug: "svc", name, authMode: "user", ...source.connector, ...client }, root)
          .catch((error: Error) => refused.push(`${source.provider}: ${error.message}`));
      }
    }
    expect(refused).toEqual([]);
    expect(tried).toContain("meta-mcp");
  });
});

describe("OAUTH2_CC connectors", () => {
  it.each([
    ["authMode user", { authMode: "user" as const }, /set authMode "app"/],
    ["no client secret", { clientSecret: undefined }, /needs clientId and clientSecret/],
    ["no client id", { clientId: undefined, clientSecret: undefined }, /needs clientId and clientSecret/],
    ["a private key", { privateKey: "x" }, /privateKey is only for/],
  ])("refuses %s", async (_name, change, why) => {
    const s = setup();
    const input = {
      ...connector({
        provider: "auth0-cc",
        clientId: CLIENT_ID,
        clientSecret: SECRET,
        connectionConfig: AUTH0,
      }),
      ...change,
    } as Record<string, unknown>;
    for (const [field, value] of Object.entries(input)) if (value === undefined) delete input[field];
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(why);
    expect(refused.message).not.toContain(SECRET);
  });

  it("fetches the app's token by client credentials from the admin's host, and caches it", async () => {
    const fake = await provider({ tokenBody: "json" });
    const s = setup({ fetch: router({ "https://acme.us.auth0.com/oauth/token": `${fake.url}/token` }) });
    await s.connect.admin.saveConnector(
      connector({
        provider: "auth0-cc",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        connectionConfig: AUTH0,
      }),
      root,
    );
    expect(await s.connect.listTools(alice)).toEqual(["svc"]);
    const [available] = await s.connect.listAvailableConnectors(alice);
    expect(available?.status).toBe("connected");
    const first = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    const second = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(second.token).toBe(first.token);
    expect(fake.calls.client_credentials).toBe(1);
    expect(fake.accessTokens.has(first.token)).toBe(true);
    expect(first.baseUrl).toBe("https://acme.us.auth0.com");
    await expectNoLeak(s, CLIENT_SECRET);
  });
});

describe("signed connectors (TWO_STEP, JWT)", () => {
  function google(extra: Partial<ConnectorInput> = {}): ConnectorInput {
    return connector({
      provider: "google-service-account",
      privateKey: rsaPem().privateKey,
      scopes: [CALENDAR],
      connectionConfig: { serviceAccountEmailAddress: SERVICE_ACCOUNT },
      ...extra,
    });
  }

  it.each([
    ["authMode user", { authMode: "user" as const }, /set authMode "app"/],
    ["no private key", { privateKey: undefined }, /needs privateKey/],
    ["an OAuth client", { clientId: CLIENT_ID, clientSecret: SECRET }, /takes no OAuth client/],
    ["no scopes", { scopes: [] }, /minted for the connector's scopes/],
    [
      "no service account email",
      { connectionConfig: {} },
      /connectionConfig needs serviceAccountEmailAddress/,
    ],
    [
      "a service account email that isn't one",
      { connectionConfig: { serviceAccountEmailAddress: "agent@evil.example.com" } },
      /must be a service account email/,
    ],
  ])("refuses %s", async (_name, change, why) => {
    const s = setup();
    const input = { ...google(), ...change } as Record<string, unknown>;
    for (const [field, value] of Object.entries(input)) if (value === undefined) delete input[field];
    if (Object.keys((input.connectionConfig as object | undefined) ?? { x: 1 }).length === 0)
      delete input.connectionConfig;
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(why);
    expect(refused.message).not.toContain(SECRET);
  });

  it("refuses a private key it can't read, or that isn't RSA, without repeating it", async () => {
    const s = setup();
    const unreadable = `-----BEGIN PRIVATE KEY-----\n${PLANTED}\n-----END PRIVATE KEY-----\n`;
    const ec = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    }).privateKey;
    for (const privateKey of [unreadable, ec]) {
      const refused = await badRequest(s.connect.admin.saveConnector(google({ privateKey }), root));
      expect(refused.message).toMatch(/privateKey must be a readable RSA private key/);
      expect(refused.message).not.toContain(PLANTED);
      expect(refused.message).not.toContain(keyLine(ec));
    }
    await expectNoLeak(s, PLANTED, keyLine(ec));
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("mints a Google service-account token for the app, and never shows the key", async () => {
    const fake = await provider({ google: true });
    const pair = rsaPem();
    fake.addServiceAccount(SERVICE_ACCOUNT, pair.publicKey, {
      audience: "https://oauth2.googleapis.com/token",
    });
    const s = setup({ fetch: router({ "https://oauth2.googleapis.com/token": `${fake.url}/token` }) });
    // The fake's Google mode checks the assertion's exp against the real time.
    s.clock.now = Date.now();
    const saved = await s.connect.admin.saveConnector(google({ privateKey: pair.privateKey }), root);
    expect(saved.connector.hasPrivateKey).toBe(true);
    expect(saved.connector).not.toHaveProperty("privateKey");
    const [row] = await s.storage.listDefinitions();
    expect(row?.privateKey?.keyId).toBe("k1");
    expect(JSON.stringify(row)).not.toContain(keyLine(pair.privateKey));
    expect(await s.connect.listTools(alice)).toEqual(["svc"]);
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.serviceTokens.get(token.token)).toMatchObject({ scopes: [CALENDAR] });
    expect(fake.calls.jwt_bearer).toBe(1);
    // Cached for half its life, as for a connection in code.
    await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.calls.jwt_bearer).toBe(1);
    // An edit that leaves the key out keeps it; the connector still signs.
    const { privateKey: _kept, ...withoutKey } = google();
    await s.connect.admin.saveConnector({ ...withoutKey, name: "Renamed" }, root);
    expect((await s.storage.listDefinitions())[0]?.privateKey).toEqual(row?.privateKey);
    await expectNoLeak(s, keyLine(pair.privateKey));
  });

  it("re-seals the private key when the encryption key rotates", async () => {
    const fake = await provider({ google: true });
    const pair = rsaPem();
    fake.addServiceAccount(SERVICE_ACCOUNT, pair.publicKey, {
      audience: "https://oauth2.googleapis.com/token",
    });
    const s = setup({ fetch: router({ "https://oauth2.googleapis.com/token": `${fake.url}/token` }) });
    await s.connect.admin.saveConnector(google({ privateKey: pair.privateKey }), root);
    const keys = { current: "k2", keys: { ...s.keys.keys, k2: key() } };
    const result = await rotateKeys({ storage: s.storage, encryptionKeys: keys });
    expect(result).toMatchObject({ definitions: 1, failed: 0, remaining: 0 });
    expect((await s.storage.listDefinitions())[0]?.privateKey?.keyId).toBe("k2");
    const after = setup({
      now: () => new Date(),
      storage: s.storage,
      encryptionKeys: keys,
      fetch: router({ "https://oauth2.googleapis.com/token": `${fake.url}/token` }),
    });
    const token = await after.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.serviceTokens.has(token.token)).toBe(true);
  });

  it("signs a Snowflake key-pair JWT that Snowflake's rules accept", async () => {
    const pair = rsaPem();
    const s = setup();
    await s.connect.admin.saveConnector(
      connector({
        provider: "snowflake-jwt",
        privateKey: pair.privateKey,
        connectionConfig: {
          subdomain: "myorg-myaccount",
          accountIdentifier: "myorg-myaccount",
          userName: "agent",
        },
      }),
      root,
    );
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(
      snowflakeJwtProblem(token.token, {
        account: "MYORG-MYACCOUNT",
        user: "AGENT",
        publicKeyPem: pair.publicKey,
        nowSeconds: Math.floor(s.clock.now / 1000),
      }),
    ).toBeNull();
    expect(token.baseUrl).toBe("https://myorg-myaccount.snowflakecomputing.com");
  });

  it("refuses a Snowflake connector with scopes or an account identifier with a period", async () => {
    const s = setup();
    const base = {
      provider: "snowflake-jwt",
      privateKey: rsaPem().privateKey,
      connectionConfig: {
        subdomain: "myorg-myaccount",
        accountIdentifier: "myorg-myaccount",
        userName: "agent",
      },
    };
    expect(
      (await badRequest(s.connect.admin.saveConnector(connector({ ...base, scopes: ["x"] }), root))).message,
    ).toMatch(/carries no scopes/);
    const period = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          ...base,
          connectionConfig: { ...base.connectionConfig, accountIdentifier: "xy123.us-east-2" },
        }),
        root,
      ),
    );
    expect(period.message).toMatch(/accountIdentifier must be an account identifier/);
    expect(period.message).not.toContain("xy123");
    const hostEscape = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          ...base,
          connectionConfig: { ...base.connectionConfig, subdomain: "xy12345.us-east-2.aws.evil" },
        }),
        root,
      ),
    );
    expect(hostEscape.message).toMatch(/subdomain/);
  });

  it("takes a Snowflake legacy locator with its region and cloud for the host and the JWT", async () => {
    const pair = rsaPem();
    const s = setup();
    await s.connect.admin.saveConnector(
      connector({
        provider: "snowflake-jwt",
        privateKey: pair.privateKey,
        connectionConfig: {
          subdomain: "xy12345.us-east-2.aws",
          accountIdentifier: "xy12345.us-east-2.aws",
          userName: "agent",
        },
      }),
      root,
    );
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(
      snowflakeJwtProblem(token.token, {
        account: "XY12345",
        user: "AGENT",
        publicKeyPem: pair.publicKey,
        nowSeconds: Math.floor(s.clock.now / 1000),
      }),
    ).toBeNull();
    expect(token.baseUrl).toBe("https://xy12345.us-east-2.aws.snowflakecomputing.com");
  });
});

describe("GitHub App connectors (APP)", () => {
  async function github(): Promise<FakeGitHub> {
    const fake = await startFakeGitHub({
      now: () => Date.parse("2026-12-18T00:00:00Z"),
      installations: [
        {
          id: 77,
          account: { login: "acme", type: "Organization" },
          permissions: { issues: "write", metadata: "read" },
          repositories: [{ id: 1, name: "web" }],
          repository_selection: "selected",
        },
      ],
    });
    fakes.push(fake);
    return fake;
  }

  function app(fake: Pick<FakeGitHub, "privateKey">, extra: Partial<ConnectorInput> = {}): ConnectorInput {
    return connector({
      provider: "github-app",
      appId: GITHUB_APP_ID,
      privateKey: fake.privateKey,
      permissions: { issues: "write" },
      ...extra,
    });
  }

  it.each([
    ["authMode user", { authMode: "user" as const }, /act as the app, not a person/],
    ["no app id", { appId: undefined }, /needs appId/],
    ["no permissions", { permissions: undefined }, /needs permissions/],
    ["scopes", { scopes: ["repo"] }, /carry permissions, not scopes/],
    ["no private key", { privateKey: undefined }, /needs privateKey/],
  ])("refuses %s", async (_name, change, why) => {
    const s = setup();
    const input = { ...app({ privateKey: rsaPem().privateKey }), ...change } as Record<string, unknown>;
    for (const [field, value] of Object.entries(input)) if (value === undefined) delete input[field];
    const refused = await badRequest(s.connect.admin.saveConnector(input, root));
    expect(refused.message).toMatch(why);
  });

  it("refuses GitHub App fields on another provider", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "zendesk",
          authMode: "user",
          clientId: CLIENT_ID,
          connectionConfig: ZENDESK,
          appId: "1",
        }),
        root,
      ),
    );
    expect(refused.message).toMatch(/only for a GitHub App connector/);
  });

  it("links an installation and mints a narrowed installation token", async () => {
    const fake = await github();
    const s = setup({ fetch: router({ "https://api.github.com": fake.url }) });
    s.clock.now = Date.parse("2026-12-18T00:00:00Z");
    await s.connect.admin.saveConnector(app(fake), root);
    expect(await s.connect.listTools(alice)).toEqual([]);
    const linked = await s.connect.github.linkInstallation({
      connection: "svc",
      principal: APP_PRINCIPAL,
      installation: { org: "acme" },
    });
    expect(linked.installationId).toBe("77");
    expect(await s.connect.listTools(alice)).toEqual(["svc"]);
    const token = await s.connect.token({
      connection: "svc",
      principal: alice,
      tool: "svc",
      repositories: ["web"],
    });
    expect(fake.tokens.get(token.token)).toMatchObject({
      permissions: { issues: "write" },
      repositories: ["web"],
    });
    await expectNoLeak(s, keyLine(fake.privateKey));
  });

  it("drops an installation link made for an earlier connector of the same name", async () => {
    const fake = await github();
    const s = setup({ fetch: router({ "https://api.github.com": fake.url }) });
    await s.connect.admin.saveConnector(app(fake), root);
    await s.connect.github.linkInstallation({
      connection: "svc",
      principal: APP_PRINCIPAL,
      installation: { org: "acme" },
    });
    const [row] = await s.storage.listCredentials({});
    expect(row?.metadata.connectorId).toBe((await s.connect.admin.getConnector("svc"))?.id);
    // As if written for a connector that was since deleted and re-created under this slug.
    await s.storage.saveCredential({ ...row!, metadata: { ...row!.metadata, connectorId: "gone" } });
    expect(await s.connect.listTools(alice)).toEqual([]);
    const refused = await refusal(
      s.connect.token({ connection: "svc", principal: alice, tool: "svc", repositories: ["web"] }),
    );
    expect(refused.code).toBe("not_connected");
    expect(fake.calls.accessTokens).toBe(0);
  });
});

describe("Slack connectors", () => {
  async function slack(): Promise<FakeSlack> {
    const fake = await startFakeSlack({ now: () => Date.parse("2026-12-18T00:00:00Z") });
    fakes.push(fake);
    return fake;
  }

  function input(extra: Partial<ConnectorInput> = {}): ConnectorInput {
    return connector({
      provider: "slack",
      authMode: "user",
      clientId: SLACK_CLIENT_ID,
      clientSecret: SLACK_CLIENT_SECRET,
      scopes: ["search:read"],
      slackTeamId: SLACK_TEAM_ID,
      ...extra,
    });
  }

  it("refuses a people connector without a workspace, a bad team id, and a team id on another provider", async () => {
    const s = setup();
    const { slackTeamId: _none, ...noTeam } = input();
    expect((await badRequest(s.connect.admin.saveConnector(noTeam, root))).message).toMatch(
      /needs slackTeamId/,
    );
    expect(
      (await badRequest(s.connect.admin.saveConnector(input({ slackTeamId: "acme" }), root))).message,
    ).toMatch(/slackTeamId must be a Slack team id/);
    expect(
      (
        await badRequest(
          s.connect.admin.saveConnector(
            connector({
              provider: "zendesk",
              authMode: "user",
              clientId: CLIENT_ID,
              connectionConfig: ZENDESK,
              slackTeamId: "T1",
            }),
            root,
          ),
        )
      ).message,
    ).toMatch(/slackTeamId is only for Slack/);
  });

  it("connects a person with their user scopes, from the connector's workspace only", async () => {
    const fake = await slack();
    const s = setup({ fetch: router({ "https://slack.com/api": fake.apiBase }) });
    await s.connect.admin.saveConnector(input(), root);
    const connectAs = async () => {
      const link = await s.connect.connectUrl({ connection: "svc", principal: alice });
      const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
      if (begun.kind !== "redirect") throw new Error("expected a redirect");
      const authorize = new URL(begun.url);
      expect(authorize.searchParams.get("user_scope")).toBe("search:read");
      expect(authorize.searchParams.get("scope")).toBeNull();
      const callback = new URL(fake.approve(begun.url.replace("https://slack.com", fake.url)));
      return s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    };
    await connectAs();
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.tokens.get(token.token)).toMatchObject({ kind: "user", scopes: ["search:read"] });
    // An install from another workspace is refused.
    fake.teamId = "T0OTHERTEAM";
    await expect(connectAs()).rejects.toBeInstanceOf(Refusal);
    await expectNoLeak(s, SLACK_CLIENT_SECRET);
  });

  it("installs an org app connector's bot for the app principal", async () => {
    const fake = await slack();
    const s = setup({ fetch: router({ "https://slack.com/api": fake.apiBase }) });
    const { slackTeamId: _none, ...botInput } = input({ authMode: "app", scopes: ["chat:write"] });
    await s.connect.admin.saveConnector(botInput, root);
    const link = await s.connect.connectUrl({ connection: "svc", principal: APP_PRINCIPAL });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    expect(new URL(begun.url).searchParams.get("scope")).toBe("chat:write");
    const callback = new URL(fake.approve(begun.url.replace("https://slack.com", fake.url)));
    await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.tokens.get(token.token)).toMatchObject({ kind: "bot" });
  });
});

describe("secret connectionConfig values", () => {
  const APP_KEY = "PLANTED_dd_app_key_0123456789abcdef";
  const JWT = "PLANTEDjwt.eyJzdWIiOiJ4In0.c2lnbmF0dXJl";

  function datadog(
    config: Record<string, string | null> = { siteParameter: "datadoghq.com", applicationKey: APP_KEY },
  ) {
    return connector({
      provider: "datadog",
      authMode: "user",
      connectionConfig: config as Record<string, string>,
    });
  }

  async function tokenFor(s: Setup) {
    await s.connect.engine.saveCredentials({
      connection: "svc",
      principal: alice,
      credentials: { apiKey: "4f3c12efb9659a0b5c123b568745dbf9" },
    });
    return s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
  }

  it("marks a key secret by the catalog, by its name, or by the credential header or parameter it fills", () => {
    expect(secretConfigKeys(catalog.spec("datadog")!, "datadog")).toEqual(new Set(["applicationKey"]));
    expect(secretConfigKeys(catalog.spec("elevio")!, "elevio")).toEqual(new Set(["jwt"]));
    expect(secretConfigKeys(catalog.spec("acumatica")!, "acumatica")).toEqual(new Set(["password"]));
    expect(secretConfigKeys(catalog.spec("nyne-ai")!, "nyne-ai")).toEqual(new Set(["apiKey"]));
    expect(secretConfigKeys(catalog.spec("zendesk")!, "zendesk")).toEqual(new Set());
    const spec = {
      display_name: "Mixed",
      auth_mode: "OAUTH2",
      token_url: "https://auth.example.com/token",
      token_params: { api_key: "${connectionConfig.k}", tenant: "${connectionConfig.tenant}" },
      proxy: {
        base_url: "https://api.example.com",
        headers: {
          "x-session-token": "${connectionConfig.session}",
          "x-region": "${connectionConfig.region}",
        },
      },
    } as ProviderSpec;
    expect(secretConfigKeys(spec, "mixed")).toEqual(new Set(["k", "session"]));
  });

  it("seals Datadog's application key, shows only that it is set, and sends it only at use", async () => {
    const s = setup();
    const saved = await s.connect.admin.saveConnector(datadog(), root);
    expect(saved.connector.connectionConfig).toEqual({ siteParameter: "datadoghq.com" });
    expect(saved.connector.secretConfigKeys).toEqual(["applicationKey"]);
    const [row] = await s.storage.listDefinitions();
    expect(JSON.stringify(row?.connectionConfig)).not.toContain(APP_KEY);
    expect(row?.secretConfig?.keyId).toBe("k1");
    expect(JSON.stringify(row)).not.toContain(APP_KEY);
    const token = await tokenFor(s);
    expect(token.headers["dd-application-key"]).toBe(APP_KEY);
    expect(token.baseUrl).toBe("https://api.datadoghq.com/api");
    await expectNoLeak(s, APP_KEY);
  });

  it("seals Elevio's JWT, which goes into an authorization header", async () => {
    const s = setup();
    const saved = await s.connect.admin.saveConnector(
      connector({ provider: "elevio", authMode: "user", connectionConfig: { jwt: JWT } }),
      root,
    );
    expect(saved.connector.connectionConfig).toBeUndefined();
    expect(saved.connector.secretConfigKeys).toEqual(["jwt"]);
    await s.connect.engine.saveCredentials({
      connection: "svc",
      principal: alice,
      credentials: { apiKey: "4f3c12ef" },
    });
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(token.headers.authorization).toBe(`Bearer ${JWT}`);
    await expectNoLeak(s, JWT);
  });

  it("seals a password a token request sends (Acumatica) and an API key in a header (Nyne)", async () => {
    const s = setup();
    const password = "PLANTED-acumatica-password";
    const saved = await s.connect.admin.saveConnector(
      connector({
        provider: "acumatica",
        clientId: "id",
        clientSecret: SECRET,
        connectionConfig: { instanceUrl: "acme.acumatica.com", username: "agent", password },
      }),
      root,
    );
    expect(saved.connector.connectionConfig).toEqual({
      instanceUrl: "acme.acumatica.com",
      username: "agent",
    });
    expect(saved.connector.secretConfigKeys).toEqual(["password"]);
    const apiKey = "0123456789abcdef0123456789abcdef";
    const nyne = await s.connect.admin.saveConnector(
      connector({ slug: "nyne", provider: "nyne-ai", authMode: "user", connectionConfig: { apiKey } }),
      root,
    );
    expect(nyne.connector.secretConfigKeys).toEqual(["apiKey"]);
    await expectNoLeak(s, password, apiKey, SECRET);
  });

  it("keeps a secret left out, replaces one sent, and drops them all when the connector moves", async () => {
    const s = setup();
    const first = await s.connect.admin.saveConnector(datadog(), root);
    const kept = await s.connect.admin.saveConnector(datadog({ siteParameter: "datadoghq.com" }), root);
    expect(kept.connector.id).toBe(first.connector.id);
    expect(kept.connector.secretConfigKeys).toEqual(["applicationKey"]);
    expect((await tokenFor(s)).headers["dd-application-key"]).toBe(APP_KEY);
    // A new secret value doesn't move the connector: like the client secret, it isn't part of the target.
    const other = "PLANTED_dd_other_app_key_9876543210";
    const replaced = await s.connect.admin.saveConnector(
      datadog({ siteParameter: "datadoghq.com", applicationKey: other }),
      root,
    );
    expect(replaced.connector.id).toBe(first.connector.id);
    expect((await tokenFor(s)).headers["dd-application-key"]).toBe(other);
    // null removes the stored value (Datadog's header is optional, so the connector still saves).
    const removed = await s.connect.admin.saveConnector(
      datadog({ siteParameter: "datadoghq.com", applicationKey: null }),
      root,
    );
    expect(removed.connector.id).toBe(first.connector.id);
    expect(removed.connector.secretConfigKeys).toBeUndefined();
    expect((await s.storage.listDefinitions())[0]?.secretConfig).toBeUndefined();
    expect((await tokenFor(s)).headers["dd-application-key"]).toBeUndefined();
    // Another site moves it: a stored secret isn't carried to the new target, so it must be sent again.
    await s.connect.admin.saveConnector(
      datadog({ siteParameter: "datadoghq.com", applicationKey: other }),
      root,
    );
    const moved = await s.connect.admin.saveConnector(datadog({ siteParameter: "datadoghq.eu" }), root);
    expect(moved.connector.id).not.toBe(first.connector.id);
    expect(moved.connector.secretConfigKeys).toBeUndefined();
    expect((await tokenFor(s)).headers["dd-application-key"]).toBeUndefined();
    await expectNoLeak(s, APP_KEY, other);
  });

  it("re-seals secret config on rotate-key, and it still opens", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(datadog(), root);
    const keys = { current: "k2", keys: { k1: s.keys.keys.k1!, k2: key() } };
    const result = await rotateKeys({ storage: s.storage, encryptionKeys: keys });
    expect(result).toMatchObject({ definitions: 1, failed: 0, remaining: 0 });
    expect((await s.storage.listDefinitions())[0]?.secretConfig?.keyId).toBe("k2");
    const after = setup({ storage: s.storage, encryptionKeys: keys });
    expect((await tokenFor(after)).headers["dd-application-key"]).toBe(APP_KEY);
  });

  it("never opens secret config sealed for another connector id", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(datadog(), root);
    const [row] = await s.storage.listDefinitions();
    // As a process from before connector ids were bound would leave it: repointed, sealed value untouched.
    await s.storage.saveDefinition({ ...row!, id: "repointed" }, { expectedVersion: row!.version });
    const [listed] = (await s.connect.admin.listConnectors()).connectors;
    expect(listed).toMatchObject({ active: false });
    expect(listed?.problem).toMatch(/connectionConfig can't be decrypted/);
    await expectNoLeak(s, APP_KEY);
  });
});

describe("private keys bound to the connector id", () => {
  const snowflake = (privateKey: string) =>
    connector({
      provider: "snowflake-jwt",
      privateKey,
      connectionConfig: {
        subdomain: "myorg-myaccount",
        accountIdentifier: "myorg-myaccount",
        userName: "agent",
      },
    });

  it("ignores a key sealed for another connector id, which an older process left on a repointed row", async () => {
    const pair = rsaPem();
    const s = setup();
    await s.connect.admin.saveConnector(snowflake(pair.privateKey), root);
    const [row] = await s.storage.listDefinitions();
    await s.storage.saveDefinition({ ...row!, id: "repointed" }, { expectedVersion: row!.version });
    const [listed] = (await s.connect.admin.listConnectors()).connectors;
    expect(listed).toMatchObject({ active: false });
    expect(listed?.problem).toMatch(
      /privateKey can't be decrypted.*Save the connector again with privateKey/,
    );
    await expectNoLeak(s, keyLine(pair.privateKey));
    // Saving it again with the key repairs it.
    await s.connect.admin.saveConnector(snowflake(pair.privateKey), root);
    expect((await s.connect.admin.listConnectors()).connectors[0]).toMatchObject({ active: true });
  });

  it("ignores, then drops, a key left on a connector whose provider takes none", async () => {
    const s = setup();
    const input = connector({
      provider: "zendesk",
      authMode: "user",
      clientId: CLIENT_ID,
      clientSecret: SECRET,
      connectionConfig: ZENDESK,
    });
    await s.connect.admin.saveConnector(input, root);
    const [row] = await s.storage.listDefinitions();
    const stale = s.connect.engine.keyring.seal(rsaPem().privateKey, "connector-private-key\0old\0svc");
    await s.storage.saveDefinition({ ...row!, privateKey: stale }, { expectedVersion: row!.version });
    expect((await s.connect.admin.listConnectors()).connectors[0]).toMatchObject({ active: true });
    const { clientSecret: _kept, ...again } = input;
    await s.connect.admin.saveConnector(again, root);
    expect((await s.storage.listDefinitions())[0]?.privateKey).toBeUndefined();
  });
});

describe("API bases and refresh URLs learned per credential", () => {
  const SF_AUTHORIZE = "https://login.salesforce.com/services/oauth2/authorize";

  async function oauthConnect(s: Setup, fake: FakeProvider, authorize: string, connection = "svc") {
    const link = await s.connect.connectUrl({ connection, principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    expect(begun.url.startsWith(`${authorize}?`)).toBe(true);
    const callback = new URL(await fake.approve(begun.url.replace(authorize, `${fake.url}/authorize`)));
    await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
  }

  async function salesforce(instance: string | undefined) {
    // open-connect's salesforce entry sends no PKCE (disable_pkce), so the fake doesn't ask for it.
    const fake = await provider({
      pkce: false,
      ...(instance ? { extraTokenFields: { instance_url: instance } } : {}),
    });
    const s = setup({
      fetch: router({ "https://login.salesforce.com/services/oauth2/token": `${fake.url}/token` }),
    });
    await s.connect.admin.saveConnector(
      connector({
        provider: "salesforce",
        authMode: "user",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
      }),
      root,
    );
    await oauthConnect(s, fake, SF_AUTHORIZE);
    return { s, fake };
  }

  it("refuses a token whose credential doesn't hold the value its API base is built from", async () => {
    const { s } = await salesforce(undefined);
    const refused = await refusal(s.connect.token({ connection: "svc", principal: alice, tool: "svc" }));
    expect(refused.code).toBe("reconsent_required");
    expect(refused.message).toMatch(/doesn't hold instance_url its proxy\.base_url is built from/);
  });

  it.each([
    ["off the catalog's allowed_hosts", "https://evil.example.com", /provider's domains \(salesforce\.com/],
    ["not https", "http://acme.my.salesforce.com", /is the start of a URL, so it must be https/],
    ["with a user part", "https://x@acme.my.salesforce.com", /is the start of a URL/],
  ])("refuses a learned API base %s, never repeating it", async (_name, instance, why) => {
    const { s } = await salesforce(instance);
    const refused = await refusal(s.connect.token({ connection: "svc", principal: alice, tool: "svc" }));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(why);
    expect(refused.message).not.toContain(instance);
    expect(refused.message).not.toContain("evil");
  });

  it("refuses a learned API base whose host resolves to an internal address", async () => {
    const { s } = await salesforce("https://acme.my.salesforce.com");
    dns.answers.set("acme.my.salesforce.com", "10.0.0.9");
    const refused = await refusal(s.connect.token({ connection: "svc", principal: alice, tool: "svc" }));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/loopback, private or link-local/);
    expect(refused.message).not.toContain("acme");
  });

  it("fills Salesforce's API base from the instance_url its token response gave", async () => {
    const { s, fake } = await salesforce("https://acme.my.salesforce.com");
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(fake.accessTokens.has(token.token)).toBe(true);
    expect(token.baseUrl).toBe("https://acme.my.salesforce.com");
  });

  it("fills a connection in code's API base the same way", async () => {
    const fake = await provider({
      pkce: false,
      extraTokenFields: { instance_url: "https://acme.my.salesforce.com" },
    });
    const s = setup({
      fetch: router({ "https://login.salesforce.com/services/oauth2/token": `${fake.url}/token` }),
      connections: { sf: { provider: "salesforce", clientId: CLIENT_ID, clientSecret: CLIENT_SECRET } },
      tools: { "sf.read": { connection: "sf", token: "user", capability: "sf:read" } },
      grants: { "open-connect:admin": ["user:root"], "sf:read": ["group:support"] },
    });
    await oauthConnect(s, fake, SF_AUTHORIZE, "sf");
    const token = await s.connect.token({ connection: "sf", principal: alice, tool: "sf.read" });
    expect(token.baseUrl).toBe("https://acme.my.salesforce.com");
  });

  // Nango's myob builds its API base from businessId, which MYOB gives outside the token response.
  // (open-connect's own mailchimp entry falls back to api.mailchimp.com, so it is no longer refused.)
  it("refuses at startup a connection in code whose API base needs a value open-connect never learns", () => {
    expect(() =>
      setup({ connections: { mb: { provider: "myob", clientId: "id", clientSecret: "s" } } }),
    ).toThrow(
      /proxy\.base_url needs connectionConfig\.businessId, which the provider gives outside its token response/,
    );
    expect(() =>
      setup({
        connections: {
          mb: { provider: "myob", clientId: "id", clientSecret: "s", connectionConfig: { businessId: "b1" } },
        },
      }),
    ).not.toThrow();
  });

  it("refuses a connector whose API base needs a value open-connect never learns", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        connector({ provider: "myob", authMode: "user", clientId: CLIENT_ID, clientSecret: SECRET }),
        root,
      ),
    );
    expect(refused.message).toMatch(
      /needs connectionConfig\.businessId, which the provider gives outside its token response/,
    );
  });

  it("holds Pipedrive's learned api_domain to the catalog's allowed_hosts", async () => {
    for (const [domain, ok] of [
      ["https://acme.pipedrive.com", true],
      ["https://evil.example.com", false],
    ] as const) {
      const fake = await provider({
        pkce: false,
        clientAuth: "basic",
        extraTokenFields: { api_domain: domain },
      });
      const s = setup({ fetch: router({ "https://oauth.pipedrive.com/oauth/token": `${fake.url}/token` }) });
      await s.connect.admin.saveConnector(
        connector({
          provider: "pipedrive",
          authMode: "user",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        }),
        root,
      );
      await oauthConnect(s, fake, "https://oauth.pipedrive.com/oauth/authorize");
      if (ok) {
        const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
        expect(token.baseUrl).toBe("https://acme.pipedrive.com/api");
      } else {
        const refused = await refusal(s.connect.token({ connection: "svc", principal: alice, tool: "svc" }));
        expect(refused.message).toMatch(/pipedrive\.com/);
        expect(refused.message).not.toContain("evil");
      }
    }
  });

  it("falls back to Mailchimp's fixed API base, as the token response never names a data center", async () => {
    const fake = await provider({ pkce: false });
    const s = setup({ fetch: router({ "https://login.mailchimp.com/oauth2/token": `${fake.url}/token` }) });
    await s.connect.admin.saveConnector(
      connector({
        provider: "mailchimp",
        authMode: "user",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
      }),
      root,
    );
    await oauthConnect(s, fake, "https://login.mailchimp.com/oauth2/authorize");
    expect((await s.connect.token({ connection: "svc", principal: alice, tool: "svc" })).baseUrl).toBe(
      "https://api.mailchimp.com",
    );
  });

  // open-connect's gong-oauth entry has no shared api.gong.io base (design §10): each company has its own.
  it("fills Gong's API base from the token response, and refuses a credential that names none", async () => {
    for (const learned of [undefined, "https://us-1234.api.gong.io", "https://evil.example.com"] as const) {
      const fake = await provider({
        pkce: false,
        clientAuth: "basic",
        ...(learned ? { extraTokenFields: { api_base_url_for_customer: learned } } : {}),
      });
      const s = setup({
        fetch: router({ "https://app.gong.io/oauth2/generate-customer-token": `${fake.url}/token` }),
      });
      await s.connect.admin.saveConnector(
        connector({
          provider: "gong-oauth",
          authMode: "user",
          clientId: CLIENT_ID,
          clientSecret: CLIENT_SECRET,
        }),
        root,
      );
      await oauthConnect(s, fake, "https://app.gong.io/oauth2/authorize");
      const token = s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
      if (learned === "https://us-1234.api.gong.io") expect((await token).baseUrl).toBe(learned);
      else {
        const refused = await refusal(token);
        expect(refused.code).toBe(learned === undefined ? "reconsent_required" : "provider_error");
        expect(refused.message).not.toContain("evil");
      }
    }
  });

  describe("Deputy's refresh_url", () => {
    async function deputy(endpoint: string | undefined) {
      const fake = await provider({
        pkce: false,
        expiresIn: 60,
        ...(endpoint ? { extraTokenFields: { endpoint } } : {}),
      });
      const s = setup({
        fetch: router({
          "https://once.deputy.com/my/oauth/access_token": `${fake.url}/token`,
          "https://acme.au.deputy.com/oauth/access_token": `${fake.url}/token`,
        }),
      });
      await s.connect.admin.saveConnector(
        connector({ provider: "deputy", authMode: "user", clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }),
        root,
      );
      await oauthConnect(s, fake, "https://once.deputy.com/my/oauth/login");
      return { s, fake };
    }

    it("refuses a refresh whose credential doesn't hold the endpoint, never falling back to token_url", async () => {
      const { s, fake } = await deputy(undefined);
      s.clock.now += 45_000;
      const refused = await refusal(s.connect.token({ connection: "svc", principal: alice, tool: "svc" }));
      expect(refused.code).toBe("reconsent_required");
      expect(refused.message).toMatch(/doesn't hold endpoint its refresh_url is built from/);
      expect(fake.calls.refresh_token).toBe(0);
    });

    it("refuses a refresh to a learned endpoint on an internal address", async () => {
      const { s, fake } = await deputy("acme.au.deputy.com");
      dns.answers.set("acme.au.deputy.com", "169.254.169.254");
      s.clock.now += 45_000;
      const refused = await refusal(s.connect.token({ connection: "svc", principal: alice, tool: "svc" }));
      expect(refused.code).toBe("provider_error");
      expect(refused.message).not.toContain("acme");
      expect(fake.calls.refresh_token).toBe(0);
    });

    it("refreshes at the endpoint the token response gave, and fills the API base from it", async () => {
      const { s, fake } = await deputy("acme.au.deputy.com");
      const first = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
      expect(first.baseUrl).toBe("https://acme.au.deputy.com/api");
      s.clock.now += 45_000;
      const second = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
      expect(fake.calls.refresh_token).toBe(1);
      expect(second.token).not.toBe(first.token);
      expect(second.baseUrl).toBe("https://acme.au.deputy.com/api");
    });
  });
});

describe("API bases on a host a value names: DNS at save and load", () => {
  const splunk = (hostname: string, slug = "svc") =>
    connector({ slug, provider: "splunk", authMode: "user", connectionConfig: { hostname } });

  it("refuses at save an API base whose host resolves to an internal address", async () => {
    for (const [host, address] of [
      ["192.168.0.1.nip.io", "192.168.0.1"],
      ["metadata.google.internal", "169.254.169.254"],
    ] as const) {
      const s = setup();
      dns.answers.set(host, address);
      const refused = await badRequest(s.connect.admin.saveConnector(splunk(host), root));
      expect(refused.message).toMatch(
        /proxy\.base_url resolves to a loopback, private or link-local address/,
      );
      expect(refused.message).toMatch(/callers should still fetch them through their own guard/);
      expect(refused.message).not.toContain(host);
      expect(await s.storage.listDefinitions()).toEqual([]);
    }
  });

  it("ignores at load a connector whose API base now resolves to an internal address", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(splunk("splunk.acme.example.com"), root);
    dns.answers.set("splunk.acme.example.com", "127.0.0.1");
    // Another write moves the revision, so every connector is read and checked again.
    await s.connect.admin.saveConnector(splunk("splunk2.acme.example.com", "other"), root);
    const connectors = (await s.connect.admin.listConnectors()).connectors;
    const svc = connectors.find((c) => c.slug === "svc");
    expect(svc).toMatchObject({ active: false });
    expect(svc?.problem).toMatch(/proxy\.base_url resolves to a loopback/);
    expect(connectors.find((c) => c.slug === "other")).toMatchObject({ active: true });
    expect(s.errors.some((error) => /Self-serve connector "svc" is ignored/.test(error.message))).toBe(true);
  });
});

describe("connector input refusals", () => {
  const zendesk = (extra: Record<string, unknown>) =>
    ({
      ...connector({ provider: "zendesk", authMode: "user", clientId: CLIENT_ID, connectionConfig: ZENDESK }),
      ...extra,
    }) as unknown as ConnectorInput;

  it.each([
    [
      "more than 16 connectionConfig keys",
      { connectionConfig: Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`k${i}`, "v"])) },
      /connectionConfig must map at most 16 keys/,
    ],
    [
      "a connectionConfig key with a bad name",
      { connectionConfig: { "sub domain": "acme" } },
      /connectionConfig keys must be/,
    ],
    ["an empty connectionConfig", { connectionConfig: {} }, /connectionConfig sets no key/],
    [
      "a private key that isn't PEM text",
      { privateKey: "key\u0007" },
      /privateKey must be a PEM private key/,
    ],
    [
      "a private key that is too long",
      { privateKey: `-----BEGIN PRIVATE KEY-----\n${"A".repeat(20_000)}\n-----END PRIVATE KEY-----\n` },
      /privateKey must be a PEM private key of at most/,
    ],
    ["an appId that isn't a number", { appId: "abc" }, /appId must be the GitHub App's numeric id/],
    ["an appId that is a number, not text", { appId: 12 }, /appId must be the GitHub App's numeric id/],
    ["permissions that aren't a map", { permissions: ["issues"] }, /permissions must map 1 to/],
    ["permissions with a bad level", { permissions: { issues: "owner" } }, /permissions must map 1 to/],
    [
      "allRepositories that isn't true or false",
      { allRepositories: "yes" },
      /allRepositories must be true or false/,
    ],
  ])("refuses %s", async (_name, extra, why) => {
    const s = setup();
    const refused = await badRequest(s.connect.admin.saveConnector(zendesk(extra), root));
    expect(refused.message).toMatch(why);
    expect(await s.storage.listDefinitions()).toEqual([]);
  });

  it("refuses a value against a pattern the catalog writes that JavaScript can't compile", () => {
    const spec = {
      display_name: "Odd",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.example.com/${connectionConfig.team}" },
      connection_config: { team: { type: "string", pattern: "(?<=a" } },
    } as unknown as ProviderSpec;
    expect(connectionConfigProblem(spec, "odd", { team: "acme" })).toMatch(
      /can't be checked: the catalog's pattern for it isn't a JavaScript regular expression/,
    );
  });

  it("checks the catalog's uuid and email formats", () => {
    const spec = {
      display_name: "Formats",
      auth_mode: "API_KEY",
      proxy: { base_url: "https://api.example.com/${connectionConfig.tenant}/${connectionConfig.user}" },
      connection_config: {
        tenant: { type: "string", format: "uuid" },
        user: { type: "string", format: "email" },
      },
    } as unknown as ProviderSpec;
    const good = { tenant: "123e4567-e89b-12d3-a456-426614174000", user: "agent.example.com" };
    expect(connectionConfigProblem(spec, "formats", { ...good, tenant: "not-a-uuid" })).toMatch(
      /tenant must be a UUID/,
    );
    const withEmail = {
      ...spec,
      proxy: { base_url: "https://api.example.com/${connectionConfig.tenant}" },
      token_params: { username: "${connectionConfig.user}" },
      auth_mode: "OAUTH2",
      token_url: "https://auth.example.com/token",
    } as unknown as ProviderSpec;
    expect(connectionConfigProblem(withEmail, "formats", { ...good, user: "nobody" })).toMatch(
      /user must be an email address/,
    );
    expect(
      connectionConfigProblem(withEmail, "formats", { ...good, user: "agent@acme.example.com" }),
    ).toBeUndefined();
  });

  it("refuses a Snowflake user name with a space", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "snowflake-jwt",
          privateKey: rsaPem().privateKey,
          connectionConfig: {
            subdomain: "myorg-myaccount",
            accountIdentifier: "myorg-myaccount",
            userName: "svc agent",
          },
        }),
        root,
      ),
    );
    expect(refused.message).toMatch(/userName must be a Snowflake user name with no spaces/);
    expect(refused.message).not.toContain("svc agent");
  });

  it("gives a connector a new id when its GitHub App or Slack workspace changes", async () => {
    const s = setup();
    const github = connector({
      provider: "github-app",
      appId: "1",
      privateKey: rsaPem().privateKey,
      permissions: { issues: "write" },
    });
    const first = await s.connect.admin.saveConnector(github, root);
    const { privateKey: _key, ...sameApp } = github;
    expect((await s.connect.admin.saveConnector(sameApp, root)).connector.id).toBe(first.connector.id);
    // A new app id moves it, and the stored key goes with the old target: it must be sent again.
    expect(
      (await badRequest(s.connect.admin.saveConnector({ ...sameApp, appId: "2" }, root))).message,
    ).toMatch(/needs privateKey/);
    const moved = await s.connect.admin.saveConnector({ ...github, appId: "2" }, root);
    expect(moved.connector.id).not.toBe(first.connector.id);

    const slack = connector({
      slug: "chat",
      provider: "slack",
      authMode: "user",
      clientId: SLACK_CLIENT_ID,
      clientSecret: SLACK_CLIENT_SECRET,
      scopes: ["search:read"],
      slackTeamId: SLACK_TEAM_ID,
    });
    const before = await s.connect.admin.saveConnector(slack, root);
    const after = await s.connect.admin.saveConnector({ ...slack, slackTeamId: "T0OTHERTEAM" }, root);
    expect(after.connector.id).not.toBe(before.connector.id);
  });

  it("refuses Slack app configuration tokens and manifest sync for a connector", async () => {
    const s = setup();
    await s.connect.admin.saveConnector(
      connector({
        provider: "slack",
        authMode: "user",
        clientId: SLACK_CLIENT_ID,
        clientSecret: SLACK_CLIENT_SECRET,
        scopes: ["search:read"],
        slackTeamId: SLACK_TEAM_ID,
      }),
      root,
    );
    await s.connect.listTools(alice);
    await expect(
      s.connect.slack.saveConfigToken("svc", {
        token: "xoxe.xoxp-1-planted",
        refreshToken: "xoxe-1-planted",
      }),
    ).rejects.toThrow(/isn't a connection in code/);
    await expect(s.connect.slack.syncManifest("svc")).rejects.toThrow(/isn't a connection in code/);
    expect(await s.storage.listCredentials({})).toEqual([]);
  });

  it("refuses a catalog parameter that is an object instead of sending [object Object]", () => {
    expect(() =>
      fillRecord(
        { request: { a: 1 } } as unknown as Record<string, string>,
        {},
        'Provider "x" field token_params',
      ),
    ).toThrow(/token_params\.request is an object; only text, numbers and true\/false can be sent/);
    expect(fillRecord({ force: false, n: 2 } as unknown as Record<string, string>, {}, "w")).toEqual({
      force: "false",
      n: "2",
    });
  });
});

describe("the catalog's rarer modes as connectors (OAUTH1, TBA, TWO_STEP, JWT, SIGNATURE, BILL, NONE)", () => {
  /** Like router, but tells the fake which public URL was signed (OAuth 1.0a signs the URL). */
  function forwarding(routes: Record<string, string>): typeof fetch {
    return async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      for (const [from, to] of Object.entries(routes)) {
        if (url.startsWith(from)) {
          const headers = new Headers(init?.headers);
          headers.set("x-forwarded-url", url);
          return fetch(to + url.slice(from.length), { ...init, headers });
        }
      }
      return new Response(JSON.stringify({ error: "no_route" }), { status: 404 });
    };
  }

  it.each([
    [
      "twitter (OAUTH1)",
      { provider: "twitter", authMode: "user" as const, clientId: "ck", clientSecret: SECRET },
    ],
    [
      "netsuite-tba (TBA)",
      {
        provider: "netsuite-tba",
        authMode: "user" as const,
        clientId: "ck",
        clientSecret: SECRET,
        connectionConfig: { accountId: "1234567-sb1" },
      },
    ],
    ["agencyzoom (TWO_STEP)", { provider: "agencyzoom", authMode: "app" as const }],
    [
      "ghost-admin (JWT)",
      {
        provider: "ghost-admin",
        authMode: "app" as const,
        connectionConfig: { adminDomain: "acme.ghost.io", version: "v5.0" },
      },
    ],
    ["emarsys (SIGNATURE)", { provider: "emarsys", authMode: "app" as const }],
    ["bill (BILL)", { provider: "bill", authMode: "app" as const }],
    ["youcanbook-me-public (NONE)", { provider: "youcanbook-me-public", authMode: "app" as const }],
  ])("saves %s", async (_name, extra) => {
    const s = setup();
    await s.connect.admin.saveConnector(connector(extra), root);
    expect(s.errors).toEqual([]);
    await expectNoLeak(s, SECRET);
  });

  it.each([
    [
      "discogs's PLAINTEXT signing",
      { provider: "discogs", authMode: "user" as const, clientId: "ck", clientSecret: SECRET },
      /PLAINTEXT/,
    ],
    [
      "an OAUTH1 connector without its consumer secret",
      { provider: "twitter", authMode: "user" as const, clientId: "ck" },
      /clientSecret/,
    ],
    [
      "TBA without the account id",
      { provider: "netsuite-tba", authMode: "user" as const, clientId: "ck", clientSecret: SECRET },
      /accountId/,
    ],
    [
      "scopes on a credential that carries none",
      { provider: "agencyzoom", authMode: "app" as const, scopes: ["read"] },
      /carry no scopes/,
    ],
    [
      "an OAuth client on a form mode",
      { provider: "emarsys", authMode: "app" as const, clientId: "ck", clientSecret: SECRET },
      /client/,
    ],
    [
      "a SAML assertion",
      {
        provider: "sap-success-factors",
        authMode: "app" as const,
        connectionConfig: { apiServer: "api4.sapsf.com", companyId: "ACME01" },
      },
      /saml/,
    ],
    ["a credential in the API query", { provider: "shopvox", authMode: "app" as const }, /proxy\.query/],
  ])("refuses %s", async (_name, extra, why) => {
    const s = setup();
    const refused = await badRequest(s.connect.admin.saveConnector(connector(extra), root));
    expect(refused.message).toMatch(why);
    expect(refused.message).not.toContain(SECRET);
  });

  it("logs a TWO_STEP app connector in with the admin's values and hands out its token", async () => {
    const fake = await startFakeRare();
    fakes.push(fake);
    const s = setup({
      fetch: forwarding({
        "https://api.agencyzoom.com/v1/api/auth/login": `${fake.url}/login`,
        "https://api.agencyzoom.com": fake.url,
      }),
    });
    await s.connect.admin.saveConnector(connector({ provider: "agencyzoom", authMode: "app" }), root);
    const link = await s.connect.connectUrl({ connection: "svc", principal: APP_PRINCIPAL });
    const form = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (form.kind !== "form") throw new Error("expected a form");
    await s.connect.engine.submitForm(form.formToken, { username: "ada", password: "correct horse" });
    const token = await s.connect.token({ connection: "svc", principal: alice, tool: "svc" });
    expect(token.baseUrl).toBe("https://api.agencyzoom.com");
    expect(fake.bearers.has(token.token)).toBe(true);
    await expectNoLeak(s, "correct horse", token.token);
  });

  it("signs a person's OAUTH1 connector requests inside open-connect", async () => {
    const fake = await startFakeRare();
    fakes.push(fake);
    const s = setup({
      fetch: forwarding({
        "https://api.twitter.com/oauth/request_token": `${fake.url}/oauth1/request_token`,
        "https://api.twitter.com/oauth/access_token": `${fake.url}/oauth1/access_token`,
      }),
    });
    await s.connect.admin.saveConnector(
      connector({
        provider: "twitter",
        authMode: "user",
        clientId: fake.quirks.consumerKey,
        clientSecret: fake.quirks.consumerSecret,
      }),
      root,
    );
    const link = await s.connect.connectUrl({ connection: "svc", principal: alice });
    const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    expect(begun.url.startsWith("https://api.twitter.com/oauth/authorize?oauth_token=")).toBe(true);
    const callback = new URL(fake.approveOAuth1(begun.url));
    await s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const url = "https://api.twitter.com/api/2/users/me";
    const signed = await s.connect.token({
      connection: "svc",
      principal: alice,
      tool: "svc",
      request: { method: "GET", url },
    });
    const answer = await forwarding({ "https://api.twitter.com": fake.url })(url, {
      headers: signed.headers,
    });
    expect(await answer.json()).toEqual({ via: "oauth1" });
    await expectNoLeak(s, fake.quirks.consumerSecret);
  });
});
