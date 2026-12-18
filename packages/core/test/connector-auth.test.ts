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
  startFakeSlack,
} from "@open-connect/fake-provider";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { catalog, type ProviderSpec, type ResolvedProvider } from "../src/catalog.js";
import { connectionConfigProblem, filledHostProblem } from "../src/connection-config.js";
import type { ConnectorInput } from "../src/connectors.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { rotateKeys } from "../src/rotate.js";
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
    ["a value the catalog's pattern refuses", { subdomain: "ACME" }, /catalog's pattern/],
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

  it("refuses a key the catalog marks as learned per credential", async () => {
    const s = setup();
    const refused = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "github-app",
          appId: GITHUB_APP_ID,
          privateKey: rsaPem().privateKey,
          permissions: { issues: "read" },
          connectionConfig: { installation_id: "1" },
        }),
        root,
      ),
    );
    expect(refused.message).toMatch(
      /installation_id can.t be set on a connector: the provider learns it per credential/,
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

  it("refuses a provider whose templates need values open-connect never fills", async () => {
    const s = setup();
    // A TWO_STEP provider other than the two signed in code.
    const refused = await badRequest(
      s.connect.admin.saveConnector(connector({ provider: "tableau", authMode: "app" }), root),
    );
    expect(refused.message).toMatch(/supports only for google-service-account and snowflake-jwt/);
  });

  it("refuses a secret in connectionConfig, which is stored in the clear, and never repeats it", async () => {
    const s = setup();
    // The catalog marks acumatica's password secret, and its token request needs it.
    const needed = await badRequest(
      s.connect.admin.saveConnector(
        connector({
          provider: "acumatica",
          clientId: "id",
          clientSecret: SECRET,
          connectionConfig: { instanceUrl: "acme.acumatica.com", username: "agent" },
        }),
        root,
      ),
    );
    expect(needed.message).toMatch(
      /token_params\.password needs connectionConfig\.password, which a connector can't set \(it is a secret/,
    );
    // nyne-ai's apiKey isn't marked secret, but its name says it is a credential.
    const planted = "PLANTED-config-api-key-0123456789abcdef";
    const named = await badRequest(
      s.connect.admin.saveConnector(
        connector({ provider: "nyne-ai", authMode: "user", connectionConfig: { apiKey: planted } }),
        root,
      ),
    );
    expect(named.message).toMatch(/connectionConfig\.apiKey can't be set on a connector: it is a secret/);
    expect(named.message).not.toContain(planted);
    await expectNoLeak(s, planted);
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

  it("refuses a template whose fixed tail holds no domain a value can't join", () => {
    const spec = {
      display_name: "Joined",
      auth_mode: "OAUTH2",
      token_url: "https://${connectionConfig.x}example/token",
    } as ProviderSpec;
    const filled = { ...spec, name: "joined", token_url: "https://evilexample/token" } as ResolvedProvider;
    expect(filledHostProblem(spec, filled, { x: "evil" })).toMatch(/fixes no domain/);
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
      expect(refused.message).toMatch(/needs a value the provider learns per credential/);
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
    expect(sentry.message).toMatch(/gives this provider no authorization_url/);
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
