import { createHmac, generateKeyPairSync } from "node:crypto";
import { type FakeRare, publicKeyOf, startFakeRare } from "@dholliday3/open-connect-fake-provider";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { catalog } from "../src/catalog.js";
import { credentialedProblem } from "../src/credentialed.js";
import { REJECTED_MIN_AGE_MS } from "../src/engine.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { signJwt } from "../src/jwt.js";
import { oauth1Header } from "../src/oauth1.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { ConnectionDefinition, OpenConnectOptions } from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

let fake: FakeRare;
beforeEach(async () => {
  fake = await startFakeRare();
});
afterEach(async () => {
  await fake.close();
});

interface Made {
  connect: OpenConnect;
  storage: Storage;
  clock: { now: number };
  errors: Error[];
}

function make(
  connections: Record<string, ConnectionDefinition>,
  extra: Partial<OpenConnectOptions> = {},
): Made {
  const storage = memoryStorage();
  const clock = { now: Date.parse("2026-12-18T00:00:00Z") };
  const errors: Error[] = [];
  const connect = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections,
    tools: Object.fromEntries(
      Object.keys(connections).map((name) => [
        `${name}.read`,
        { connection: name, token: "user", capability: "read" },
      ]),
    ),
    grants: { read: ["user:alice", "user:bob"] },
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
    ...extra,
  });
  return { connect, storage, clock, errors };
}

async function refusalOf(promise: Promise<unknown>): Promise<Refusal> {
  const error = await promise.catch((e: unknown) => e);
  if (!(error instanceof Refusal)) throw new Error(`expected a refusal, got ${String(error)}`);
  return error;
}

async function errorOf(promise: Promise<unknown>): Promise<OpenConnectError> {
  const error = await promise.catch((e: unknown) => e);
  if (!(error instanceof OpenConnectError))
    throw new Error(`expected an OpenConnectError, got ${String(error)}`);
  return error;
}

/** Calls the fake's API with what token() returned. */
async function api(url: string, headers: Record<string, string>, method = "GET") {
  const response = await fetch(url, { method, headers });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

/** Nothing secret in reads, the audit log, the error hook or the stored rows' plain columns. */
async function expectNoLeak(m: Made, ...secrets: string[]) {
  const seen = JSON.stringify([
    await m.connect.connections.list({}),
    await m.connect.audit.list({ limit: 100 }),
    m.errors.map((error) => error.message),
  ]);
  for (const secret of secrets) expect(seen).not.toContain(secret);
}

/** AgencyZoom's TWO_STEP entry, its login pointed at the fake (which answers `{ data: { token, expiresIn } }`). */
function twoStep(extra: Partial<ConnectionDefinition["overrides"]> = {}): ConnectionDefinition {
  return {
    provider: "agencyzoom",
    overrides: {
      token_url: `${fake.url}/login`,
      token_params: { user: "${credentials.username}", password: "${credentials.password}" },
      token_response: {
        token: "data.token",
        token_expiration: "data.expiresIn",
        token_expiration_strategy: "expireIn",
      },
      proxy: { base_url: fake.url },
      ...extra,
    },
  };
}

const LOGIN = { username: "ada", password: "correct horse" };

describe("TWO_STEP: refusals", () => {
  it("refuses an entry shape open-connect doesn't run, naming the field", () => {
    const xml = credentialedProblem(catalog.spec("sage-intacct")!);
    expect(xml).toMatch(/body_format is xml/);
    expect(credentialedProblem(catalog.spec("shopvox")!)).toMatch(/proxy\.query/);
    expect(credentialedProblem(catalog.spec("sap-success-factors")!)).toMatch(/assertion\.type is saml/);
    expect(() => make({ intacct: { provider: "sage-intacct" } })).toThrow(/body_format is xml/);
    expect(() =>
      make({ bad: twoStep({ token_params: { user: "${lowercase(credentials.username)}" } }) }),
    ).toThrow(/token_params\.user/);
    expect(() => make({ bad: twoStep({ token_url: undefined }) })).toThrow(/token_url/);
  });

  it("refuses a missing credential field and values the provider turns down, without repeating them", async () => {
    const m = make({ zoom: twoStep() });
    const missing = await errorOf(
      m.connect.engine.saveCredentials({
        connection: "zoom",
        principal: alice,
        credentials: { username: "ada" },
      }),
    );
    expect(missing.code).toBe("bad_request");
    expect(missing.message).toMatch(/Password is required/);
    const wrong = await errorOf(
      m.connect.engine.saveCredentials({
        connection: "zoom",
        principal: alice,
        credentials: { username: "ada", password: "PLANTED-wrong-password" },
      }),
    );
    expect(wrong.code).toBe("bad_request");
    expect(wrong.message).toMatch(/didn't accept these credentials \(.*401/);
    expect(wrong.message).not.toContain(fake.quirks.errorBodyEcho);
    expect(wrong.message).not.toContain("PLANTED-wrong-password");
    expect(await m.storage.getCredential("zoom", alice)).toBeNull();
    await expectNoLeak(m, "PLANTED-wrong-password", fake.quirks.errorBodyEcho);
  });

  it("refuses an answer with no token, and never hands one principal's token to another", async () => {
    const m = make({ zoom: twoStep() });
    fake.loginWithoutToken = true;
    const empty = await errorOf(
      m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN }),
    );
    expect(empty.message).toMatch(/no_token/);
    fake.loginWithoutToken = false;
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    const refused = await refusalOf(
      m.connect.token({ connection: "zoom", principal: bob, tool: "zoom.read" }),
    );
    expect(refused.code).toBe("not_connected");
  });

  it("refuses an answer whose expiry it can't read rather than guess one", async () => {
    const m = make({
      zoom: twoStep({
        token_response: {
          token: "data.token",
          token_expiration: "data.token",
          token_expiration_strategy: "expireAt",
        },
      }),
    });
    const refused = await errorOf(
      m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN }),
    );
    expect(refused.message).toMatch(/unreadable_expiry/);
    expect(refused.message).not.toMatch(/two-step_/);
    expect(await m.storage.getCredential("zoom", alice)).toBeNull();
  });

  it("marks the credential revoked when the provider stops taking the stored values, and keeps it on a 5xx", async () => {
    const m = make({ zoom: twoStep() });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    m.clock.now += 2 * 3600_000;
    fake.loginStatus = 503;
    const flaky = await refusalOf(
      m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" }),
    );
    expect(flaky.code).toBe("provider_error");
    expect(flaky.message).not.toContain(fake.quirks.errorBodyEcho);
    fake.loginStatus = 401;
    const dead = await refusalOf(
      m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" }),
    );
    expect(dead.code).toBe("reconsent_required");
    expect((await m.storage.getCredential("zoom", alice))?.status).toBe("revoked");
    await expectNoLeak(m, LOGIN.password, fake.quirks.errorBodyEcho);
  });

  it("marks the credential revoked on a login refused with 400, so a stale password isn't sent again", async () => {
    const m = make({ zoom: twoStep() });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    m.clock.now += 2 * 3600_000;
    fake.loginStatus = 400;
    const dead = await refusalOf(
      m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" }),
    );
    expect(dead.code).toBe("reconsent_required");
    expect(dead.message).not.toContain(fake.quirks.errorBodyEcho);
    const logins = fake.calls.filter((call) => call === "POST /login").length;
    const again = await refusalOf(
      m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" }),
    );
    expect(again.code).toBe("reconsent_required");
    expect(fake.calls.filter((call) => call === "POST /login")).toHaveLength(logins);
    await expectNoLeak(m, LOGIN.password, fake.quirks.errorBodyEcho);
  });

  it.each([
    ["a 400 that says it's passing", 400, "temporarily_unavailable"],
    ["a 429", 429, undefined],
    ["a 502", 502, undefined],
  ])("keeps the credential on %s", async (_name, status, code) => {
    const m = make({ zoom: twoStep() });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    m.clock.now += 2 * 3600_000;
    fake.loginStatus = status;
    fake.loginErrorCode = code;
    const refused = await refusalOf(
      m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" }),
    );
    expect(refused.code).toBe("provider_error");
    expect(refused.providerStatus).toBe(status);
    expect((await m.storage.getCredential("zoom", alice))?.status).toBe("active");
  });

  it("refuses a call without its request before logging in (headers signed per request)", async () => {
    const m = make({
      avanan: twoStep({ proxy: { base_url: fake.url, headers: { "x-av-path": "${endpoint}" } } }),
    });
    await m.connect.engine.saveCredentials({ connection: "avanan", principal: alice, credentials: LOGIN });
    m.clock.now += 2 * 3600_000;
    const logins = fake.calls.filter((call) => call === "POST /login").length;
    const refused = await refusalOf(
      m.connect.token({ connection: "avanan", principal: alice, tool: "avanan.read" }),
    );
    expect(refused.code).toBe("not_granted");
    expect(refused.message).toMatch(/request/);
    const offBase = await refusalOf(
      m.connect.token({
        connection: "avanan",
        principal: alice,
        tool: "avanan.read",
        request: { method: "GET", url: "https://elsewhere.example.com/api/x" },
      }),
    );
    expect(offBase.code).toBe("not_granted");
    expect(fake.calls.filter((call) => call === "POST /login")).toHaveLength(logins);
    const signed = await m.connect.token({
      connection: "avanan",
      principal: alice,
      tool: "avanan.read",
      request: { method: "GET", url: `${fake.url}/api/events?since=1` },
    });
    expect(signed.headers["x-av-path"]).toBe("/api/events?since=1");
    expect(fake.calls.filter((call) => call === "POST /login")).toHaveLength(logins + 1);
  });

  it("checks a URL built from an answer or a typed value against the internal-address rules", async () => {
    // The follow-up step's URL comes from the first answer, which names 127.0.0.1.
    const stepped = make({
      docs: {
        provider: "docuware",
        connectionConfig: { domain: "docuware.acme.com" },
        overrides: {
          token_url: `${fake.url}/discover`,
          additional_steps: [
            {
              token_url: "${step1.token_endpoint}",
              body_format: "form",
              token_params: { username: "${credentials.username}", password: "${credentials.password}" },
            },
          ],
          token_response: { token: "access_token" },
          proxy: { base_url: fake.url },
        },
      },
    });
    const refused = await refusalOf(
      stepped.connect.engine.saveCredentials({ connection: "docs", principal: alice, credentials: LOGIN }),
    );
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/additional_steps\.0 this credential builds can't be used/);
    expect(refused.message).not.toContain("127.0.0.1");
    expect(fake.calls).not.toContain("POST /login-form");
    // A host typed as a credential value.
    const typed = make({
      typed: twoStep({
        token_url: "https://${credentials.username}/login",
        credentials: {
          username: { type: "string", title: "Host" },
          password: { type: "string", title: "P", secret: true },
        },
      }),
    });
    const internal = await refusalOf(
      typed.connect.engine.saveCredentials({
        connection: "typed",
        principal: alice,
        credentials: { username: "169.254.169.254", password: "x" },
      }),
    );
    expect(internal.message).toMatch(/token_url/);
  });

  it("fetches a typed host through the guarded fetch, not the one the connection's own URLs use", async () => {
    // The app's fetch stands in for a resolver that answers an internal address at fetch time:
    // `rebind.invalid` doesn't resolve when checked, then reaches the fake on 127.0.0.1.
    const reached: string[] = [];
    const routing: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      reached.push(url);
      return fetch(url.replace("https://rebind.invalid", fake.url), init);
    };
    const m = make(
      {
        typed: twoStep({
          token_url: "https://${credentials.username}/login",
          credentials: {
            username: { type: "string", title: "Host" },
            password: { type: "string", title: "P", secret: true },
          },
        }),
      },
      { fetch: routing },
    );
    const refused = await refusalOf(
      m.connect.engine.saveCredentials({
        connection: "typed",
        principal: alice,
        credentials: { username: "rebind.invalid", password: LOGIN.password },
      }),
    );
    expect(refused.code).toBe("provider_error");
    expect(refused.message).not.toContain("rebind.invalid");
    expect(reached).toEqual([]);
    expect(fake.calls).not.toContain("POST /login");
    await expectNoLeak(m, LOGIN.password);
  });
});

describe("TWO_STEP: tokens reach the provider", () => {
  it("logs in, caches the token until it expires, then logs in again", async () => {
    const m = make({ zoom: twoStep() });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    const first = await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    expect(first.headers.authorization).toMatch(/^Bearer two-step_/);
    expect(await api(`${first.baseUrl}/api/me`, first.headers)).toEqual({
      status: 200,
      body: { via: "bearer" },
    });
    const again = await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    expect(again.token).toBe(first.token);
    expect(fake.calls.filter((call) => call === "POST /login")).toHaveLength(1);
    m.clock.now += 2 * 3600_000;
    const later = await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    expect(later.token).not.toBe(first.token);
    expect(fake.calls.filter((call) => call === "POST /login")).toHaveLength(2);
    await expectNoLeak(m, LOGIN.password, first.token, later.token);
  });

  it("uses the token a reconnect just made rather than logging in again", async () => {
    const m = make({ zoom: twoStep() });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    m.clock.now += 3 * 3600_000;
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    expect(fake.calls.filter((call) => call === "POST /login")).toHaveLength(2);
  });

  it("doesn't use a Tableau session past the catalog's cap, though the answer names the PAT's 30 days", async () => {
    const m = make({
      tableau: {
        provider: "tableau",
        connectionConfig: { hostname: "tableau.example.com", version: "3.30" },
        overrides: { token_url: `${fake.url}/tableau/signin`, proxy: { base_url: fake.url } },
      },
    });
    await m.connect.engine.saveCredentials({
      connection: "tableau",
      principal: alice,
      credentials: { pat: "ada", secret: "correct horse", contentUrl: "" },
    });
    const first = await m.connect.token({ connection: "tableau", principal: alice, tool: "tableau.read" });
    expect(first.headers["x-tableau-auth"]).toBe(first.token);
    expect((await api(`${first.baseUrl}/api/me`, first.headers)).body).toEqual({ via: "tableau" });
    expect(first.expiresAt).toBe(m.clock.now + 120 * 60_000);
    // Renewed at half its life, as every expiring token is (design.md §4).
    m.clock.now += 50 * 60_000;
    const again = await m.connect.token({ connection: "tableau", principal: alice, tool: "tableau.read" });
    expect(again.token).toBe(first.token);
    m.clock.now += 20 * 60_000;
    const later = await m.connect.token({ connection: "tableau", principal: alice, tool: "tableau.read" });
    expect(later.token).not.toBe(first.token);
    expect(fake.calls.filter((call) => call === "POST /tableau/signin")).toHaveLength(2);
    await expectNoLeak(m, "correct horse", first.token, later.token);
  });

  it("caps a login token's age with overrides.token_max_age_ms", async () => {
    const m = make({ zoom: twoStep({ token_max_age_ms: 10 * 60_000 }) });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    const first = await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    m.clock.now += 11 * 60_000;
    const later = await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    expect(later.token).not.toBe(first.token);
  });

  it("logs in again when the caller reports the held token was turned down, and only then", async () => {
    // No expiry in the answer, like veeva-vault, semble or jobdiva: only a 401 reported back renews it.
    const m = make({
      zoom: twoStep({ token_response: { token: "data.token" } }),
    });
    await m.connect.engine.saveCredentials({ connection: "zoom", principal: alice, credentials: LOGIN });
    const first = await m.connect.token({ connection: "zoom", principal: alice, tool: "zoom.read" });
    expect(first.expiresAt).toBeUndefined();
    const logins = () => fake.calls.filter((call) => call === "POST /login").length;
    // A token it doesn't hold (an older one, or made up) changes nothing.
    const stale = await m.connect.token({
      connection: "zoom",
      principal: alice,
      tool: "zoom.read",
      rejectedToken: "two-step_not-the-held-one",
    });
    expect(stale.token).toBe(first.token);
    expect(logins()).toBe(1);
    // A token made under a minute ago isn't stale: reporting it doesn't log in again.
    const young = await m.connect.token({
      connection: "zoom",
      principal: alice,
      tool: "zoom.read",
      rejectedToken: first.token,
    });
    expect(young.token).toBe(first.token);
    expect(logins()).toBe(1);
    m.clock.now += REJECTED_MIN_AGE_MS;
    const renewed = await m.connect.token({
      connection: "zoom",
      principal: alice,
      tool: "zoom.read",
      rejectedToken: first.token,
    });
    expect(renewed.token).not.toBe(first.token);
    expect(logins()).toBe(2);
    // Reporting the old one again (two callers racing) doesn't log in a third time.
    const raced = await m.connect.token({
      connection: "zoom",
      principal: alice,
      tool: "zoom.read",
      rejectedToken: first.token,
    });
    expect(raced.token).toBe(renewed.token);
    expect(logins()).toBe(2);
    await expectNoLeak(m, LOGIN.password, first.token, renewed.token);
  });

  it("keeps a session cookie sealed and sends it as the catalog's cookie header (SAP Business One)", async () => {
    const m = make({
      sap: {
        provider: "sap-business-one",
        connectionConfig: { domain: "sap.acme.com", companyDb: "ACME", dbInstance: "db1" },
        overrides: {
          token_url: `${fake.url}/login`,
          token_params: { user: "${credentials.userName}", password: "${credentials.password}" },
          token_response: { token: "data.token" },
          proxy: { base_url: fake.url, headers: { cookie: "${credentials._cookies}" } },
        },
      },
    });
    await m.connect.engine.saveCredentials({
      connection: "sap",
      principal: alice,
      credentials: { userName: "ada", password: "correct horse" },
    });
    const result = await m.connect.token({ connection: "sap", principal: alice, tool: "sap.read" });
    expect(result.headers.authorization).toBeUndefined();
    expect(result.headers.cookie).toMatch(/^session=two-step_/);
    expect(await api(`${result.baseUrl}/api/items`, result.headers)).toEqual({
      status: 200,
      body: { via: "cookie" },
    });
  });

  it("follows an additional step to a URL the first answer names (allowHosts lists it)", async () => {
    const m = make(
      {
        docs: {
          provider: "docuware",
          connectionConfig: { domain: "docuware.acme.com" },
          overrides: {
            token_url: `${fake.url}/discover`,
            token_request_method: "GET",
            additional_steps: [
              {
                token_url: "${step1.token_endpoint}",
                body_format: "form",
                token_params: { username: "${credentials.username}", password: "${credentials.password}" },
              },
            ],
            token_response: {
              token: "access_token",
              token_expiration: "expires_in",
              token_expiration_strategy: "expireIn",
            },
            proxy: { base_url: fake.url },
          },
        },
      },
      { allowHosts: ["127.0.0.1"] },
    );
    await m.connect.engine.saveCredentials({ connection: "docs", principal: alice, credentials: LOGIN });
    const result = await m.connect.token({ connection: "docs", principal: alice, tool: "docs.read" });
    expect(fake.calls).toEqual(["GET /discover", "POST /login-form"]);
    expect(await api(`${result.baseUrl}/api/docs`, result.headers)).toEqual({
      status: 200,
      body: { via: "bearer" },
    });
  });

  it("signs a JWT client assertion from the credential's key for each token request (Epic, ES256)", async () => {
    const pair = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    fake.assertionKey = publicKeyOf(pair.publicKey);
    const m = make({
      epic: {
        provider: "epic",
        connectionConfig: { interconnectUrl: "fhir.acme-health.org" },
        overrides: { token_url: `${fake.url}/jwt-token`, proxy: { base_url: fake.url } },
      },
    });
    const form = await m.connect.engine.beginConnect(
      new URL(await m.connect.connectUrl({ connection: "epic", principal: alice })).searchParams.get(
        "session",
      )!,
    );
    if (form.kind !== "form") throw new Error("expected a form");
    expect(form.fields.map((field) => field.name)).toEqual(
      expect.arrayContaining(["clientId", "keyId", "privateKey"]),
    );
    expect(form.fields.find((field) => field.name === "privateKey")?.secret).toBe(true);
    const values: Record<string, string> = {
      clientId: "epic-client",
      keyId: "k1",
      privateKey: pair.privateKey,
    };
    for (const field of form.fields)
      if (!(field.name in values) && !field.optional) values[field.name] = "system/*.read";
    await m.connect.engine.submitForm(form.formToken, values);
    const result = await m.connect.token({ connection: "epic", principal: alice, tool: "epic.read" });
    expect(await api(`${result.baseUrl}/api/Patient`, result.headers)).toEqual({
      status: 200,
      body: { via: "bearer" },
    });
    const keyBody = pair.privateKey.split("\n")[2]!;
    await expectNoLeak(m, keyBody);
  });
});

describe("JWT: a token signed from the credential", () => {
  const ghost = () => ({
    provider: "ghost-admin",
    connectionConfig: { adminDomain: "acme.ghost.io", version: "v5.0" },
    overrides: {
      proxy: {
        base_url: fake.url,
        headers: { authorization: "Ghost ${accessToken}", "accept-version": "${connectionConfig.version}" },
      },
    },
  });

  it("refuses a key in the wrong shape and an algorithm open-connect doesn't sign", async () => {
    const m = make({ ghost: ghost() });
    const bad = await errorOf(
      m.connect.engine.saveCredentials({
        connection: "ghost",
        principal: alice,
        credentials: { privateKey: "PLANTED-not-a-ghost-key" },
      }),
    );
    expect(bad.code).toBe("bad_request");
    expect(bad.message).not.toContain("PLANTED");
    const spec = catalog.spec("ghost-admin")!;
    expect(
      credentialedProblem({ ...spec, token: { ...spec.token!, header: { alg: "EdDSA" } } } as never),
    ).toMatch(/token\.header\.alg is EdDSA/);
  });

  it("refuses an EC key on another curve than the algorithm names, without repeating the key", () => {
    const pem = generateKeyPairSync("ec", { namedCurve: "secp384r1" })
      .privateKey.export({ type: "pkcs8", format: "pem" })
      .toString();
    let error: unknown;
    try {
      signJwt("ES256", pem, {}, {}, "here");
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as Error).message).toMatch(/ES256 needs an EC \(prime256v1\)/);
    expect((error as Error).message).not.toContain(pem.split("\n")[1]!);
  });

  it("signs Ghost's HS256 admin token with the key's secret half, fresh before it expires", async () => {
    const m = make({ ghost: ghost() });
    // The fake checks the JWT's exp against the real clock.
    m.clock.now = Date.now();
    const privateKey = `0123456789abcdef01234567:${fake.quirks.jwtSecretHex}`;
    await m.connect.engine.saveCredentials({
      connection: "ghost",
      principal: alice,
      credentials: { privateKey },
    });
    const result = await m.connect.token({ connection: "ghost", principal: alice, tool: "ghost.read" });
    expect(result.headers.authorization).toMatch(/^Ghost ey/);
    expect(result.headers["accept-version"]).toBe("v5.0");
    const [head] = result.token.split(".");
    expect(JSON.parse(Buffer.from(head!, "base64url").toString())).toEqual({
      alg: "HS256",
      kid: "0123456789abcdef01234567",
      typ: "JWT",
    });
    expect(await api(`${result.baseUrl}/api/users`, result.headers)).toEqual({
      status: 200,
      body: { via: "jwt" },
    });
    await expectNoLeak(m, fake.quirks.jwtSecretHex);
  });
});

describe("SIGNATURE (WSSE) and BILL", () => {
  it("makes Emarsys' X-WSSE header from the stored pair", async () => {
    const m = make({
      emarsys: {
        provider: "emarsys",
        overrides: { proxy: { base_url: fake.url, headers: { "x-wsse": "${accessToken}" } } },
      },
    });
    await m.connect.engine.saveCredentials({
      connection: "emarsys",
      principal: alice,
      credentials: { username: "wsse-user", password: "wsse-pass" },
    });
    const result = await m.connect.token({ connection: "emarsys", principal: alice, tool: "emarsys.read" });
    // The catalog's header carries the token, so no Authorization header goes with it.
    expect(result.headers.authorization).toBeUndefined();
    expect(result.headers["x-wsse"]).toMatch(/^UsernameToken Username="wsse-user", PasswordDigest="/);
    expect(await api(`${result.baseUrl}/api/v2/settings`, result.headers)).toEqual({
      status: 200,
      body: { via: "wsse" },
    });
    await expectNoLeak(m, "wsse-pass");
  });

  it("logs in to Bill and sends the session id and developer key headers", async () => {
    const m = make({
      bill: {
        provider: "bill",
        overrides: { token_url: `${fake.url}/bill/login`, proxy: { base_url: fake.url } },
      },
    });
    const missing = await errorOf(
      m.connect.engine.saveCredentials({ connection: "bill", principal: alice, credentials: LOGIN }),
    );
    expect(missing.message).toMatch(/Organization ID is required/);
    await m.connect.engine.saveCredentials({
      connection: "bill",
      principal: alice,
      credentials: { ...LOGIN, organizationId: "org-1", devKey: "dev-key" },
    });
    const result = await m.connect.token({ connection: "bill", principal: alice, tool: "bill.read" });
    expect(result.headers.authorization).toBeUndefined();
    expect(result.headers.devkey).toBe("dev-key");
    expect(await api(`${result.baseUrl}/api/v3/vendors`, result.headers)).toEqual({
      status: 200,
      body: { via: "bill" },
    });
    // Bill's sessions idle out after 35 minutes (developer.bill.com/docs/api-login-best-practices).
    const row = await m.storage.getCredential("bill", alice);
    expect(row?.expiresAt).toBe(m.clock.now + 35 * 60_000);
  });
});

describe("OAUTH1: three-legged sign-in, requests signed inside open-connect", () => {
  const trello = (): ConnectionDefinition => ({
    provider: "twitter",
    clientId: fake.quirks.consumerKey,
    clientSecret: fake.quirks.consumerSecret,
    overrides: {
      request_url: `${fake.url}/oauth1/request_token`,
      authorization_url: `${fake.url}/oauth1/authorize`,
      token_url: `${fake.url}/oauth1/access_token`,
      proxy: { base_url: fake.url },
    },
  });

  async function begin(m: Made) {
    const link = await m.connect.connectUrl({ connection: "trello", principal: alice });
    const begun = await m.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error(`expected a redirect, got ${JSON.stringify(begun)}`);
    return begun;
  }

  it("signs the published OAuth 1.0a examples' base strings (OAuth Core 1.0 A.5, RFC 5849 §3.4.1.1)", () => {
    const param = (header: string, name: string) =>
      decodeURIComponent(new RegExp(`${name}="([^"]*)"`).exec(header)?.[1] ?? "");
    const photos = oauth1Header(
      { method: "GET", url: "http://photos.example.net/photos?file=vacation.jpg&size=original" },
      {
        consumerKey: "dpf43f3p2l4k3l03",
        consumerSecret: "kd94hf93k423kf44",
        token: "nnch734d00sl2jdk",
        tokenSecret: "pfkkdhi9sl3r4s00",
        method: "HMAC-SHA1",
      },
      1191242096_000,
      "kllo9940pd9333jh",
    );
    expect(param(photos, "oauth_signature")).toBe("tR3+Ty81lMeYAr/Fid0kMTYa/WM=");
    // RFC 5849's request: duplicate names across the query and the form, "+" and "%20", an encoded "=".
    // Its base string, plus the oauth_version=1.0 open-connect always sends; realm is not signed.
    const base =
      "POST&http%3A%2F%2Fexample.com%2Frequest&a2%3Dr%2520b%26a3%3D2%2520q%26a3%3Da%26b5%3D%253D%25253D%26c%2540%3D%26c2%3D%26oauth_consumer_key%3D9djdj82h48djs9d2%26oauth_nonce%3D7d8f3e4a%26oauth_signature_method%3DHMAC-SHA1%26oauth_timestamp%3D137131201%26oauth_token%3Dkkk9d7dh3k39sjv7%26oauth_version%3D1.0";
    const example = oauth1Header(
      {
        method: "post",
        url: "http://example.com/request?b5=%3D%253D&a3=a&c%40=&a2=r%20b",
        form: { c2: "", a3: "2 q" },
      },
      {
        consumerKey: "9djdj82h48djs9d2",
        consumerSecret: "j49sj3j29djd",
        token: "kkk9d7dh3k39sjv7",
        tokenSecret: "dh893hdasih9",
        method: "HMAC-SHA1",
        realm: "Example",
      },
      137131201_000,
      "7d8f3e4a",
    );
    expect(param(example, "oauth_signature")).toBe(
      createHmac("sha1", "j49sj3j29djd&dh893hdasih9").update(base).digest("base64"),
    );
    expect(example).toMatch(/^OAuth realm="Example", /);
  });

  it("refuses PLAINTEXT signing, which would hand callers the secrets", () => {
    expect(() => make({ discogs: { provider: "discogs", clientId: "k", clientSecret: "s" } })).toThrow(
      /PLAINTEXT/,
    );
  });

  it("needs the consumer secret", async () => {
    const m = make({ trello: { ...trello(), clientSecret: undefined } });
    await expect(begin(m)).rejects.toThrow(/clientSecret/);
  });

  it("refuses a request token whose answer doesn't confirm the callback (RFC 5849 §2.1), unless the entry says so", async () => {
    fake.unconfirmedCallback = true;
    const m = make({ trello: trello() });
    const refused = await refusalOf(begin(m));
    expect(refused.code).toBe("provider_error");
    expect(refused.message).toMatch(/oauth_callback_confirmed/);
    const allowed = make({
      trello: { ...trello(), overrides: { ...trello().overrides, oauth_callback_confirmed: false } },
    });
    const begun = await begin(allowed);
    const callback = new URL(fake.approveOAuth1(begun.url));
    await allowed.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    expect((await allowed.storage.getCredential("trello", alice))?.status).toBe("active");
  });

  it("checks the state: another browser, a swapped token and a reused callback are refused", async () => {
    const m = make({ trello: trello() });
    const begun = await begin(m);
    expect(new URL(begun.url).searchParams.get("oauth_token")).toMatch(/^rt_/);
    const callback = new URL(fake.approveOAuth1(begun.url));
    expect(callback.searchParams.get("state")).toBeTruthy();
    await expect(m.connect.engine.finishConnect(callback.searchParams, "another-browser")).rejects.toThrow();
    // The state was used up by the refused try.
    await expect(m.connect.engine.finishConnect(callback.searchParams, begun.browserNonce)).rejects.toThrow(
      OpenConnectError,
    );
    const second = await begin(m);
    const swapped = new URL(fake.approveOAuth1(second.url));
    const third = await begin(m);
    const other = new URL(fake.approveOAuth1(third.url));
    swapped.searchParams.set("oauth_token", other.searchParams.get("oauth_token")!);
    swapped.searchParams.set("oauth_verifier", other.searchParams.get("oauth_verifier")!);
    await expect(m.connect.engine.finishConnect(swapped.searchParams, second.browserNonce)).rejects.toThrow(
      /another sign-in's token/,
    );
    expect(await m.storage.getCredential("trello", alice)).toBeNull();
  });

  it("signs each request for the caller and refuses a request off the API base", async () => {
    const m = make({ trello: trello() });
    const begun = await begin(m);
    const callback = new URL(fake.approveOAuth1(begun.url));
    await m.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const noRequest = await refusalOf(
      m.connect.token({ connection: "trello", principal: alice, tool: "trello.read" }),
    );
    expect(noRequest.code).toBe("not_granted");
    const offBase = await refusalOf(
      m.connect.token({
        connection: "trello",
        principal: alice,
        tool: "trello.read",
        request: { method: "GET", url: "https://evil.example.com/api/boards" },
      }),
    );
    expect(offBase.code).toBe("not_granted");
    const url = `${fake.url}/api/members/me/boards?fields=name`;
    const signed = await m.connect.token({
      connection: "trello",
      principal: alice,
      tool: "trello.read",
      request: { method: "GET", url },
    });
    expect(signed.headers.authorization).toMatch(/^OAuth oauth_consumer_key="consumer-key"/);
    expect(signed.headers.authorization).toContain('oauth_signature_method="HMAC-SHA1"');
    expect(await api(url, signed.headers)).toEqual({ status: 200, body: { via: "oauth1" } });
    // The signature is for that request: another URL fails.
    expect((await api(`${fake.url}/api/members/me`, signed.headers)).status).toBe(401);
    const refusedBob = await refusalOf(
      m.connect.token({
        connection: "trello",
        principal: bob,
        tool: "trello.read",
        request: { method: "GET", url },
      }),
    );
    expect(refusedBob.code).toBe("not_connected");
    // The token secret and consumer secret never leave open-connect.
    expect(JSON.stringify(signed)).not.toContain(fake.quirks.consumerSecret);
    await expectNoLeak(m, fake.quirks.consumerSecret);
  });

  it("refuses a request that leaves the API base's path, or a form it can't encode", async () => {
    const m = make({
      trello: {
        ...trello(),
        overrides: { ...trello().overrides, proxy: { base_url: `${fake.url}/api/members` } },
      },
    });
    const begun = await begin(m);
    const callback = new URL(fake.approveOAuth1(begun.url));
    await m.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
    const sign = (request: { method: string; url: string; form?: Record<string, string> }) =>
      m.connect.token({ connection: "trello", principal: alice, tool: "trello.read", request });
    for (const url of [
      `${fake.url}/api/members/../admin`,
      `${fake.url}/api/members/%2e%2e/admin`,
      `${fake.url}/api/members\\..\\admin`,
      `${fake.url}/api/membersX`,
      `${fake.url}/api/members%2F..%2Fadmin`,
      `${fake.url.replace("http://", "http://user@")}/api/members/me`,
    ]) {
      expect((await refusalOf(sign({ method: "GET", url }))).code).toBe("not_granted");
    }
    const lone = await refusalOf(
      sign({ method: "POST", url: `${fake.url}/api/members/me`, form: { name: "\ud800" } }),
    );
    expect(lone.code).toBe("not_granted");
    expect(lone.message).toMatch(/request\.form/);
    expect(m.errors).toEqual([]);
  });
});

describe("TBA: NetSuite token-based auth", () => {
  const netsuite = (): ConnectionDefinition => ({
    provider: "netsuite-tba",
    clientId: fake.quirks.consumerKey,
    clientSecret: fake.quirks.consumerSecret,
    connectionConfig: { accountId: "1234567-sb1" },
    overrides: { proxy: { base_url: fake.url } },
  });

  it("takes the token pair in a form and signs each request with HMAC-SHA256 and the account's realm", async () => {
    const m = make({ netsuite: netsuite() });
    const link = await m.connect.connectUrl({ connection: "netsuite", principal: alice });
    const form = await m.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (form.kind !== "form") throw new Error("expected a form");
    expect(form.fields.map((field) => [field.name, field.secret])).toEqual([
      ["tokenId", false],
      ["tokenSecret", true],
    ]);
    await m.connect.engine.submitForm(form.formToken, {
      tokenId: fake.quirks.tbaTokenId,
      tokenSecret: fake.quirks.tbaTokenSecret,
    });
    const url = `${fake.url}/api/customer?limit=5`;
    const result = await m.connect.token({
      connection: "netsuite",
      principal: alice,
      tool: "netsuite.read",
      request: { method: "GET", url },
    });
    expect(result.headers.authorization).toMatch(/^OAuth realm="1234567_SB1"/);
    expect(result.headers.authorization).toContain('oauth_signature_method="HMAC-SHA256"');
    expect(await api(url, result.headers)).toEqual({ status: 200, body: { via: "tba" } });
    await expectNoLeak(m, fake.quirks.tbaTokenSecret, fake.quirks.consumerSecret);
  });

  it("needs the account id and a request", async () => {
    expect(() => make({ netsuite: { ...netsuite(), connectionConfig: {} } })).toThrow(/accountId/);
    const m = make({ netsuite: netsuite() });
    await m.connect.engine.saveCredentials({
      connection: "netsuite",
      principal: alice,
      credentials: { tokenId: fake.quirks.tbaTokenId, tokenSecret: fake.quirks.tbaTokenSecret },
    });
    const refused = await refusalOf(
      m.connect.token({ connection: "netsuite", principal: alice, tool: "netsuite.read" }),
    );
    expect(refused.code).toBe("not_granted");
    expect(refused.message).toMatch(/request/);
  });
});

describe("NONE: no credential", () => {
  it("hands out the API base and catalog headers to anyone granted the tool", async () => {
    const m = make({
      ycbm: { provider: "youcanbook-me-public", connectionConfig: { subdomain: "acme" } },
      open: { provider: "unauthenticated" },
    });
    const result = await m.connect.token({ connection: "ycbm", principal: bob, tool: "ycbm.read" });
    expect(result.token).toBe("");
    expect(result.baseUrl).toBe("https://api.youcanbook.me");
    expect(result.headers.authorization).toBeUndefined();
    expect((await m.connect.token({ connection: "open", principal: alice, tool: "open.read" })).token).toBe(
      "",
    );
    await expect(m.connect.connectUrl({ connection: "ycbm", principal: alice })).rejects.toThrow();
    const carol = { type: "user" as const, id: "carol" };
    const refused = await refusalOf(
      m.connect.token({ connection: "ycbm", principal: carol, tool: "ycbm.read" }),
    );
    expect(refused.code).toBe("not_granted");
  });
});
