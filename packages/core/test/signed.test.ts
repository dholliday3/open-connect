import { generateKeyPairSync } from "node:crypto";
import {
  type FakeProvider,
  snowflakeJwtProblem,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { catalog } from "../src/catalog.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { openConnect } from "../src/open-connect.js";
import { memoryStorage } from "../src/storage.js";
import {
  APP_PRINCIPAL,
  type ConnectionDefinition,
  type OpenConnectOptions,
  type ToolDefinition,
} from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

const CALENDAR = "https://www.googleapis.com/auth/calendar.readonly";
const DRIVE = "https://www.googleapis.com/auth/drive.readonly";
const DIRECTORY = "https://www.googleapis.com/auth/admin.directory.user.readonly";
const SERVICE_ACCOUNT = "agent@acme-prod.iam.gserviceaccount.com";
// The catalog's audience for google-service-account, which Google checks.
const GOOGLE_AUDIENCE = "https://oauth2.googleapis.com/token";

function rsaPair() {
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

function options(
  connections: Record<string, ConnectionDefinition>,
  tools: Record<string, ToolDefinition>,
  extra: Partial<OpenConnectOptions> = {},
): OpenConnectOptions {
  return {
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections,
    tools,
    grants: {
      "google:read": ["user:alice", "user:bob"],
      "google:admin": ["user:alice"],
      "sf:query": ["user:alice"],
    },
    ...extra,
  };
}

async function googleSetup(
  impersonate: ConnectionDefinition["impersonate"] = (principal) =>
    principal.id === "alice" ? "alice@acme.com" : null,
  extra: Partial<OpenConnectOptions> = {},
) {
  fake = await startFakeProvider({ google: true });
  const pair = rsaPair();
  fake.addServiceAccount(SERVICE_ACCOUNT, pair.publicKey, {
    audience: GOOGLE_AUDIENCE,
    delegated: {
      "alice@acme.com": [CALENDAR],
      "team@acme.com": [CALENDAR],
      "admin@acme.com": [DIRECTORY],
    },
  });
  const errors: Error[] = [];
  const storage = memoryStorage();
  const connect = openConnect(
    options(
      {
        workspace: {
          provider: "google-service-account",
          privateKey: pair.privateKey,
          connectionConfig: {
            serviceAccountEmailAddress: SERVICE_ACCOUNT,
            delegatedAccessEmailAddress: "admin@acme.com",
          },
          impersonate,
          overrides: { token_url: `${fake.url}/token` },
        },
      },
      {
        "calendar.read": {
          connection: "workspace",
          scopes: [CALENDAR],
          token: "user",
          capability: "google:read",
        },
        "drive.read": { connection: "workspace", scopes: [DRIVE], token: "user", capability: "google:read" },
        "directory.read": {
          connection: "workspace",
          scopes: [DIRECTORY],
          token: "app",
          capability: "google:admin",
        },
      },
      {
        storage,
        onError: (error) => errors.push(error),
        grants: {
          "google:read": ["user:alice", "user:bob", "app:app"],
          "google:admin": ["user:alice", "app:app"],
        },
        ...extra,
      },
    ),
  );
  return { connect, pair, errors, storage };
}

describe("Google service account with domain-wide delegation", () => {
  it("uses the token in hand while Google can't be reached, asking once a minute, until it expires", async () => {
    let calls = 0;
    let down = false;
    const clock = { now: Date.now() };
    const { connect } = await googleSetup(undefined, {
      now: () => new Date(clock.now),
      fetch: async (input, init) => {
        calls++;
        return down ? new Response("", { status: 503 }) : fetch(input, init);
      },
    });
    const read = () => connect.token({ connection: "workspace", principal: alice, tool: "calendar.read" });
    const first = await read();
    clock.now += 40 * 60_000;
    down = true;
    expect([(await read()).token, (await read()).token]).toEqual([first.token, first.token]);
    expect(calls).toBe(2);
    clock.now = first.expiresAt! + 1;
    await expect(read()).rejects.toMatchObject({ code: "provider_error", providerStatus: 503 });
  });

  it("refuses a user the app has no Workspace email for, before calling Google", async () => {
    const { connect } = await googleSetup();
    const refused = (await connect
      .token({ connection: "workspace", principal: bob, tool: "calendar.read" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused.code).toBe("not_granted");
    expect(refused.message).toMatch(/no Google Workspace email/);
    expect(refused.connectUrl).toBeUndefined();
    expect(fake!.calls.jwt_bearer).toBe(0);
    expect(await connect.listTools(bob)).toEqual([]);
    const audit = await connect.audit.list({ limit: 10 });
    expect(audit[0]).toMatchObject({ decision: "refused", code: "not_granted", tool: "calendar.read" });
  });

  it("makes no connect link: a service account has nothing for a person to connect", async () => {
    const { connect } = await googleSetup();
    await expect(connect.connectUrl({ connection: "workspace", principal: alice })).rejects.toMatchObject({
      code: "bad_request",
    });
  });

  it("refuses an app principal on a user tool instead of acting as the delegated admin", async () => {
    const { connect } = await googleSetup();
    const refused = (await connect
      .token({ connection: "workspace", principal: APP_PRINCIPAL, tool: "calendar.read" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused.code).toBe("not_granted");
    expect(fake!.calls.jwt_bearer).toBe(0);
    expect(await connect.listTools(APP_PRINCIPAL)).toEqual(["directory.read"]);
  });

  it("leaves a user tool out of listTools when impersonate throws, and never repeats its message", async () => {
    const { connect, errors } = await googleSetup(() => {
      throw new Error("directory lookup failed: secret-detail");
    });
    expect(await connect.listTools(alice)).toEqual(["directory.read"]);
    expect(errors.map((e) => e.message)).toContain("directory lookup failed: secret-detail");
    const refused = (await connect
      .token({ connection: "workspace", principal: alice, tool: "calendar.read" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("unavailable");
    expect(JSON.stringify([refused, refused.message])).not.toContain("secret-detail");
  });

  it("never gives bob a token cached for alice, even when both act as the same Workspace user", async () => {
    const { connect } = await googleSetup(() => "team@acme.com");
    const forAlice = await connect.token({
      connection: "workspace",
      principal: alice,
      tool: "calendar.read",
    });
    const forBob = await connect.token({ connection: "workspace", principal: bob, tool: "calendar.read" });
    expect(forBob.token).not.toBe(forAlice.token);
    expect(fake!.calls.jwt_bearer).toBe(2);
    expect(fake!.serviceTokens.get(forBob.token)).toMatchObject({ sub: "team@acme.com" });
  });

  it("turns Google's refusal of an undelegated scope into provider_error with no secret in it", async () => {
    const { connect, pair, errors } = await googleSetup();
    const refused = (await connect
      .token({ connection: "workspace", principal: alice, tool: "drive.read" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("provider_error");
    expect(refused.providerError).toBe("unauthorized_client");
    const seen = JSON.stringify([
      refused,
      await connect.audit.list({ limit: 10 }),
      errors.map((e) => e.message),
    ]);
    expect(seen).not.toContain(pair.privateKey.split("\n")[1]);
    expect(seen).not.toMatch(/eyJ/); // no JWT assertion
  });

  it("refuses a key that isn't a readable private key at startup, without repeating it", () => {
    const secret = "-----BEGIN PRIVATE KEY-----\nTOTALLY-SECRET-MATERIAL\n-----END PRIVATE KEY-----";
    const build = () =>
      openConnect(
        options(
          {
            workspace: {
              provider: "google-service-account",
              privateKey: secret,
              connectionConfig: { serviceAccountEmailAddress: SERVICE_ACCOUNT },
            },
          },
          {},
        ),
      );
    expect(build).toThrow(OpenConnectError);
    expect(build).toThrow(/isn't a readable PEM private key/);
    expect(() => build()).not.toThrow(/TOTALLY-SECRET/);
  });

  it("refuses a service-account tool with no scopes at startup", () => {
    const { privateKey } = rsaPair();
    expect(() =>
      openConnect(
        options(
          {
            workspace: {
              provider: "google-service-account",
              privateKey,
              connectionConfig: { serviceAccountEmailAddress: SERVICE_ACCOUNT },
            },
          },
          { "x.read": { connection: "workspace", token: "user", capability: "google:read" } },
        ),
      ),
    ).toThrow(/must declare them/);
  });

  it("mints a token as the mapped user with exactly the tool's scopes, cached per principal", async () => {
    const { connect, storage } = await googleSetup();
    const first = await connect.token({ connection: "workspace", principal: alice, tool: "calendar.read" });
    expect(fake!.serviceTokens.get(first.token)).toEqual({
      sub: "alice@acme.com",
      scopes: [CALENDAR],
      lifetime: 3600,
    });
    expect(first.headers.authorization).toBe(`Bearer ${first.token}`);
    expect(first.baseUrl).toBe("https://www.googleapis.com");
    const again = await connect.token({ connection: "workspace", principal: alice, tool: "calendar.read" });
    expect(again.token).toBe(first.token);
    expect(fake!.calls.jwt_bearer).toBe(1);
    // An app tool acts as the connection's own delegated admin, never as a user.
    const admin = await connect.token({ connection: "workspace", principal: alice, tool: "directory.read" });
    expect(fake!.serviceTokens.get(admin.token)).toMatchObject({
      sub: "admin@acme.com",
      scopes: [DIRECTORY],
    });
    expect(await connect.listTools(alice)).toEqual(["calendar.read", "directory.read", "drive.read"]);
    // Nothing is stored: the key stays in config and tokens in memory.
    expect(await storage.listCredentials({})).toEqual([]);
  });
});

describe("Snowflake key-pair JWT", () => {
  const sfConnection = (
    privateKey: string,
    accountIdentifier = "myorg-myaccount",
    subdomain = "myorg-myaccount",
  ): ConnectionDefinition => ({
    provider: "snowflake-jwt",
    privateKey,
    connectionConfig: { subdomain, accountIdentifier, userName: "svc_agent" },
  });
  const query: ToolDefinition = { connection: "snowflake", token: "app", capability: "sf:query" };

  it("refuses a tool that would use the app's key as a user's own credential", () => {
    const { privateKey } = rsaPair();
    expect(() =>
      openConnect(options({ snowflake: sfConnection(privateKey) }, { q: { ...query, token: "user" } })),
    ).toThrow(/use token "app" or "bot"/);
  });

  it.each([
    ["org.account with a hyphen in the organization name", "my-org.myaccount"],
    ["a region that needs its cloud segment", "xy12345.us-east-2"],
    ["an unknown cloud", "xy12345.us-east-2.ibm"],
    ["a locator with more segments", "xy12345.us-east-2.aws.extra"],
  ])("refuses an account identifier with a period that isn't a locator with its region: %s", (_name, id) => {
    const { privateKey } = rsaPair();
    expect(() => openConnect(options({ snowflake: sfConnection(privateKey, id) }, {}))).toThrow(
      /accountIdentifier/,
    );
  });

  it.each([
    ["a China region, which isn't on snowflakecomputing.com", "xy12345.cn-northwest-1.aws"],
    ["another host", "evil.example.com/x"],
    ["a locator followed by a host", "xy12345.us-east-2.aws.evil"],
    ["a user part", "a@xy12345"],
  ])("refuses an account host that isn't a Snowflake form: %s", (_name, subdomain) => {
    for (const provider of ["snowflake-jwt", "snowflake"]) {
      expect(() => catalog.get(provider, { connectionConfig: { subdomain } })).toThrow(
        /connectionConfig\.subdomain doesn't match/,
      );
    }
  });

  it("signs for SQL's org.account form with the period made a hyphen, as the JWT needs", async () => {
    const pair = rsaPair();
    const connect = openConnect(
      options({ snowflake: sfConnection(pair.privateKey, "myorg.my_account") }, { "snowflake.query": query }),
    );
    const result = await connect.token({
      connection: "snowflake",
      principal: alice,
      tool: "snowflake.query",
    });
    expect(
      snowflakeJwtProblem(result.token, {
        account: "MYORG-MY_ACCOUNT",
        user: "SVC_AGENT",
        publicKeyPem: pair.publicKey,
        nowSeconds: Math.floor(Date.now() / 1000),
      }),
    ).toBeNull();
  });

  it.each([
    ["region and cloud", "xy12345.us-east-2.aws"],
    ["a region that needs no cloud", "xy12345.us-east-1"],
    ["a government region", "xy12345.fhplus.us-gov-west-1.aws"],
    ["Azure", "xy12345.west-us-2.azure"],
  ])("signs for a legacy account locator with %s: the locator alone, upper-cased", async (_name, locator) => {
    const pair = rsaPair();
    const connect = openConnect(
      options(
        { snowflake: sfConnection(pair.privateKey, locator.toUpperCase(), locator) },
        { "snowflake.query": query },
      ),
    );
    const result = await connect.token({
      connection: "snowflake",
      principal: alice,
      tool: "snowflake.query",
    });
    expect(
      snowflakeJwtProblem(result.token, {
        account: "XY12345",
        user: "SVC_AGENT",
        publicKeyPem: pair.publicKey,
        nowSeconds: Math.floor(Date.now() / 1000),
      }),
    ).toBeNull();
    expect(result.baseUrl).toBe(`https://${locator}.snowflakecomputing.com`);
  });

  it("refuses a key that isn't RSA", () => {
    const ec = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    expect(() => openConnect(options({ snowflake: sfConnection(ec.privateKey) }, {}))).toThrow(
      /must be an RSA key/,
    );
  });

  it("refuses a principal without the capability", async () => {
    const { privateKey } = rsaPair();
    const connect = openConnect(
      options({ snowflake: sfConnection(privateKey) }, { "snowflake.query": query }),
    );
    const refused = (await connect
      .token({ connection: "snowflake", principal: bob, tool: "snowflake.query" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("not_granted");
  });

  it("signs a JWT Snowflake accepts: uppercase account and user, key fingerprint, at most an hour", async () => {
    const pair = rsaPair();
    // Keys pasted into an env var often carry literal \n.
    const fromEnv = pair.privateKey.replaceAll("\n", "\\n");
    const connect = openConnect(options({ snowflake: sfConnection(fromEnv) }, { "snowflake.query": query }));
    const result = await connect.token({
      connection: "snowflake",
      principal: alice,
      tool: "snowflake.query",
    });
    expect(
      snowflakeJwtProblem(result.token, {
        account: "MYORG-MYACCOUNT",
        user: "SVC_AGENT",
        publicKeyPem: pair.publicKey,
        nowSeconds: Math.floor(Date.now() / 1000),
      }),
    ).toBeNull();
    expect(result.headers.authorization).toBe(`Bearer ${result.token}`);
    expect(result.headers["x-snowflake-authorization-token-type"]).toBe("KEYPAIR_JWT");
    expect(result.baseUrl).toBe("https://myorg-myaccount.snowflakecomputing.com");
    expect(result.expiresAt! - Date.now()).toBeLessThanOrEqual(3600 * 1000);
    expect(JSON.stringify(await connect.audit.list({ limit: 5 }))).not.toContain(result.token);
  });
});
