import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeProvider,
  type Quirks,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { FLOW_TARGET, type FlowTarget } from "../src/engine.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { ConnectionDefinition, OpenConnectOptions, Principal } from "../src/types.js";
import { alice, key } from "./helpers.js";

const READONLY = "https://www.googleapis.com/auth/drive.readonly";
const FILE = "https://www.googleapis.com/auth/drive.file";
const root: Principal = { type: "user", id: "root" };
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

interface Setup {
  connect: OpenConnect;
  storage: Storage;
  clock: { now: number };
  errors: Error[];
}

/** google-drive pointed at a fake that acts like Google, with revoke_url so a revoke can be seen. */
async function setup(
  drive: Partial<ConnectionDefinition> = {},
  extra: Partial<OpenConnectOptions> = {},
  quirks: Partial<Quirks> = {},
): Promise<Setup> {
  fake = await startFakeProvider({ google: true, rotateRefreshTokens: false, ...quirks });
  const storage = memoryStorage();
  const clock = { now: Date.now() };
  const errors: Error[] = [];
  const overrides = { authorization_url: `${fake.url}/authorize`, revoke_url: `${fake.url}/revoke` };
  // identity needs Google's real token URL, so the fake answers it through the injected fetch.
  const tokenUrl = `${fake.url}/token`;
  const toFake: typeof fetch = (input, init) =>
    fetch(String(input) === GOOGLE_TOKEN_URL ? tokenUrl : input, init);
  const connect = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {
      drive: {
        provider: "google-drive",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        overrides,
        ...drive,
      },
      // Another catalog name for the same Google: one account's grant to the client covers both.
      wide: { provider: "google-calendar", clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, overrides },
    },
    tools: {
      "drive.read": { connection: "drive", scopes: [READONLY], token: "user", capability: "drive" },
      "wide.write": { connection: "wide", scopes: [FILE], token: "user", capability: "drive" },
    },
    grants: { drive: ["user:alice"], "open-connect:admin": ["user:root"] },
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
    fetch: toFake,
    ...extra,
  });
  return { connect, storage, clock, errors };
}

async function begin(s: Setup, connection = "drive") {
  const link = await s.connect.connectUrl({ connection, principal: alice });
  const begun = await s.connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  return begun;
}

async function connectAs(s: Setup, account = "alice", connection = "drive") {
  const begun = await begin(s, connection);
  const callback = new URL(await fake!.approve(begun.url, { account }));
  return s.connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
}

async function refusedConnect(s: Setup, account = "alice"): Promise<Error & { [FLOW_TARGET]?: FlowTarget }> {
  return connectAs(s, account).then(
    () => {
      throw new Error("expected the connect to be refused");
    },
    (error: Error) => error,
  );
}

function configError(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("config_error");
    return (error as Error).message;
  }
  throw new Error("expected a config_error");
}

const base = {
  storage: memoryStorage(),
  encryptionKeys: { current: "k1", keys: { k1: key() } },
  baseUrl: "https://app.example.com/connect",
};

describe("identity and exactScopes refused where they can't be enforced", () => {
  it("refuses identity on a provider with no identity source, at startup", () => {
    expect(
      configError(() =>
        openConnect({
          ...base,
          connections: {
            l: { provider: "linear", clientId: "x", identity: { emailDomains: ["example.com"] } },
          },
        }),
      ),
    ).toMatch(/only on Google OAuth providers/);
    expect(
      configError(() =>
        openConnect({
          ...base,
          connections: { m: { provider: "linear-mcp", identity: { matchEmail: true } } },
        }),
      ),
    ).toMatch(/only on Google OAuth providers/);
  });

  it("refuses matchEmail without emailOf, an empty rule, and a malformed one", () => {
    const drive = (identity: unknown) => () =>
      openConnect({
        ...base,
        connections: {
          d: {
            provider: "google-drive",
            clientId: "x",
            identity: identity as ConnectionDefinition["identity"],
          },
        },
      });
    expect(configError(drive({ matchEmail: true }))).toMatch(/needs the emailOf option/);
    expect(configError(drive({}))).toMatch(/sets no rule/);
    expect(configError(drive({ emailDomains: [] }))).toMatch(/non-empty list/);
    expect(configError(drive({ emailDomain: ["x.com"] }))).toMatch(/field other than/);
  });

  it("refuses exactScopes on a provider whose credentials carry no scopes", () => {
    expect(
      configError(() =>
        openConnect({ ...base, connections: { k: { provider: "sybill", exactScopes: true } } }),
      ),
    ).toMatch(/OAuth and MCP providers only/);
  });

  it("refuses identity unless the token comes from Google's own token endpoint", () => {
    expect(
      configError(() =>
        openConnect({
          ...base,
          connections: {
            d: {
              provider: "google-drive",
              clientId: "x",
              overrides: { token_url: "https://token.example.com/token" },
              identity: { emailDomains: ["example.com"] },
            },
          },
        }),
      ),
    ).toMatch(/oauth2\.googleapis\.com\/token/);
  });

  it("refuses matchEmail on a shared credential, in code and on a connector", async () => {
    const emailOf = async () => "alice@example.com";
    expect(
      configError(() =>
        openConnect({
          ...base,
          emailOf,
          connections: { d: { provider: "google-drive", clientId: "x", identity: { matchEmail: true } } },
          tools: { "d.read": { connection: "d", scopes: [READONLY], token: "app", capability: "drive" } },
        }),
      ),
    ).toMatch(/matchEmail/);
    const s = await setup({}, { emailOf });
    const refused = await s.connect.admin
      .saveConnector(
        {
          slug: "c",
          name: "C",
          protocol: "openapi",
          specUrl: "https://api.example.com/openapi.json",
          provider: "google-drive",
          clientId: "x",
          authMode: "app",
          identity: { matchEmail: true },
        },
        root,
      )
      .then(
        () => undefined,
        (error: OpenConnectError) => error,
      );
    expect(refused?.code).toBe("bad_request");
    expect(refused?.message).toMatch(/matchEmail/);
  });

  it("refuses exactScopes on an MCP connector with no scopes to compare against", async () => {
    const s = await setup();
    const mcp = (scopes: string[]) =>
      s.connect.admin.saveConnector(
        {
          slug: "m",
          name: "M",
          protocol: "mcp",
          url: "https://mcp.example.com/mcp",
          authMode: "user",
          scopes,
          exactScopes: true,
        },
        root,
      );
    await expect(mcp([])).rejects.toMatchObject({ code: "bad_request", message: /exactScopes/ });
    await expect(mcp(["read"])).resolves.toBeDefined();
  });

  it("refuses identity on a connector whose provider has no identity source, at save", async () => {
    const s = await setup();
    const save = (input: Record<string, unknown>) =>
      s.connect.admin.saveConnector({ slug: "c", name: "C", authMode: "user", ...input }, root).then(
        () => undefined,
        (error: OpenConnectError) => error,
      );
    const mcp = await save({
      protocol: "mcp",
      url: "https://mcp.example.com/mcp",
      identity: { emailDomains: ["example.com"] },
    });
    expect(mcp?.code).toBe("bad_request");
    expect(mcp?.message).toMatch(/only on Google OAuth providers/);
    const apiKey = await save({
      protocol: "openapi",
      specUrl: "https://api.example.com/openapi.json",
      provider: "sybill",
      identity: { hostedDomains: ["example.com"] },
    });
    expect(apiKey?.message).toMatch(/only on Google OAuth providers/);
    const noEmailOf = await save({
      protocol: "openapi",
      specUrl: "https://api.example.com/openapi.json",
      provider: "google-drive",
      clientId: "x",
      identity: { matchEmail: true },
    });
    expect(noEmailOf?.message).toMatch(/needs the emailOf option/);
    expect(
      await save({
        protocol: "openapi",
        specUrl: "https://api.example.com/openapi.json",
        provider: "google-drive",
        clientId: "x",
        identity: { hostedDomains: ["example.com"] },
        exactScopes: true,
      }),
    ).toBeUndefined();
  });
});

describe("identity check at the callback: refusals", () => {
  it("refuses an email at another domain: nothing stored, the token revoked, audited, no email shown", async () => {
    const s = await setup({ identity: { emailDomains: ["corp.example"] } });
    const refused = await refusedConnect(s);
    expect(refused).toBeInstanceOf(OpenConnectError);
    expect((refused as OpenConnectError).code).toBe("flow_error");
    expect(refused.message).toMatch(/isn't at a domain this connection accepts/);
    expect(refused.message).not.toContain("alice@example.com");
    expect(refused[FLOW_TARGET]?.reason).toBe("identity_mismatch");
    expect(await s.storage.getCredential("drive", alice)).toBeNull();
    expect(fake!.calls.revoke).toBe(1);
    const audit = await s.storage.listAudit({ limit: 5 });
    expect(audit[0]).toMatchObject({ action: "connect", decision: "refused", code: "identity_mismatch" });
    expect(JSON.stringify(audit)).not.toContain("alice@example.com");
  });

  it("refuses an hd outside the list, and an account with no hd", async () => {
    const s = await setup(
      { identity: { hostedDomains: ["corp.example"] } },
      {},
      { googleAccounts: { alice: { hd: "other.example" } } },
    );
    expect((await refusedConnect(s, "alice")).message).toMatch(/Workspace organization/);
    expect((await refusedConnect(s, "consumer")).message).toMatch(/Workspace organization/);
    expect(await s.storage.getCredential("drive", alice)).toBeNull();
  });

  it.each([false, "true", undefined])("refuses an email whose email_verified is %s", async (verified) => {
    const s = await setup(
      { identity: { emailDomains: ["example.com"] } },
      {},
      { googleAccounts: { alice: { emailVerified: verified } } },
    );
    expect((await refusedConnect(s)).message).toMatch(/isn't verified|is verified/);
    expect(await s.storage.getCredential("drive", alice)).toBeNull();
  });

  it("refuses matchEmail when emailOf knows no email, or another one, and fails closed when it throws", async () => {
    let known: string | null = null;
    const s = await setup({ identity: { matchEmail: true } }, { emailOf: async () => known });
    expect((await refusedConnect(s)).message).toMatch(/doesn't know your email/);
    known = "someone@example.com";
    expect((await refusedConnect(s)).message).toMatch(/isn't the one the app knows/);
    const t = await setup(
      { identity: { matchEmail: true } },
      {
        emailOf: async () => {
          throw new Error("directory down");
        },
      },
    );
    const refused = await refusedConnect(t);
    expect(refused).toBeInstanceOf(Refusal);
    expect((refused as Refusal).code).toBe("unavailable");
    expect(await t.storage.getCredential("drive", alice)).toBeNull();
    expect((await t.storage.listAudit({ limit: 1 }))[0]).toMatchObject({ code: "unavailable" });
  });

  it("refuses when verifyConnect says so, throws, or answers anything but true", async () => {
    const answers: unknown[] = [
      { refuse: "Not on the allowlist." },
      "yes",
      undefined,
      { refuse: "\u0007bell" },
    ];
    let next = 0;
    const s = await setup({}, { verifyConnect: async () => answers[next++] as true });
    const first = await refusedConnect(s);
    expect(first.message).toBe("Not on the allowlist. Nothing was stored.");
    expect(first[FLOW_TARGET]?.reason).toBe("connect_refused");
    for (let i = 1; i < answers.length; i++) {
      expect((await refusedConnect(s)).message).toBe("The app refused this connection. Nothing was stored.");
    }
    expect(await s.storage.getCredential("drive", alice)).toBeNull();
    expect((await s.storage.listAudit({ limit: 1 }))[0]).toMatchObject({ code: "connect_refused" });
    const t = await setup(
      {},
      {
        verifyConnect: () => {
          throw new Error("hook broke");
        },
      },
    );
    expect(((await refusedConnect(t)) as Refusal).code).toBe("unavailable");
  });
});

describe("identity check at the callback", () => {
  it("stores the credential when every rule holds, asking for the email scope", async () => {
    const s = await setup(
      { identity: { emailDomains: ["corp.example"], hostedDomains: ["corp.example"], matchEmail: true } },
      { emailOf: async () => "Alice@Corp.Example" },
      { googleAccounts: { alice: { email: "alice@corp.example", hd: "corp.example" } } },
    );
    const begun = await begin(s);
    expect(new URL(begun.url).searchParams.get("scope")?.split(" ")).toEqual(
      expect.arrayContaining(["openid", "email", READONLY]),
    );
    await connectAs(s);
    expect((await s.storage.getCredential("drive", alice))?.status).toBe("active");
    expect(fake!.calls.revoke).toBe(0);
  });

  it("hands verifyConnect the claims and scopes, never a token", async () => {
    const seen: unknown[] = [];
    const s = await setup(
      {},
      {
        verifyConnect: async (context) => {
          seen.push(context);
          return true as const;
        },
      },
    );
    await connectAs(s);
    const { token } = await s.connect.token({ connection: "drive", tool: "drive.read", principal: alice });
    expect(seen).toEqual([
      {
        connection: "drive",
        principal: alice,
        provider: "google-drive",
        scopes: expect.arrayContaining([READONLY, "openid"]),
        identity: { subject: "sub-alice" },
      },
    ]);
    expect(JSON.stringify(seen)).not.toContain(token);
  });
});

describe("exactScopes", () => {
  it("doesn't ask Google for include_granted_scopes", async () => {
    const exact = await setup({ exactScopes: true });
    expect(new URL((await begin(exact)).url).searchParams.has("include_granted_scopes")).toBe(false);
    await fake!.close();
    const plain = await setup();
    expect(new URL((await begin(plain)).url).searchParams.get("include_granted_scopes")).toBe("true");
  });

  it("refuses a callback whose token carries a scope the connection doesn't ask for", async () => {
    const s = await setup({ exactScopes: true }, {}, { extraGrantedScopes: ["https://mail.google.com/"] });
    const refused = await refusedConnect(s);
    expect(refused.message).toMatch(/granted more access .*https:\/\/mail\.google\.com\//);
    expect(refused[FLOW_TARGET]?.reason).toBe("unexpected_scopes");
    expect(await s.storage.getCredential("drive", alice)).toBeNull();
    expect(fake!.calls.revoke).toBe(1);
    expect((await s.storage.listAudit({ limit: 1 }))[0]).toMatchObject({ code: "unexpected_scopes" });
  });

  it("refuses a refresh that brings back scopes granted to another connection, and asks to reconnect", async () => {
    const s = await setup({ exactScopes: true, identity: { emailDomains: ["example.com"] } });
    await connectAs(s, "alice", "wide");
    await connectAs(s, "alice", "drive");
    const row = await s.storage.getCredential("drive", alice);
    expect(row?.scopes).not.toContain(FILE);
    s.clock.now += 2 * 3600 * 1000;
    const refused = await s.connect.token({ connection: "drive", tool: "drive.read", principal: alice }).then(
      () => undefined,
      (error: Refusal) => error,
    );
    expect(refused?.code).toBe("reconsent_required");
    expect(refused?.message).toContain(FILE);
    expect((await s.storage.getCredential("drive", alice))?.status).toBe("revoked");
    const audit = await s.storage.listAudit({ limit: 5 });
    expect(audit.some((e) => e.action === "refresh" && e.code === "unexpected_scopes")).toBe(true);
  });

  it("keeps a refresh that carries only what was asked for", async () => {
    const s = await setup({ exactScopes: true });
    await connectAs(s);
    s.clock.now += 2 * 3600 * 1000;
    const result = await s.connect.token({ connection: "drive", tool: "drive.read", principal: alice });
    expect(result.token).toBeTruthy();
  });
});

describe("revoking a grant the principal still uses elsewhere", () => {
  it("doesn't revoke a refused token while the principal holds another Google credential on the same client", async () => {
    const s = await setup({ exactScopes: true }, {}, { extraGrantedScopes: ["https://mail.google.com/"] });
    await connectAs(s, "alice", "wide");
    expect((await s.storage.getCredential("wide", alice))?.status).toBe("active");
    const refused = await refusedConnect(s);
    expect(refused[FLOW_TARGET]?.reason).toBe("unexpected_scopes");
    expect(await s.storage.getCredential("drive", alice)).toBeNull();
    // Google ends every scope of the grant on a revoke, which would end "wide" too.
    expect(fake!.calls.revoke).toBe(0);
    expect((await s.storage.getCredential("wide", alice))?.status).toBe("active");
  });

  it("revokes a refused token when the principal holds no other credential on that client", async () => {
    const s = await setup({ exactScopes: true }, {}, { extraGrantedScopes: ["https://mail.google.com/"] });
    await refusedConnect(s);
    expect(fake!.calls.revoke).toBe(1);
  });

  it("disconnects without a revoke while another connection uses the grant, then revokes with the last", async () => {
    const s = await setup();
    await connectAs(s, "alice", "wide");
    await connectAs(s, "alice", "drive");
    expect(await s.connect.engine.disconnect("drive", alice)).toEqual({
      deleted: true,
      revokedAtProvider: false,
    });
    expect(fake!.calls.revoke).toBe(0);
    expect((await s.storage.getCredential("wide", alice))?.status).toBe("active");
    expect(await s.connect.engine.disconnect("wide", alice)).toEqual({
      deleted: true,
      revokedAtProvider: true,
    });
    expect(fake!.calls.revoke).toBe(1);
  });
});
