import { generateKeyPairSync } from "node:crypto";
import { type FakeGitHub, GITHUB_APP_ID, startFakeGitHub } from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { REJECTED_MIN_AGE_MS } from "../src/engine.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import {
  APP_PRINCIPAL,
  type ConnectionDefinition,
  type TokenRequest,
  type ToolDefinition,
} from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

const TOOLS: Record<string, ToolDefinition> = {
  "gh.issues.write": {
    connection: "github",
    token: "app",
    permissions: { issues: "write" },
    capability: "gh.write",
  },
  "gh.code.read": {
    connection: "github",
    token: "app",
    permissions: { contents: "read" },
    allRepositories: true,
    capability: "gh.read",
  },
  "gh.admin": {
    connection: "github",
    token: "app",
    permissions: { administration: "write" },
    capability: "gh.write",
  },
};

let fake: FakeGitHub | undefined;
const started: FakeGitHub[] = [];
afterEach(async () => {
  await Promise.all(started.splice(0).map((f) => f.close()));
  fake = undefined;
});

interface Setup {
  oc: OpenConnect;
  storage: Storage;
  clock: { now: number };
  errors: Error[];
  token(request: Omit<TokenRequest, "connection">): Promise<Awaited<ReturnType<OpenConnect["token"]>>>;
}

function connectionFor(github: FakeGitHub, extra: Partial<ConnectionDefinition> = {}): ConnectionDefinition {
  return {
    provider: "github-app",
    appId: GITHUB_APP_ID,
    privateKey: github.privateKey,
    overrides: { proxy: { base_url: github.url } },
    ...extra,
  };
}

async function setup(
  options: {
    errorEcho?: string;
    tools?: Record<string, ToolDefinition>;
    connection?: Partial<ConnectionDefinition>;
    fetch?: typeof fetch;
    /** Pass the key with literal "\\n" for line breaks, as an env var often carries it. */
    escapeKey?: boolean;
  } = {},
): Promise<Setup> {
  const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
  const github = await startFakeGitHub({
    now: () => clock.now,
    ...(options.errorEcho ? { errorEcho: options.errorEcho } : {}),
    installations: [
      {
        id: 1001,
        account: { login: "acme", type: "Organization" },
        permissions: { issues: "write", contents: "read", metadata: "read" },
        repositories: [
          { id: 1, name: "web" },
          { id: 2, name: "api" },
        ],
        repository_selection: "selected",
      },
      {
        id: 2002,
        account: { login: "alice-gh", type: "User" },
        permissions: { contents: "write" },
        repositories: [{ id: 3, name: "dotfiles" }],
        repository_selection: "all",
      },
      {
        id: 3003,
        account: { login: "acme", type: "Organization" },
        permissions: { issues: "write", metadata: "read" },
        repositories: [{ id: 1, name: "web" }],
        repository_selection: "selected",
      },
    ],
  });
  fake = github;
  started.push(github);
  const storage = memoryStorage();
  const errors: Error[] = [];
  const oc = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {
      github: connectionFor(github, {
        ...(options.escapeKey ? { privateKey: github.privateKey.replaceAll("\n", "\\n") } : {}),
        ...options.connection,
      }),
    },
    tools: options.tools ?? TOOLS,
    grants: { "gh.write": ["user:alice"], "gh.read": ["user:alice", "user:bob"] },
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
    ...(options.fetch ? { fetch: options.fetch } : {}),
  });
  return {
    oc,
    storage,
    clock,
    errors,
    token: (request) => oc.token({ connection: "github", ...request }),
  };
}

async function linked(options: Parameters<typeof setup>[0] = {}): Promise<Setup> {
  const s = await setup(options);
  await s.oc.github.linkInstallation({
    connection: "github",
    principal: APP_PRINCIPAL,
    installation: { org: "acme" },
  });
  return s;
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

describe("GitHub App refusals", () => {
  it("refuses a token request for permissions outside the tool's declared permissions", async () => {
    const s = await linked();
    const asks: Record<string, "read" | "write" | "admin">[] = [{ issues: "admin" }, { contents: "read" }];
    for (const permissions of asks) {
      const refused = await refusal(s.token({ principal: alice, tool: "gh.issues.write", permissions }));
      expect(refused.code).toBe("not_granted");
    }
    expect(fake!.calls.accessTokens).toBe(0);
  });

  it("refuses a tool whose permissions the installation didn't grant, naming them", async () => {
    const s = await linked();
    const refused = await refusal(s.token({ principal: alice, tool: "gh.admin" }));
    expect(refused.code).toBe("missing_scope");
    expect(refused.missingScopes).toEqual(["administration:write"]);
    expect(fake!.calls.accessTokens).toBe(0);
    expect(await s.oc.listTools(alice)).toEqual(["gh.code.read", "gh.issues.write"]);
  });

  it("refuses repositories off the installation's account, too many of them, or ones GitHub won't grant", async () => {
    const s = await linked();
    const ask = (repositories: string[]) =>
      refusal(s.token({ principal: alice, tool: "gh.code.read", repositories }));
    expect((await ask(["other/web"])).code).toBe("not_granted");
    expect((await ask(["acme/../web"])).code).toBe("not_granted");
    expect((await ask(Array.from({ length: 501 }, (_, i) => `repo${i}`))).code).toBe("not_granted");
    expect(fake!.calls.accessTokens).toBe(0);
    const refused = await ask(["secret-repo"]);
    expect(refused).toMatchObject({ code: "provider_error", providerStatus: 422 });
  });

  it("refuses a token request that names no repositories unless the tool declares allRepositories", async () => {
    const s = await linked();
    const refused = await refusal(s.token({ principal: alice, tool: "gh.issues.write" }));
    expect(refused.code).toBe("not_granted");
    expect(refused.message).toContain("allRepositories");
    expect(fake!.calls.accessTokens).toBe(0);
    const all = await s.token({ principal: bob, tool: "gh.code.read" });
    expect(fake!.tokens.get(all.token)?.repositories).toEqual(["web", "api"]);
  });

  it("refuses a token whose repositories GitHub widened, and takes names in any case", async () => {
    const s = await linked();
    for (const mode of ["extra", "all"] as const) {
      fake!.repositoryOverGrant = mode;
      const broad = await refusal(
        s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"] }),
      );
      expect(broad.code).toBe("provider_error");
      expect(JSON.stringify(broad)).not.toContain("ghs_");
    }
    fake!.repositoryOverGrant = undefined;
    const ok = await s.token({ principal: alice, tool: "gh.issues.write", repositories: ["ACME/Web"] });
    expect(fake!.tokens.get(ok.token)?.repositories).toEqual(["web"]);
  });

  it("refuses at startup a GitHub App tool that declares no permissions, or uses a person's token", async () => {
    await expect(
      setup({ tools: { bare: { connection: "github", token: "app", capability: "gh.read" } } }),
    ).rejects.toThrow(OpenConnectError);
    const user: ToolDefinition = {
      connection: "github",
      token: "user",
      permissions: { contents: "read" },
      capability: "gh.read",
    };
    await expect(setup({ tools: { user } })).rejects.toThrow(/acts? as the app/);
  });

  it("makes no connect link for a GitHub App: the link would end on an error page", async () => {
    const s = await setup();
    const error = await s.oc
      .connectUrl({ connection: "github", principal: APP_PRINCIPAL })
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(OpenConnectError);
    expect((error as OpenConnectError).code).toBe("bad_request");
    // Not linked yet: the refusal carries no link either.
    const refused = await refusal(
      s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"] }),
    );
    expect(refused.connectUrl).toBeUndefined();
  });

  it("refuses to link an installation to anyone but the app principal", async () => {
    const s = await setup();
    const linkFor = (principal: typeof alice) =>
      s.oc.github.linkInstallation({ connection: "github", principal, installation: { user: "alice-gh" } });
    await expect(linkFor(alice)).rejects.toMatchObject({ code: "bad_request" });
    await expect(linkFor({ type: "app", id: "other" })).rejects.toMatchObject({ code: "bad_request" });
    expect(fake!.calls.requests).toBe(0);
    expect(await s.oc.connections.list()).toEqual([]);
  });

  it("refuses a token GitHub made broader than asked, and an installation GitHub dropped", async () => {
    const s = await linked();
    const ask = () => s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"] });
    fake!.overGrant = true;
    const broad = await refusal(ask());
    expect(broad.code).toBe("provider_error");
    fake!.overGrant = false;
    fake!.installations.delete(1001);
    expect((await refusal(ask())).code).toBe("reconsent_required");
    expect((await s.oc.audit.list({ limit: 5 })).map((e) => [e.action, e.decision, e.code])).toContainEqual([
      "github_installation_gone",
      "allowed",
      "reconsent_required",
    ]);
    const requests = fake!.calls.requests;
    // Once GitHub said the installation is gone, later requests refuse without asking it again.
    expect((await refusal(ask())).code).toBe("reconsent_required");
    expect(await s.oc.listTools(alice)).toEqual([]);
    expect(fake!.calls.requests).toBe(requests);
  });

  it("never puts the private key, the app JWT or a token in refusals, audit or errors", async () => {
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({
      type: "pkcs8",
      format: "pem",
    });
    const s = await linked({ errorEcho: "ECHOED-BODY" });
    fake!.overGrant = true;
    const broad = await refusal(
      s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"] }),
    );
    const leaked = [...fake!.tokens.keys()];
    expect(leaked).toHaveLength(1);

    const first = fake!;
    // A key GitHub doesn't know: the JWT fails its signature check.
    const wrongKey = await setup({ connection: { privateKey: other.toString() } });
    const unknown = await refusal(
      wrongKey.oc.github.linkInstallation({
        connection: "github",
        principal: APP_PRINCIPAL,
        installation: { org: "acme" },
      }),
    );
    expect(unknown).toMatchObject({ code: "provider_error", providerStatus: 401 });
    expect(fake!.calls.badJwt).toBe(1);
    const unreadable = await setup({
      connection: { privateKey: "-----BEGIN PRIVATE KEY-----\nNOT-A-KEY-ZZZ\n-----END PRIVATE KEY-----" },
    });
    const config = await unreadable.oc.github
      .linkInstallation({ connection: "github", principal: APP_PRINCIPAL, installation: { org: "acme" } })
      .catch((error: unknown) => error);
    expect(config).toBeInstanceOf(OpenConnectError);
    expect(first.calls.badJwt).toBe(0);
    const seen = JSON.stringify([
      broad,
      broad.message,
      unknown,
      String(config),
      await s.oc.audit.list({ limit: 50 }),
      await s.oc.connections.list(),
      s.errors.map((e) => `${e.message} ${e.stack}`),
      unreadable.errors.map((e) => `${e.message} ${e.stack}`),
    ]);
    for (const secret of [...leaked, "PRIVATE KEY", "NOT-A-KEY-ZZZ", "ECHOED-BODY", "eyJ"])
      expect(seen).not.toContain(secret);
  });
});

describe("GitHub App tokens", () => {
  it("narrows the installation token to the tool's permissions and the named repositories, with a signed app JWT", async () => {
    const s = await linked();
    const result = await s.token({
      principal: alice,
      tool: "gh.issues.write",
      repositories: ["web", "acme/api"],
    });
    expect(fake!.tokens.get(result.token)).toEqual({
      installationId: 1001,
      permissions: { issues: "write", metadata: "read" },
      repositories: ["web", "api"],
    });
    expect(result.headers.authorization).toBe(`Bearer ${result.token}`);
    expect(result.expiresAt).toBe(s.clock.now + 60 * 60 * 1000);
    expect(fake!.calls.badJwt).toBe(0);

    const narrower = await s.token({
      principal: alice,
      tool: "gh.issues.write",
      permissions: { issues: "read" },
      repositories: ["web"],
    });
    expect(fake!.tokens.get(narrower.token)?.permissions).toEqual({ issues: "read", metadata: "read" });
    // Another narrowing is another token.
    expect(fake!.calls.accessTokens).toBe(2);
  });

  it("reads a private key whose line breaks came through an env var as literal \\n", async () => {
    const s = await linked({ escapeKey: true });
    expect(s.oc).toBeTruthy();
    expect(
      (await s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"] })).token,
    ).toBeTruthy();
  });

  it("links installations by id, org or user, and lists only the tools they cover", async () => {
    const s = await setup();
    expect(await s.oc.listTools(alice)).toEqual([]);
    const info = await s.oc.github.linkInstallation({
      connection: "github",
      principal: APP_PRINCIPAL,
      installation: { installationId: 1001 },
    });
    expect(info).toMatchObject({
      installationId: "1001",
      account: { login: "acme" },
      repositorySelection: "selected",
    });
    expect(await s.oc.listTools(alice)).toEqual(["gh.code.read", "gh.issues.write"]);
    // Linking again replaces the link: alice-gh's install grants contents but not issues.
    await s.oc.github.linkInstallation({
      connection: "github",
      principal: APP_PRINCIPAL,
      installation: { user: "alice-gh" },
    });
    expect(await s.oc.listTools(alice)).toEqual(["gh.code.read"]);
  });

  it("leaves a link made while GitHub answered 404 for the old installation", async () => {
    let relink: (() => Promise<unknown>) | undefined;
    const s = await linked({
      fetch: async (input, init) => {
        const pending = relink;
        if (pending && String(input).endsWith("/app/installations/1001/access_tokens")) {
          relink = undefined;
          await pending();
        }
        return fetch(input, init);
      },
    });
    fake!.installations.delete(1001);
    relink = () =>
      s.oc.github.linkInstallation({
        connection: "github",
        principal: APP_PRINCIPAL,
        installation: { installationId: 3003 },
      });
    const ask = () => s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"] });
    expect((await refusal(ask())).code).toBe("unavailable");
    const row = await s.storage.getCredential("github", APP_PRINCIPAL);
    expect(row).toMatchObject({ status: "active", metadata: { installation_id: "3003" } });
    const ok = await ask();
    expect(fake!.tokens.get(ok.token)?.installationId).toBe(3003);
  });
});

describe("GitHub App token cache", () => {
  const ask = (s: Setup, extra: Partial<TokenRequest> = {}) =>
    s.token({ principal: alice, tool: "gh.issues.write", repositories: ["web"], ...extra });

  it("doesn't serve a cached token once the link is revoked, gone or moved to another installation", async () => {
    const s = await linked();
    const first = await ask(s);
    const row = (await s.storage.getCredential("github", APP_PRINCIPAL))!;
    await s.storage.saveCredential({ ...row, status: "revoked" });
    expect((await refusal(ask(s))).code).toBe("reconsent_required");
    await s.storage.deleteCredential("github", APP_PRINCIPAL);
    expect((await refusal(ask(s))).code).toBe("not_connected");
    await s.oc.github.linkInstallation({
      connection: "github",
      principal: APP_PRINCIPAL,
      installation: { installationId: 3003 },
    });
    const moved = await ask(s);
    expect(moved.token).not.toBe(first.token);
    expect(fake!.tokens.get(moved.token)?.installationId).toBe(3003);
  });

  it("drops a token the caller reports turned down, and asks GitHub again (a 404 then still revokes)", async () => {
    const s = await linked();
    const first = await ask(s);
    const other = await ask(s, { rejectedToken: "ghs_not-the-cached-one" });
    expect(other.token).toBe(first.token);
    expect(fake!.calls.accessTokens).toBe(1);
    // Under a minute old, it isn't stale: a caller retrying a 401 in a loop doesn't mint token after token.
    for (let i = 0; i < 3; i++)
      expect((await ask(s, { rejectedToken: first.token })).token).toBe(first.token);
    expect(fake!.calls.accessTokens).toBe(1);
    s.clock.now += REJECTED_MIN_AGE_MS;
    const renewed = await ask(s, { rejectedToken: first.token });
    expect(renewed.token).not.toBe(first.token);
    expect(fake!.calls.accessTokens).toBe(2);
    s.clock.now += REJECTED_MIN_AGE_MS;
    fake!.installations.delete(1001);
    expect((await refusal(ask(s, { rejectedToken: renewed.token }))).code).toBe("reconsent_required");
  });

  it("uses the token in hand while GitHub can't be reached, but not one the caller reports turned down", async () => {
    let down = false;
    const s = await linked({
      fetch: (input, init) => (down ? Promise.reject(new TypeError("fetch failed")) : fetch(input, init)),
    });
    const first = await ask(s);
    s.clock.now += 40 * 60_000;
    down = true;
    expect((await ask(s)).token).toBe(first.token);
    expect((await ask(s)).token).toBe(first.token);
    expect((await refusal(ask(s, { rejectedToken: first.token }))).code).toBe("provider_error");
    expect((await refusal(ask(s))).code).toBe("provider_error");
    down = false;
    expect((await ask(s)).token).not.toBe(first.token);
  });

  it("reuses a token for the same installation, permissions and repositories until half its hour is gone", async () => {
    const s = await linked();
    const [a, b] = await Promise.all([ask(s), ask(s)]);
    expect(b.token).toBe(a.token);
    expect(fake!.calls.accessTokens).toBe(1);
    // Repository names compare without case, in any order.
    const same = await s.token({ principal: alice, tool: "gh.issues.write", repositories: ["api", "WEB"] });
    const again = await s.token({
      principal: alice,
      tool: "gh.issues.write",
      repositories: ["acme/web", "api"],
    });
    expect(again.token).toBe(same.token);
    expect(same.token).not.toBe(a.token);
    const narrower = await ask(s, { permissions: { issues: "read" } });
    expect(narrower.token).not.toBe(a.token);
    expect(fake!.calls.accessTokens).toBe(3);
    s.clock.now += 29 * 60_000;
    expect((await ask(s)).token).toBe(a.token);
    s.clock.now += 2 * 60_000;
    const later = await ask(s);
    expect(later.token).not.toBe(a.token);
    expect(fake!.tokens.get(later.token)?.repositories).toEqual(["web"]);
  });
});
