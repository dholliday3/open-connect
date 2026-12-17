import { generateKeyPairSync } from "node:crypto";
import { type FakeGitHub, GITHUB_APP_ID, startFakeGitHub } from "@open-connect/fake-provider";
import { afterEach, describe, expect, it } from "vitest";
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
    capability: "gh.read",
  },
  "gh.admin": {
    connection: "github",
    token: "app",
    permissions: { administration: "write" },
    capability: "gh.write",
  },
  "gh.my.code": {
    connection: "github",
    token: "user",
    permissions: { contents: "write" },
    capability: "gh.read",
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
    connections: { github: connectionFor(github, options.connection) },
    tools: options.tools ?? TOOLS,
    grants: { "gh.write": ["user:alice"], "gh.read": ["user:alice", "user:bob"] },
    now: () => new Date(clock.now),
    onError: (error) => errors.push(error),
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

  it("refuses another principal's installation", async () => {
    const s = await setup();
    await s.oc.github.linkInstallation({
      connection: "github",
      principal: alice,
      installation: { user: "alice-gh" },
    });
    expect((await refusal(s.token({ principal: bob, tool: "gh.my.code" }))).code).toBe("not_connected");
    const own = await s.token({ principal: alice, tool: "gh.my.code" });
    expect(fake!.tokens.get(own.token)?.installationId).toBe(2002);
  });

  it("refuses at startup a GitHub App tool that declares no permissions", async () => {
    await expect(
      setup({ tools: { bare: { connection: "github", token: "app", capability: "gh.read" } } }),
    ).rejects.toThrow(OpenConnectError);
  });

  it("refuses a token GitHub made broader than asked, and an installation GitHub dropped", async () => {
    const s = await linked();
    fake!.overGrant = true;
    const broad = await refusal(s.token({ principal: alice, tool: "gh.issues.write" }));
    expect(broad.code).toBe("provider_error");
    fake!.overGrant = false;
    fake!.installations.delete(1001);
    expect((await refusal(s.token({ principal: alice, tool: "gh.issues.write" }))).code).toBe(
      "reconsent_required",
    );
    const requests = fake!.calls.requests;
    // Once GitHub said the installation is gone, later requests refuse without asking it again.
    expect((await refusal(s.token({ principal: alice, tool: "gh.issues.write" }))).code).toBe(
      "reconsent_required",
    );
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
    const broad = await refusal(s.token({ principal: alice, tool: "gh.issues.write" }));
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
    });
    expect(fake!.tokens.get(narrower.token)?.permissions).toEqual({ issues: "read", metadata: "read" });
    // Not cached: every call asks GitHub for a token of its own.
    expect(fake!.calls.accessTokens).toBe(2);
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
    await s.oc.github.linkInstallation({
      connection: "github",
      principal: alice,
      installation: { user: "alice-gh" },
    });
    expect(await s.oc.listTools(alice)).toEqual(["gh.code.read", "gh.issues.write", "gh.my.code"]);
  });
});
