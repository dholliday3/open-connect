import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeProvider,
  googleSubFor,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { credentialAad } from "../src/crypto.js";
import { OpenConnectError, Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage } from "../src/storage.js";
import type { Principal } from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

const READONLY = "https://www.googleapis.com/auth/drive.readonly";
const FILE = "https://www.googleapis.com/auth/drive.file";

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

/** google-drive from the catalog, with only its URLs pointed at a fake that acts like Google. */
async function setup(): Promise<{ connect: OpenConnect; clock: { now: number } }> {
  fake = await startFakeProvider({ google: true, rotateRefreshTokens: false });
  const clock = { now: Date.now() };
  const connect = openConnect({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {
      drive: {
        provider: "google-drive",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        overrides: { authorization_url: `${fake.url}/authorize`, token_url: `${fake.url}/token` },
      },
    },
    tools: {
      "drive.read": { connection: "drive", scopes: [READONLY], token: "user", capability: "drive:read" },
      "drive.write": { connection: "drive", scopes: [FILE], token: "user", capability: "drive:write" },
    },
    grants: { "drive:read": ["user:alice", "user:bob"], "drive:write": ["user:alice", "user:bob"] },
    now: () => new Date(clock.now),
  });
  return { connect, clock };
}

async function authorizeUrlFor(connect: OpenConnect, link: string): Promise<URL> {
  const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  return new URL(begun.url);
}

async function consent(
  connect: OpenConnect,
  principal: Principal,
  options: { link?: string; scopes?: string[]; account?: string } = {},
): Promise<URL> {
  const link =
    options.link ??
    (await connect.connectUrl({
      connection: "drive",
      principal,
      ...(options.scopes ? { scopes: options.scopes } : {}),
    }));
  const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  const callback = new URL(
    await fake!.approve(begun.url, options.account ? { account: options.account } : {}),
  );
  await connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
  return new URL(begun.url);
}

describe("Google user OAuth: scopes per tool and incremental consent", () => {
  it("refuses a tool whose scope wasn't granted, with a link that asks for the union, incrementally", async () => {
    const { connect } = await setup();
    const first = await consent(connect, alice, { scopes: [READONLY] });
    // No refresh token held yet: Google returns one only with prompt=consent or on a first grant.
    expect(first.searchParams.get("prompt")).toBe("consent");
    expect(first.searchParams.get("access_type")).toBe("offline");
    expect(first.searchParams.get("include_granted_scopes")).toBe("true");

    const refused = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused.code).toBe("missing_scope");
    expect(refused.missingScopes).toEqual([FILE]);
    const again = await authorizeUrlFor(connect, refused.connectUrl!);
    expect(again.searchParams.get("scope")!.split(" ").sort()).toEqual([READONLY, FILE, "openid"].sort());
    expect(again.searchParams.get("include_granted_scopes")).toBe("true");
    expect(again.searchParams.get("access_type")).toBe("offline");
    // We hold a refresh token, so the person isn't asked to consent again to what they granted,
    // and Google is told which account is already connected.
    expect(again.searchParams.has("prompt")).toBe(false);
    expect(again.searchParams.get("login_hint")).toBe(googleSubFor("default"));
  });

  it("never gives one principal's Google token to another", async () => {
    const { connect } = await setup();
    await consent(connect, alice);
    const refused = (await connect
      .token({ connection: "drive", principal: bob, tool: "drive.read" })
      .catch((e: unknown) => e)) as Refusal;
    expect(refused.code).toBe("not_connected");
    const link = await authorizeUrlFor(connect, refused.connectUrl!);
    // Bob's link starts a fresh consent for bob, not a re-use of alice's grant.
    expect(link.searchParams.get("prompt")).toBe("consent");
  });

  it("refuses a top-up consent signed in with another Google account and keeps the old credential", async () => {
    const { connect } = await setup();
    await consent(connect, alice, { scopes: [READONLY] });
    const before = await connect.engine.storage.getCredential("drive", alice);
    const refused = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    const failed = await consent(connect, alice, { link: refused.connectUrl!, account: "work" }).catch(
      (e: unknown) => e,
    );
    expect(failed).toBeInstanceOf(OpenConnectError);
    expect((failed as OpenConnectError).message).toMatch(/different Google account/);
    expect(await connect.engine.storage.getCredential("drive", alice)).toEqual(before);
    const audit = await connect.audit.list({ limit: 5 });
    expect(audit[0]).toMatchObject({ action: "connect", decision: "refused", code: "other_account" });
  });

  it("refuses a connect when Google doesn't say which account signed in, storing nothing", async () => {
    const { connect } = await setup();
    // Without openid granted there is no ID token.
    fake!.quirks.grantOnly = [READONLY];
    const failed = (await consent(connect, alice, { scopes: [READONLY] }).catch(
      (e: unknown) => e,
    )) as Refusal;
    expect(failed).toBeInstanceOf(Refusal);
    expect(failed.code).toBe("provider_error");
    expect(await connect.engine.storage.getCredential("drive", alice)).toBeNull();
  });

  it("records the account on first connect and never returns it from token()", async () => {
    const { connect } = await setup();
    await consent(connect, alice, { scopes: [READONLY] });
    const row = await connect.engine.storage.getCredential("drive", alice);
    expect(row?.metadata.googleSub).toBe(googleSubFor("default"));
    const result = await connect.token({ connection: "drive", principal: alice, tool: "drive.read" });
    expect(result.metadata).toEqual({});
  });

  it("keeps the refresh token when the same account grants only some of a top-up's scopes", async () => {
    const { connect, clock } = await setup();
    await consent(connect, alice, { scopes: [READONLY] });
    const refused = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    // The person unticks drive.file on Google's screen; Google sends no new refresh token.
    fake!.quirks.grantOnly = [READONLY, "openid"];
    await consent(connect, alice, { link: refused.connectUrl! });
    const write = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    expect(write.code).toBe("missing_scope");
    clock.now += 3600 * 1000;
    const refreshes = fake!.calls.refresh_token;
    await connect.token({ connection: "drive", principal: alice, tool: "drive.read" });
    expect(fake!.calls.refresh_token).toBe(refreshes + 1);
  });

  it("keeps the refresh token through an incremental consent on the same account and refreshes the combined grant", async () => {
    const { connect, clock } = await setup();
    await consent(connect, alice, { scopes: [READONLY] });
    const refused = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    await consent(connect, alice, { link: refused.connectUrl! });
    const write = await connect.token({ connection: "drive", principal: alice, tool: "drive.write" });
    expect(fake!.accessTokens.get(write.token)?.scopes.sort()).toEqual([READONLY, FILE, "openid"].sort());
    clock.now += 3600 * 1000;
    const refreshes = fake!.calls.refresh_token;
    await connect.token({ connection: "drive", principal: alice, tool: "drive.read" });
    expect(fake!.calls.refresh_token).toBe(refreshes + 1);
    expect(await connect.listTools(alice)).toEqual(["drive.read", "drive.write"]);
  });

  it("asks for a new refresh token when the one it holds is another OAuth client's", async () => {
    const { connect } = await setup();
    const { storage, keyring } = connect.engine;
    await consent(connect, alice, { scopes: [READONLY] });
    // As it was stored before the connection's clientId was edited in code.
    const aad = credentialAad("drive", alice);
    const row = (await storage.getCredential("drive", alice))!;
    const old = { ...JSON.parse(keyring.open(row.secret, aad)), clientId: "the-old-client" };
    await storage.saveCredential({ ...row, secret: keyring.seal(JSON.stringify(old), aad) });
    const url = await consent(connect, alice, { scopes: [READONLY, FILE] });
    expect(url.searchParams.get("prompt")).toContain("consent");
    expect(url.searchParams.get("login_hint")).toBeNull();
    const secret = (await storage.getCredential("drive", alice))!.secret;
    const held = JSON.parse(keyring.open(secret, aad));
    expect(held.clientId).toBe(CLIENT_ID);
    expect(held.refreshToken).toEqual(expect.any(String));
    expect(held.refreshToken).not.toBe(old.refreshToken);
  });
});
