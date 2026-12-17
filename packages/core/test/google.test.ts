import { CLIENT_ID, CLIENT_SECRET, type FakeProvider, startFakeProvider } from "@open-connect/fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { Refusal } from "../src/errors.js";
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
    expect(again.searchParams.get("scope")!.split(" ").sort()).toEqual([READONLY, FILE].sort());
    expect(again.searchParams.get("include_granted_scopes")).toBe("true");
    expect(again.searchParams.get("access_type")).toBe("offline");
    // We hold a refresh token, so the person isn't asked to consent again to what they granted.
    expect(again.searchParams.has("prompt")).toBe(false);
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

  it("drops the old refresh token when the person picks another Google account on incremental consent", async () => {
    const { connect, clock } = await setup();
    // Another principal authorized with the "work" account first, so Google won't send it a refresh token again.
    await consent(connect, bob, { scopes: [FILE], account: "work" });
    await consent(connect, alice, { scopes: [READONLY] });
    const refused = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    await consent(connect, alice, { link: refused.connectUrl!, account: "work" });
    // The new token works now, but alice's old refresh token (another account) was not kept with it.
    await connect.token({ connection: "drive", principal: alice, tool: "drive.write" });
    clock.now += 3600 * 1000;
    const expired = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.read" })
      .catch((e: unknown) => e)) as Refusal;
    expect(expired.code).toBe("reconsent_required");
    expect((await authorizeUrlFor(connect, expired.connectUrl!)).searchParams.get("prompt")).toBe("consent");
  });

  it("keeps the refresh token through an incremental consent on the same account and refreshes the combined grant", async () => {
    const { connect, clock } = await setup();
    await consent(connect, alice, { scopes: [READONLY] });
    const refused = (await connect
      .token({ connection: "drive", principal: alice, tool: "drive.write" })
      .catch((e: unknown) => e)) as Refusal;
    await consent(connect, alice, { link: refused.connectUrl! });
    const write = await connect.token({ connection: "drive", principal: alice, tool: "drive.write" });
    expect(fake!.accessTokens.get(write.token)?.scopes.sort()).toEqual([READONLY, FILE].sort());
    clock.now += 3600 * 1000;
    const refreshes = fake!.calls.refresh_token;
    await connect.token({ connection: "drive", principal: alice, tool: "drive.read" });
    expect(fake!.calls.refresh_token).toBe(refreshes + 1);
    expect(await connect.listTools(alice)).toEqual(["drive.read", "drive.write"]);
  });
});
