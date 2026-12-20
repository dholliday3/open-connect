import {
  type FakeSlack,
  SLACK_APP_ID,
  SLACK_CLIENT_ID,
  SLACK_CLIENT_SECRET,
  SLACK_TOKEN_LIFETIME_S,
  startFakeSlack,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { slackConfigConnection } from "../src/slack.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import { APP_PRINCIPAL, type Principal, type ToolDefinition } from "../src/types.js";
import { alice, bob, key } from "./helpers.js";

const TOOLS: Record<string, ToolDefinition> = {
  "slack.post": {
    connection: "slack",
    token: "bot",
    scopes: ["chat:write", "incoming-webhook"],
    capability: "slack.write",
  },
  "slack.history": {
    connection: "slack",
    token: "bot",
    scopes: ["channels:read", "channels:history"],
    capability: "slack.read",
  },
  "slack.channels": {
    connection: "slack",
    token: "bot",
    scopes: ["channels:read"],
    capability: "slack.read",
  },
  "slack.search": { connection: "slack", token: "user", scopes: ["search:read"], capability: "slack.read" },
};

let fake: FakeSlack | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

interface Setup {
  oc: OpenConnect;
  storage: Storage;
  clock: { now: number };
  errors: Error[];
  /** Runs Slack's OAuth v2 install for a principal; `app` installs the bot. */
  install(principal: Principal, slackUser?: string, oc?: OpenConnect): Promise<void>;
  /** The same config with other tools or a slackTeamId, on the same storage, as after a deploy. */
  redeploy(tools: Record<string, ToolDefinition>, slackTeamId?: string): OpenConnect;
}

const LIVE_MANIFEST = {
  display_information: { name: "Triage Bot (live)" },
  features: {
    bot_user: { display_name: "triage-bot" },
    slash_commands: [{ command: "/triage-bot", description: "Ask Triage Bot", should_escape: false }],
  },
  oauth_config: { redirect_urls: ["https://old.example.com/cb"], scopes: { bot: ["admin"] } },
  settings: {
    event_subscriptions: { request_url: "https://app.example.com/slack/events", bot_events: ["app_mention"] },
    token_rotation_enabled: true,
  },
};

async function setup(
  options: { tokenRotation?: boolean; errorEcho?: string; slackTeamId?: string } = {},
): Promise<Setup> {
  const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
  const { slackTeamId, ...fakeOptions } = options;
  const slack = await startFakeSlack({ ...fakeOptions, manifest: LIVE_MANIFEST, now: () => clock.now });
  fake = slack;
  const storage = memoryStorage();
  const errors: Error[] = [];
  const keys = { current: "k1", keys: { k1: key() } };
  const make = (tools: Record<string, ToolDefinition>, teamId = slackTeamId) =>
    openConnect({
      storage,
      encryptionKeys: keys,
      baseUrl: "https://app.example.com/connect",
      connections: {
        slack: {
          provider: "slack",
          clientId: SLACK_CLIENT_ID,
          clientSecret: SLACK_CLIENT_SECRET,
          slackAppId: SLACK_APP_ID,
          ...(teamId ? { slackTeamId: teamId } : {}),
          slackManifest: {
            display_information: { name: "Triage Bot" },
            features: { bot_user: { display_name: "triage-bot" } },
            oauth_config: { redirect_urls: ["https://old.example.com/cb"], scopes: { bot: ["admin"] } },
          },
          overrides: {
            authorization_url: `${slack.url}/oauth/v2/authorize`,
            token_url: `${slack.apiBase}/oauth.v2.access`,
            proxy: { base_url: slack.apiBase },
          },
        },
      },
      tools,
      grants: { "slack.write": ["user:alice"], "slack.read": ["user:alice", "user:bob"] },
      now: () => new Date(clock.now),
      onError: (error) => errors.push(error),
    });
  const oc = make(TOOLS);
  return {
    oc,
    storage,
    clock,
    errors,
    redeploy: make,
    async install(principal, slackUser, using = oc) {
      const link = await using.connectUrl({ connection: "slack", principal });
      const begun = await using.engine.beginConnect(new URL(link).searchParams.get("session")!);
      if (begun.kind !== "redirect") throw new Error("expected a redirect");
      const callback = new URL(slack.approve(begun.url, slackUser));
      await using.engine.finishConnect(callback.searchParams, begun.browserNonce);
    },
  };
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

async function saveConfig(s: Setup, expiresAt?: number) {
  await s.oc.slack.saveConfigToken("slack", {
    token: fake!.config.token,
    refreshToken: fake!.config.refreshToken,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  });
}

describe("Slack refusals", () => {
  it("removing a tool removes its scope on the next sync", async () => {
    const s = await setup();
    await saveConfig(s);
    await s.oc.slack.syncManifest("slack");
    expect(fake!.manifest?.oauth_config).toMatchObject({
      scopes: { bot: expect.arrayContaining(["channels:history"]) },
    });

    const { "slack.history": _removed, ...rest } = TOOLS;
    const result = await s.redeploy(rest).slack.syncManifest("slack");
    const { scopes } = fake!.manifest!.oauth_config as { scopes: { bot: string[] } };
    expect(scopes.bot).not.toContain("channels:history");
    // channels:read stays: another enabled tool still needs it.
    expect(scopes.bot).toContain("channels:read");
    expect(result.permissionsUpdated).toBe(true);
  });

  it("refuses another person's Slack user token", async () => {
    const s = await setup();
    await s.install(APP_PRINCIPAL);
    await s.install(alice, "U0ALICE");
    const refused = await refusal(s.oc.token({ connection: "slack", principal: bob, tool: "slack.search" }));
    expect(refused.code).toBe("not_connected");
    const own = await s.oc.token({ connection: "slack", principal: alice, tool: "slack.search" });
    expect(fake!.tokens.get(own.token)).toMatchObject({ kind: "user", userId: "U0ALICE" });
  });

  it("never lets a person's consent replace the shared bot token", async () => {
    const s = await setup();
    await s.install(APP_PRINCIPAL);
    const bot = (await s.storage.getCredential("slack", APP_PRINCIPAL))!;
    const link = await s.oc.connectUrl({ connection: "slack", principal: alice });
    const begun = await s.oc.engine.beginConnect(new URL(link).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    // Slack's answer carries a bot token too, as when the person also approves bot scopes.
    const url = new URL(begun.url);
    url.searchParams.set("scope", "chat:write");
    await s.oc.engine.finishConnect(
      new URL(fake!.approve(url.toString(), "U0ALICE")).searchParams,
      begun.browserNonce,
    );
    expect(await s.storage.getCredential("slack", APP_PRINCIPAL)).toEqual(bot);
    const own = await s.oc.token({ connection: "slack", principal: alice, tool: "slack.search" });
    expect(fake!.tokens.get(own.token)?.kind).toBe("user");
  });

  it("refuses a person's consent before the bot is installed, unless slackTeamId names the workspace", async () => {
    const s = await setup();
    const refused = await refusal(s.install(alice, "U0ALICE"));
    expect(refused.code).toBe("not_connected");
    expect(refused.message).toContain("slackTeamId");
    expect(await s.storage.getCredential("slack", alice)).toBeNull();
    expect((await s.oc.audit.list({ limit: 1 }))[0]).toMatchObject({
      action: "connect",
      decision: "refused",
      code: "not_connected",
    });

    const pinned = s.redeploy(TOOLS, "T0FAKETEAM");
    await s.install(alice, "U0ALICE", pinned);
    expect((await s.storage.getCredential("slack", alice))?.status).toBe("active");
  });

  it("refuses an install from another workspace than the bot's or slackTeamId's", async () => {
    const s = await setup();
    fake!.enterpriseId = "E0FAKEORG";
    await s.install(APP_PRINCIPAL);
    const bot = await s.storage.getCredential("slack", APP_PRINCIPAL);
    fake!.teamId = "T0OTHER";
    expect((await refusal(s.install(alice, "U0ALICE"))).code).toBe("not_granted");
    // An admin's reinstall into another workspace would move every tool there.
    expect((await refusal(s.install(APP_PRINCIPAL))).code).toBe("not_granted");
    // Same team id but another enterprise org.
    fake!.teamId = "T0FAKETEAM";
    fake!.enterpriseId = "E0OTHERORG";
    expect((await refusal(s.install(alice, "U0ALICE"))).code).toBe("not_granted");
    expect(await s.storage.getCredential("slack", alice)).toBeNull();
    expect(await s.storage.getCredential("slack", APP_PRINCIPAL)).toEqual(bot);

    // slackTeamId moves the connection on purpose; consents from the old workspace are then refused.
    fake!.teamId = "T0OTHER";
    fake!.enterpriseId = null;
    const moved = s.redeploy(TOOLS, "T0OTHER");
    await s.install(APP_PRINCIPAL, undefined, moved);
    expect((await s.storage.getCredential("slack", APP_PRINCIPAL))?.metadata["team.id"]).toBe("T0OTHER");
    fake!.teamId = "T0FAKETEAM";
    expect((await refusal(s.install(alice, "U0ALICE", moved))).code).toBe("not_granted");
  });

  it("refuses a sync without a saved configuration token", async () => {
    const s = await setup();
    const refused = await refusal(s.oc.slack.syncManifest("slack"));
    expect(refused.code).toBe("not_connected");
    expect(fake!.calls.manifestUpdate + fake!.calls.manifestExport).toBe(0);
  });

  it("refuses with reconsent_required when Slack won't rotate the configuration token, and leaks no secret", async () => {
    const s = await setup({ errorEcho: "ECHOED-BODY" });
    const { token, refreshToken } = fake!.config;
    await saveConfig(s, s.clock.now - 1);
    fake!.revokeConfigRefreshToken();
    const refused = await refusal(s.oc.slack.syncManifest("slack"));
    expect(refused.code).toBe("reconsent_required");
    expect(refused.connectUrl).toBeUndefined();
    // Later syncs refuse without calling Slack again.
    expect((await refusal(s.oc.slack.syncManifest("slack"))).code).toBe("reconsent_required");
    expect(fake!.calls.rotate).toBe(1);
    const seen = JSON.stringify([
      refused,
      refused.message,
      await s.oc.audit.list({ limit: 50 }),
      s.errors.map(String),
    ]);
    for (const secret of [token, refreshToken, SLACK_CLIENT_SECRET, "ECHOED-BODY"])
      expect(seen).not.toContain(secret);
  });

  it("seals the incoming webhook URL and keeps it out of listings, rows and audit", async () => {
    const s = await setup();
    await s.install(APP_PRINCIPAL);
    const row = (await s.storage.getCredential("slack", APP_PRINCIPAL))!;
    const webhook = s.oc.engine.openSecret(row).metadata?.["incoming_webhook.url"];
    expect(webhook).toMatch(/^https:\/\/hooks\.slack\.test\//);
    expect(row.metadata["team.id"]).toBeDefined();
    await saveConfig(s);
    const listed = JSON.stringify([
      await s.oc.token({ connection: "slack", principal: alice, tool: "slack.post" }),
      await s.oc.connections.list(),
      await s.oc.connections.list({ principal: APP_PRINCIPAL }),
      await s.oc.audit.list({ limit: 50 }),
      row.metadata,
      row.secret.ciphertext,
    ]);
    expect(listed).not.toContain(webhook);
    expect(listed).not.toContain(fake!.config.token);
    // The configuration token's row is internal: listings never show it.
    expect(listed).not.toContain(slackConfigConnection("slack"));
  });
});

describe("Slack manifest", () => {
  it("has bot and user scopes equal to the union of the enabled tools, sorted and deduped", async () => {
    const s = await setup();
    const manifest = s.oc.slack.manifest("slack");
    expect(manifest.oauth_config).toEqual({
      redirect_urls: ["https://old.example.com/cb", "https://app.example.com/connect/callback"],
      scopes: {
        bot: ["channels:history", "channels:read", "chat:write", "incoming-webhook"],
        user: ["search:read"],
      },
    });
    expect(manifest.features).toEqual({ bot_user: { display_name: "triage-bot" } });
  });

  it("syncs only the scopes and the callback into the live manifest, keeping fields made by hand", async () => {
    const s = await setup();
    await saveConfig(s);
    const result = await s.oc.slack.syncManifest("slack");
    const wanted = {
      bot: ["channels:history", "channels:read", "chat:write", "incoming-webhook"],
      user: ["search:read"],
    };
    expect(fake!.manifest).toEqual({
      ...LIVE_MANIFEST,
      oauth_config: {
        redirect_urls: ["https://old.example.com/cb", "https://app.example.com/connect/callback"],
        scopes: wanted,
      },
    });
    expect(result).toEqual({ appId: SLACK_APP_ID, permissionsUpdated: true, scopes: wanted });
  });

  it("syncs with apps.manifest.update, rotating an expired configuration token first or when Slack says it lapsed", async () => {
    const s = await setup();
    await saveConfig(s, s.clock.now - 1);
    const result = await s.oc.slack.syncManifest("slack");
    expect(result).toMatchObject({ appId: SLACK_APP_ID, scopes: { user: ["search:read"] } });
    expect(fake!.calls).toMatchObject({ rotate: 1, manifestExport: 1, manifestUpdate: 1 });

    // Slack's clock says it lapsed while ours says it has hours left: rotate once and try again.
    fake!.expireConfigToken();
    await s.oc.slack.syncManifest("slack");
    expect(fake!.calls).toMatchObject({ rotate: 2, manifestExport: 3, manifestUpdate: 2 });
    const row = (await s.storage.getCredential(slackConfigConnection("slack"), APP_PRINCIPAL))!;
    expect(row.expiresAt).toBe(fake!.config.exp * 1000);
  });
});

describe("Slack install", () => {
  it("stores the bot token for the app and each person's user token for them", async () => {
    const s = await setup();
    const appLink = await s.oc.connectUrl({ connection: "slack", principal: APP_PRINCIPAL });
    const begun = await s.oc.engine.beginConnect(new URL(appLink).searchParams.get("session")!);
    if (begun.kind !== "redirect") throw new Error("expected a redirect");
    const query = new URL(begun.url).searchParams;
    expect(query.get("scope")).toBe("channels:history,channels:read,chat:write,incoming-webhook");
    expect(query.get("user_scope")).toBeNull();
    await s.oc.engine.finishConnect(new URL(fake!.approve(begun.url)).searchParams, begun.browserNonce);
    await s.install(alice, "U0ALICE");

    const bot = await s.oc.token({ connection: "slack", principal: alice, tool: "slack.post" });
    expect(fake!.tokens.get(bot.token)?.kind).toBe("bot");
    const user = await s.oc.token({ connection: "slack", principal: alice, tool: "slack.search" });
    expect(fake!.tokens.get(user.token)).toMatchObject({ kind: "user", scopes: ["search:read"] });
    expect((await s.storage.getCredential("slack", alice))?.metadata["authed_user.id"]).toBe("U0ALICE");
  });

  it("refreshes rotating Slack tokens and keeps the sealed webhook URL", async () => {
    const s = await setup({ tokenRotation: true });
    await s.install(APP_PRINCIPAL);
    const before = (await s.storage.getCredential("slack", APP_PRINCIPAL))!;
    const webhook = s.oc.engine.openSecret(before).metadata?.["incoming_webhook.url"];
    s.clock.now += (SLACK_TOKEN_LIFETIME_S / 2 + 1) * 1000;
    const fresh = await s.oc.token({ connection: "slack", principal: alice, tool: "slack.post" });
    expect(fake!.calls.refresh).toBe(1);
    expect(fake!.tokens.get(fresh.token)?.kind).toBe("bot");
    const after = (await s.storage.getCredential("slack", APP_PRINCIPAL))!;
    expect(s.oc.engine.openSecret(after).metadata?.["incoming_webhook.url"]).toBe(webhook);
  });
});
