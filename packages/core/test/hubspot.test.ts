import {
  CLIENT_ID,
  CLIENT_SECRET,
  type FakeProvider,
  type Quirks,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { Refusal } from "../src/errors.js";
import { type OpenConnect, openConnect } from "../src/open-connect.js";
import { memoryStorage } from "../src/storage.js";
import { alice, key } from "./helpers.js";

const CONTACTS = "crm.objects.contacts.read";
// The hub id in HubSpot's own example token response ("Manage OAuth tokens", API version 2026-03).
const HUB_ID = 1234567;

let fake: FakeProvider | undefined;
afterEach(async () => {
  await fake?.close();
  fake = undefined;
});

async function setup(quirks: Partial<Quirks>, tokenResponseMetadata?: string[]): Promise<OpenConnect> {
  // The hubspot entry sends no PKCE: HubSpot's OAuth docs don't confirm it for an app with a secret.
  fake = await startFakeProvider({ pkce: false, ...quirks });
  return openConnect({
    storage: memoryStorage(),
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {
      hubspot: {
        provider: "hubspot",
        clientId: CLIENT_ID,
        clientSecret: CLIENT_SECRET,
        overrides: {
          authorization_url: `${fake.url}/authorize`,
          token_url: `${fake.url}/token`,
          ...(tokenResponseMetadata ? { token_response_metadata: tokenResponseMetadata } : {}),
        },
      },
    },
    tools: {
      "hubspot.contacts.read": {
        connection: "hubspot",
        scopes: [CONTACTS],
        token: "user",
        capability: "crm:read",
      },
    },
    grants: { "crm:read": ["user:alice"] },
  });
}

async function connectAlice(connect: OpenConnect) {
  const link = await connect.connectUrl({ connection: "hubspot", principal: alice });
  const begun = await connect.engine.beginConnect(new URL(link).searchParams.get("session")!);
  if (begun.kind !== "redirect") throw new Error("expected a redirect");
  const callback = new URL(await fake!.approve(begun.url));
  return connect.engine.finishConnect(callback.searchParams, begun.browserNonce);
}

describe("HubSpot portalId hook", () => {
  it("refuses the connect when HubSpot doesn't say which hub was connected, and stores nothing", async () => {
    const connect = await setup({});
    const error = (await connectAlice(connect).catch((e: unknown) => e)) as Refusal;
    expect(error).toBeInstanceOf(Refusal);
    expect(error.code).toBe("provider_error");
    expect(error.message).toMatch(/hub id/);
    expect(await connect.connections.list({ principal: alice })).toEqual([]);
  });

  it("keeps hub_id from the token response as portalId, and the scopes HubSpot listed", async () => {
    const connect = await setup({ hubId: HUB_ID });
    await connectAlice(connect);
    expect(fake!.calls.introspect).toBe(0);
    const [info] = await connect.connections.list({ principal: alice });
    expect(info?.metadata.portalId).toBe(HUB_ID);
    expect(info?.scopes).toEqual([CONTACTS]);
    const result = await connect.token({
      connection: "hubspot",
      principal: alice,
      tool: "hubspot.contacts.read",
    });
    expect(result.metadata?.portalId).toBe(HUB_ID);
    expect(result.baseUrl).toBe("https://api.hubapi.com");
  });

  it("asks the token introspection endpoint when the token response has no hub_id", async () => {
    const connect = await setup({ hubId: HUB_ID, hubIdOnlyByIntrospection: true });
    await connectAlice(connect);
    expect(fake!.calls.introspect).toBe(1);
    const [info] = await connect.connections.list({ principal: alice });
    expect(info?.metadata).toEqual({ portalId: HUB_ID });
  });

  it("returns only allowlisted metadata from token(), never a secret the catalog stored there", async () => {
    const webhook = "https://hooks.slack.example/services/T1/B1/secret-webhook";
    // A catalog entry may name token-response fields as metadata: some secret, like Slack's
    // incoming_webhook.url (sealed with the credential), some plain but not meant for token().
    const connect = await setup(
      { hubId: HUB_ID, extraTokenFields: { incoming_webhook: { url: webhook }, account: { name: "Acme" } } },
      ["incoming_webhook.url", "account.name"],
    );
    await connectAlice(connect);
    const row = await connect.engine.storage.getCredential("hubspot", alice);
    expect(JSON.stringify(row?.metadata)).toContain("Acme");
    expect(JSON.stringify(row?.metadata)).not.toContain(webhook);
    const result = await connect.token({
      connection: "hubspot",
      principal: alice,
      tool: "hubspot.contacts.read",
    });
    expect(result.metadata).toEqual({ portalId: HUB_ID });
    expect(JSON.stringify(result)).not.toContain(webhook);
  });
});
