import { memoryStorage, openConnect, type Principal } from "@dholliday3/open-connect-core";
import { describe, expect, it } from "vitest";

/**
 * Real MCP servers anyone may call, with no account and no key: whether open-connect's probe, its save and its
 * tool listing read a server that isn't the fake one. CI runs it too, without failing on it, since the servers
 * are other people's. Each call lists tools and runs none.
 */
const OPEN = {
  deepwiki: "https://mcp.deepwiki.com/mcp",
  "cloudflare-docs": "https://docs.mcp.cloudflare.com/mcp",
  exa: "https://mcp.exa.ai/mcp",
};
/** Takes a personal access token as a bearer key. Only a made-up one is sent. */
const KEYED = "https://api.githubcopilot.com/mcp/";

/** The shape GitHub documents for a token, and none it ever issued. */
const MADE_UP = `ghp_${"0".repeat(36)}`;

const root: Principal = { type: "user", id: "root" };
const ada: Principal = { type: "user", id: "ada" };

function setup(onError?: (error: Error) => void) {
  const storage = memoryStorage();
  const connect = openConnect({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: Buffer.alloc(32, 7).toString("base64") } },
    baseUrl: "https://app.example.com/connect",
    connections: {},
    grants: { "open-connect:admin": ["user:root"] },
    groups: () => ["team"],
    ...(onError ? { onError } : {}),
  });
  return { connect, storage };
}

describe.skipIf(process.env.OPEN_CONNECT_SMOKE !== "1")("public MCP servers", { timeout: 60_000 }, () => {
  it.each(Object.entries(OPEN))(
    "%s: probed, saved with no sign-in, and its tools listed",
    async (slug, url) => {
      const { connect, storage } = setup();
      const probe = await connect.admin.probeMcp(url, { actor: root });
      console.log(`${slug}: ${probe.suggestion.kind}, HTTP ${probe.status}`);
      // Exa also takes an OAuth sign-in, so the probe suggests that and says none is needed.
      expect(`${probe.suggestion.kind} ${probe.suggestion.message}`).toMatch(
        /no_auth|lists its tools without/,
      );
      await connect.admin.saveConnector(
        {
          slug,
          name: slug,
          protocol: "mcp",
          url,
          authMode: "app",
          mcpAuth: { type: "none" },
          allowedGroups: ["team"],
        },
        root,
      );
      const { tools } = await connect.listRemoteTools(slug, ada);
      console.log(`${slug}: ${tools.map((tool) => tool.name).join(", ")}`);
      expect(tools.length).toBeGreaterThan(0);
      expect(await connect.token({ connection: slug, principal: ada, tool: slug })).toMatchObject({
        token: "",
        headers: {},
      });
      expect((await storage.listAudit({ limit: 1 }))[0]).toMatchObject({
        action: "token",
        decision: "allowed",
      });
    },
  );

  it("a made-up key is refused by a server that takes keys, and isn't stored", async () => {
    const { connect, storage } = setup((error) => console.log(`keyed: ${error.message}`));
    await connect.admin.saveConnector(
      {
        slug: "keyed",
        name: "Keyed",
        protocol: "mcp",
        url: KEYED,
        authMode: "user",
        mcpAuth: { type: "key" },
        allowedGroups: ["team"],
      },
      root,
    );
    const error = await connect.engine
      .saveCredentials({ connection: "keyed", principal: ada, credentials: { apiKey: MADE_UP } })
      .then(
        () => undefined,
        (e: Error) => e,
      );
    console.log(`keyed: ${error?.message}`);
    expect(error).toMatchObject({ code: "bad_request" });
    expect(await storage.listCredentials({})).toEqual([]);
  });
});
