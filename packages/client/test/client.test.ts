import { Refusal } from "@open-connect/core";
import { describe, expect, it } from "vitest";
import { createClient } from "../src/index.js";

const alice = { type: "user" as const, id: "alice" };

function answering(status: number, body: string) {
  return createClient({
    url: "https://connect.example.com",
    token: "oc_test",
    fetch: async () => new Response(body, { status, headers: { "content-type": "application/json" } }),
  });
}

describe("client", () => {
  it("fails closed on answers it can't read: an unknown code, a bad shape or no JSON is unavailable", async () => {
    const cases = [
      answering(403, JSON.stringify({ code: "allowed_anyway", message: "trust me", token: "x" })),
      answering(200, JSON.stringify({ token: 42 })),
      answering(200, JSON.stringify({ headers: {} })),
      answering(502, "<html>Bad gateway</html>"),
      answering(500, JSON.stringify({ error: "boom" })),
    ];
    for (const client of cases) {
      const error = await client
        .token({ connection: "linear", principal: alice, tool: "linear.search" })
        .catch((e) => e);
      expect(error).toBeInstanceOf(Refusal);
      expect((error as Refusal).code).toBe("unavailable");
    }
  });
});
