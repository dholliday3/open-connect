import { Refusal } from "@dholliday3/open-connect-core";
import { describe, expect, it } from "vitest";
import { Redactor } from "../src/redact.js";

const SECRET = "rt-1/abc+def=ghi_SECRET";

describe("Redactor", () => {
  it("masks a secret as is, URL-encoded and base64-encoded", () => {
    const redactor = new Redactor();
    redactor.add(SECRET);
    const text = [
      `token=${SECRET}`,
      `?refresh_token=${encodeURIComponent(SECRET)}`,
      `body ${new URLSearchParams({ t: SECRET }).toString()}`,
      `Basic ${Buffer.from(SECRET).toString("base64")}`,
    ].join(" | ");
    const out = redactor.redact(text);
    expect(redactor.leaks(out)).toBe(false);
    expect(out.match(/\[redacted\]/g)).toHaveLength(4);
  });

  it("masks a client's Basic header as core builds it, form-encoding id and secret", () => {
    const redactor = new Redactor();
    redactor.add(SECRET);
    redactor.addBasic("client id/é", SECRET);
    // Core's encoding (provider-http.ts), checked independently: form-encode each part, then base64.
    const form = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);
    const header = `Basic ${Buffer.from(`${form("client id/é")}:${form(SECRET)}`).toString("base64")}`;
    expect(redactor.redact(header)).toBe("Basic [redacted]");
  });

  it("refuses to print a line that still holds a secret, without quoting it", () => {
    const redactor = new Redactor();
    redactor.add(SECRET);
    let message = "";
    try {
      redactor.assertClean(`leaked ${SECRET}`, "log");
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toBe("A secret reached the log; nothing was printed.");
  });

  it("ignores values too short to be credentials, so ordinary words survive", () => {
    const redactor = new Redactor();
    redactor.add("", undefined, null, "read");
    expect(redactor.redact("scope read")).toBe("scope read");
  });

  it("turns any error into a redacted message with no cause or extra fields", () => {
    const redactor = new Redactor();
    redactor.add(SECRET);
    const cause = new Error(`body was ${SECRET}`);
    const thrown = Object.assign(
      new Error(`fetch to ?access_token=${encodeURIComponent(SECRET)} failed`, { cause }),
      {
        request: { headers: { authorization: `Bearer ${SECRET}` } },
      },
    );
    const safe = redactor.safeError(thrown, "Google tokeninfo");
    expect(safe.message).toBe("Google tokeninfo: Error: fetch to ?access_token=[redacted] failed");
    expect(safe.cause).toBeUndefined();
    expect(redactor.leaks(JSON.stringify({ ...safe, message: safe.message, stack: safe.stack }))).toBe(false);
  });

  it("keeps a refusal's code and provider status and error", () => {
    const redactor = new Redactor();
    const refusal = new Refusal("provider_error", "Linear failed to refresh the token.", {
      providerStatus: 400,
      providerError: "invalid_grant",
      connectUrl: "https://app.example.com/connect/linear?session=bearer-link-secret",
    });
    const safe = redactor.safeError(refusal, "token() for linear:read");
    expect(safe.message).toBe(
      "token() for linear:read: provider_error: Linear failed to refresh the token. (provider status 400, provider error invalid_grant)",
    );
  });
});
