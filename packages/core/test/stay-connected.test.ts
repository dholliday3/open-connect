import { CLIENT_ID } from "@dholliday3/open-connect-fake-provider";
import { afterEach, describe, expect, it } from "vitest";
import { catalog } from "../src/catalog.js";
import { createEngine } from "../src/engine.js";
import { openConnect } from "../src/open-connect.js";
import type { ConnectionDefinition } from "../src/types.js";
import { alice, bob, type Harness, harness } from "./helpers.js";

let h: Harness | undefined;
afterEach(async () => {
  await h?.fake.close();
  h = undefined;
});

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

/** A fetch that lets `answer` replace what the token endpoint says; it gets the form that was sent. */
function through(
  answer: (form: URLSearchParams, real: () => Promise<Response>) => Promise<Response>,
): typeof fetch {
  return async (input, init) =>
    answer(new URLSearchParams(String(init?.body ?? "")), () => fetch(input as string, init));
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const isRefresh = (form: URLSearchParams) => form.get("grant_type") === "refresh_token";
async function without(response: Response, field: string): Promise<Response> {
  const { [field]: _, ...rest } = (await response.json()) as Record<string, unknown>;
  return json(rest, response.status);
}
const refusalOf = (promise: Promise<unknown>) =>
  promise.then(
    () => {
      throw new Error("expected a refusal");
    },
    (error: { code?: string; message: string; connectUrl?: string }) => error,
  );
const status = async (s: Harness) => (await s.storage.getCredential("linear", alice))?.status;

describe("a refresh answer that doesn't say how long the token lives", () => {
  it("keeps the last lifetime, so the next token is refreshed in time too", async () => {
    h = await harness(
      { expiresIn: 3600 },
      {
        fetch: through(async (form, real) =>
          isRefresh(form) ? without(await real(), "expires_in") : real(),
        ),
      },
    );
    await h.connect();
    const first = await h.engine.access("linear", alice);
    let last = first.token;
    for (let i = 1; i <= 3; i++) {
      h.clock.now += 45 * MINUTE;
      const next = await h.engine.access("linear", alice);
      expect(next.token).not.toBe(last);
      expect(next.expiresAt).toBe(h.clock.now + 60 * MINUTE);
      expect(h.fake.calls.refresh_token).toBe(i);
      last = next.token;
    }
  });

  it("does the same for client credentials", async () => {
    let answers = 0;
    h = await harness(
      {},
      {
        fetch: through(async (_form, real) =>
          answers++ === 0 ? real() : without(await real(), "expires_in"),
        ),
      },
    );
    const { fake } = h;
    const def = h.engine.definition("linear");
    const engine = createEngine({
      ...h.engine.options,
      connections: { linear: { ...def, overrides: { ...def.overrides, auth_mode: "OAUTH2_CC" } } },
    });
    const app = { type: "app", id: "app" } as const;
    const lifetime = (await engine.access("linear", app)).expiresAt! - h.clock.now;
    h.clock.now += lifetime + 1;
    expect((await engine.access("linear", app)).expiresAt).toBe(h.clock.now + lifetime);
    expect(fake.calls.client_credentials).toBe(2);
  });
});

describe("a provider that never says how long a token lives", () => {
  const omitted = (extra = {}) =>
    harness({}, { fetch: through(async (_form, real) => without(await real(), "expires_in")), ...extra });

  /** The connection with the catalog's guess for Salesforce, on the same storage. */
  function guessing(s: Harness, extra: Partial<ConnectionDefinition> = {}) {
    const def = s.engine.definition("linear");
    const overrides = { ...def.overrides, token_expires_in_ms: 15 * MINUTE };
    return createEngine({
      ...s.engine.options,
      connections: { linear: { ...def, ...extra, overrides } },
    });
  }

  it("Salesforce tokens are refreshed at half the shortest session timeout", async () => {
    for (const name of ["salesforce", "salesforce-sandbox"]) {
      expect(catalog.spec(name)!.token_expires_in_ms).toBe(15 * MINUTE);
    }
    h = await omitted();
    const { fake, clock } = h;
    const engine = guessing(h);
    // Stored by a version whose catalog said nothing: no expiry on the row.
    await h.connect();
    expect((await h.storage.getCredential("linear", alice))!.expiresAt).toBeNull();
    clock.now += 7 * MINUTE;
    const first = await engine.access("linear", alice);
    expect(fake.calls.refresh_token).toBe(0);
    clock.now += 30 * DAY;
    const next = await engine.access("linear", alice);
    expect(next.token).not.toBe(first.token);
    // A guess is no expiry: the caller isn't told one.
    expect(next.expiresAt).toBeUndefined();
    clock.now += 7 * MINUTE;
    await engine.access("linear", alice);
    expect(fake.calls.refresh_token).toBe(1);
    clock.now += 1 * MINUTE;
    await engine.access("linear", alice);
    expect(fake.calls.refresh_token).toBe(2);
  });

  it("goes on with the token past the guess when it can't be refreshed, until it is turned down", async () => {
    // No refresh token at all.
    h = await harness(
      {},
      {
        fetch: through(async (_form, real) =>
          without(await without(await real(), "expires_in"), "refresh_token"),
        ),
      },
    );
    await h.connect();
    const only = guessing(h);
    const { token } = await only.access("linear", alice);
    h.clock.now += 30 * DAY;
    expect((await only.access("linear", alice)).token).toBe(token);
    expect(await status(h)).toBe("active");
    await h.fake.close();

    // A passing outage at the token endpoint.
    let down = false;
    h = await omitted({
      fetch: through(async (form, real) =>
        down && isRefresh(form) ? json({}, 503) : without(await real(), "expires_in"),
      ),
    });
    await h.connect();
    const engine = guessing(h);
    const first = await engine.access("linear", alice);
    down = true;
    h.clock.now += 30 * DAY;
    expect((await engine.access("linear", alice)).token).toBe(first.token);
    const refused = await refusalOf(engine.access("linear", alice, undefined, { rejected: first.token }));
    expect(refused.code).toBe("provider_error");
    down = false;
    h.clock.now += 5 * MINUTE;
    expect((await engine.access("linear", alice)).token).not.toBe(first.token);
  });

  it("client credentials are made again by the guess, and the old token serves while that fails", async () => {
    let down: Response | undefined;
    h = await omitted({
      fetch: through(async (_form, real) => down ?? without(await real(), "expires_in")),
    });
    const def = h.engine.definition("linear");
    const overrides = { ...def.overrides, auth_mode: "OAUTH2_CC" as const, token_expires_in_ms: 60 * MINUTE };
    const engine = createEngine({ ...h.engine.options, connections: { linear: { ...def, overrides } } });
    const app = { type: "app", id: "app" } as const;
    const first = await engine.access("linear", app);
    h.clock.now += 30 * DAY;
    // Down for now, or refusing the client: either way the token in hand may still work.
    for (const answer of [json({}, 503), json({ error: "invalid_client" }, 401)]) {
      down = answer;
      expect((await engine.access("linear", app)).token).toBe(first.token);
      h.clock.now += 5 * MINUTE;
    }
    down = undefined;
    h.clock.now += 5 * MINUTE;
    expect((await engine.access("linear", app)).token).not.toBe(first.token);
  });

  it("leaves a token alone where nobody knows its lifetime, until it is turned down", async () => {
    h = await omitted();
    await h.connect();
    const first = await h.engine.access("linear", alice);
    h.clock.now += 30 * DAY;
    expect((await h.engine.access("linear", alice)).token).toBe(first.token);
    const next = await h.engine.access("linear", alice, undefined, { rejected: first.token });
    expect(next.token).not.toBe(first.token);
  });
});

describe("an OAuth client id edited in code", () => {
  /** The connection with another client, on the same storage, as after a deploy. */
  function edited(s: Harness) {
    const def = s.engine.definition("linear");
    return openConnect({
      ...s.engine.options,
      allowBearerLinks: true,
      connections: { linear: { ...def, clientId: "another-client", clientSecret: "another-secret" } },
    }).engine;
  }
  /** RFC 6749 §5.2: a refresh token "issued to another client" is an invalid_grant. */
  const strict = () => {
    const sent: string[] = [];
    const fetch = through(async (form, real) => {
      if (isRefresh(form)) sent.push(form.get("client_id")!);
      return form.get("client_id") === CLIENT_ID ? real() : json({ error: "invalid_grant" }, 400);
    });
    return { sent, fetch };
  };

  it("never sends the old refresh token, asks to connect again, and works again once the id is back", async () => {
    const { sent, fetch } = strict();
    h = await harness({}, { fetch });
    await h.connect();
    const first = await h.engine.access("linear", alice);
    const after = edited(h);

    // The token in hand still works: nobody is asked for anything until it ends.
    h.clock.now += 45 * MINUTE;
    expect((await after.access("linear", alice)).token).toBe(first.token);

    h.clock.now += 16 * MINUTE;
    const refused = await refusalOf(after.access("linear", alice));
    expect(refused.code).toBe("reconsent_required");
    expect(refused.message).toMatch(/another OAuth client than the one configured now/);
    expect(refused.connectUrl).toContain("session=");
    expect(sent).toEqual([]);
    expect(await status(h)).toBe("active");
    expect((await h.storage.listAudit({ limit: 1 }))[0]).toMatchObject({
      action: "refresh",
      decision: "refused",
      code: "reconsent_required",
    });

    expect((await h.engine.access("linear", alice)).token).not.toBe(first.token);
    expect(sent).toEqual([CLIENT_ID]);
  });

  it("doesn't tie client credentials to the client that got them, whatever their answer holds", async () => {
    h = await harness(
      {},
      {
        fetch: through(async (_form, real) => {
          const body = (await (await real()).json()) as Record<string, unknown>;
          return json({ ...body, refresh_token: "useless" });
        }),
      },
    );
    const app = { type: "app", id: "app" } as const;
    const def = h.engine.definition("linear");
    const engine = (clientId: string) =>
      createEngine({
        ...h!.engine.options,
        connections: {
          linear: { ...def, clientId, overrides: { ...def.overrides, auth_mode: "OAUTH2_CC" } },
        },
      });
    const first = await engine(CLIENT_ID).access("linear", app);
    const secret = (await h.storage.getCredential("linear", app))!.secret;
    const { credentialAad } = await import("../src/crypto.js");
    expect(Object.keys(JSON.parse(h.engine.keyring.open(secret, credentialAad("linear", app))))).toEqual([
      "accessToken",
    ]);
    // Kept with another client, then refreshed with the one configured now.
    await engine(CLIENT_ID).storage.saveCredential({
      ...(await h.storage.getCredential("linear", app))!,
      expiresAt: h.clock.now,
    });
    expect((await engine(CLIENT_ID).access("linear", app)).token).not.toBe(first.token);
  });

  it("asks at once when the provider has turned the token down", async () => {
    const { sent, fetch } = strict();
    h = await harness({}, { fetch });
    await h.connect();
    const { token } = await h.engine.access("linear", alice);
    h.clock.now += 5 * MINUTE;
    const refused = await refusalOf(edited(h).access("linear", alice, undefined, { rejected: token }));
    expect(refused.code).toBe("reconsent_required");
    expect(sent).toEqual([]);
  });

  it("still deletes the credential on disconnect, without asking the provider to revoke another client's token", async () => {
    h = await harness();
    await h.connect();
    const calls = h.fake.calls.revoke;
    expect(await edited(h).disconnect("linear", alice)).toEqual({ deleted: true, revokedAtProvider: false });
    expect(h.fake.calls.revoke).toBe(calls);
  });

  it("refreshes a credential stored before the client was kept, and keeps it from then on", async () => {
    const { sent, fetch } = strict();
    h = await harness({}, { fetch });
    await h.connect();
    // As 0.1.0 stored it: the same secret without the client.
    const keyring = h.engine.keyring;
    const aad = (await import("../src/crypto.js")).credentialAad("linear", alice);
    const row = (await h.storage.getCredential("linear", alice))!;
    const { clientId, ...older } = JSON.parse(keyring.open(row.secret, aad));
    expect(clientId).toBe(CLIENT_ID);
    await h.storage.saveCredential({ ...row, secret: keyring.seal(JSON.stringify(older), aad) });
    h.clock.now += 45 * MINUTE;
    await h.engine.access("linear", alice);
    expect(sent).toEqual([CLIENT_ID]);
    const saved = (await h.storage.getCredential("linear", alice))!;
    expect(JSON.parse(keyring.open(saved.secret, aad)).clientId).toBe(CLIENT_ID);
  });
});

describe("an OAuth error sent with HTTP 200", () => {
  async function failing(answer: () => Response, principal = alice) {
    let on = false;
    const s = await harness(
      {},
      { fetch: through(async (form, real) => (on && isRefresh(form) ? answer() : real())) },
    );
    h = s;
    await s.connect(principal);
    const first = await s.engine.access("linear", principal);
    on = true;
    return { s, first };
  }

  it.each(["invalid_grant", "bad_refresh_token"])(
    "%s ends the connection with a link to connect again",
    async (error) => {
      const { s } = await failing(() => json({ error, error_description: "PLANTED-description" }));
      s.clock.now += 61 * MINUTE;
      const refused = await refusalOf(s.engine.access("linear", alice));
      expect(refused.code).toBe("reconsent_required");
      expect(refused.connectUrl).toContain("session=");
      expect(refused.message).not.toContain("PLANTED");
      expect(await status(s)).toBe("revoked");
    },
  );

  it("another error is audited, names its code, and leaves the connection", async () => {
    const { s } = await failing(() => json({ error: "incorrect_client_credentials" }));
    s.clock.now += 61 * MINUTE;
    const refused = await refusalOf(s.engine.access("linear", alice));
    expect(refused).toMatchObject({ code: "provider_error", providerError: "incorrect_client_credentials" });
    expect(await status(s)).toBe("active");
    expect((await s.storage.listAudit({ limit: 1 }))[0]).toMatchObject({
      action: "refresh",
      decision: "refused",
      code: "provider_error",
    });
  });

  it.each([
    ["a page instead of a token", () => new Response("<html>Back soon</html>")],
    ["an answer with no token", () => json({})],
    ["an error in prose", () => json({ error: "Please try again later" })],
  ])("%s keeps the token that still works in use, and is audited", async (_what, answer) => {
    const { s, first } = await failing(answer);
    s.clock.now += 45 * MINUTE;
    expect((await s.engine.access("linear", alice)).token).toBe(first.token);
    expect((await s.storage.listAudit({ limit: 1 }))[0]).toMatchObject({
      action: "refresh",
      decision: "refused",
      code: "provider_error",
    });
    s.clock.now += 16 * MINUTE;
    expect((await refusalOf(s.engine.access("linear", alice))).code).toBe("provider_error");
    expect(await status(s)).toBe("active");
  });

  it("at the code exchange nothing is stored, and the code reaches the person", async () => {
    h = await harness({}, { fetch: through(async () => json({ error: "bad_verification_code" })) });
    await expect(h.connect()).rejects.toThrow(/bad_verification_code/);
    expect(await h.storage.listCredentials({})).toEqual([]);
  });

  it("a token beside an empty or stray error field is still a token", async () => {
    for (const error of ["", null, "none"]) {
      const s = await harness(
        {},
        {
          fetch: through(async (_form, real) =>
            json({ ...((await (await real()).json()) as object), error }),
          ),
        },
      );
      await s.connect(bob);
      expect((await s.engine.access("linear", bob)).token).toBeTruthy();
      await s.fake.close();
    }
  });
});
