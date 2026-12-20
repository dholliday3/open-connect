import { randomBytes } from "node:crypto";
import {
  CLIENT_ID,
  type FakeProvider,
  type Quirks,
  startFakeProvider,
} from "@dholliday3/open-connect-fake-provider";
import type { ProviderOverrides } from "../src/catalog.js";
import { createEngine } from "../src/engine.js";
import { memoryStorage, type Storage } from "../src/storage.js";
import type { OpenConnectOptions, Principal } from "../src/types.js";

export const alice: Principal = { type: "user", id: "alice" };
export const bob: Principal = { type: "user", id: "bob" };

export const key = () => randomBytes(32).toString("base64");

/** Catalog overrides that point a provider at the fake provider and act out its quirks. */
export function fakeOverrides(fake: FakeProvider): ProviderOverrides {
  const q = fake.quirks;
  return {
    authorization_url: `${fake.url}/authorize`,
    token_url: `${fake.url}/token`,
    revoke_url: `${fake.url}/revoke`,
    authorization_params: {},
    default_scopes: [],
    scope_separator: q.scopeSeparator,
    body_format: q.tokenBody,
    disable_pkce: !q.pkce,
    ...(q.clientAuth === "basic" ? { token_request_auth_method: "basic" as const } : {}),
    ...(q.alternatePath ? { alternate_access_token_response_path: q.alternatePath } : {}),
  };
}

export interface Harness {
  fake: FakeProvider;
  storage: Storage;
  engine: ReturnType<typeof createEngine>;
  clock: { now: number };
  /** Runs connect → consent → callback for a principal and returns the callback result. */
  connect(principal?: Principal, connection?: string): Promise<{ returnTo?: string }>;
}

export async function harness(
  quirks: Partial<Quirks> = {},
  extra: Partial<OpenConnectOptions> = {},
): Promise<Harness> {
  const fake = await startFakeProvider(quirks);
  const storage = memoryStorage();
  const clock = { now: Date.parse("2026-12-17T00:00:00Z") };
  const engine = createEngine({
    storage,
    encryptionKeys: { current: "k1", keys: { k1: key() } },
    baseUrl: "https://app.example.com/connect",
    connections: {
      linear: {
        provider: "linear",
        clientId: CLIENT_ID,
        clientSecret: fake.quirks.clientSecret,
        scopes: ["read", "write"],
        overrides: fakeOverrides(fake),
      },
    },
    now: () => new Date(clock.now),
    ...extra,
  });
  return {
    fake,
    storage,
    engine,
    clock,
    async connect(principal = alice, connection = "linear") {
      const link = await engine.connectUrl({
        connection,
        principal,
        returnTo: "https://app.example.com/done",
      });
      const begun = await engine.beginConnect(new URL(link).searchParams.get("session")!);
      if (begun.kind !== "redirect") throw new Error("expected a redirect");
      const callback = new URL(await fake.approve(begun.url));
      return engine.finishConnect(callback.searchParams, begun.browserNonce);
    },
  };
}
