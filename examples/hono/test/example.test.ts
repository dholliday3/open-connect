import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { type FakeProvider, startFakeProvider } from "@dholliday3/open-connect-fake-provider";
import { getRequestListener } from "@hono/node-server";
import type { Hono } from "hono";
import { afterEach, expect, it } from "vitest";
import { createApp } from "../src/app.ts";
import { buildConnect } from "../src/connect.ts";

let fake: FakeProvider | undefined;
let server: Server | undefined;
afterEach(async () => {
  await fake?.close();
  server?.closeAllConnections();
  await new Promise((resolve) => server?.close(resolve) ?? resolve(undefined));
});

/** Starts the example on a real port, pointed at the fake provider. */
async function start() {
  fake = await startFakeProvider({ expiresIn: 2 });
  let app: Hono | undefined;
  server = createServer(getRequestListener((request) => app!.fetch(request)));
  await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
  const publicUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const built = await buildConnect({ PUBLIC_URL: publicUrl, OPEN_CONNECT_FAKE_PROVIDER_URL: fake.url });
  app = createApp(built.connect, built.tools, publicUrl);
  return publicUrl;
}

/** A browser over real HTTP: cookies by path, manual redirects. */
function browser() {
  const jar = new Map<string, { value: string; path: string }>();
  return async (url: string, init: RequestInit = {}) => {
    const path = new URL(url).pathname;
    const cookie = [...jar]
      .filter(([, c]) => path === c.path || path.startsWith(c.path.endsWith("/") ? c.path : `${c.path}/`))
      .map(([n, c]) => `${n}=${c.value}`)
      .join("; ");
    const headers = new Headers(init.headers);
    if (cookie) headers.set("cookie", cookie);
    const response = await fetch(url, { ...init, headers, redirect: "manual" });
    for (const line of response.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(";").map((p) => p.trim());
      const name = pair!.slice(0, pair!.indexOf("="));
      const path = attrs.find((a) => /^path=/i.test(a))?.slice(5) ?? "/";
      if (/max-age=0/i.test(line)) jar.delete(name);
      else jar.set(name, { value: pair!.slice(name.length + 1), path });
    }
    return response;
  };
}

/** Opens a connect link and presses Continue, as a person does. */
async function open(go: ReturnType<typeof browser>, link: string) {
  const html = await (await go(link)).text();
  const action = /<form method="post" action="([^"]+)"/
    .exec(html)![1]!
    .replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c)));
  const session = /name="session" value="([^"]+)"/.exec(html)![1]!;
  return go(action, form({ session }));
}

const form = (body: Record<string, string>): RequestInit => ({
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(body),
});

it("signs in, connects Linear, refreshes the token, disconnects, and is refused after", async () => {
  const url = await start();
  const go = browser();

  expect((await go(`${url}/login`, form({ name: "alice" }))).status).toBe(303);
  expect(await (await go(`${url}/`)).text()).toMatch(/data-connection="linear".*Not connected/);

  const link = (await go(`${url}/start/linear`, { method: "POST" })).headers.get("location")!;
  expect(link).toMatch(new RegExp(`^${url}/connect/linear\\?session=`));
  // open-connect forwards to the provider with a page (a meta refresh), not a redirect.
  const forward = await (await open(go, link)).text();
  const authorize = /http-equiv="refresh" content="0;url=([^"]+)"/
    .exec(forward)![1]!
    .replace(/&#(\d+);/g, (_, c) => String.fromCharCode(Number(c)));
  expect(authorize.startsWith(fake!.url)).toBe(true);
  const back = await go(await fake!.approve(authorize));
  expect(back.headers.get("location")).toBe(`${url}/?connected=linear`);
  const settings = await (await go(`${url}/?connected=linear`)).text();
  expect(settings).toContain("Connected linear.");
  expect(settings).toMatch(/data-connection="linear".*>Connected</);

  // The fake's tokens live 2 seconds; open-connect refreshes after half of that.
  await new Promise((resolve) => setTimeout(resolve, 1100));
  const used = await go(`${url}/use/linear.search`, { method: "POST" });
  expect(await used.text()).toContain("Got a token for linear.search");
  expect(fake!.calls.refresh_token).toBe(1);

  const gone = await go(`${url}/connect/connections/linear`, { method: "DELETE", headers: { origin: url } });
  expect(await gone.json()).toEqual({ deleted: true, revokedAtProvider: true });
  expect(fake!.calls.revoke).toBe(1);
  expect(await (await go(`${url}/?disconnected=linear&revoked=1`)).text()).toContain(
    "Disconnected linear (revoked at provider).",
  );
  expect(await (await go(`${url}/`)).text()).toMatch(/data-connection="linear".*Not connected/);

  const refused = await go(`${url}/use/linear.search`, { method: "POST" });
  expect(refused.status).toBe(403);
  const html = await refused.text();
  expect(html).toContain("not_connected");
  expect(html).toMatch(new RegExp(`href="${url}/connect/linear\\?session=`));
});

it("connects PostHog through the API-key form", async () => {
  const url = await start();
  const go = browser();
  await go(`${url}/login`, form({ name: "alice" }));
  const link = (await go(`${url}/start/posthog`, { method: "POST" })).headers.get("location")!;
  const page = await (await open(go, link)).text();
  const token = /name="form" value="([^"]+)"/.exec(page)![1]!;
  const done = await go(`${url}/connect/form`, form({ form: token, "field.apiKey": "phx_example" }));
  expect(done.headers.get("location")).toBe(`${url}/?connected=posthog`);
  expect(await (await go(`${url}/use/posthog.query`, { method: "POST" })).text()).toContain(
    "Got a token for posthog.query",
  );
});
