import { createClient } from "@dholliday3/open-connect-client";
import { isRefusal, type Principal } from "@dholliday3/open-connect-core";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { setCookie } from "hono/cookie";

// A tiny app for the browser run against the open-connect service: the same pages as the Hono
// example, but every token, link and list goes through @dholliday3/open-connect-client to the service.
const publicUrl = process.env.PUBLIC_URL ?? "http://localhost:4303";
const client = createClient({ url: process.env.SERVICE_URL!, token: process.env.SERVICE_TOKEN! });
const connections = ["linear", "posthog"];
const tools = ["linear.search", "posthog.query"];
const SESSION_COOKIE = "service_app_user";

const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function signedIn(cookieHeader: string | undefined): Principal | null {
  for (const part of (cookieHeader ?? "").split(";")) {
    const [name, ...value] = part.trim().split("=");
    if (name === SESSION_COOKIE) {
      const id = decodeURIComponent(value.join("="));
      return /^[\w.@-]{1,64}$/.test(id) ? { type: "user", id } : null;
    }
  }
  return null;
}

function layout(body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>open-connect service app</title></head><body><h1>open-connect service app</h1>${body}<script src="/app.js"></script></body></html>`;
}

const SCRIPT = `for (const button of document.querySelectorAll("[data-disconnect]")) {
  button.addEventListener("click", async () => {
    const response = await fetch("/disconnect/" + encodeURIComponent(button.dataset.disconnect), { method: "POST" });
    const result = response.ok ? await response.json() : undefined;
    location.href = "/?" + (result ? "disconnected=" + encodeURIComponent(button.dataset.disconnect) + (result.revokedAtProvider ? "&revoked=1" : "") : "failed=1");
  });
}`;

const app = new Hono();

app.get("/app.js", (c) => c.body(SCRIPT, 200, { "content-type": "text/javascript" }));

app.post("/login", async (c) => {
  const name = String((await c.req.formData()).get("name") ?? "");
  if (!/^[\w.@-]{1,64}$/.test(name)) return c.html(layout("<p>Pick a name of letters and digits.</p>"), 400);
  setCookie(c, SESSION_COOKIE, name, { httpOnly: true, sameSite: "Lax", path: "/" });
  return c.redirect("/", 303);
});

app.get("/", async (c) => {
  const principal = signedIn(c.req.header("cookie"));
  if (!principal) {
    return c.html(
      layout(
        `<form method="post" action="/login"><input name="name" aria-label="Name" required> <button>Sign in</button></form>`,
      ),
    );
  }
  const query = c.req.query();
  const notes = [
    query.connected && `<p role="status">Connected ${escapeHtml(query.connected)}.</p>`,
    query.disconnected &&
      `<p role="status">Disconnected ${escapeHtml(query.disconnected)}${query.revoked ? " (revoked at provider)" : ""}.</p>`,
    query.connect_error &&
      `<p role="status">Couldn't connect ${escapeHtml(query.connection ?? "")}: ${escapeHtml(query.connect_error)}.</p>`,
  ]
    .filter(Boolean)
    .join("");
  const rows = await client.connections.list({ principal });
  const table = connections
    .map((name) => {
      const row = rows.find((r) => r.connection === name && r.status === "active");
      const expires = row?.expiresAt ? new Date(row.expiresAt).toISOString() : "never";
      const action = row
        ? `<button data-disconnect="${name}">Disconnect ${name}</button>`
        : `<form method="post" action="/start/${name}"><button>Connect ${name}</button></form>`;
      return `<tr data-connection="${name}"><td>${name}</td><td class="state">${row ? "Connected" : "Not connected"}</td><td class="expires">${row ? escapeHtml(expires) : ""}</td><td>${action}</td></tr>`;
    })
    .join("");
  const buttons = tools
    .map((tool) => `<form method="post" action="/use/${tool}"><button>Use ${tool}</button></form> `)
    .join("");
  return c.html(
    layout(
      `<p>Signed in as <b>${escapeHtml(principal.id)}</b>.</p>${notes}<table><tbody>${table}</tbody></table><p>${buttons}</p>`,
    ),
  );
});

// The service makes the link; the app sends the signed-in person's browser to it.
app.post("/start/:connection", async (c) => {
  const principal = signedIn(c.req.header("cookie"));
  const connection = c.req.param("connection");
  if (!principal || !connections.includes(connection)) return c.redirect("/", 303);
  return c.redirect(await client.connectUrl({ connection, principal, returnTo: `${publicUrl}/` }), 303);
});

app.post("/disconnect/:connection", async (c) => {
  const principal = signedIn(c.req.header("cookie"));
  const connection = c.req.param("connection");
  if (!principal || !connections.includes(connection)) return c.json({ error: "not_found" }, 404);
  return c.json(await client.connections.revoke(connection, principal));
});

app.post("/use/:tool", async (c) => {
  const principal = signedIn(c.req.header("cookie"));
  const tool = c.req.param("tool");
  if (!principal || !tools.includes(tool)) return c.redirect("/", 303);
  try {
    const result = await client.token({ connection: tool.split(".")[0]!, principal, tool });
    const expires = result.expiresAt ? new Date(result.expiresAt).toISOString() : "never";
    return c.html(layout(`<p role="status">Got a token for ${tool}. It expires ${escapeHtml(expires)}.</p>`));
  } catch (error) {
    if (!isRefusal(error)) throw error;
    return c.html(layout(`<p role="status">Refused (${error.code}): ${escapeHtml(error.message)}</p>`), 403);
  }
});

const port = Number(new URL(publicUrl).port);
serve({ fetch: app.fetch, port }, () => console.log(`service app on ${publicUrl}`));
