import { isRefusal, type OpenConnect } from "@dholliday3/open-connect-core";
import { Hono } from "hono";
import { deleteCookie, setCookie } from "hono/cookie";
import { SESSION_COOKIE, signedIn } from "./connect.ts";

const escapeHtml = (value: string) => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function layout(body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>open-connect example</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.4rem;border-bottom:1px solid #ddd}form{display:inline}.note{padding:.5rem .75rem;background:#eef}.error{background:#fee}</style>
</head><body><h1>open-connect example</h1>${body}<script src="/app.js"></script></body></html>`;
}

// Disconnecting goes through open-connect's own DELETE route, the way a settings page would.
const SCRIPT = `for (const button of document.querySelectorAll("[data-disconnect]")) {
  button.addEventListener("click", async () => {
    const response = await fetch("/connect/connections/" + encodeURIComponent(button.dataset.disconnect), { method: "DELETE" });
    const result = response.ok ? await response.json() : undefined;
    location.href = "/?" + (result ? "disconnected=" + encodeURIComponent(button.dataset.disconnect) + (result.revokedAtProvider ? "&revoked=1" : "") : "failed=1");
  });
}`;

/** The example app: a demo sign-in, a settings page, and the connect routes at /connect. */
export function createApp(connect: OpenConnect, tools: string[], publicUrl: string): Hono {
  const app = new Hono();

  // open-connect's routes, mounted at its baseUrl.
  app.all("/connect/*", (c) => connect.handler(c.req.raw));

  app.get("/app.js", (c) => c.body(SCRIPT, 200, { "content-type": "text/javascript" }));

  app.post("/login", async (c) => {
    const name = String((await c.req.formData()).get("name") ?? "");
    if (!/^[\w.@-]{1,64}$/.test(name))
      return c.html(layout("<p>Pick a name of letters and digits.</p>"), 400);
    setCookie(c, SESSION_COOKIE, name, { httpOnly: true, sameSite: "Lax", path: "/" });
    return c.redirect("/", 303);
  });

  app.post("/logout", (c) => {
    deleteCookie(c, SESSION_COOKIE, { path: "/" });
    return c.redirect("/", 303);
  });

  app.get("/", async (c) => {
    const principal = signedIn(c.req.header("cookie"));
    if (!principal) {
      return c.html(
        layout(`<p>Demo sign-in: any name, no password. Your app uses its own sessions.</p>
<form method="post" action="/login"><input name="name" aria-label="Name" required> <button>Sign in</button></form>`),
      );
    }
    const query = c.req.query();
    const notes = [
      query.connected && `<p class="note" role="status">Connected ${escapeHtml(query.connected)}.</p>`,
      query.disconnected &&
        `<p class="note" role="status">Disconnected ${escapeHtml(query.disconnected)}${query.revoked ? " (revoked at provider)" : ""}.</p>`,
      query.connect_error &&
        `<p class="note error" role="status">Couldn't connect ${escapeHtml(query.connection ?? "")}: ${escapeHtml(query.connect_error)}.</p>`,
    ]
      .filter(Boolean)
      .join("");
    const rows = await connect.connections.list({ principal });
    const table = Object.keys(connect.engine.options.connections)
      .map((name) => {
        const row = rows.find((r) => r.connection === name && r.status === "active");
        const expires = row?.expiresAt ? new Date(row.expiresAt).toISOString() : "never";
        const actions = row
          ? `<button data-disconnect="${escapeHtml(name)}">Disconnect ${escapeHtml(name)}</button>`
          : `<form method="post" action="/start/${escapeHtml(name)}"><button>Connect ${escapeHtml(name)}</button></form>`;
        return `<tr data-connection="${escapeHtml(name)}"><td>${escapeHtml(name)}</td><td class="state">${row ? "Connected" : "Not connected"}</td><td class="expires">${row ? escapeHtml(expires) : ""}</td><td>${actions}</td></tr>`;
      })
      .join("");
    const toolButtons = tools
      .map(
        (tool) =>
          `<form method="post" action="/use/${escapeHtml(tool)}"><button>Use ${escapeHtml(tool)}</button></form> `,
      )
      .join("");
    return c.html(
      layout(`<p>Signed in as <b>${escapeHtml(principal.id)}</b>. <form method="post" action="/logout"><button>Sign out</button></form></p>
${notes}<table><thead><tr><th>Connection</th><th>State</th><th>Token expires</th><th></th></tr></thead><tbody>${table}</tbody></table>
<h2>Tools</h2><p>${toolButtons}</p>`),
    );
  });

  // Makes a single-use connect link for the signed-in person and sends the browser to it.
  app.post("/start/:connection", async (c) => {
    const principal = signedIn(c.req.header("cookie"));
    const connection = c.req.param("connection");
    if (!principal || !Object.hasOwn(connect.engine.options.connections, connection))
      return c.redirect("/", 303);
    return c.redirect(await connect.connectUrl({ connection, principal, returnTo: `${publicUrl}/` }), 303);
  });

  // What a tool does before calling the provider: ask for a token, or show why it can't have one.
  app.post("/use/:tool", async (c) => {
    const principal = signedIn(c.req.header("cookie"));
    const tool = c.req.param("tool");
    if (!principal || !tools.includes(tool)) return c.redirect("/", 303);
    const connection = tool.split(".")[0]!;
    try {
      const result = await connect.token({ connection, principal, tool });
      const expires = result.expiresAt ? new Date(result.expiresAt).toISOString() : "never";
      return c.html(
        layout(
          `<p class="note" role="status">Got a token for ${escapeHtml(tool)}. It expires ${escapeHtml(expires)}.</p><p><a href="/">Back</a></p>`,
        ),
      );
    } catch (error) {
      if (!isRefusal(error)) throw error;
      const link = error.connectUrl
        ? ` <a href="${escapeHtml(error.connectUrl)}">Connect ${escapeHtml(connection)}</a>`
        : "";
      return c.html(
        layout(
          `<p class="note error" role="status">Refused (${escapeHtml(error.code)}): ${escapeHtml(error.message)}${link}</p><p><a href="/">Back</a></p>`,
        ),
        403,
      );
    }
  });

  return app;
}
