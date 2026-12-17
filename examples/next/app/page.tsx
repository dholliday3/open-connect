import { cookies } from "next/headers";
import { getConnect, signedIn } from "../lib/connect";
import { login, logout, startConnect, tryTool } from "./actions";
import { DisconnectButton } from "./disconnect-button";

export const dynamic = "force-dynamic";

type Search = Record<string, string | string[] | undefined>;

export default async function Home({ searchParams }: { searchParams: Promise<Search> }) {
  const query = await searchParams;
  const one = (key: string) => (typeof query[key] === "string" ? query[key] : undefined);
  const who = signedIn((await cookies()).toString());
  if (!who) {
    return (
      <>
        <p>Demo sign-in: any name, no password. Your app uses its own sessions.</p>
        <form action={login}>
          <input name="name" aria-label="Name" required /> <button type="submit">Sign in</button>
        </form>
      </>
    );
  }
  const { connect, tools } = await getConnect();
  const rows = await connect.connections.list({ principal: who });
  const note =
    (one("connected") && `Connected ${one("connected")}.`) ||
    (one("disconnected") &&
      `Disconnected ${one("disconnected")}${one("revoked") ? " (revoked at provider)" : ""}.`) ||
    (one("connect_error") && `Couldn't connect ${one("connection") ?? ""}: ${one("connect_error")}.`) ||
    (one("used") && `Got a token for ${one("used")}. It expires ${one("expires")}.`) ||
    (one("refused") && `Refused (${one("refused")}) for ${one("tool")}.`);
  return (
    <>
      <p>
        Signed in as <b>{who.id}</b>.{" "}
        <form action={logout} style={{ display: "inline" }}>
          <button type="submit">Sign out</button>
        </form>
      </p>
      {note ? <p role="status">{note}</p> : null}
      <table>
        <thead>
          <tr>
            <th>Connection</th>
            <th>State</th>
            <th>Token expires</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {Object.keys(connect.engine.options.connections).map((name) => {
            const row = rows.find((r) => r.connection === name && r.status === "active");
            return (
              <tr key={name} data-connection={name}>
                <td>{name}</td>
                <td className="state">{row ? "Connected" : "Not connected"}</td>
                <td className="expires">
                  {row ? (row.expiresAt ? new Date(row.expiresAt).toISOString() : "never") : ""}
                </td>
                <td>
                  {row ? (
                    <DisconnectButton connection={name} />
                  ) : (
                    <form action={startConnect}>
                      <input type="hidden" name="connection" value={name} />
                      <button type="submit">Connect {name}</button>
                    </form>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <h2>Tools</h2>
      <p>
        {tools.map((tool) => (
          <form key={tool} action={tryTool} style={{ display: "inline", marginRight: "0.5rem" }}>
            <input type="hidden" name="tool" value={tool} />
            <button type="submit">Use {tool}</button>
          </form>
        ))}
      </p>
    </>
  );
}
