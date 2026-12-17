import { generateKeyPairSync, type KeyObject, randomBytes, verify } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

// Shapes follow GitHub's docs as read on 2026-12-17: "Create an installation access token for an app"
// (docs.github.com/rest/apps/apps), "Generating a JSON Web Token (JWT) for a GitHub App" and
// "Generating an installation access token for a GitHub App".

export const GITHUB_APP_ID = "123456";

// GitHub: the JWT's exp must be "no more than 10 minutes into the future".
const JWT_MAX_FUTURE_S = 10 * 60;
// GitHub: "The installation access token will expire after 1 hour."
const TOKEN_LIFETIME_S = 60 * 60;
// GitHub: "You can list up to 500 repositories."
const MAX_REPOSITORIES = 500;
// RFC 7518 §3.3: RS256 keys must be 2048 bits or larger.
const RSA_BITS = 2048;

type Level = "read" | "write" | "admin";
const RANK: Record<Level, number> = { read: 1, write: 2, admin: 3 };

export interface FakeInstallation {
  id: number;
  account: { login: string; type: "Organization" | "User" };
  permissions: Record<string, Level>;
  repositories: { id: number; name: string }[];
  repository_selection: "all" | "selected";
}

export interface IssuedToken {
  installationId: number;
  permissions: Record<string, Level>;
  repositories: string[];
}

export interface FakeGitHub {
  url: string;
  /** The app's private key (PEM), as GitHub hands it out when you generate one. */
  privateKey: string;
  installations: Map<number, FakeInstallation>;
  /** Installation tokens issued and what each may do. */
  tokens: Map<string, IssuedToken>;
  /** Requests of any kind, and per endpoint. */
  calls: { requests: number; lookup: number; accessTokens: number; badJwt: number };
  /** Answer access_tokens with more permissions than were asked for, to test that open-connect refuses it. */
  overGrant: boolean;
  /**
   * Answer a narrowed access_tokens request as broader than asked: "extra" lists every repository of
   * the installation; "all" lists the named ones but says repository_selection "all".
   */
  repositoryOverGrant: "extra" | "all" | undefined;
  close(): Promise<void>;
}

async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  const text = Buffer.concat(chunks).toString("utf8");
  return text === "" ? {} : JSON.parse(text);
}

function send(response: ServerResponse, status: number, body: unknown): void {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

/** Checks an app JWT the way GitHub does: RS256 under the app's public key, iss, iat and exp. */
function jwtOk(header: string | undefined, publicKey: KeyObject, appId: string, nowS: number): boolean {
  const token = header?.startsWith("Bearer ") ? header.slice(7) : "";
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [head = "", body = "", signature = ""] = parts;
  try {
    const h = JSON.parse(Buffer.from(head, "base64url").toString("utf8")) as { alg?: unknown };
    const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Record<string, unknown>;
    if (h.alg !== "RS256") return false;
    if (!verify("sha256", Buffer.from(`${head}.${body}`), publicKey, Buffer.from(signature, "base64url")))
      return false;
    if (String(p.iss) !== appId || typeof p.iat !== "number" || typeof p.exp !== "number") return false;
    return p.iat <= nowS && p.exp > nowS && p.exp - nowS <= JWT_MAX_FUTURE_S && p.exp > p.iat;
  } catch {
    return false;
  }
}

/** Starts a fake GitHub App API: installation lookups and narrowed installation tokens. */
export async function startFakeGitHub(
  options: { installations?: FakeInstallation[]; now?: () => number; errorEcho?: string } = {},
): Promise<FakeGitHub> {
  const now = options.now ?? Date.now;
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const verifyKey: KeyObject = publicKey;
  const installations = new Map((options.installations ?? []).map((i) => [i.id, structuredClone(i)]));
  const tokens = new Map<string, IssuedToken>();
  const calls = { requests: 0, lookup: 0, accessTokens: 0, badJwt: 0 };
  const fail = (response: ServerResponse, status: number, message: string) =>
    send(response, status, { message: options.errorEcho ? `${message} ${options.errorEcho}` : message });

  const fake: FakeGitHub = {
    url: "",
    privateKey: pem,
    installations,
    tokens,
    calls,
    overGrant: false,
    repositoryOverGrant: undefined,
    close: async () => undefined,
  };

  function view(i: FakeInstallation) {
    return {
      id: i.id,
      account: i.account,
      permissions: i.permissions,
      repository_selection: i.repository_selection,
    };
  }

  async function accessTokens(
    request: IncomingMessage,
    response: ServerResponse,
    installation: FakeInstallation,
  ) {
    calls.accessTokens++;
    const body = (await readJson(request)) as {
      permissions?: Record<string, Level>;
      repositories?: string[];
    };
    const asked = body.permissions ?? installation.permissions;
    for (const [name, level] of Object.entries(asked)) {
      const held = installation.permissions[name];
      if (!held || !RANK[level] || RANK[held] < RANK[level]) {
        return fail(response, 422, "The permissions requested are not granted to this installation.");
      }
    }
    const names = body.repositories ?? installation.repositories.map((repo) => repo.name);
    if (names.length > MAX_REPOSITORIES) return fail(response, 422, "Too many repositories.");
    // GitHub matches repository names without regard to case.
    const found = names.map((name) =>
      installation.repositories.find((repo) => repo.name.toLowerCase() === name.toLowerCase()),
    );
    if (found.some((repo) => !repo))
      return fail(
        response,
        422,
        "There is at least one repository that does not exist or is not accessible to the parent installation.",
      );
    let repos = found as FakeInstallation["repositories"];
    let selection = body.repositories ? "selected" : installation.repository_selection;
    if (body.repositories && fake.repositoryOverGrant === "extra") repos = installation.repositories;
    if (body.repositories && fake.repositoryOverGrant === "all") selection = "all";
    // Real narrowed tokens can come back with the app's mandatory metadata:read added.
    const permissions = fake.overGrant
      ? installation.permissions
      : { ...asked, ...(installation.permissions.metadata ? { metadata: "read" as const } : {}) };
    const token = `ghs_${randomBytes(27).toString("base64url")}`;
    tokens.set(token, {
      installationId: installation.id,
      permissions,
      repositories: repos.map((repo) => repo.name),
    });
    send(response, 201, {
      token,
      expires_at: new Date(now() + TOKEN_LIFETIME_S * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
      permissions,
      repository_selection: selection,
      ...(body.repositories ? { repositories: repos } : {}),
    });
  }

  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    calls.requests++;
    void (async () => {
      if (!jwtOk(request.headers.authorization, verifyKey, GITHUB_APP_ID, Math.floor(now() / 1000))) {
        calls.badJwt++;
        return fail(response, 401, "A JSON web token could not be decoded");
      }
      const byId = /^\/app\/installations\/(\d+)(\/access_tokens)?$/.exec(url.pathname);
      if (byId) {
        const installation = installations.get(Number(byId[1]));
        if (!installation) return fail(response, 404, "Not Found");
        if (byId[2] && request.method === "POST") return accessTokens(request, response, installation);
        if (!byId[2] && request.method === "GET") {
          calls.lookup++;
          return send(response, 200, view(installation));
        }
      }
      const byAccount = /^\/(orgs|users)\/([^/]+)\/installation$/.exec(url.pathname);
      if (byAccount && request.method === "GET") {
        calls.lookup++;
        const type = byAccount[1] === "orgs" ? "Organization" : "User";
        const found = [...installations.values()].find(
          (i) => i.account.type === type && i.account.login.toLowerCase() === byAccount[2]?.toLowerCase(),
        );
        return found ? send(response, 200, view(found)) : fail(response, 404, "Not Found");
      }
      return fail(response, 404, "Not Found");
    })().catch(() => fail(response, 500, "Server Error"));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  fake.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  fake.close = () =>
    new Promise((resolve, reject) => {
      server.closeAllConnections();
      server.close((err) => (err ? reject(err) : resolve()));
    });
  return fake;
}
