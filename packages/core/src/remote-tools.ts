import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { eveOperationNames, type SettledApproval } from "./connectors.js";
import { isRefusal, Refusal } from "./errors.js";

/**
 * Our choice, not a published limit: the most tools/list pages read for one listing. A server that
 * keeps naming a next cursor past it gets a list marked `truncated`. eve 1.9.0 reads up to 100.
 */
export const MCP_TOOLS_MAX_PAGES = 10;

/**
 * Our choice: the largest JSON-RPC answer read while listing tools, after decompression. Tool
 * schemas make tools/list larger than the auth responses MCP_MAX_BYTES bounds.
 */
export const MCP_TOOLS_MAX_BYTES = 2 * 1024 * 1024;

/** Our choice: the largest OpenAPI spec read from a connector's specUrl, after decompression. */
export const OPENAPI_MAX_BYTES = 16 * 1024 * 1024;

/** The MCP tool annotations (2025-11-25, Tools): hints from the server, not guarantees. */
export interface RemoteToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

/** A tool a remote server offers, as the server describes it. */
export interface RemoteToolInfo {
  name: string;
  title?: string;
  description?: string;
  /** MCP only. */
  annotations?: RemoteToolAnnotations;
  /** OpenAPI only: the operation's method (upper case) and path. */
  method?: string;
  path?: string;
  /** OpenAPI only: the method is GET or HEAD. */
  readOnly?: boolean;
  /** OpenAPI only: what eve calls the operation's tool. */
  eveName?: string;
}

/** One listed tool, with what open-connect makes of it for this connector. */
export interface RemoteTool extends RemoteToolInfo {
  /** The name is a tool name as the MCP spec shapes it, so a tool filter and token() can name it. */
  usable: boolean;
  /** Usable, and the connector's tool filter (and `newTools`) lets it through. */
  allowed: boolean;
  /** When the caller asks a person before running it. */
  approval: SettledApproval;
  /** The connector has `reviewedTools` and this isn't one of them. */
  new?: true;
}

export interface RemoteToolList {
  slug: string;
  protocol: "mcp" | "openapi";
  tools: RemoteTool[];
  /**
   * Names in the connector's toolFilter, approval.perTool or reviewedTools that the server doesn't list,
   * such as a tool it renamed. Always empty when the list is `truncated`.
   */
  missing: string[];
  /** The server kept paging past MCP_TOOLS_MAX_PAGES (MCP only). */
  truncated: boolean;
  /** Entries left out: an MCP tool with no name, an operation that isn't an object, a path item that is a $ref. */
  skipped: number;
}

const ANNOTATIONS = ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"] as const;
const PROTOCOL_VERSION = /^\d{4}-\d{2}-\d{2}$/;
// MCP streamable HTTP: a session id is visible ASCII (0x21 to 0x7E).
const SESSION_ID = /^[\x21-\x7E]{1,1024}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function failure(what: string, status?: number): Refusal {
  return new Refusal(
    "provider_error",
    `The MCP server ${what}`,
    status !== undefined && status > 0 ? { providerStatus: status } : {},
  );
}

/** The JSON-RPC message answering `id`, from a JSON body or a server-sent event stream. */
async function answerTo(response: Response, id: number): Promise<Record<string, unknown>> {
  const type = response.headers.get("content-type") ?? "";
  const text = await response.text();
  const candidates: unknown[] = [];
  if (type.includes("text/event-stream")) {
    // WHATWG HTML, server-sent events: lines end with CRLF, LF or CR; a blank line ends an event; a
    // "data" field (with or without a colon) adds a line to the event's data.
    let data: string[] = [];
    const dispatch = () => {
      if (data.length > 0) candidates.push(data.join("\n"));
      data = [];
    };
    for (const line of text.split(/\r\n|\r|\n/)) {
      if (line === "") {
        dispatch();
        continue;
      }
      const colon = line.indexOf(":");
      if ((colon === -1 ? line : line.slice(0, colon)) !== "data") continue;
      data.push(colon === -1 ? "" : line.slice(colon + 1).replace(/^ /, ""));
    }
    // An event the stream ended without a blank line after is read too.
    dispatch();
  } else {
    candidates.push(text);
  }
  for (const candidate of candidates) {
    let message: unknown;
    try {
      message = JSON.parse(candidate as string);
    } catch {
      continue;
    }
    for (const item of Array.isArray(message) ? message : [message]) {
      if (isRecord(item) && item.id === id && ("result" in item || "error" in item)) return item;
    }
  }
  throw failure("answered with no JSON-RPC response open-connect could read.", response.status);
}

/** The tool's own fields, kept only when they have the type the MCP spec gives them. */
function mcpTool(raw: unknown): RemoteToolInfo | undefined {
  if (!isRecord(raw) || typeof raw.name !== "string" || raw.name === "") return undefined;
  const annotations: RemoteToolAnnotations = {};
  const given = isRecord(raw.annotations) ? raw.annotations : {};
  for (const key of ANNOTATIONS) if (typeof given[key] === "boolean") annotations[key] = given[key];
  const title =
    typeof raw.title === "string" ? raw.title : typeof given.title === "string" ? given.title : undefined;
  return {
    name: raw.name,
    ...(title !== undefined ? { title } : {}),
    ...(typeof raw.description === "string" ? { description: raw.description } : {}),
    ...(Object.keys(annotations).length > 0 ? { annotations } : {}),
  };
}

/**
 * Lists an MCP server's tools over streamable HTTP: initialize, notifications/initialized, then
 * tools/list page by page, then a best-effort DELETE of the session. `headers` carry the token and go
 * only to `serverUrl`, through `fetchFn`, which must be a guarded fetch. A failure keeps the HTTP
 * status and the JSON-RPC error code only: never a body, a header or the URL.
 */
export async function listMcpTools(
  fetchFn: typeof fetch,
  serverUrl: string,
  headers: Record<string, string>,
  maxPages = MCP_TOOLS_MAX_PAGES,
): Promise<{ tools: RemoteToolInfo[]; truncated: boolean; skipped: number }> {
  let session: string | undefined;
  let version = LATEST_PROTOCOL_VERSION;
  let nextId = 1;
  let negotiated = false;
  const post = (body: Record<string, unknown>) =>
    fetchFn(serverUrl, {
      method: "POST",
      headers: {
        ...headers,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(session ? { "mcp-session-id": session } : {}),
        ...(negotiated ? { "mcp-protocol-version": version } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", ...body }),
    });
  const checkStatus = async (response: Response, what: string) => {
    if (response.ok) return;
    await response.body?.cancel().catch(() => undefined);
    if (response.status === 401 || response.status === 403) {
      if (Object.keys(headers).length === 0) {
        throw failure(
          `asks for sign-in (HTTP ${response.status}) when asked to ${what}, and this connector sends no credential.`,
          response.status,
        );
      }
      throw failure(
        `refused open-connect's token (HTTP ${response.status}) when asked to ${what}. Connect again if it keeps happening.`,
        response.status,
      );
    }
    throw failure(`answered HTTP ${response.status} when asked to ${what}.`, response.status);
  };
  const request = async (method: string, params: Record<string, unknown>, what: string) => {
    const id = nextId++;
    const response = await post({ id, method, params });
    await checkStatus(response, what);
    if (method === "initialize") {
      const header = response.headers.get("mcp-session-id");
      if (header !== null) {
        if (!SESSION_ID.test(header)) {
          await response.body?.cancel().catch(() => undefined);
          throw failure("gave a session id that isn't visible ASCII.");
        }
        session = header;
      }
    }
    const message = await answerTo(response, id);
    if ("error" in message) {
      const code = isRecord(message.error) && Number.isInteger(message.error.code) ? message.error.code : "";
      throw failure(`answered ${method} with JSON-RPC error ${code}`.trim().concat("."), response.status);
    }
    if (!isRecord(message.result)) throw failure(`answered ${method} with no result.`, response.status);
    return message.result;
  };

  try {
    const init = await request(
      "initialize",
      {
        protocolVersion: LATEST_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "open-connect", version: "1" },
      },
      "initialize",
    );
    if (typeof init.protocolVersion === "string" && PROTOCOL_VERSION.test(init.protocolVersion)) {
      version = init.protocolVersion;
    }
    negotiated = true;
    const initialized = await post({ method: "notifications/initialized" });
    await checkStatus(initialized, "start the session");
    await initialized.body?.cancel().catch(() => undefined);

    const tools: RemoteToolInfo[] = [];
    let skipped = 0;
    let cursor: string | undefined;
    const seen = new Set<string>();
    for (let page = 0; page < maxPages; page++) {
      const result = await request("tools/list", cursor === undefined ? {} : { cursor }, "list its tools");
      const listed = Array.isArray(result.tools) ? result.tools : [];
      for (const raw of listed) {
        const tool = mcpTool(raw);
        if (tool) tools.push(tool);
        else skipped++;
      }
      const next = typeof result.nextCursor === "string" ? result.nextCursor : undefined;
      if (next === undefined) return { tools, truncated: false, skipped };
      // A cursor seen before would loop; stop as if the cap were reached.
      if (seen.has(next)) return { tools, truncated: true, skipped };
      seen.add(next);
      cursor = next;
    }
    return { tools, truncated: true, skipped };
  } catch (error) {
    if (isRefusal(error)) throw error;
    // A network error, a timeout, a body that wasn't text: no detail, since a message could carry a value.
    throw failure("couldn't be asked for its tools. Try again.");
  } finally {
    if (session) {
      const end = fetchFn(serverUrl, {
        method: "DELETE",
        headers: { ...headers, "mcp-session-id": session, "mcp-protocol-version": version },
      });
      await end.then((r) => r.body?.cancel()).catch(() => undefined);
    }
  }
}

// In eve's order, which decides who gets a name two operations would share. eve offers no TRACE.
const METHODS = ["get", "put", "post", "delete", "patch", "head", "options", "trace"] as const;

/**
 * The operations of a JSON OpenAPI (3.x) or Swagger (2.0) document: operationId, else "METHOD path".
 * YAML is refused: open-connect has no YAML parser, and reading one by hand isn't safe.
 */
export function openApiOperations(text: string): { tools: RemoteToolInfo[]; skipped: number } {
  const trimmed = text.replace(/^\uFEFF/, "").trimStart();
  if (!trimmed.startsWith("{")) {
    throw new Refusal(
      "provider_error",
      "The connector's OpenAPI spec isn't JSON (it may be YAML). open-connect reads JSON specs only: publish a JSON copy and point specUrl at it.",
    );
  }
  let spec: unknown;
  try {
    spec = JSON.parse(trimmed);
  } catch {
    throw new Refusal("provider_error", "The connector's OpenAPI spec isn't valid JSON.");
  }
  if (
    !isRecord(spec) ||
    (typeof spec.openapi !== "string" && typeof spec.swagger !== "string") ||
    !isRecord(spec.paths)
  ) {
    throw new Refusal(
      "provider_error",
      "The connector's spec isn't an OpenAPI document: it needs an openapi (or swagger) version and paths.",
    );
  }
  const tools: RemoteToolInfo[] = [];
  const named: { tool: RemoteToolInfo; id?: string; method: string; path: string }[] = [];
  let skipped = 0;
  for (const [path, item] of Object.entries(spec.paths)) {
    if (!isRecord(item)) {
      skipped++;
      continue;
    }
    // A path item's $ref isn't followed (eve 1.9.0 doesn't either), so what it points to isn't listed.
    if (typeof item.$ref === "string") skipped++;
    for (const method of METHODS) {
      const operation = item[method];
      if (operation === undefined) continue;
      if (!isRecord(operation)) {
        skipped++;
        continue;
      }
      const upper = method.toUpperCase();
      const operationId =
        typeof operation.operationId === "string" && operation.operationId !== ""
          ? operation.operationId
          : undefined;
      const tool: RemoteToolInfo = {
        name: operationId ?? `${upper} ${path}`,
        method: upper,
        path,
        readOnly: upper === "GET" || upper === "HEAD",
        ...(typeof operation.summary === "string" ? { title: operation.summary } : {}),
        ...(typeof operation.description === "string" ? { description: operation.description } : {}),
      };
      tools.push(tool);
      if (method !== "trace") named.push({ tool, method, path, ...(operationId ? { id: operationId } : {}) });
    }
  }
  const eveNames = eveOperationNames(named);
  for (const [i, { tool }] of named.entries()) tool.eveName = eveNames[i]!;
  return { tools, skipped };
}
