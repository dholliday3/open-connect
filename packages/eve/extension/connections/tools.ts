import { createCatalog, OpenConnectError, type SendAs, sendAsOf } from "@dholliday3/open-connect";
import {
  type DynamicConnectionDefinition,
  defineDynamic,
  defineMcpClientConnection,
  defineOpenAPIConnection,
} from "eve/connections";
import extension from "../extension.js";
import type { ConnectExtensionConfig, EveConnectionConfig } from "../lib/config.js";
import { ready, report } from "../lib/connect.js";
import { connectorConnections, openConnectCredentials, unavailableAsError } from "../lib/runtime.js";

let built: Record<string, DynamicConnectionDefinition> | undefined;

/** The connections in `eveConnections`. They come from config, so they're made once per process. */
function configured(c: ConnectExtensionConfig): Record<string, DynamicConnectionDefinition> {
  if (built) return built;
  const set: Record<string, DynamicConnectionDefinition> = {};
  for (const [name, def] of Object.entries(c.eveConnections ?? {})) {
    const connection = definition(c, def);
    if (connection) set[name] = connection;
    else {
      const error = new OpenConnectError(
        "config_error",
        `eveConnections.${name} has no URL: set its url (MCP), or its spec and baseUrl (OpenAPI).`,
      );
      report(c, error);
    }
  }
  built = set;
  return set;
}

/** How the connection's server reads its credential, from the catalog. eve places an OpenAPI token by the spec. */
function sendAs(c: ConnectExtensionConfig, connection: string, def: EveConnectionConfig): SendAs {
  const configured = c.connections?.[connection];
  const spec = configured && createCatalog(c.catalog).spec(configured.provider, configured.overrides);
  const found = spec ? sendAsOf(spec) : "bearer";
  return def.url || found === "none" ? found : "bearer";
}

function definition(c: ConnectExtensionConfig, def: EveConnectionConfig): DynamicConnectionDefinition | null {
  const tool = c.tools?.[def.tool];
  const connection = tool?.connection ?? "";
  const common = {
    description: def.description,
    // eve needs one on every dynamic connection with auth. The token is the caller's own or the app's, never
    // another tenant's, so the tool's name is enough.
    instanceKey: `open-connect:${def.tool}`,
    ...openConnectCredentials(ready, {
      connection,
      tool: def.tool,
      sendAs: sendAs(c, connection, def),
      perPerson: tool?.token === "user",
      allowJoinedTurns: def.allowJoinedTurns === true,
      ...(c.principal ? { principal: c.principal } : {}),
    }),
    ...(def.approval ? { approval: def.approval } : {}),
  };
  if (def.url) return defineMcpClientConnection({ ...common, url: def.url });
  if (def.spec && def.baseUrl)
    return defineOpenAPIConnection({ ...common, spec: def.spec, baseUrl: def.baseUrl });
  return null;
}

// Mounted as connect.ts, `linear` is eve's `connect__linear`. This runs before every model call, so it never
// throws: a failure leaves connectors out for the turn and is reported.
export default defineDynamic(async (ctx) => {
  const c = extension.config as ConnectExtensionConfig;
  const set = { ...configured(c) };
  if (!c.connectors) return Object.keys(set).length > 0 ? set : null;
  const options = typeof c.connectors === "object" ? c.connectors : {};
  const more = await connectorConnections(ready, ctx, {
    ...options,
    // Here, since there is no engine to report to when open-connect itself couldn't be built.
    onUnavailable: async (problem) => {
      try {
        if (options.onUnavailable) await options.onUnavailable(problem);
        else report(c, unavailableAsError(problem));
      } catch (error) {
        report(c, error instanceof Error ? error : new Error(String(error)));
      }
    },
    ...(c.principal ? { principal: c.principal } : {}),
    mounted: true,
    reserved: Object.keys(set),
  });
  return { ...set, ...more };
});
