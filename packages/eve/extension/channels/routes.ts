import { defineChannel, GET, POST } from "eve/channels";
import { ready } from "../lib/connect.js";
import { connectRoutePath } from "../lib/runtime.js";

const SECURITY_HEADERS = { "cache-control": "no-store", "content-type": "application/json" };

function unavailable(error: unknown): Response {
  // The reason is for the operator's log, not for whoever opens the link.
  console.error(`open-connect: ${error instanceof Error ? error.message : String(error)}`);
  return new Response(
    JSON.stringify({
      error: "unavailable",
      message: "Connecting isn't available right now. Try again later.",
    }),
    { status: 503, headers: SECURITY_HEADERS },
  );
}

/** The request as open-connect's handler expects it, under its base path, whatever prefix eve's routing kept. */
function underBase(request: Request, path: string): Request {
  const url = new URL(request.url);
  const wanted = `${connectRoutePath()}/${encodeURIComponent(path)}`;
  if (url.pathname === wanted) return request;
  url.pathname = wanted;
  return new Request(url, request);
}

async function serve(
  request: Request,
  ctx: { params: Record<string, string | undefined> },
): Promise<Response> {
  let handler: (request: Request) => Promise<Response>;
  try {
    handler = (await ready()).handler;
  } catch (error) {
    return unavailable(error);
  }
  return handler(underBase(request, ctx.params.path ?? ""));
}

// eve reads route paths when it builds, before the mount's config exists, so they are fixed. A person's browser
// reaches these with no eve session, which is what a connect link needs: eve's auth walk runs on a custom
// channel's routes only when a route calls routeAuth.
export default defineChannel({
  routes: [GET("/eve/v1/open-connect/:path", serve), POST("/eve/v1/open-connect/:path", serve)],
});
