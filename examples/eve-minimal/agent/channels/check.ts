import { defineChannel, GET } from "eve/channels";
import { built } from "../lib/check.ts";

// Only for check.mjs: whether a person would get a Linear token (never the token itself), and a connect link,
// which eve would send the person privately.
export default defineChannel({
  routes: [
    GET("/eve/v1/check/:what", async (request, ctx) => {
      const connect = built();
      if (!connect) return Response.json({ error: "not_built" }, { status: 503 });
      const principal = {
        type: "user" as const,
        id: new URL(request.url).searchParams.get("principal") ?? "",
      };
      if (ctx.params.what === "link") {
        return Response.json({ link: await connect.connectUrl({ connection: "linear", principal }) });
      }
      try {
        await connect.token({ connection: "linear", principal, tool: "linear.read" });
        return Response.json({ allowed: true });
      } catch (error) {
        return Response.json({ refused: (error as { code?: string }).code ?? "unknown" });
      }
    }),
  ],
});
