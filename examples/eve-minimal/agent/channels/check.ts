import { defineChannel, GET } from "eve/channels";
import { built } from "../lib/check.ts";

// Only for check.mjs, which sets OPEN_CONNECT_EXAMPLE_CHECK: whether a person would get a Linear token (never the
// token itself), and a connect link. Don't copy it: anyone who can reach it gets anyone's connect link.
export default defineChannel({
  routes: [
    GET("/eve/v1/check/:what", async (request, ctx) => {
      if (process.env.OPEN_CONNECT_EXAMPLE_CHECK !== "1") return new Response("not found", { status: 404 });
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
