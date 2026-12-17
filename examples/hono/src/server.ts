import { serve } from "@hono/node-server";
import { createApp } from "./app.ts";
import { buildConnect } from "./connect.ts";

const { connect, publicUrl, tools } = await buildConnect();
const port = Number(process.env.PORT || new URL(publicUrl).port || 3000);
serve({ fetch: createApp(connect, tools, publicUrl).fetch, port }, () =>
  console.log(`open-connect example on ${publicUrl}`),
);
