import { appendFileSync } from "node:fs";
import { defineAgent } from "eve";
import { mockModel } from "eve/evals";

/**
 * A scripted model: a message `call <connector>` makes it look the connector up, call its search tool once
 * and answer with the result. Every request it gets is written to MODEL_LOG, so check.ts can look for a key
 * in what the model saw.
 */
export default defineAgent({
  model: mockModel((request) => {
    if (process.env.MODEL_LOG) appendFileSync(process.env.MODEL_LOG, `${JSON.stringify(request)}\n`);
    const slug = /^call (\S+)$/.exec(request.lastUserMessage ?? "")?.[1];
    if (!slug) return "ok";
    // eve keeps connection tools out of the list: a model finds one with eve__search and runs it with eve__tool.
    const [found, ran] = request.toolResults;
    if (!found) return { toolCalls: [{ name: "eve__search", input: { query: slug } }] };
    if (ran) return `result: ${JSON.stringify(ran.output)}`;
    // Before a sign-in eve lists the connection itself. Up to 1.25 its name starts with the mount's.
    const name = new RegExp(`"((?:connect__)?${slug})(?:__search)?"`).exec(JSON.stringify(found.output))?.[1];
    if (!name) return `no connection ${slug}`;
    return { toolCalls: [{ name: "eve__tool", input: { name: `${name}__search`, input: { q: "x" } } }] };
  }),
});
