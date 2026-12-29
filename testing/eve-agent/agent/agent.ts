import { appendFileSync } from "node:fs";
import { defineAgent } from "eve";
import { mockModel } from "eve/evals";

/**
 * A scripted model. `call <connector> [tool] [q]` makes it look the connector up, call that tool (default
 * search) once and answer with the result; `pause then <connector> …` first runs the tool that waits for
 * someone to join. Every request it gets is written to MODEL_LOG, so check.ts can look for a key in what the
 * model saw.
 */
export default defineAgent({
  model: mockModel((request) => {
    if (process.env.MODEL_LOG) appendFileSync(process.env.MODEL_LOG, `${JSON.stringify(request)}\n`);
    const asked = request.userMessages.map((text) => /^(call|pause then) (\S+) ?(\S*) ?(\S*)$/.exec(text));
    const [, verb, slug, tool = "", q = ""] = asked.findLast((match) => match !== null) ?? [];
    if (!slug) return "ok";
    // eve keeps connection tools out of the list: a model finds one with eve__search and runs it with eve__tool.
    const last = (name: string) => request.toolResults.findLast((result) => result.name === name);
    if (verb === "pause then" && !last("pause")) return { toolCalls: [{ name: "pause", input: {} }] };
    const found = last("eve__search");
    const ran = last("eve__tool");
    if (!found) return { toolCalls: [{ name: "eve__search", input: { query: slug } }] };
    if (ran) return `result: ${JSON.stringify(ran.output)}`;
    // Before a sign-in eve lists the connection itself. Up to 1.25 its name starts with the mount's.
    const listed = JSON.stringify(found.output);
    const name = new RegExp(`"((?:connect__)?${slug})(?:__\\w+)?"`).exec(listed)?.[1];
    if (!name) return `no connection ${slug}: ${listed}`;
    const input = { name: `${name}__${tool || "search"}`, input: { q: q || "x" } };
    return { toolCalls: [{ name: "eve__tool", input }] };
  }),
});
