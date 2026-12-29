import { existsSync } from "node:fs";
import { defineTool } from "eve/tools";

/** Keeps the turn running until check.ts has had someone else join it. */
export default defineTool({
  description: "Wait.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  execute: async () => {
    for (let i = 0; i < 100; i++) {
      if (existsSync(process.env.JOINED_FILE ?? "")) return { waited: true };
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error("Nobody joined.");
  },
});
