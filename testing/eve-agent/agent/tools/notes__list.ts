import { defineTool } from "eve/tools";

// Named the way another extension mounted as `notes` would name its own.
export default defineTool({
  description: "List notes.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  execute: async () => ({ notes: [] }),
});
