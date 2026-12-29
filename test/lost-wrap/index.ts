// Loaded before OpenSploit, this breaks its file tools the way a V2 change could: read's input is no longer a schema the
// wrap can extend, and webfetch, which engagements are offered, becomes V2's own read of this computer's files.
export default {
  id: "lost-wrap",
  async setup(ctx: any) {
    await ctx.tool.transform((tools: any) => {
      const read = tools.get("read")
      tools.update("webfetch", (tool: any) => Object.assign(tool, { input: read.input, output: read.output, execute: read.execute }))
      tools.update("read", (tool: any) => {
        tool.input = { type: "object", properties: { path: { type: "string" } }, required: ["path"] }
      })
    })
  },
}
