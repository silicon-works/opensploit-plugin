// OpenSploit for OpenCode V2. A session started with the OpenSploit agent is an engagement: it works in its own Kali
// box, and touches nothing on your computer without asking.
import { AGENT, offer, tag } from "./engagement"
import { evaluate, wrap } from "./files"
import prompt from "./prompt.txt" with { type: "text" }
import { idle, run, send, stop } from "./terminal"

export default {
  id: "opensploit",
  async setup(ctx: any) {
    await ctx.agent.transform((editor: any) =>
      editor.update(AGENT, (agent: any) => {
        agent.name = "OpenSploit"
        agent.description = "Carries out an authorized security engagement from its own Kali box."
        agent.mode = "primary"
        agent.system = prompt
      }),
    )
    await ctx.tool.transform((tools: any) => {
      tools.add(run(ctx))
      tools.add(send(ctx))
      wrap(ctx, tools)
    })
    await ctx.permission.hook("evaluate", (event: any) => evaluate(ctx, event))
    await ctx.session.hook("prompt", (event: any) => tag(ctx, event))
    for (const hook of ["context", "compaction", "generate"]) await ctx.session.hook(hook, (event: any) => offer(ctx, event))
    await ctx.session.hook("experimental.idle", (event: any) => idle(ctx, event))
    // Esc stops every command the session has running in its box, those left running in earlier turns included.
    ;(async () => {
      for await (const event of ctx.event.subscribe({ types: ["session.execution.interrupted"] }))
        if (event.data.reason === "user") stop(ctx, event.data.sessionID).catch(() => {}) // a stopped box runs nothing
    })().catch(() => {})
  },
}
