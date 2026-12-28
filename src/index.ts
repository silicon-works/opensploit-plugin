// OpenSploit for OpenCode V2. A session started with the OpenSploit agent is an engagement: it works in its own Kali
// box, and touches nothing on your computer without asking.
import { AGENT, offer, tag } from "./engagement"
import prompt from "./prompt.txt" with { type: "text" }
import { run } from "./terminal"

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
    await ctx.tool.transform((tools: any) => tools.add(run(ctx)))
    await ctx.session.hook("prompt", (event: any) => tag(ctx, event))
    for (const hook of ["context", "compaction", "generate"]) await ctx.session.hook(hook, (event: any) => offer(ctx, event))
  },
}
