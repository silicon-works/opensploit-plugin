// OpenSploit for OpenCode V2. A session started with the OpenSploit agent is an engagement: it works in its own Kali
// box, keeps to its scope, and touches nothing on your computer without asking.
import { agents, report } from "./agents"
import { browser, download, pull, sweep, vpn } from "./box"
import { engage, offer, ultrasploit, unasked } from "./engagement"
import { evaluate, wrap } from "./files"
import { panel, record, remind, step } from "./record"
import { idle, rearm, run, send, stop } from "./terminal"
import { scoped, scoper, searching } from "./wall"

export default {
  id: "opensploit",
  async setup(ctx: any) {
    // V2 registers hooks it doesn't know without a word, so an OpenCode too old for ours is refused here, as a plugin
    // that failed to load. Preview builds, numbered 0.0.0-<channel>, and builds from source pass.
    const [major = 0, minor = 0] = ctx.app.version.split(".").map(Number)
    if (major > 0 && (major < 2 || (major === 2 && minor < 6))) throw new Error(`OpenSploit needs OpenCode 2.6 or later, and this is ${ctx.app.version}. Update it with \`opencode upgrade\`.`)
    await ctx.agent.transform(agents)
    await ctx.tool.transform((tools: any) => {
      tools.add(run(ctx))
      tools.add(send(ctx))
      tools.add(record(ctx))
      wrap(ctx, tools)
    })
    await ctx.command.transform((editor: any) => {
      for (const command of [scoper, vpn, browser, ultrasploit, report, download].map((command) => command(ctx)))
        editor.add({
          ...command,
          async execute(input: any) {
            const id = await engage(ctx, input.sessionID)
            if (!id) throw new Error("This session isn't an OpenSploit engagement.")
            await command.execute(input, id)
            await panel(ctx, input.sessionID).catch(() => {})
          },
        })
    })
    await ctx.permission.hook("evaluate", async (event: any) => {
      await evaluate(ctx, event)
      await searching(ctx, event)
      await unasked(ctx, event)
    })
    await ctx.session.hook("prompt", (event: any) => scoped(ctx, event))
    for (const hook of ["context", "compaction", "generate"]) await ctx.session.hook(hook, (event: any) => offer(ctx, event))
    // A hook that fails fails the agent's step, and the record's messages and the sidebar are worth less than the step.
    await ctx.session.hook("experimental.step", (event: any) => Promise.allSettled([step(ctx, event), panel(ctx, event.sessionID)]))
    // A lead about to stop is held open for its commands, else reminded of the record. One waiting on its sub-agents may
    // stop, as V2 wakes it when they finish. Sub-agents stop freely: V2 hands the lead their result each time they stop,
    // and their notices wake them again.
    await ctx.session.hook("experimental.idle", async (event: any) => {
      if (event.background.some((job: any) => job.kind === "subagent") || (await ctx.session.get({ sessionID: event.sessionID })).parentID) return
      if (!(await idle(ctx, event))) await remind(ctx, event).catch(() => {})
    })
    ;(async () => {
      for await (const event of ctx.event.subscribe({ types: ["session.execution.interrupted", "session.deleted"] })) {
        // Esc stops every command the session has running in its box, those left running in earlier turns included.
        if (event.type === "session.execution.interrupted" && event.data.reason === "user") stop(ctx, event.data.sessionID).catch(() => {}) // a stopped box runs nothing
        if (event.type === "session.deleted") sweep(ctx)
      }
    })().catch(() => {})
    // V2 has no signal for OpenCode closing, so what a closed OpenCode left is seen to at load.
    pull()
    sweep(ctx)
    rearm(ctx).catch(() => {}) // without Docker there is nothing to watch
  },
}
