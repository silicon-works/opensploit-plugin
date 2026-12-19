// Phase 0 spike: a throwaway OpenCode V2 plugin on a plain container. It proves the risky V2 behaviour before
// anything real is built, and is deleted once Phase 2 replaces it.
import { $ } from "bun"
import { mkdirSync, rmSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { dirname, join, posix } from "node:path"

const IMAGE = process.env.OPENSPLOIT_BOX_IMAGE ?? "kalilinux/kali-last-release"
const KEEP = 200 // output lines kept, half from the head and half from the tail
const LIMIT = 20_000 // output characters kept, the same way, when lines are long
const MARKER = "(Works in the Kali box.)"
const SAFE = ["subagent", "question"] // V2's own tools that never touch your computer
const HOLD = 10 * 60_000 // the longest an idle session is held open for a command still running
const WAIT = Number(process.env.OPENSPLOIT_SPIKE_WAIT ?? 30) * 1000 // how long run waits before a command runs on alone
const COPIES = join(tmpdir(), "opensploit-copies") // V2's own file tools work on copies of box files here
// V2 keeps long tool outputs here, in its data folder, and reads them back itself.
const OUTPUTS = join(process.env.XDG_DATA_HOME || join(homedir(), ".local", "share"), "opencode", "tool-output")
const approved = new Set<string>() // tool calls you approved for your own computer
const copying = new Set<string>() // tool calls working on box copies, whose file access needs no asking
const ran = new Set<string>() // sessions that ran a command, so have something to check before stopping
const running = new Map<string, Set<Promise<void>>>() // each session's exit notices still to come
const reminded = new Set<string>() // sessions given their one reminder before stopping
const starting = new Map<string, Promise<string>>() // box starts in flight, by engagement
// Only regular files up to 10 MB are copied: a device like /dev/zero, or a huge file, would fill your /tmp.
const CAT = '[ -f "$1" ] && [ "$(stat -L -c %s "$1")" -le 10000000 ] && exec cat -- "$1"; echo "$1 is not a file of at most 10 MB. Use run to list a folder or look into a big file." >&2; exit 1'
let terminals = 0
let plugin: any // the plugin context, from setup

// Head and tail of a command's output, wrapped as data. It is always cut here, so V2 never cuts it again.
function output(result: $.ShellOutput) {
  const all = `${result.stdout}${result.stderr}`
  const lines = all.split("\n")
  let text = lines.length > KEEP ? [...lines.slice(0, KEEP / 2), `[${lines.length - KEEP} lines cut]`, ...lines.slice(-KEEP / 2)].join("\n") : all
  if (text.length > LIMIT) text = `${text.slice(0, LIMIT / 2)}\n[${text.length - LIMIT} characters cut]\n${text.slice(-LIMIT / 2)}`
  return { text: `<data>\n${text}\n</data>\nexit code ${result.exitCode}`, cut: text !== all }
}

// The engagement is the root session: sub-agents run in child sessions and work in its box.
async function root(sessionID: string): Promise<string> {
  const { parentID } = await plugin.session.get({ sessionID })
  return parentID ? root(parentID) : sessionID
}

// Calls made together share one start: Docker reserves a box's name before the box exists, so a second `docker run`
// fails and a second `docker start` finds nothing.
async function box(sessionID: string) {
  const engagement = await root(sessionID)
  if (!starting.has(engagement)) starting.set(engagement, start(engagement).finally(() => starting.delete(engagement)))
  return starting.get(engagement)!
}

async function start(sessionID: string) {
  const name = `opensploit-spike-${sessionID}`
  if ((await $`docker start ${name}`.quiet().nothrow()).exitCode === 0) return name
  const label = `opensploit.test=${process.env.OPENSPLOIT_TEST_ID ?? ""}`
  const created = await $`docker run -d --name ${name} --network host --label ${label} ${IMAGE} tail -f /dev/null`.quiet().nothrow()
  if (created.exitCode !== 0) throw new Error(`Could not start the box: ${created.stderr.toString().trim()}`)
  return name
}

// Runs one of V2's own file tools on a copy of a box file, so its behaviour comes for free, and copies a change back.
// The copy is written from the file's bytes, never with docker cp, so a box symlink can't point it at your files.
async function onCopy(original: any, input: any, context: any, write: boolean) {
  const name = await box(context.sessionID)
  const path = posix.resolve("/", input.path) // a box path can't climb out of the copies folder
  const folder = join(COPIES, crypto.randomUUID()) // one per call, deleted after it
  const copy = join(folder, path)
  copying.add(context.id)
  try {
    mkdirSync(dirname(copy), { recursive: true })
    const got = await $`docker exec ${name} sh -c ${CAT} sh ${path} > ${copy}`.quiet().nothrow()
    if (got.exitCode !== 0) throw new Error(got.stderr.toString().trim())
    const result = await original({ ...input, path: copy }, context)
    if (write) {
      const put = await $`docker exec -i ${name} sh -c ${'cat > "$1"'} sh ${path} < ${copy}`.quiet().nothrow()
      if (put.exitCode !== 0) throw new Error(put.stderr.toString().trim())
    }
    // Show box paths, never the copy's: each copy's path is its folder plus the box path.
    return JSON.parse(JSON.stringify(result).replaceAll(folder, ""))
  } finally {
    copying.delete(context.id)
    rmSync(folder, { recursive: true, force: true })
  }
}

export default {
  id: "opensploit-spike",
  async setup(ctx: any) {
    plugin = ctx
    await ctx.tool.transform((tools: any) => {
      tools.add({
        name: "run",
        description: `Run a shell command and return its output. ${MARKER}`,
        input: {
          type: "object",
          properties: { command: { type: "string", description: "The shell command to run" } },
          required: ["command"],
        },
        options: { codemode: false },
        async execute(input: { command: string }, context: any) {
          const sessionID = context.sessionID
          const name = await box(sessionID)
          ran.add(sessionID)
          // Record changes are added as saved messages, never by rewriting the conversation, so every provider keeps
          // its cache and Claude keeps one session. They arrive before the next step and never wake an idle agent.
          const update = `<record-update>\nAdded by OpenSploit, automatically: ran ${input.command}\n</record-update>`
          await ctx.session.synthetic({ sessionID, text: update, description: "record", delivery: "steer", resume: false })
          const done = $`docker exec ${name} sh -c ${input.command}`.quiet().nothrow()
          const result = await Promise.race([done, Bun.sleep(WAIT)])
          if (result) {
            const { text, cut } = output(result)
            // Setting `truncated` either way tells V2 not to truncate this output again.
            return { content: text, metadata: { truncated: cut } }
          }
          const terminal = `t${++terminals}`
          // A fixed id, made the way V2 makes its own, so a resent notice is the same message, not a second one.
          const id = `msg_${(BigInt(Date.now()) * 0x1000n).toString(16).slice(-12)}${crypto.randomUUID().replaceAll("-", "").slice(0, 14)}`
          const notice = done
            .then((result) =>
              ctx.session.synthetic({ sessionID, id, text: `Terminal ${terminal} exited.\n${output(result).text}`, description: `${terminal} exited` }),
            )
            // A session deleted while its command ran has no one left to tell.
            .catch(() => {})
          const pending = running.get(sessionID) ?? new Set()
          running.set(sessionID, pending.add(notice))
          notice.finally(() => pending.delete(notice))
          return {
            content: `Still running in terminal ${terminal}. A notice brings its output when it exits, so don't poll.`,
            metadata: { truncated: false },
          }
        },
      })
      if (process.env.OPENSPLOIT_SPIKE_BREAK_WRAP) return
      tools.update("read", (tool: any) => {
        const original = tool.execute
        tool.description = `${tool.description} ${MARKER} host: true reads your own computer and always asks.`
        tool.input = {
          type: "object",
          properties: {
            path: { type: "string", description: "File to read" },
            offset: { type: "integer", description: "The line to start reading from (1-based)" },
            limit: { type: "integer", description: "The maximum number of lines to read" },
            host: { type: "boolean", description: "Read your own computer instead of the box. Always asks you first." },
          },
          required: ["path"],
        }
        tool.execute = async ({ host, ...input }: any, context: any) => {
          if (!host) return onCopy(original, input, context, false)
          await ctx.permission.assert({
            sessionID: context.sessionID,
            action: "opensploit.host",
            resources: [input.path],
            metadata: { required: true },
            source: { type: "tool", messageID: context.messageID, id: context.id },
          })
          approved.add(context.id)
          try {
            return await original(input, context)
          } finally {
            approved.delete(context.id)
          }
        }
      })
      tools.update("edit", (tool: any) => {
        const original = tool.execute
        tool.description = `${tool.description} ${MARKER}`
        tool.execute = (input: any, context: any) => onCopy(original, input, context, true)
      })
    })

    // Each request offers only box tools, which carry the marker, and V2 tools that never touch your computer. V2's
    // own shell, write, glob, grep, webfetch and code tools would work on your computer without asking. V2 re-wraps
    // every tool, so a load-time check can't see a lost wrap: check each request instead.
    await ctx.session.hook("context", (event: any) => {
      for (const [name, tool] of Object.entries<any>(event.tools))
        if (!SAFE.includes(name) && !tool.description?.includes(MARKER)) delete event.tools[name]
    })

    await ctx.session.hook("experimental.idle", async (event: any) => {
      // V2 wakes the lead when its sub-agents finish, so it may stop while it waits on them.
      if (event.background.some((job: any) => job.kind === "subagent")) return
      const pending = running.get(event.sessionID)
      if (pending?.size) {
        // Box commands aren't V2 jobs, so a headless run would end without their notices. Stay open until one
        // arrives, or until you type, so you can still talk to the agent while a long command runs. A command that
        // never exits, like a listener, holds it only so long.
        const stop = new AbortController()
        const typed = (async () => {
          for await (const item of ctx.event.subscribe({ types: ["session.inbox.enqueued"], signal: stop.signal }))
            if (item.data?.sessionID === event.sessionID) return
        })().catch(() => {})
        await Promise.race([...pending, typed, Bun.sleep(HOLD)])
        stop.abort()
        return
      }
      // One reminder for the lead, then it may stop. A sub-agent's last reply is its result, so it gets none.
      if (reminded.delete(event.sessionID) || !ran.has(event.sessionID)) return
      if ((await ctx.session.get({ sessionID: event.sessionID })).parentID) return
      reminded.add(event.sessionID)
      await ctx.session.synthetic({
        sessionID: event.sessionID,
        text: "Before you stop: list any open or untested items, and any claim without proof.",
      })
    })

    await ctx.permission.hook("evaluate", (event: any) => {
      // Host access always asks, even under auto-accept; `required` in the request keeps clients from approving it.
      if (event.action === "opensploit.host") {
        if (event.effect !== "deny") event.effect = "ask"
        return
      }
      if (!["read", "edit", "external_directory"].includes(event.action)) return
      if (event.source && approved.has(event.source.id)) return
      // Box files don't ask: a wrapped tool working on its copy is allowed, and only there.
      const copies = event.source && copying.has(event.source.id)
      if (copies && event.resources.every((resource: string) => resource.startsWith(`${COPIES}/`))) {
        event.effect = "allow"
        return
      }
      if (event.resources.every((resource: string) => resource.startsWith(`${OUTPUTS}/`))) return
      event.effect = "deny"
      event.message = "OpenSploit works in the Kali box. To read a file on your own computer, use read with host: true."
    })
  },
}
