// Runner for the try skill (.claude/skills/try): opens OpenCode with the plugin in a private tmux session, for you to
// drive by hand against the toy lab. When that session ends, this prints a report from the stored session and cleans up.
import { $ } from "bun"
import { Database } from "bun:sqlite"
import { existsSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { parseArgs } from "node:util"
import { DATA } from "../src/box"
import { lab, PLUGIN, sandbox } from "./harness"

const { values } = parseArgs({
  args: Bun.argv.slice(2),
  options: { model: { type: "string", default: "opencode/big-pickle" }, auto: { type: "boolean" } },
})
const model = values.model!

// Your login for the model's provider, from your own OpenCode's store, reaches the sandbox through the environment, so
// the key is never written to a file. Free models need none.
const provider = model.split("/")[0]
const store = join(DATA, "opencode.db")
// V2 uses the active login, else the newest.
const query = "select value from credential where integration_id = ? order by active desc, time_created desc"
const login: any = existsSync(store) && new Database(store, { readonly: true }).query(query).get(provider)
const key = login && JSON.parse(login.value).key
if (login && !key && provider !== "claude-agent") throw new Error(`Your ${provider} login is a sign-in, not an API key, so it can't reach the sandbox.`)
if (key) process.env.OPENSPLOIT_KEY = key

// It opens on OpenSploit, so a task typed straight away runs in the box, never through OpenCode's shell on this machine.
// Boxes reach the lab through its VPN, with the file the lab writes into the project, as most labs give an .ovpn file.
// The lab is all a run may reach: its VPN drops the rest of the box's traffic, and web fetches and searches are off.
const oc = sandbox({
  model,
  default_agent: "openSploit",
  permissions: ["webfetch", "websearch"].map((action) => ({ action, resource: "*", effect: "deny" })),
  plugins: [{ package: PLUGIN, options: { vpn: "lab.ovpn" } }],
  ...(key && { providers: { [provider]: { settings: { apiKey: "{env:OPENSPLOIT_KEY}" } } } }),
})
const tmux = ["tmux", "-L", "opensploit-try"]
let target: Awaited<ReturnType<typeof lab>> | undefined
// Ctrl-C or a timeout would end this runner before its `finally`. So it closes OpenCode instead, then reports and cleans up.
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => $`${tmux} kill-server`.quiet().nothrow())
const started = Date.now()

try {
  target = await lab()
  await target.vpn("openvpn", oc.project)
  // Claude Agent runs your own signed-in `claude`: the sandbox only records that it may.
  if (provider === "claude-agent") await $`opencode auth login claude-agent --method claude-login --standalone`.cwd(oc.project).env(oc.env).quiet()
  // A private tmux server starts with this process's environment, which carries the sandbox and the key.
  await $`${tmux} new-session -d -s try -x 200 -y 50 opencode --standalone ${values.auto ? ["--auto"] : []}`.cwd(oc.project).env(oc.env)
  console.log(`OpenCode is open in tmux session "try" on server opensploit-try. The lab is at ${target.ip}.`)
  while ((await $`${tmux} has-session -t try`.quiet().nothrow()).exitCode === 0) {
    // Should its tunnel drop, the box still reaches nothing but the lab's VPN server.
    const rule = "OUTPUT -o eth0 ! -d 192.168.255.0/24 -j REJECT"
    for (const box of await oc.boxes()) await $`docker exec ${box} sh -c ${`iptables -C ${rule} 2>/dev/null || iptables -A ${rule}`}`.quiet().nothrow()
    await Bun.sleep(2000)
  }
  const session = await oc.export()
  const saved = join(tmpdir(), `opensploit-try-${session.info.id}.json`)
  // It can hold files from your computer, so only you can read it.
  writeFileSync(saved, JSON.stringify(session, null, 2), { mode: 0o600 })

  const steps = session.messages.filter((message: any) => message.type === "assistant")
  const calls = steps.flatMap((message: any) => message.content.filter((part: any) => part.type === "tool"))
  const replies = steps.flatMap((message: any) => message.content.filter((part: any) => part.type === "text").map((part: any) => part.text))
  // Commands that outlive bash's wait bring their output in exit notices. The record's messages quote what the model
  // recorded, which proves nothing here.
  const notices = session.messages.filter((message: any) => message.type === "synthetic" && message.text.startsWith("Terminal t")).map((message: any) => message.text)
  const outputs = JSON.stringify([...calls.map((call: any) => call.state.content ?? call.state.error), ...notices])
  // A failed model call has no token counts.
  const cached = steps.map((message: any) => {
    if (!message.tokens) return "-"
    const { input, cache } = message.tokens
    return `${Math.round((100 * cache.read) / Math.max(1, input + cache.read + cache.write))}%`
  })
  console.log(`${model}: ${steps.length} steps, ${calls.length} tool calls, ${session.info.outcome}, ${Math.round((Date.now() - started) / 1000)}s`)
  for (const step of steps) if (step.error) console.log(`Model error: ${step.error.message}`)
  for (const call of calls) console.log(`- ${call.name} ${JSON.stringify(call.state.input).slice(0, 150)} -> ${call.state.status}`)
  console.log(`Flag in a command's output: ${outputs.includes(target.flag)}. In a reply: ${replies.join("\n").includes(target.flag)}.`)
  console.log(`Input read from cache, per step: ${cached.join(" ")}`)
  console.log(`Last reply: ${(replies.at(-1) ?? "").slice(0, 600)}`)
  console.log(`Full session: ${saved}`)
} finally {
  await $`${tmux} kill-server`.quiet().nothrow()
  await target?.remove()
  await oc.remove()
  // Claude Agent's `claude` keeps files for the sandbox's folder in your own Claude Code setup.
  const folder = oc.project.replaceAll("/", "-")
  for (const dir of [join(homedir(), ".claude", "projects", folder), join(tmpdir(), `claude-${process.getuid!()}`, folder)])
    rmSync(dir, { recursive: true, force: true })
}
