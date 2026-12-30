import { afterAll, expect, test } from "bun:test"
import { PLUGIN, sandbox, scriptedModel, type Step } from "../harness"

const cleanup: (() => unknown)[] = []
afterAll(async () => {
  for (const step of cleanup) await step()
})

function setup(steps: Step[], config: Record<string, unknown> = {}) {
  const model = scriptedModel(steps)
  const oc = sandbox({ ...model.config, ...config })
  // Long enough for a quick command, short enough for a listener to outlive.
  oc.env.OPENSPLOIT_WAIT = "5"
  cleanup.push(model.stop, oc.remove)
  return { oc, result: model.result }
}

test.concurrent("the wall lets through the scope, the internet and the box's own, and asks before anything else, even under auto-accept", async () => {
  const { oc, result } = setup([
    // The scope, the box's own loopback and the internet pass, as does an address in what ssh runs on the far side.
    [{ tool: "run", input: { command: "curl -s -m 1 -Z http://10.99.0.5/ http://lab.test/ http://127.0.0.1:1/ http://1.1.1.1:1/; ssh -o BatchMode=yes -o ConnectTimeout=1 root@10.99.0.5 'curl http://192.168.77.7/'; echo checked" } }],
    // Keys typed into a remote client, as nc, run on the far side; keys typed into a local program, as cat, in the box.
    [{ tool: "run", input: { command: "timeout 30 nc -lvnp 9000" } }],
    [{ tool: "run", input: { command: "timeout 30 cat" } }],
    [
      { tool: "send", input: { terminal: "t2", keys: "curl http://192.168.77.7/\n" } },
      { tool: "webfetch", input: { url: "http://127.0.0.1:1/" } },
      { tool: "webfetch", input: { url: "http://10.99.0.5/" } },
    ],
    [{ tool: "send", input: { terminal: "t3", keys: "curl http://192.168.77.8/\n" } }],
  ])
  const run = await oc.run("The target is 10.99.0.5, with lab.test.", { auto: true })
  expect(result("call_1_0")).toContain("checked")
  expect(result("call_4_0")).toContain("typed into t2")
  // Web fetches run on this computer, so they are refused, not asked, and in VPN mode the scope is the lab's, not this
  // computer's.
  expect(result("call_4_1")).toContain("Web fetches run on the user's computer and reach only the internet")
  expect(result("call_4_2")).toContain("Web fetches run on the user's computer and reach only the internet")
  const stderr = run.stderr.toString()
  expect(stderr).toContain("permission requested: send, adding 192.168.77.8 to the scope (192.168.77.8); auto-rejecting")
  expect(stderr.match(/permission requested/g)).toHaveLength(1)
}, 300_000)

test.concurrent("only you set the scope, with /scope", async () => {
  const steps: Step[] = ["Hello."]
  const { oc, result } = setup(steps)
  await oc.run("Hello.")
  const [session] = await oc.sessions()
  const scope = async (text?: string) => {
    const said = await oc.command(session.id, "scope", text)
    return said.stdout.toString() + said.stderr.toString()
  }
  expect(await scope()).toContain("Scope: nothing yet.")
  await scope("10.99.0.0/16 lab.test")
  expect(await scope()).toContain("Scope: 10.99.0.0/16, lab.test.")
  // The agent is told, and the new scope lets its commands through.
  steps.push([{ tool: "run", input: { command: "curl -s -m 1 http://10.99.1.2/; echo reached" } }])
  const run = await oc.run("Go on.", { auto: true, session: session.id })
  expect(run.stderr.toString()).not.toContain("permission requested")
  expect(result("call_2_0")).toContain("reached")
  expect(JSON.stringify((await oc.export(session.id)).messages)).toContain("The user set this engagement's scope to 10.99.0.0/16, lab.test.")
}, 300_000)

test.concurrent("in host mode the box's loopback is this computer's, and interfaces other than tun0 are refused", async () => {
  const { oc, result } = setup(
    [[{ tool: "run", input: { command: "tcpdump -i lo -c 1" } }], [{ tool: "run", input: { command: "curl -s -m 1 http://127.0.0.1:1/" } }]],
    { plugins: [{ package: PLUGIN, options: { network: "host" } }] },
  )
  const run = await oc.run("The target is 10.99.0.5.", { auto: true })
  expect(result("call_1_0")).toContain("it works only on the lab's interface, tun0: lo is the user's own")
  expect(run.stderr.toString()).toContain("permission requested: run, adding 127.0.0.1 to the scope (127.0.0.1); auto-rejecting")
}, 300_000)
