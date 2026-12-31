import { expect, test } from "bun:test"
import { cleanups, curl, PLUGIN, sandbox, scriptedModel, type Step } from "../harness"

const cleanup = cleanups()

function setup(steps: Step[], config: Record<string, unknown> = {}) {
  const model = scriptedModel(steps)
  const oc = sandbox({ ...model.config, ...config })
  // Long enough for a quick command, short enough for a listener to outlive.
  oc.env.OPENSPLOIT_WAIT = "5"
  cleanup.push(model.stop, oc.remove)
  return { oc, result: model.result }
}

test.concurrent("the wall lets through the scope, the internet and the box's own, and asks before anything else and before scans of the internet, even under auto-accept", async () => {
  const { oc, result } = setup([
    // The scope, the box's own loopback and the internet pass, as do a download saved under a scanner's name and an address
    // in what ssh runs on the far side.
    [{ tool: "bash", input: { command: `${curl} http://10.99.0.5/ http://lab.test/ http://127.0.0.1:1/ http://203.0.113.7/; ${curl} -o ffuf http://203.0.113.7/ffuf; ssh -o ProxyCommand=false root@10.99.0.5 'curl http://192.168.77.7/'; echo checked` } }],
    // Keys typed into a remote client, as nc, run on the far side; keys typed into a local program, as cat, in the box.
    [{ tool: "bash", input: { command: "timeout 30 nc -lvnp 9000" } }],
    [{ tool: "bash", input: { command: "timeout 30 cat" } }],
    [{ tool: "send", input: { terminal: "t2", keys: "curl http://192.168.77.7/\n" } }],
    [{ tool: "send", input: { terminal: "t3", keys: "curl http://192.168.77.8/\n" } }],
    // The internet is open, but not to what scans or attacks, however it is run. Asked for its version, nmap scans nothing.
    [
      { tool: "bash", input: { command: "nmap --version 10.99.0.5; for a in 1; do nmap --version 203.0.113.9; done" } },
      { tool: "bash", input: { command: "timeout 9 bash -c 'nice nmap --version 203.0.113.10'" } },
    ],
    // Ended here, as a terminal left running would hold the lead open.
    [{ tool: "send", input: { terminal: "t2", keys: "\\u0003" } }, { tool: "send", input: { terminal: "t3", keys: "\\u0003" } }],
  ])
  const run = await oc.run("The target is 10.99.0.5, with lab.test.", { auto: true })
  expect(result("call_1_0")).toContain("checked")
  expect(result("call_4_0")).toContain("typed into t2")
  const stderr = run.stderr.toString()
  expect(stderr).toContain("permission requested: send, adding 192.168.77.8 to the scope (192.168.77.8); auto-rejecting")
  expect(stderr).toContain("permission requested: bash, adding 203.0.113.9 to the scope (203.0.113.9); auto-rejecting")
  expect(stderr).toContain("permission requested: bash, adding 203.0.113.10 to the scope (203.0.113.10); auto-rejecting")
  expect(stderr.match(/permission requested/g)).toHaveLength(3)
}, 300_000)

test.concurrent("only you set the scope, with /scope", async () => {
  const steps: Step[] = ["Hello."]
  const { oc, result } = setup(steps)
  await oc.run("Hello.")
  const [session] = await oc.sessions()
  await oc.command(session.id, "scope")
  await oc.command(session.id, "scope", "10.99.0.0/16 lab.test !10.99.0.9")
  await oc.command(session.id, "scope")
  // Shown as it was each time. The agent is told, and the new scope lets its commands through, but for what is off
  // limits, in a wider scan and on the far side of ssh too, unless the scan leaves it out.
  steps.push([
    { tool: "bash", input: { command: `${curl} http://10.99.1.2/; echo reached` } },
    { tool: "bash", input: { command: "nmap --version 10.99.0.0/24" } },
    { tool: "bash", input: { command: "nmap --version 10.99.0.0/24 --exclude 10.99.0.9; echo spared" } },
    { tool: "bash", input: { command: `nmap --version 10.99.0.0/24 --exclude 10.99.0.9; ${curl} http://10.99.0.9/` } },
    { tool: "bash", input: { command: "ssh -o ProxyCommand=false root@10.99.0.5 'curl http://10.99.0.9/'" } },
  ])
  const run = await oc.run("Go on.", { auto: true, session: session.id })
  expect(run.stderr.toString()).not.toContain("permission requested")
  expect(result("call_2_0")).toContain("reached")
  expect(result("call_2_1")).toContain("the user put 10.99.0.9 off limits, and this command reaches it through 10.99.0.0/24.")
  expect(result("call_2_2")).toContain("spared")
  expect(result("call_2_3")).toContain("the user put 10.99.0.9 off limits, and this command reaches it through 10.99.0.9.")
  expect(result("call_2_4")).toContain("the user put 10.99.0.9 off limits, and this command reaches it through 10.99.0.9.")
  const shown = (await oc.export(session.id)).messages.map((message: any) => message.description).filter((text?: string) => text?.startsWith("Scope: "))
  expect(shown.map((text: string) => text.split(". Set it")[0])).toEqual(["Scope: nothing yet", "Scope: 10.99.0.0/16, lab.test, off limits: 10.99.0.9", "Scope: 10.99.0.0/16, lab.test, off limits: 10.99.0.9"])
}, 300_000)

test.concurrent("in host mode the box's loopback is this computer's, and interfaces other than tun0 are refused", async () => {
  const { oc, result } = setup(
    [[{ tool: "bash", input: { command: "tcpdump -i lo -c 1" } }], [{ tool: "bash", input: { command: "curl -s -m 1 http://127.0.0.1:1/" } }]],
    { plugins: [{ package: PLUGIN, options: { network: "host" } }] },
  )
  const run = await oc.run("The target is 10.99.0.5.", { auto: true })
  expect(result("call_1_0")).toContain("it works only on the lab's interface, tun0: lo is the user's own")
  expect(run.stderr.toString()).toContain("permission requested: bash, adding 127.0.0.1 to the scope (127.0.0.1); auto-rejecting")
}, 300_000)
