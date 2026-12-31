import { $ } from "bun"
import { afterAll, expect, test } from "bun:test"
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { sandbox, scriptedModel, tools } from "../harness"

const steps = [
  // A model may name any tool, offered or not.
  [
    { tool: "bash", input: { command: "grep PRETTY /etc/os-release; pwd; seq 1 5000" } },
    // Called with the first, so both share one box start.
    { tool: "bash", input: { command: "echo second | tee second.txt" } },
    { tool: "read", input: { path: "secret.txt" } },
    { tool: "shell", input: { command: "cat secret.txt", description: "Read the file" } },
    { tool: "subagent", input: { agent: "openSploit-operator", description: "Look around", prompt: "Look around." } },
  ],
]
const model = scriptedModel(steps)
const oc = sandbox(model.config)
// OpenCode reads files in its project without asking, so a file there is the one most at risk.
const secret = `SECRET-${crypto.randomUUID()}`
writeFileSync(join(oc.project, "secret.txt"), secret)
afterAll(async () => {
  model.stop()
  await oc.remove()
})

// V2 starts a sub-agent's first message with "You are a subagent".
const request = model.request
const described = (request: any, name: string) => request.tools.find((tool: any) => tool.function.name === name).function.description

test("an engagement works in its own box and never on this computer, and other sessions are left alone", async () => {
  expect((await oc.run("go")).exitCode).toBe(0)

  // Only the box, the file tools wrapped to work in it and OpenCode's tools that change nothing on this computer are
  // offered, and only the lead starts sub-agents.
  expect(tools(model.requests[0])).toEqual(["bash", "edit", "glob", "grep", "question", "read", "record", "send", "skill", "subagent", "websearch", "write"])
  expect(tools(request("You are a subagent"))).toEqual(["bash", "edit", "glob", "grep", "read", "record", "send", "skill", "websearch", "write"])
  // It starts our agents, told what an engagement is, not OpenCode's, told they write code.
  expect(described(model.requests[0], "subagent")).toContain("- openSploit-operator: ")
  expect(described(model.requests[0], "subagent")).not.toContain("- general: ")
  expect(JSON.stringify(request("You are a subagent").messages)).toContain("carrying out an authorized security engagement")
  // Nor is the model told about tools it can't use.
  expect(request("# Code Mode")).toBeUndefined()

  const seen = JSON.stringify(request("call_1_0").messages.filter((message: any) => message.role === "tool"))
  expect(seen).toContain("second")
  expect(seen).toContain("Kali GNU/Linux")
  expect(seen).toContain("/root/work")
  expect(seen).toMatch(/<data>.*\[\d+ bytes cut; the whole output is in \/root\/log\/\d\.out\].*4999\\n5000\\n<\/data>\\nCommand \d, exit code 0\./)
  expect(seen).not.toContain(secret)
  expect(seen).toContain("File not found: /root/work/secret.txt")
  // The sub-agent's result reaches the lead as data.
  const result = 'background-result kind=\\"subagent\\" sessionID'
  expect(JSON.stringify(request(result).messages)).toContain(`<data>\\n<${result}`)

  const box = await oc.box()
  expect((await $`docker exec ${box} ls /root/.opensploit/last-command`.quiet().nothrow()).exitCode).toBe(0)

  // A fork carries on in the same box, with the files its conversation made.
  steps.push([{ tool: "bash", input: { command: "tr a-z A-Z < second.txt" } }])
  expect((await oc.run("A fork.", { fork: true })).exitCode).toBe(0)
  expect(request("SECOND")).toBeDefined()

  // A session on another agent sees OpenCode as it was, without our tools, and with its own shell when a model calls it
  // bash.
  steps.push([{ tool: "bash", input: { command: "echo own $((6 * 7)) shell" } }])
  expect((await oc.run("A plain session.", { agent: "build", auto: true })).exitCode).toBe(0)
  expect(request("own 42 shell")).toBeDefined()
  const plain = tools(request("A plain session."))
  expect(plain).toContain("shell")
  expect(plain).not.toContain("bash")
  expect(plain).not.toContain("send")
  expect(plain).not.toContain("record")
  expect(described(request("A plain session."), "subagent")).not.toContain("openSploit")
  const read = request("A plain session.").tools.find((tool: any) => tool.function.name === "read").function
  expect(read.description).not.toContain("OpenSploit")
  expect(read.parameters.properties.host).toBeUndefined()
}, 300_000)
