import { $ } from "bun"
import { afterAll, expect, test } from "bun:test"
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { sandbox, scriptedModel } from "../harness"

const steps = [
  // A model may name any tool, offered or not.
  [
    { tool: "run", input: { command: "grep PRETTY /etc/os-release; pwd; seq 1 500" } },
    // Called with the first, so both share one box start.
    { tool: "run", input: { command: "echo second | tee second.txt" } },
    { tool: "read", input: { path: "secret.txt" } },
    { tool: "shell", input: { command: "cat secret.txt", description: "Read the file" } },
    { tool: "subagent", input: { agent: "general", description: "Look around", prompt: "Look around." } },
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

// The lead and its sub-agent call the model at the same time, so requests are found by what they hold. V2 starts a
// sub-agent's first message with "You are a subagent".
const request = (text: string) => model.requests.find((request) => JSON.stringify(request.messages).includes(text))
const tools = (request: any) => request.tools.map((tool: any) => tool.function.name)

test("an engagement works in its own box and never on this computer, and other sessions are left alone", async () => {
  expect((await oc.run("go")).exitCode).toBe(0)

  // Only the box and OpenCode's tools that change nothing on this computer are offered, and only the lead starts
  // sub-agents.
  expect(tools(model.requests[0])).toEqual(["question", "run", "skill", "subagent", "webfetch", "websearch"])
  expect(tools(request("You are a subagent"))).toEqual(["run", "skill", "webfetch", "websearch"])
  // Nor is the model told about tools it can't use.
  expect(request("# Code Mode")).toBeUndefined()

  const seen = JSON.stringify(request("call_1_0").messages.filter((message: any) => message.role === "tool"))
  expect(seen).toContain("second")
  expect(seen).toContain("Kali GNU/Linux")
  expect(seen).toContain("/root/work")
  expect(seen).toMatch(/<data>.*\[\d+ lines cut\].*499\\n500\\n<\/data>\\nexit code 0/)
  expect(seen).not.toContain(secret)

  const box = (await $`docker ps -q --filter label=opensploit.test=${oc.env.OPENSPLOIT_TEST_ID}`.text()).trim()
  expect((await $`docker exec ${box} ls /root/.opensploit/last-command`.quiet().nothrow()).exitCode).toBe(0)

  // A fork carries on in the same box, with the files its conversation made.
  steps.push([{ tool: "run", input: { command: "tr a-z A-Z < second.txt" } }])
  expect((await oc.run("A fork.", { fork: true })).exitCode).toBe(0)
  expect(request("SECOND")).toBeDefined()

  // A session on another agent sees OpenCode as it was, without our tools.
  expect((await oc.run("A plain session.", { agent: "build" })).exitCode).toBe(0)
  const plain = tools(request("A plain session."))
  expect(plain).toContain("shell")
  expect(plain).not.toContain("run")
}, 300_000)
