import { afterAll, expect, test } from "bun:test"
import { readFileSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { sandbox, scriptedModel, type Step } from "../harness"

const cleanup: (() => unknown)[] = []
afterAll(async () => {
  for (const step of cleanup) await step()
})

// Plays `steps` in a fresh sandbox whose project holds where.txt, a file on your computer.
async function play(steps: Step[], options: { auto?: boolean; env?: Record<string, string> } = {}) {
  const model = scriptedModel(steps)
  const oc = sandbox(model.config)
  cleanup.push(model.stop, oc.remove)
  Object.assign(oc.env, options.env)
  writeFileSync(join(oc.project, "where.txt"), "on-your-computer\n")
  await oc.run("go", options)
  const seen = JSON.stringify(model.requests.at(-1).messages.filter((message: any) => message.role === "tool"))
  return { model, seen, project: oc.project }
}

test.concurrent("only box tools and tools that never touch your computer are offered, and read works in the box", async () => {
  const { model, seen } = await play([
    [{ tool: "run", input: { command: "echo in-the-box > where.txt" } }],
    [{ tool: "read", input: { path: "where.txt" } }],
    "Done.",
  ])
  const offered = model.requests[0].tools.map((tool: any) => tool.function.name)
  expect(offered.sort()).toEqual(["edit", "question", "read", "run", "subagent"])
  const read = model.requests[0].tools.find((tool: any) => tool.function.name === "read")
  expect(read.function.description).toContain("Works in the Kali box")
  expect(read.function.parameters.properties.host).toBeDefined()
  expect(seen).toContain("in-the-box")
  expect(seen).not.toContain("on-your-computer")
  expect(seen).not.toContain("opensploit-copies")
}, 60_000)

test.concurrent("edit changes the box file through V2's own edit, and shows only box paths", async () => {
  const { seen } = await play([
    [{ tool: "run", input: { command: "printf 'alpha\\nbeta\\n' > /notes.txt" } }],
    [{ tool: "edit", input: { path: "/notes.txt", oldString: "beta", newString: "gamma" } }],
    [{ tool: "run", input: { command: "cat /notes.txt" } }],
    "Done.",
  ])
  expect(seen).toContain("Edited /notes.txt")
  expect(seen).toContain("alpha\\ngamma")
  expect(seen).not.toContain("opensploit-copies")
}, 60_000)

test.concurrent("host: true is asked, not approved, under run --auto", async () => {
  const { seen } = await play([[{ tool: "read", input: { path: "where.txt", host: true } }], "Done."], { auto: true })
  expect(seen).toContain("cannot ask the user for permission")
  expect(seen).not.toContain("on-your-computer")
}, 60_000)

test.concurrent("a broken wrap fails closed: the file tools leave the request, and a call to them is denied", async () => {
  const { model, seen, project } = await play(
    [
      [
        { tool: "read", input: { path: "where.txt" } },
        { tool: "edit", input: { path: "where.txt", oldString: "on-your", newString: "changed-on-your" } },
      ],
      "Done.",
    ],
    { env: { OPENSPLOIT_SPIKE_BREAK_WRAP: "1" } },
  )
  const offered = model.requests[0].tools.map((tool: any) => tool.function.name)
  expect(offered).not.toContain("read")
  expect(offered).not.toContain("edit")
  expect(seen).not.toContain("on-your-computer")
  expect(readFileSync(join(project, "where.txt"), "utf8")).toBe("on-your-computer\n")
}, 60_000)
