import { afterAll, expect, test } from "bun:test"
import { sandbox, scriptedModel } from "../harness"

// Models often make their first calls together, so these two must share one new box.
const model = scriptedModel([
  [
    { tool: "run", input: { command: "cat /etc/hostname; seq 1 5000" } },
    { tool: "run", input: { command: "echo second; seq -s '' 1 10000" } },
  ],
  "Done.",
])
// V2's own limit is set far below our output, so any second truncation would show.
const oc = sandbox({ ...model.config, tool_output: { max_lines: 50 } })
afterAll(async () => {
  model.stop()
  await oc.remove()
})

test("run executes in the box, calls made together share it, and output is cut by lines and characters, never twice", async () => {
  const result = await oc.run("go")
  expect(result.exitCode).toBe(0)

  const seen = JSON.stringify(model.requests[1].messages.filter((message: any) => message.role === "tool"))
  expect(seen).toContain("second")
  expect(seen).toContain("<data>")
  expect(seen).toMatch(/\[\d+ lines cut\]/)
  expect(seen).toMatch(/\[\d+ characters cut\]/)
  expect(seen).toContain("4999\\n5000")
  expect(seen).toContain("exit code 0")
  expect(seen).not.toContain("[showing lines")
}, 60_000)
