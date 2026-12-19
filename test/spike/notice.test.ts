import { afterAll, expect, test } from "bun:test"
import { sandbox, scriptedModel } from "../harness"

const model = scriptedModel([
  [{ tool: "run", input: { command: "sleep 2; echo late-$((40+2))" } }],
  "Waiting for it.",
  "Got the output.",
  "Nothing open.",
])
const oc = sandbox(model.config)
oc.env.OPENSPLOIT_SPIKE_WAIT = "0.5"
afterAll(async () => {
  model.stop()
  await oc.remove()
})

test("a command that outlives run's wait sends its output when it exits, and the agent gets one reminder", async () => {
  const result = await oc.run("go")
  expect(result.exitCode).toBe(0)

  const seen = model.requests.map((request) => JSON.stringify(request.messages))
  expect(seen[1]).toContain("Still running in terminal t1")
  expect(seen[2]).toContain("Terminal t1 exited")
  // Only the command's output says late-42: the command itself, in the request too, doesn't.
  expect(seen[2]).toContain("late-42")
  expect(seen[3]).toContain("Before you stop")
  expect(model.requests).toHaveLength(4)
}, 60_000)
