import { $ } from "bun"
import { afterAll, expect, test } from "bun:test"
import { sandbox, scriptedModel, type Step } from "../harness"

const steps: Step[] = [
  // One reading its input is still running after the wait, so bash returns, and send types its input.
  [{ tool: "bash", input: { command: "read line; echo got $line" } }],
  [{ tool: "send", input: { terminal: "t1", keys: "hello\n" } }],
  // Ctrl-C, written as an escape as Claude has to, reaches the command as an interrupt.
  [{ tool: "bash", input: { command: "sleep 60" } }],
  [{ tool: "send", input: { terminal: "t3", keys: "\\u0003" } }],
  // The model ends its turn while this one still runs.
  [{ tool: "bash", input: { command: "sleep 3; echo late" } }],
]
const model = scriptedModel(steps)
const oc = sandbox(model.config)
oc.env.OPENSPLOIT_WAIT = "1"
afterAll(async () => {
  model.stop()
  await oc.remove()
})

test("a long command runs on in its terminal, its exit wakes the agent, and send types into it", async () => {
  expect((await oc.run("go")).exitCode).toBe(0)
  expect(JSON.stringify(model.request("call_1_0").messages)).toContain("Command 1 is still running in terminal t1.")
  // The run stays open after the model's last turn, for the notice of the command it left running.
  expect(model.request("Terminal t5 exited.\\n<data>\\nlate\\n</data>\\nCommand 5, exit code 0.")).toBeDefined()

  // send's reply holds what the terminal printed after the keys, and tells of an exit it saw, so no notice repeats it.
  expect(model.request("hello\\ngot hello\\n</data>\\nCommand 2 typed into t1, which exited with code 0.")).toBeDefined()
  expect(model.request("Command 4 typed into t3, which exited")).toBeDefined()
  expect(model.request("Terminal t1")).toBeUndefined()
  expect(model.request("Terminal t3")).toBeUndefined()

  // Every command and every send is numbered, with what was run or typed and what its terminal printed, and no
  // terminal is left once its exit has been told.
  const box = await oc.box()
  const log = (await $`docker exec ${box} sh -c ${"cd /root/log && head -v -n 2 2.cmd 2.out 5.cmd 5.out"}`.text()).replaceAll("\r", "")
  expect(log).toContain("==> 2.cmd <==\nhello")
  expect(log).toContain("==> 2.out <==\nhello\ngot hello")
  expect(log).toContain("==> 5.cmd <==\nsleep 3; echo late")
  expect(log).toContain("==> 5.out <==\nlate")
  expect((await $`docker exec ${box} tmux ls`.quiet().nothrow()).exitCode).not.toBe(0)
}, 300_000)
