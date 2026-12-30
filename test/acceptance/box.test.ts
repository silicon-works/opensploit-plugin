import { $ } from "bun"
import { afterAll, expect, test } from "bun:test"
import { sandbox, scriptedModel, until, type Step } from "../harness"

const cleanup: (() => unknown)[] = []
afterAll(async () => {
  for (const step of cleanup) await step()
})

// An OpenCode server, as your background service is, with a fresh model, and the box's timers shortened.
async function setup(env: Record<string, string>) {
  const steps: Step[] = []
  const model = scriptedModel(steps)
  const oc = sandbox(model.config)
  cleanup.push(model.stop, oc.remove)
  Object.assign(oc.env, env)
  await oc.serve()
  return { steps, model, oc }
}

test.concurrent("an idle box stops and starts again with its files, and goes with the last session that uses it", async () => {
  const { steps, model, oc } = await setup({ OPENSPLOIT_IDLE: "2" })
  steps.push([{ tool: "run", input: { command: "echo kept > kept.txt" } }])
  await oc.run("go")
  const [original] = await oc.sessions()
  await until(async () => !(await oc.box()), 60)

  // A fork carries on in the same box, which starts again.
  steps.push([{ tool: "run", input: { command: "tr a-z A-Z < kept.txt" } }])
  await oc.run("A fork.", { fork: true })
  expect(model.result("call_3_0")).toContain("KEPT")
  const [fork] = await oc.sessions()

  // Deleting the original leaves the box to the fork.
  await oc.delete(original.id)
  await Bun.sleep(3000)
  steps.push([{ tool: "run", input: { command: "tr a-z A-Z < kept.txt" } }])
  await oc.run("Again.", { session: fork.id })
  expect(model.result("call_5_0")).toContain("KEPT")

  // Deleting the last one deletes the box and its volume.
  await oc.delete(fork.id)
  await until(async () => !(await oc.boxes(true)).length && !(await $`docker volume ls -q --filter label=${oc.owner}`.text()).trim(), 60)
}, 300_000)

test.concurrent("after OpenCode stops without warning, its box keeps its files and runs on only as long as it may, and exits are told once OpenCode is back", async () => {
  const { steps, model, oc } = await setup({ OPENSPLOIT_WAIT: "1", OPENSPLOIT_IDLE: "2", OPENSPLOIT_LONGEST: "20" })
  steps.push([
    { tool: "run", input: { command: "echo kept > kept.txt; sleep 10; echo late" } },
    { tool: "run", input: { command: "sleep 600" } },
    { tool: "run", input: { command: "until [ -e /tmp/go ]; do sleep 0.2; done; echo early" } },
  ])
  // The run stays open for the notices of the commands it left running, until the server is gone. Bun's shell runs a
  // command only once it is awaited, so this starts it now.
  const first = Promise.resolve(oc.run("go"))
  await until(() => !!model.result("call_1_2"), 120)
  oc.kill()
  await first
  // One exits while OpenCode is gone.
  await $`docker exec ${await oc.box()} touch /tmp/go`.quiet()
  await Bun.sleep(2000)

  // Back, it tells of the commands that exited, while it was gone and since, though their watchers were lost.
  await oc.serve()
  const [session] = await oc.sessions()
  await until(() => !!model.request("exited.\\n<data>\\nlate") && !!model.request("exited.\\n<data>\\nearly"), 60)

  // With no new command, the box stops after its longest time, though a command still runs, and keeps its files.
  await until(async () => !(await oc.box()), 90)
  steps.push([{ tool: "run", input: { command: "tr a-z A-Z < kept.txt" } }])
  await oc.run("Again.", { session: session.id })
  expect(model.request("KEPT")).toBeDefined()
  // The command that ran on is told of as ended with the box, not as Docker failing.
  expect(model.request("ended: The box stopped.")).toBeDefined()
}, 300_000)
