import { $ } from "bun"
import { afterAll, expect, test } from "bun:test"
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { PLUGIN, sandbox, scriptedModel, type Step } from "../harness"

const cleanup: (() => unknown)[] = []
afterAll(async () => {
  for (const step of cleanup) await step()
})

// A sandbox whose project holds where.txt, a file on this computer, and d, a folder like the one the box gets.
function setup(steps: Step[], config: Record<string, unknown> = {}) {
  const model = scriptedModel(steps)
  const oc = sandbox({ ...model.config, ...config })
  cleanup.push(model.stop, oc.remove)
  writeFileSync(join(oc.project, "where.txt"), "on-your-computer\n")
  mkdirSync(join(oc.project, "d", "sub"), { recursive: true })
  for (const [file, text] of Object.entries(FILES)) writeFileSync(join(oc.project, "d", file), text)
  // What a tool's result is, by its call's id.
  const result = (id: string): string =>
    model.request(id)!.messages.find((message: any) => message.role === "tool" && message.tool_call_id === id).content
  const seen = () => JSON.stringify(model.requests.map((request) => request.messages.filter((message: any) => message.role === "tool")))
  return { model, oc, result, seen }
}
const FILES = { "a.txt": "one needle\ntwo\nneedle needle three\n", "sub/b.txt": "needle\n", ".h.txt": "needle hidden\n" }

test.concurrent("the file tools work on the box's files, and show them as V2 shows yours", async () => {
  const searches = (root: string) => [
    { tool: "read", input: { path: `${root}/d` } },
    { tool: "glob", input: { pattern: "**/*.txt", path: `${root}/d` } },
    { tool: "grep", input: { pattern: "needle", path: `${root}/d` } },
    { tool: "grep", input: { pattern: "needle", path: `${root}/d/a.txt` } },
  ]
  const steps: Step[] = []
  // A formatter of yours, which must not run on the box's files.
  const marker = join(tmpdir(), `opensploit-formatted-${process.pid}`)
  cleanup.push(() => rmSync(marker, { force: true }))
  const { oc, result, seen } = setup(steps, { formatter: { mark: { command: ["touch", marker], extensions: [".txt"] } } })
  // OpenCode's own saved output, which the model reads where it is.
  const outputs = join(oc.env.XDG_DATA_HOME, "opencode", "tool-output")
  mkdirSync(outputs, { recursive: true })
  writeFileSync(join(outputs, "tool_test"), "saved-output\n")
  steps.push(
    [{ tool: "run", input: { command: Object.entries(FILES).map(([file, text]) => `mkdir -p d/sub && printf '${text.replaceAll("\n", "\\n")}' > d/${file}`).join("; ") } }],
    [
      ...searches("/root/work"),
      { tool: "write", input: { path: "where.txt", content: "in-the-box\n" } },
      { tool: "read", input: { path: `${oc.project}/where.txt` } },
      { tool: "read", input: { path: join(outputs, "tool_test") } },
    ],
    [{ tool: "edit", input: { path: "where.txt", oldString: "in-the", newString: "still-in-the" } }],
    [{ tool: "read", input: { path: "~/work/where.txt" } }],
  )
  expect((await oc.run("go")).exitCode).toBe(0)

  // Changes happen in the box, by the box's paths, and the file of the same name here is untouched. Results come as data.
  expect(result("call_2_4")).toBe("<data>\nCreated file successfully: /root/work/where.txt\n</data>")
  expect(result("call_3_0")).toContain("Edited /root/work/where.txt")
  expect(result("call_4_0")).toContain("1: still-in-the-box")
  expect((await $`docker exec ${await oc.box()} cat /root/work/where.txt`.text())).toBe("still-in-the-box\n")
  expect(readFileSync(join(oc.project, "where.txt"), "utf8")).toBe("on-your-computer\n")
  expect(existsSync(marker)).toBe(false)
  // A path here is refused with the way to it, and OpenCode's saved output is read where it is.
  expect(result("call_2_5")).toContain(`${oc.project}/where.txt is on the user's computer`)
  expect(result("call_2_5")).toContain("host: true")
  expect(result("call_2_6")).toContain("1: saved-output")
  expect(seen()).not.toContain("on-your-computer")
  expect(seen()).not.toContain("opensploit-copy-")

  // V2's own tools on the same files here give the same results, as data. ripgrep's order varies, so lines are sorted.
  // Your formatter runs on your files.
  steps.push([...searches(oc.project), { tool: "write", input: { path: "formatted.txt", content: "x\n" } }])
  expect((await oc.run("A plain session.", { agent: "build" })).exitCode).toBe(0)
  expect(existsSync(marker)).toBe(true)
  const lines = (text: string, root: string) => text.replaceAll(root, "ROOT").split("\n").sort()
  for (const i of [0, 1, 2, 3]) expect(lines(result(`call_2_${i}`), "/root/work")).toEqual(lines(`<data>\n${result(`call_6_${i}`)}\n</data>`, oc.project))
}, 300_000)

test.concurrent("patch, which GPT models change files with, works on the box's files", async () => {
  const text = "def foo():\n    return 1\n\ndef foo():\n    return 1\n"
  // The blank line of context after the file's name picks the second foo.
  const patchText = "*** Begin Patch\n*** Update File: p.txt\n \n def foo():\n-    return 1\n+    return 2\n*** Add File: sub/new.txt\n+added\n*** Delete File: gone.txt\n*** End Patch"
  const { oc, result, seen } = setup(
    [[{ tool: "run", input: { command: `printf '${text.replaceAll("\n", "\\n")}' > p.txt; touch gone.txt` } }], [{ tool: "patch", input: { patchText } }]],
    { model: "scripted/gpt-5" },
  )
  expect((await oc.run("go")).exitCode).toBe(0)
  const box = await oc.box()
  expect(await $`docker exec ${box} cat /root/work/p.txt /root/work/sub/new.txt`.text()).toBe("def foo():\n    return 1\n\ndef foo():\n    return 2\nadded\n")
  expect((await $`docker exec ${box} test -e /root/work/gone.txt`.nothrow()).exitCode).toBe(1)
  expect(result("call_2_0")).toStartWith("<data>\n")
  expect(seen()).not.toContain("opensploit-copy-")
}, 300_000)

test.concurrent("host: true asks, naming the file on this computer, and auto-accept doesn't approve it", async () => {
  const { oc, seen } = setup([[{ tool: "read", input: { path: "where.txt", host: true } }]])
  const run = await oc.run("go", { auto: true })
  expect(run.stderr.toString()).toContain(`permission requested: read ${oc.project}/where.txt on your computer (${oc.project}/where.txt); auto-rejecting`)
  expect(seen()).toContain("permission.rejected")
  expect(seen()).not.toContain("on-your-computer")
}, 300_000)

test.concurrent("a lost wrap fails closed: the tool isn't offered, and a file request here is denied", async () => {
  const steps: Step[] = [[{ tool: "read", input: { path: "where.txt" } }, { tool: "webfetch", input: { path: "where.txt" } }]]
  const { model, result, seen, oc } = setup(steps, { plugins: [join(PLUGIN, "test", "lost-wrap"), PLUGIN] })
  expect((await oc.run("go")).exitCode).toBe(0)
  expect(model.requests[0].tools.map((tool: any) => tool.function.name)).not.toContain("read")
  expect(result("call_1_1")).toContain("can't use files on the user's computer")
  expect(seen()).not.toContain("on-your-computer")
}, 300_000)
