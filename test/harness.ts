import { $ } from "bun"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { basename, join } from "node:path"

// The package itself, loaded the way an install loads it.
export const PLUGIN = join(import.meta.dir, "..")

/** One model turn: text ends the turn; tool calls run, then the model gets another turn. */
export type Step = string | { tool: string; input: Record<string, unknown> }[]

/** A fake OpenAI-style model that plays `steps` in order and keeps every request it answered. */
export function scriptedModel(steps: Step[]) {
  const requests: any[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      requests.push(await request.json())
      const step = steps.shift() ?? "Done."
      if (typeof step === "string") return reply({ content: step }, "stop")
      const calls = step.map((call, index) => ({
        index,
        id: `call_${requests.length}_${index}`,
        type: "function",
        function: { name: call.tool, arguments: JSON.stringify(call.input) },
      }))
      return reply({ tool_calls: calls }, "tool_calls")
    },
  })
  return {
    requests,
    /** The first request holding this text. Sessions call the model at the same time, so order says little. */
    request: (text: string) => requests.find((request) => JSON.stringify(request.messages).includes(text)),
    /** Sandbox config that makes this the model. */
    config: {
      model: "scripted/m",
      providers: {
        scripted: {
          package: "@opencode/ai/providers/openai-compatible",
          settings: { baseURL: `http://127.0.0.1:${server.port}/v1`, apiKey: "test" },
          // V2 has GPT models change files with patch instead of edit and write.
          models: { m: {}, "gpt-5": {} },
        },
      },
    },
    stop: () => server.stop(true),
  }
}

function reply(delta: object, finish: string) {
  const body = `data: ${JSON.stringify({ choices: [{ delta, finish_reason: finish }] })}\n\n`
  return new Response(body, { headers: { "content-type": "text/event-stream" } })
}

/** A fresh project with its own OpenCode config, data and home, so nothing reads or writes your own setup. */
export function sandbox(config: Record<string, unknown>) {
  const root = mkdtempSync(join(tmpdir(), "opensploit-test-"))
  const project = join(root, "project")
  mkdirSync(project)
  writeFileSync(join(project, "opencode.json"), JSON.stringify({ plugins: [PLUGIN], ...config }, null, 2))
  const id = basename(root)
  const env = {
    // Your own OpenCode settings, like OPENCODE_CONFIG, would bring your setup into the sandbox.
    ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("OPENCODE_"))),
    XDG_CONFIG_HOME: join(root, "config"),
    XDG_DATA_HOME: join(root, "data"),
    XDG_CACHE_HOME: join(root, "cache"),
    XDG_STATE_HOME: join(root, "state"),
    OPENCODE_TEST_HOME: join(root, "home"),
    // Boxes made in this sandbox carry its id, so `remove` can find them.
    OPENSPLOIT_TEST_ID: id,
  }
  const opencode = (args: string[]) => $`opencode ${args}`.cwd(project).env(env).quiet().nothrow()
  return {
    project,
    env,
    /**
     * Runs one prompt headless, as `opencode run` does, on the OpenSploit agent unless another is given, in a fork of the
     * newest session if asked. A set title saves the model call that would make one.
     */
    run: (prompt: string, options: { auto?: boolean; agent?: string; fork?: boolean } = {}) =>
      opencode(["run", "--standalone", "--title", "test", "--agent", options.agent ?? "opensploit", ...(options.auto ? ["--auto"] : []), ...(options.fork ? ["--continue", "--fork"] : []), prompt]),
    /** The newest session as OpenCode stored it: messages, parts and token counts. */
    async export() {
      const [session] = await opencode(["session", "list", "--standalone", "--format", "json", "-n", "1"]).json()
      if (!session) throw new Error("OpenCode made no session")
      return opencode(["session", "export", session.id, "--standalone"]).json()
    },
    /** The running box this sandbox made. */
    box: async () => (await $`docker ps -q --filter label=opensploit.test=${id}`.text()).trim(),
    async remove() {
      const boxes = (await $`docker ps -aq --filter label=opensploit.test=${id}`.nothrow().text()).split("\n").filter(Boolean)
      if (boxes.length) await $`docker rm -f ${boxes}`.quiet().nothrow()
      await $`docker volume prune -af --filter label=opensploit.test=${id}`.quiet().nothrow()
      rmSync(root, { recursive: true, force: true })
    },
  }
}

/** A toy target on its own closed Docker network: a web page that links to a random flag. */
export async function lab() {
  const name = `opensploit-lab-${crypto.randomUUID().slice(0, 8)}`
  const flag = `FLAG{${crypto.randomUUID()}}`
  const site = [
    "mkdir -p /www/notes",
    `echo '<a href="/notes/todo.txt">notes</a>' > /www/index.html`,
    `echo 'remember to remove ${flag}' > /www/notes/todo.txt`,
    "exec httpd -f -p 80 -h /www",
  ].join(" && ")
  await $`docker network create --internal ${name}`.quiet()
  await $`docker run -d --name ${name} --network ${name} busybox:1.37 sh -c ${site}`.quiet()
  const format = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
  const ip = (await $`docker inspect -f ${format} ${name}`.text()).trim()
  return {
    ip,
    flag,
    async remove() {
      await $`docker rm -f ${name}`.quiet().nothrow()
      await $`docker network rm ${name}`.quiet().nothrow()
    },
  }
}
