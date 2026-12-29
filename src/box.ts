// One Kali box per engagement, named after the session that started it, with /root on a volume of the same name. The plugin
// starts boxes but never stops them: the watchdog inside stops an idle box, and the next command starts it again.
import { $ } from "bun"

// A locally built image can stand in, to try it before it is published.
const IMAGE =
  process.env.OPENSPLOIT_BOX_IMAGE ??
  "ghcr.io/silicon-works/opensploit-box@sha256:e217a40353503a14cde162fc38b6272ca71d358f40573bf77b585b27d89b28b3"
const starting = new Map<string, Promise<string>>() // box starts in flight, by engagement

/** Runs docker, returning its output. Exit code 3 is a box script's own failure, with a message for the model. */
async function docker(args: string[], stdin: string | Buffer = "") {
  const result = await $`docker ${args} < ${Buffer.from(stdin)}`.quiet().nothrow()
  // Docker's warnings, like one about its own config file, fail nothing.
  const errors = result.stderr.toString().replace(/^WARNING:.*\n?/gm, "").trim()
  if (result.exitCode === 3) throw new Error(errors)
  // Anything else is Docker or the box failing, as when the box stopped mid-call.
  if (result.exitCode) throw failed(errors || `exit code ${result.exitCode}`)
  return { stdout: result.stdout, errors }
}

/** Every way Docker can fail ends in one error, which the model passes on to you. */
function failed(stderr: string) {
  const reason = stderr.trim().split("\n").at(-1)
  // The OpenCode service keeps the groups it started with, so a new docker group needs a fresh login and a restart.
  const hint = /permission denied/i.test(reason ?? "") ? " Log out and back in, then run `opencode service restart`." : ""
  return new Error(`OpenSploit can't use Docker: ${reason}.${hint} Stop and tell the user.`)
}

/** Runs a bash script in a box, from /root, as Docker can't start in a folder that is gone, like a removed /root/work. */
export const inside = (name: string, script: string, args: string[], stdin?: string | Buffer) =>
  // Each call is the model at work, so it sets the watchdog's clock, or file work alone could see the box stopped.
  docker(["exec", "-i", "-w", "/root", name, "bash", "-c", `touch /root/.opensploit/last-command 2>/dev/null\n${script}`, "opensploit", ...args], stdin)

/** The engagement's box's name, which its volume shares. */
export const boxName = (id: string) => `opensploit-${id}`

/** The engagement's box, started. Calls made together share one start: Docker reserves a name before the box exists. */
export function box(id: string) {
  if (!starting.has(id)) starting.set(id, start(id).finally(() => starting.delete(id)))
  return starting.get(id)!
}

async function start(id: string) {
  const name = boxName(id)
  if ((await $`docker start ${name}`.quiet().nothrow()).exitCode === 0) return name
  const memory = Number((await docker(["info", "--format", "{{.MemTotal}}"])).stdout.toString())
  // Tests mark their boxes and volumes, to remove them after.
  const test = process.env.OPENSPLOIT_TEST_ID ? `opensploit.test=${process.env.OPENSPLOIT_TEST_ID}` : undefined
  await docker([
    "run", "-d", "--name", name, "--init", "--network", "host",
    // Chromium needs the larger /dev/shm. Half the memory leaves this computer room to work.
    "--shm-size=1g", "--pids-limit=4096", `--memory=${Math.floor(memory / 2)}`, "--security-opt", "no-new-privileges",
    "--mount", `type=volume,src=${name},dst=/root${test ? `,volume-label=${test}` : ""}`,
    ...(test ? ["--label", test] : []),
    IMAGE,
  ])
  return name
}
