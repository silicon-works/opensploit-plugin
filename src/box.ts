// One Kali box per engagement, named after the session that started it, with /root on a volume of the same name. The
// plugin starts boxes but never stops them: the watchdog inside stops an idle box, and the next command starts it again.
// A box and its volume are deleted with the last session that uses them.
import { $ } from "bun"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { basename, join, resolve } from "node:path"
import { keep, notice, settings } from "./engagement"
import type { Write } from "./record"

// A locally built image can stand in, to try it before it is published.
export const IMAGE =
  process.env.OPENSPLOIT_BOX_IMAGE ??
  "ghcr.io/silicon-works/opensploit-box@sha256:ef93bf3c92c03ec981952df80f265561140055c29387f46524a03027b7778c8d"
/** OpenCode's data folder. */
export const DATA = join(process.env.XDG_DATA_HOME || join(homedir(), ".local", "share"), "opencode")
/**
 * The label of the boxes and volumes OpenCodes with this data folder make, so a test's are its own. Which are this
 * OpenCode's its settings say, as OpenCodes of other channels share the folder but not the database.
 */
export const ownerOf = (data: string) => `opensploit.owner=${createHash("sha256").update(data).digest("hex").slice(0, 12)}`
const OWNER = ownerOf(DATA)
const PREFIX = "opensploit-"
const starting = new Map<string, Promise<string>>() // box starts in flight, by engagement
const contexts = new Map<string, string>() // each box's Docker context, by name

/** Every value kept under a prefix, in key order. */
async function scan(ctx: any, prefix: string) {
  const found: { key: string; value: any }[] = []
  for (let after: string | undefined; ; ) {
    const page = await ctx.storage.scan({ prefix, after, limit: 1000 })
    found.push(...page.entries)
    if (!(after = page.next)) return found
  }
}

/** The engagement's record, as the record tool wrote it: each write, oldest first. */
export const writes = async (ctx: any, id: string): Promise<Write[]> => (await scan(ctx, `rec:${id}:`)).map((entry) => entry.value)

let last = 0
/**
 * Adds a write to the engagement's record, numbered by the time it lands. The record tool lands one at a time, so a read
 * of the record never sees a write without those before it, and an agent shown the record up to one write has seen them
 * all.
 */
export function land(ctx: any, id: string, write: Omit<Write, "at">) {
  const at = (last = Math.max(Date.now(), last + 1))
  return ctx.storage.set(`rec:${id}:${String(at).padStart(15, "0")}`, { ...write, at })
}

/**
 * What the plugin saw of command n, the proof check's ground: its text, or the keys and the terminal they were typed
 * into, when it began, and its log's size and fingerprint when its output was last shown. Kept on this computer, out of
 * the box's reach.
 */
export type Seen = { command?: string; terminal?: number; at?: number; size: number; hash: string }
export const seen = (ctx: any, id: string, n: string | number): Promise<Seen | undefined> => ctx.storage.get(`out:${id}:${n}`)
export const see = async (ctx: any, id: string, n: string, update: Partial<Seen>) =>
  ctx.storage.set(`out:${id}:${n}`, { ...(await seen(ctx, id, n)), ...update })
/** What the plugin saw of every command, by number. */
export const seenAll = async (ctx: any, id: string) =>
  new Map<number, Seen>((await scan(ctx, `out:${id}:`)).map(({ key, value }) => [Number(key.slice(`out:${id}:`.length)), value]))

/** Runs docker, returning its output. Exit code 3 is a box script's own failure, with a message for the model. */
async function docker(args: string[], context?: string, stdin: string | Buffer = "") {
  // A box stays in the Docker context it was made in, as Docker Desktop for Linux switches contexts.
  const result = await $`docker ${context ? ["--context", context] : []} ${args} < ${Buffer.from(stdin)}`.quiet().nothrow()
  // Docker's warnings, like one about its own config file, fail nothing.
  const errors = result.stderr.toString().replace(/^WARNING:.*\n?/gm, "").trim()
  if (result.exitCode === 3) throw new Error(errors)
  // A call killed under it, as when the watchdog or /vpn stops the box, isn't Docker failing.
  if (result.exitCode === 137) throw new Error("The box stopped.")
  // Anything else is Docker or the box failing, as when the box stopped mid-call.
  if (result.exitCode) throw failed(errors || `exit code ${result.exitCode}`)
  return { stdout: result.stdout, errors }
}
const text = async (args: string[], context?: string) => (await docker(args, context)).stdout.toString().trim()
const lines = async (args: string[]) => (await text(args)).split("\n").filter(Boolean)

/** Every way Docker can fail ends in one error, which the model passes on to you. Its reason is Docker's own. */
function failed(stderr: string) {
  // `docker start` says why, and then on a line of its own only that it failed.
  const reason = stderr.replace(/\n.*failed to start containers: .*$/, "").trim().split("\n").at(-1)
  // The OpenCode service keeps the groups it started with, so a new docker group needs a fresh login and a restart.
  const hint = /permission denied/i.test(reason ?? "") ? " Log out and back in, then run `opencode service restart`." : ""
  return Object.assign(new Error(`OpenSploit can't use Docker: ${reason}.${hint} Stop and tell the user.`), { reason })
}

/**
 * Runs a bash script in a box, from /root, as Docker can't start in a folder that is gone, like a removed /root/work.
 * Nothing it starts can change the box's network, a terminal's tmux included: in VPN mode only the watchdog may, for the
 * tunnel.
 */
export const exec = (name: string, script: string, args: string[], stdin?: string | Buffer) =>
  docker(["exec", "-i", "-w", "/root", name, "capsh", "--drop=cap_net_admin", "--", "-c", script, "opensploit", ...args], contexts.get(name), stdin)

/** The same, as the model's work, which sets the watchdog's clock, or file work alone could see the box stopped. */
export const inside = (name: string, script: string, args: string[], stdin?: string | Buffer) =>
  exec(name, `touch /root/.opensploit/last-command 2>/dev/null\n${script}`, args, stdin)

/** Writes a file in a box, with the folders it is in. */
export const put = (name: string, path: string, bytes: string | Buffer) => inside(name, 'mkdir -p -- "$(dirname -- "$1")" && cat > "$1" || exit 3', [path], bytes)

/** The engagement's box's name, which its volume shares, and the engagement a box's name names. */
export const boxName = (id: string) => PREFIX + id

/** The engagements whose boxes this OpenCode has running. */
export async function running(ctx: any) {
  const ids = (await lines(["ps", "--filter", `label=${OWNER}`, "--format", "{{.Names}}"])).map((name) => name.slice(PREFIX.length))
  const kept = await Promise.all(ids.map((id) => ctx.storage.get(`box:${id}`)))
  return ids.filter((_, i) => kept[i])
}

/** The engagement's box, started. Calls made together share one start: Docker reserves a name before the box exists. */
export function box(ctx: any, id: string, sessionID: string) {
  if (!starting.has(id)) starting.set(id, start(ctx, id, sessionID).finally(() => starting.delete(id)))
  return starting.get(id)!
}

async function start(ctx: any, id: string, sessionID: string) {
  const name = boxName(id)
  const { context } = await settings(ctx, id)
  if (context) contexts.set(name, context)
  // A box that isn't there is made. Any other failure, as of a Docker context that can't be reached, is told, or the
  // engagement would carry on in an empty box.
  const state = await text(["inspect", "-f", "{{.State.Running}}", name], context).catch((error) => {
    if (!/no such object/i.test(error.reason ?? error.message)) throw error
  })
  if (state === "true") return name
  if (!state) await create(ctx, id, sessionID)
  // The VPN file as it is now goes to the box before each start, for its watchdog to connect with. If it can't be read,
  // the one the box has will do.
  const { network: mode, vpn = file(ctx, ctx.options?.vpn), tunnel } = await settings(ctx, id)
  const bytes = mode === "vpn" && vpn ? await Bun.file(vpn).bytes().catch(() => undefined) : undefined
  if (bytes) {
    // In a folder of its own, as the box's may be gone, and docker cp would copy a link as a link.
    const folder = mkdtempSync(join(tmpdir(), "opensploit-"))
    writeFileSync(join(folder, "vpn"), bytes, { mode: 0o600 })
    await docker(["cp", `${folder}/.`, `${name}:/root/.opensploit`], contexts.get(name)).finally(() => rmSync(folder, { recursive: true }))
  }
  const label = bytes ? createHash("sha256").update(bytes).digest("hex").slice(0, 12) : tunnel
  if (label !== tunnel) await keep(ctx, id, { tunnel: label })
  if (!state && mode === "vpn" && !label)
    notice(ctx, sessionID, "No VPN", `This engagement's box has no VPN tunnel${vpn ? `, as its VPN file ${vpn} can't be read` : ""}, so it reaches the internet but no lab. The user sets one with /vpn <file>.`)
  // One tunnel per VPN file, as a VPN server may let each login connect once: running boxes with this one drop theirs.
  if (label)
    for (const other of await running(ctx))
      if (other !== id && (await settings(ctx, other)).tunnel === label) {
        await docker(["kill", "-s", "USR1", boxName(other)]).catch(() => {})
        notice(ctx, other, "VPN stopped", "This engagement's VPN tunnel stopped, as another engagement's box started with the same VPN file. The user brings it back here with /vpn <file>.")
      }
  if (mode === "vpn") await network(name)
  await docker(["start", name], contexts.get(name))
  // The watchdog brings the tunnel up as the box starts, and commands wait for it, or they would miss the lab.
  const up = "for i in {1..40}; do ip -o addr show dev tun0 2>/dev/null | grep -q inet && exit; sleep 0.5; done; exit 1"
  if (label && !(await inside(name, up, []).then(() => true, () => false)))
    notice(ctx, sessionID, "No VPN", "This engagement's VPN tunnel didn't come up in 20 seconds, so its box reaches the internet but no lab. /root/.opensploit/vpn.log says why. The user sets another VPN file with /vpn <file>.")
  return name
}

// Network modes: host shares this computer's network. VPN, the default, puts every box on one network where boxes can't
// reach each other, and runs the VPN in the box, whose watchdog alone keeps NET_ADMIN. Its subnet is one labs rarely
// use, in Docker's own ranges, as some firewalls, like Omarchy's, let only those reach this computer's DNS.
async function create(ctx: any, id: string, sessionID: string) {
  sweep(ctx) // what deleted sessions left
  // Docker downloads a missing image without a word.
  await docker(["image", "inspect", IMAGE]).catch(() =>
    notice(ctx, sessionID, "Downloading the Kali box, 1.4 GB: the first time only", "The engagement's box is being downloaded, the first time only, so this command takes a while."),
  )
  const name = boxName(id)
  const [host, memory, context] = await Promise.all([hosted(ctx), text(["info", "--format", "{{.MemTotal}}"]), text(["context", "inspect", "--format", "{{.Name}}"])])
  // Kept first, so every box this OpenCode makes is one it knows, to delete with its session.
  contexts.set(name, context)
  await keep(ctx, id, { context, network: host ? "host" : "vpn" })
  await docker([
    "create", "--name", name, "--init", "--label", OWNER,
    // Chromium needs the larger /dev/shm. Half the memory leaves this computer room to work.
    "--shm-size=1g", "--pids-limit=4096", `--memory=${Math.floor(Number(memory) / 2)}`, "--security-opt", "no-new-privileges",
    "--mount", `type=volume,src=${name},dst=/root,volume-label=${OWNER}`,
    // Boxes share downloaded packages, but each fetches its own signed package lists, so none can poison another's installs.
    "--mount", "type=volume,src=opensploit-packages,dst=/var/cache/apt/archives",
    // Tests shorten the watchdog's timers.
    "-e", "OPENSPLOIT_IDLE", "-e", "OPENSPLOIT_LONGEST",
    ...(host
      ? ["--network", "host"]
      : [
          "--network", "opensploit", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--sysctl", "net.ipv4.conf.all.src_valid_mark=1",
          // IPv6 too, unless Linux here started without it, when Docker can't turn it on.
          ...(existsSync("/proc/sys/net") && !existsSync("/proc/sys/net/ipv6") ? [] : ["--sysctl", "net.ipv6.conf.all.disable_ipv6=0"]),
          // The browser's live view, on your loopback only.
          "-p", "127.0.0.1::9323",
        ]),
    IMAGE,
  ], context)
}

/** Whether boxes share this computer's network: if your settings ask, as Docker Desktop and rootless Docker can't. */
async function hosted(ctx: any) {
  if (ctx.options?.network !== "host") return false
  const [system, security] = (await text(["info", "--format", "{{.OperatingSystem}}\t{{.SecurityOptions}}"])).split("\t")
  return !system!.includes("Docker Desktop") && !security!.includes("rootless")
}

/**
 * Puts a box on the network VPN-mode boxes share, made if it isn't there. Done before each start, as `docker network
 * prune` removes it while no box runs, and a box can't start again until it has joined the new one.
 */
export async function network(name = "") {
  const already = (error: any) => {
    if (!/already exists/i.test(error.reason ?? error.message)) throw error
  }
  await docker(["network", "create", "--subnet", "192.168.255.0/24", "-o", "com.docker.network.bridge.enable_icc=false", "opensploit"], contexts.get(name)).catch(already)
  if (name) await docker(["network", "connect", "opensploit", name], contexts.get(name)).catch(already)
}

/** A path on your computer, named from your project folder or your home. */
export const file = (ctx: any, path?: string) => path && resolve(ctx.location.directory, path.replace(/^~(?=\/|$)/, homedir()))

let sweeping: Promise<unknown> = Promise.resolve()
let queued: Promise<unknown> | undefined
/**
 * Deletes the boxes no session uses any more: at load, before making a box, and when a session is deleted. A sweep waits
 * for the one running, and those asked for meanwhile share it, as deleting a session deletes its sub-agents' one by one.
 */
export function sweep(ctx: any) {
  queued ??= sweeping = sweeping
    .then(() => {
      queued = undefined
      return clean(ctx)
    })
    .catch(() => {})
  return queued
}

async function clean(ctx: any) {
  // This OpenCode's engagements, in any Docker context: those it keeps settings for.
  const ids = new Set((await scan(ctx, "box:")).map((entry) => entry.key.slice(4)))
  // Only a session that is surely gone counts, not one OpenCode failed to read.
  const gone = new Set<string>()
  for (const id of ids)
    if (await ctx.session.get({ sessionID: id }).then(() => false, (error: any) => error?._tag === "SessionNotFoundError")) gone.add(id)
  // A fork carries on in its original's box, which stays while any session names it.
  for (let cursor: string | undefined; gone.size; ) {
    const page = await ctx.session.list({ cursor })
    for (const session of page.data) gone.delete(session.metadata?.opensploit)
    if (!(cursor = page.cursor?.next)) break
  }
  // Each box and volume, then what the plugin keeps about it, its settings last, as they name the box's Docker context.
  // Safe to repeat.
  for (const id of gone) {
    const { context } = await settings(ctx, id)
    await docker(["rm", "-f", boxName(id)], context).catch(() => {})
    if (!(await docker(["volume", "rm", boxName(id)], context).then(() => true, (error) => /no such volume/i.test(error.message)))) continue
    for (const { key } of [...(await scan(ctx, `rec:${id}:`)), ...(await scan(ctx, `out:${id}:`))]) await ctx.storage.remove(key)
    await ctx.storage.remove(`box:${id}`)
  }
}

/** Pulls the image, if it isn't here, while you type your first message. A failure shows when a box starts. */
export const pull = () => docker(["image", "inspect", IMAGE]).catch(() => docker(["pull", IMAGE])).catch(() => {})

const unquote = (text: string) => text.trim().replace(/^(["'])(.*)\1$/, "$2")

/** /vpn: shows the engagement's VPN file, or sets it. */
export const vpn = (ctx: any) => ({
  name: "vpn",
  description: "show or set this engagement's VPN file [file]",
  async execute(input: any, id: string) {
    const { vpn, context, network } = await settings(ctx, id)
    if (network ? network === "host" : await hosted(ctx))
      throw new Error("This engagement's box is on this computer's network, so connect your VPN on this computer.")
    const path = file(ctx, unquote(input.prompt.text))
    if (!path) {
      const now = vpn ?? file(ctx, ctx.options?.vpn) ?? "none"
      return notice(ctx, input.sessionID, `VPN file: ${now}. Set it with /vpn <file>`, `The user looked at the engagement's VPN file: ${now}.`, input.delivery)
    }
    if (!/\.(ovpn|conf)$/.test(path) || !existsSync(path)) throw new Error(`${path} isn't a VPN file. Give /vpn an OpenVPN .ovpn or WireGuard .conf file.`)
    await keep(ctx, id, { vpn: path })
    // A box connects as it starts, so one made already stops, keeping its files and tools.
    const made = await docker(["stop", boxName(id)], context).then(() => true, () => false)
    notice(
      ctx, input.sessionID, `VPN: ${basename(path)}`,
      `The user set this engagement's VPN file to ${path}. ` +
        (made ? "Its box stopped, with any command still running, and starts again with the tunnel at the next command, with its files and tools." : "The box connects with it when it starts."),
      input.delivery,
    )
  },
})

// Serves the dashboard of the box's browser at address $1, port $2, unless it is served already, and prints where. While
// its page is open, the box isn't idle.
const SHOW = String.raw`
log=/root/.opensploit/browser.log
at() { grep -oP '^Listening on \K.+' $log 2>/dev/null; } # fails until it is served
curl -s -o /dev/null "$(at)" && at && exit
cd /root/work
setsid playwright-cli show --host "$1" --port "$2" &>$log </dev/null &
for i in {1..40}; do at && break; sleep 0.25; done
if at >/dev/null; then
  setsid bash -c 'while sleep 60 && kill -0 "$1"; do ss -Htn state established "sport = :$2" | grep -q . && touch /root/.opensploit/last-command; done' - $! "$(at | sed 's/.*://')" &>/dev/null </dev/null &
  exit
fi
cat $log >&2; exit 3`

/** /browser: lets you watch and use the box's browser, from this computer alone. */
export const browser = (ctx: any) => ({
  name: "browser",
  description: "watch and use the box's browser",
  async execute(input: any, id: string) {
    const name = await box(ctx, id, input.sessionID)
    const { network, context } = await settings(ctx, id)
    // On the box's Docker address, not its tunnel's, or the lab's machines could use the browser too.
    const [host, port] = network === "host" ? ["127.0.0.1", "0"] : [await text(["inspect", "-f", "{{.NetworkSettings.Networks.opensploit.IPAddress}}", name], context), "9323"]
    const at = (await inside(name, SHOW, [host!, port!])).stdout.toString().trim()
    const url = network === "host" ? at : `http://${await text(["port", name, "9323"], context)}`
    notice(ctx, input.sessionID, `Browser: ${url}`, `The user opened the box's browser, which playwright-cli drives, at ${url} on their computer. They can watch it there, and use it.`, input.delivery)
  },
})

/**
 * /download: copies files from the box to your project folder: its working folder and command log, with a timeline of the
 * commands, for matching the test against the target's own logs, or the path named. Not /export, which is OpenCode's own.
 */
export const download = (ctx: any) => ({
  name: "download",
  description: "copy the box's files to this computer [path in the box]",
  async execute(input: any, id: string) {
    const to = join(ctx.location.directory, boxName(id))
    const named = unquote(input.prompt.text)
    const paths = named ? [named] : ["/root/work", "/root/log"]
    mkdirSync(to, { recursive: true })
    // docker cp reads a stopped box too.
    for (const path of paths)
      await docker(["cp", `${boxName(id)}:${path}`, to], (await settings(ctx, id)).context).catch((error) => {
        throw new Error(`Couldn't copy ${path} from the box: ${error.reason ?? error.message}`)
      })
    if (!named) {
      const row = (cells: unknown[]) => `${cells.map((cell) => `"${String(cell ?? "").replaceAll('"', '""')}"`).join(",")}\n`
      let csv = row(["number", "began", "typed into", "command", "sha256 of its output"])
      for (const [n, { at, terminal, command, hash }] of [...(await seenAll(ctx, id))].sort(([a], [b]) => a - b))
        csv += row([n, at && new Date(at).toISOString(), terminal && `t${terminal}`, command, hash])
      writeFileSync(join(to, "timeline.csv"), csv)
    }
    notice(ctx, input.sessionID, `Downloaded to ${to}`, `The user copied ${paths.join(" and ")} from the box to ${to} on their computer.`, input.delivery)
  },
})
