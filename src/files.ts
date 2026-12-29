// OpenCode's file tools in an engagement work on the box's files. read, write, edit and patch run V2's own tool on copies
// of box files in a private folder here, and changes are copied back; glob and grep run ripgrep in the box. With
// host: true a call works on your computer instead, and asks you first, even under auto-accept. Any other file request on
// your computer from an engagement is denied, so a wrap that is lost fails closed.
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { basename, dirname, join, posix, relative, resolve, sep } from "node:path"
import { box, inside } from "./box"
import { engaged, FILES, NOTE } from "./engagement"

const WORK = "/root/work" // the box's working folder
// OpenCode's folder for tool output too long to show, which the model reads back where it is.
const OUTPUTS = join(process.env.XDG_DATA_HOME || join(homedir(), ".local", "share"), "opencode", "tool-output")
const ACTIONS = ["read", "edit", "glob", "grep", "external_directory"] // what OpenCode's file tools ask for
const copies = new Map<string, string>() // each box call's copy folder, by call
const passed = new Set<string>() // calls left to your own permission settings: host calls you approved, and the exceptions
const changing = new Map<string, Promise<unknown>>() // each box's latest change to its files
// A call by its session too, as some providers number calls the same way in every session.
const key = (sessionID: string, id: string) => `${sessionID} ${id}`

// Prints f and the file's bytes, or d and the folder's entries, or nothing when the path doesn't exist. A file that
// can't be read fails with the reason, for the model.
const GET = String.raw`
if [ -d "$1" ]; then printf d; cd -- "$1" && find . -mindepth 1 -maxdepth 1 -printf '%y %f\0' || exit 3
elif [ -f "$1" ] && [ "$(stat -L -c %s -- "$1")" -le 10000000 ]; then printf f; cat -- "$1" || exit 3
elif [ -e "$1" ]; then echo "$1 is not a file of at most 10 MB. Use run to look into it." >&2; exit 3
fi`

// Runs ripgrep where V2 runs it, in the folder or beside the file, and prints that folder, then the first $2 lines that
// match $3: grep's JSON has lines other than matches. As bytes, as names and text needn't be UTF-8.
const SEARCH = String.raw`
if [ -d "$1" ]; then cd -- "$1" || exit 3; t=.
elif [ -e "$1" ]; then cd -- "$(dirname -- "$1")" || exit 3; t=$(basename -- "$1")
else echo "Search path does not exist: $1" >&2; exit 3; fi
max=$2 keep=$3; shift 3
pwd
timeout 30 rg "$@" "$t" | LC_ALL=C grep -a -m "$max" -e "$keep"
[ "$PIPESTATUS" != 124 ] || { echo "Search timed out after 30 seconds. Consider using a more specific path or pattern." >&2; exit 3; }`

// A box path: relative paths start in the working folder, and ~ is the box's home.
const boxPath = (path: string) => posix.resolve(WORK, path.replace(/^~(?=\/|$)/, "/root"))
const within = (folder: string, path: string) => path === folder || path.startsWith(folder + sep)
const notice = (shown: number) => `(Results are truncated: showing first ${shown} results. Consider using a more specific path or pattern.)`

/** Wraps OpenCode's file tools. One V2 changed so it can't be wrapped keeps no note, and engagements aren't offered it. */
export function wrap(ctx: any, tools: any) {
  // V2's inputs are Effect schemas, which this plugin can't build, so host reuses edit's optional boolean.
  const flag = tools.get("edit")?.input?.fields?.replaceAll
  for (const name of FILES)
    tools.update(name, (tool: any) => {
      // A throw here would stop the whole plugin. patch takes GPT's raw text, which fills its only parameter.
      try {
        const host = flag.annotate({ description: "In an OpenSploit engagement, true works on the user's computer instead of the box, and asks the user each time." })
        if (name !== "patch") tool.input = tool.input.mapFields((fields: any) => ({ ...fields, host }))
      } catch {
        return
      }
      const original = tool.execute
      tool.description += NOTE
      tool.execute = (input: any, context: any) => execute(ctx, name, original, input, context)
    })
}

async function execute(ctx: any, tool: string, original: any, input: any, context: any) {
  const { host, ...rest } = input
  const id = await engaged(ctx, context.sessionID)
  if (!id) return original(rest, context)
  if (host) {
    const path = resolve(ctx.location.directory, (rest.path ?? ".").replace(/^~(?=\/|$)/, homedir()))
    // OpenCode shows a request it doesn't know as "Call tool <action>", so the action names the file. Marked required,
    // which auto-accept never approves, and never saved, so "always" asks again next time.
    await ctx.permission.assert({
      sessionID: context.sessionID,
      agent: context.agent,
      action: `${tool === "glob" || tool === "grep" ? "search" : tool} ${path} on your computer`,
      resources: [path],
      metadata: { required: true, opensploit: "host" },
      source: { type: "tool", messageID: context.messageID, id: context.id },
    })
    // V2 gets the path you approved, as it could resolve the model's from another folder.
    return pass(original, { ...rest, path }, context)
  }
  const path = boxPath(rest.path ?? ".")
  // A skill's files and OpenCode's saved output are read where OpenCode keeps them, which changes nothing. Only read:
  // other sessions' output is there too, under names that can't be guessed.
  if (tool === "read" && (rest.path.startsWith("skill://") || within(OUTPUTS, path))) return pass(original, rest, context)
  const name = await box(id)
  if (tool === "glob" || tool === "grep") return search(ctx, name, tool, rest, path)
  if (tool === "read") return copied(ctx, name, tool, original, rest, context)
  // One change at a time, so two edits to a file can't undo each other. The queue keeps none of their results.
  const turn = (changing.get(name) ?? Promise.resolve()).then(() => copied(ctx, name, tool, original, rest, context))
  changing.set(name, turn.then(() => {}, () => {}))
  return turn
}

async function pass(original: any, input: any, context: any) {
  const id = key(context.sessionID, context.id)
  passed.add(id)
  try {
    return await original(input, context)
  } finally {
    passed.delete(id)
  }
}

// Paths in your home or project folder are your computer's, which the box doesn't have, unless the box's own folders
// are in that folder too, as when you work as root in /root.
function inBox(ctx: any, tool: string, path: string) {
  if ([ctx.location.directory, homedir()].some((folder) => !within(folder, WORK) && within(folder, path)))
    throw new Error(
      `${path} is on the user's computer, and ${tool} works on the box's files.` +
        (tool === "patch" ? "" : ` To use it there, call ${tool} with host: true, which asks the user.`),
    )
  return path
}

/** Runs V2's own tool on copies of box files, then copies back what it made, changed or deleted. */
async function copied(ctx: any, name: string, tool: string, original: any, input: any, context: any) {
  // mkdtemp makes it private, and its real path is the one V2 compares, as V2 doesn't follow links.
  const folder = realpathSync(mkdtempSync(join(tmpdir(), "opensploit-copy-")))
  // Copies to change end in the folder's random name, so no formatter of yours matches one and runs on the box's files.
  const end = tool === "read" ? "" : `.${basename(folder)}`
  // V2 may name a copy relative to your project, or on Windows with /, or in JSON with each \ doubled.
  const forms = [folder, relative(ctx.location.directory, folder)].flatMap((form) => [form, form.replaceAll("\\", "/"), JSON.stringify(form).slice(1, -1)])
  const hide = (text: string) => [...forms, end].reduce((shown, form) => (form ? shown.replaceAll(form, "") : shown), text)
  const id = key(context.sessionID, context.id)
  copies.set(id, folder)
  try {
    const paths = new Set<string>()
    const local = (path: string) => {
      const target = inBox(ctx, tool, boxPath(path))
      paths.add(target)
      return folder + target + end
    }
    const changed =
      tool === "patch"
        ? { patchText: input.patchText.replace(/^([^\S\n]*\*\*\* (?:Add File|Delete File|Update File|Move to): )(.+?)[^\S\n]*$/gm, (_: string, head: string, path: string) => head + local(path.trim())) }
        : { ...input, path: local(input.path) }
    const fetched = new Map<string, Buffer>() // by box path
    for (const path of paths) {
      const out = (await inside(name, GET, [path])).stdout
      const copy = folder + path + end
      const kind = out.subarray(0, 1).toString()
      const body = out.subarray(1)
      // Its folder even when it is missing, or V2's read would name the copy folder as the nearest one that exists.
      mkdirSync(dirname(copy), { recursive: true })
      if (kind === "f") {
        writeFileSync(copy, body)
        fetched.set(path, body)
      } else if (kind === "d") {
        mkdirSync(copy, { recursive: true })
        // Its entries, empty, so V2's own read lists them as it lists yours. Names that aren't UTF-8 may list as one.
        if (tool === "read")
          for (const entry of body.toString().split("\0"))
            if (entry[0] === "d") mkdirSync(join(copy, entry.slice(2)), { recursive: true })
            else if (entry[0] === "f" || entry[0] === "l") writeFileSync(join(copy, entry.slice(2)), "")
      }
    }
    try {
      return JSON.parse(hide(JSON.stringify(await original(changed, context))))
    } catch (error: any) {
      // V2 knows some failures by their kind, as when you say no to a prompt, so those pass as they are when they can.
      const message = String(error?.message ?? error)
      throw hide(message) === message ? error : new Error(hide(message))
    } finally {
      // Even after a failure: a patch that failed partway has changed some files.
      if (tool !== "read") {
        for (const file of readdirSync(folder, { recursive: true }) as string[]) {
          const copy = join(folder, file)
          if (!file.endsWith(end) || !statSync(copy).isFile()) continue
          const path = `/${file.slice(0, -end.length).split(sep).join("/")}`
          const bytes = readFileSync(copy)
          if (!fetched.get(path)?.equals(bytes)) await inside(name, 'mkdir -p -- "$(dirname -- "$1")" && cat > "$1" || exit 3', [path], bytes)
        }
        for (const path of fetched.keys()) if (!existsSync(folder + path + end)) await inside(name, 'rm -f -- "$1" || exit 3', [path])
      }
    }
  } finally {
    copies.delete(id)
    rmSync(folder, { recursive: true, force: true })
  }
}

/** glob and grep in the box, shown as V2 shows them, with absolute box paths and paths relative to /root/work. */
async function search(ctx: any, name: string, tool: string, input: any, path: string) {
  inBox(ctx, tool, path)
  const limit = input.limit ?? 100
  const args =
    tool === "glob"
      ? // A later glob wins, so hidden files are left out after the pattern lets them in.
        ["--no-config", "--files", "--no-messages", ...(input.hidden ? ["--hidden"] : []), `--glob=${input.pattern}`, ...(input.hidden ? [] : ["--glob=!**/.*"]), "--glob=!**/.git/**", "--"]
      : [
          "--no-config", "--json", "--hidden", "--no-messages",
          ...(input.literal ? ["--fixed-strings"] : []),
          ...(input.caseSensitive === false ? ["--ignore-case"] : []),
          ...(input.include ? [`--glob=${input.include}`] : []),
          "--glob=!**/.git/**", "--", input.pattern,
        ]
  const { stdout, errors } = await inside(name, SEARCH, [path, String(limit + 1), tool === "glob" ? "" : '^{"type":"match"', ...args])
  const [cwd, ...lines] = stdout.toString().split("\n").filter(Boolean)
  // A bad pattern or glob prints only ripgrep's error.
  if (!lines.length && errors) throw new Error(errors)
  const truncated = lines.length > limit
  const full = (file: string) => posix.join(cwd!, file)
  if (tool === "glob") {
    const files = lines.slice(0, limit).map(full)
    return {
      output: files.map((file) => ({ path: posix.relative(WORK, file), type: "file" })),
      content: [...(files.length ? files : ["No files found"]), ...(truncated ? ["", notice(files.length)] : [])].join("\n"),
      metadata: { count: files.length, truncated },
    }
  }
  // ripgrep gives text that isn't UTF-8 as base64 bytes.
  const raw = (data: any) => (data.text === undefined ? Buffer.from(data.bytes, "base64") : Buffer.from(data.text))
  const matches = lines.slice(0, limit).map((line) => {
    const { data } = JSON.parse(line)
    const bytes = raw(data.lines)
    const text = bytes.toString()
    // A long line shows 2000 characters around its first match, which ripgrep places in bytes.
    const at = bytes.subarray(0, data.submatches[0]?.start ?? 0).toString().length
    const start = Math.max(0, Math.min(at - 1000, text.length - 2000))
    return {
      file: full(raw(data.path).toString()),
      line: data.line_number,
      offset: data.absolute_offset,
      text: text.length <= 2000 ? text : (start ? "..." : "") + text.slice(start, start + 2000) + (start + 2000 < text.length ? "..." : ""),
      submatches: data.submatches.slice(0, 100).map((s: any) => ({ text: raw(s.match).toString(), start: s.start, end: s.end })),
    }
  })
  // Whole matches, up to the 50 KB OpenCode keeps of a tool's output.
  const shown = [matches.length ? `Found ${matches.length} matches` : "No matches found"]
  const budget = 50 * 1024 - Buffer.byteLength(`\n\n${notice(matches.length)}`)
  let size = Buffer.byteLength(shown[0]!)
  let count = 0
  for (const match of matches) {
    const n = match.submatches.length
    const note = n > 1 && match.text.length > 2000 ? ` (${n < 100 ? n : "100+"} matches, showing the first)` : ""
    const next = [
      ...(match.file === matches[count - 1]?.file ? [] : [...(count ? [""] : []), `${match.file}:`]),
      `  Line ${match.line}${note}: ${match.text}`,
    ]
    const bytes = next.reduce((total, line) => total + Buffer.byteLength(line) + 1, 0)
    if (size + bytes > budget) break
    size += bytes
    shown.push(...next)
    count++
  }
  const cut = truncated || count < matches.length
  if (cut) shown.push("", notice(count))
  return {
    output: matches.map(({ file, ...match }) => ({ entry: { path: posix.relative(WORK, file), type: "file" }, ...match })),
    content: shown.join("\n"),
    metadata: { matches: matches.length, truncated: cut },
  }
}

/**
 * Permission hook: host access always asks, and an engagement's file requests on your computer are denied unless they
 * are a box call's own copies, a host call you approved, or an exception.
 */
export async function evaluate(ctx: any, event: any) {
  if (event.metadata?.opensploit === "host") {
    if (event.effect !== "deny") event.effect = "ask"
    return
  }
  const call = key(event.sessionID, event.source?.id)
  if (!ACTIONS.includes(event.action) || passed.has(call)) return
  const folder = copies.get(call)
  // Relative paths are in the project.
  if (folder && event.resources.every((item: string) => within(folder, resolve(ctx.location.directory, item))))
    event.effect = "allow"
  else if (folder || (await engaged(ctx, event.sessionID))) {
    event.effect = "deny"
    event.message = "This engagement can't use files on the user's computer this way. The file tools work on the box's files, or, with host: true, on the user's computer after asking."
  }
}
