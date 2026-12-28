// run: a command in the engagement's box.
import { $ } from "bun"
import { stripVTControlCharacters } from "node:util"
import { box, failed } from "./box"
import { engaged } from "./engagement"

const KEEP = 200 // output lines kept, half from the head and half from the tail
const LIMIT = 20_000 // output characters kept, the same way, when lines are long

// Head and tail of a command's output, as data.
function output(raw: string, code: number) {
  // What a terminal would show: no colours, and of a line rewritten with carriage returns, as by a progress bar, only
  // what the last one leaves. Plain index work, as a pattern can take minutes on one long line.
  const lines = stripVTControlCharacters(raw).replace(/\n$/, "").split("\n").map((line) => {
    let end = line.length
    while (line[end - 1] === "\r") end--
    return line.slice(line.lastIndexOf("\r", end - 1) + 1, end)
  })
  if (lines.length > KEEP) lines.splice(KEEP / 2, lines.length - KEEP, `[${lines.length - KEEP} lines cut]`)
  let text = lines.join("\n")
  if (text.length > LIMIT) text = `${text.slice(0, LIMIT / 2)}\n[${text.length - LIMIT} characters cut]\n${text.slice(-LIMIT / 2)}`
  // The data can't close its own tag, whatever its case or spacing.
  return `<data>\n${text.replace(/<(?=\s*\/\s*data)/gi, "&lt;")}\n</data>\nexit code ${code}`
}

export function run(ctx: any) {
  return {
    name: "run",
    description: "Run a shell command in the engagement's Kali box, in /root/work, and return its output.",
    input: {
      type: "object",
      properties: { command: { type: "string", description: "The shell command to run" } },
      required: ["command"],
    },
    options: { codemode: false },
    async execute(input: { command: string }, context: any) {
      const root = await engaged(ctx, context.sessionID)
      if (!root) throw new Error("run works only in an OpenSploit engagement.")
      const name = await box(root)
      // Each command keeps the box awake and starts in /root/work, both made again if the model removed them. Docker gives
      // the terminal no size, and tools would cut their lines at 80 columns.
      const command = `stty cols 250 rows 50; mkdir -p /root/.opensploit /root/work; touch /root/.opensploit/last-command; cd /root/work\n${input.command}`
      // A login shell in a terminal, as tmux will give: bash reads its startup files, so tools install themselves, and the
      // command's errors join its output, which leaves stderr to Docker. It starts in /root, which is always there: Docker
      // can't run anything in a folder that is gone.
      const result = await $`docker exec -t -w /root ${name} bash -lic ${command}`.quiet().nothrow()
      // Docker failed, as when the box stopped. Its warnings, like one about its own config file, fail nothing.
      const errors = result.stderr.toString().replace(/^WARNING:.*\n?/gm, "")
      if (result.exitCode && errors.trim()) throw failed(errors)
      // Marked as cut whether it was or not, so V2 never cuts it again.
      return { content: output(result.stdout.toString(), result.exitCode), metadata: { truncated: true } }
    },
  }
}
