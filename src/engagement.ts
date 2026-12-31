// An engagement is a session started with the OpenSploit agent, and every session in it. The tag in its metadata names
// its box, and V2 copies a session's metadata and permissions into the sub-agents it starts and the forks it makes, so a
// fork carries on in the box its conversation used.
import { stripVTControlCharacters } from "node:util"
import { AGENT, LISTED } from "./agents"

// OpenCode's file tools, wrapped to work on the box's files. The wrap adds this note to a tool's description, and every
// request checks it, as V2 rebuilds its tools whenever they change.
export const FILES = ["read", "write", "edit", "patch", "glob", "grep"]
export const NOTE = "\n\nIn an OpenSploit engagement, this works on the files in the Kali box, where relative paths start in /root/work and ~ is /root."

// The plugin's own tools, which only an engagement has. It is offered run as bash.
const OURS = ["run", "send", "record"]

// What an engagement is offered: the box, the record, the wrapped file tools, and OpenCode's tools that change nothing on
// your computer. The rest is left out, and V2 refuses calls to tools a request doesn't offer. Web pages are read from the
// box, where the wall is. Your own permission settings decide whether these ask, but the box's files never ask, though a
// deny in your settings still blocks them.
const OFFERED = [...OURS, "question", "subagent", "skill", "websearch", ...FILES]

/**
 * What the plugin keeps about an engagement, by its box's id: only the plugin and your commands change it. Its box's
 * network mode, and the label of the VPN file the box has, are set when the box is made and when it starts. The goal is
 * your first message naming targets.
 */
export type Settings = { scope?: string[]; barred?: string[]; goal?: string; ultra?: boolean; vpn?: string; context?: string; network?: "host" | "vpn"; tunnel?: string }
export const settings = async (ctx: any, id: string): Promise<Settings> => (await ctx.storage.get(`box:${id}`)) ?? {}
export const keep = async (ctx: any, id: string, change: Settings) => ctx.storage.set(`box:${id}`, { ...(await settings(ctx, id)), ...change })

/** The engagement's box id, which is the id of the session that started it, or undefined for any other session. */
export async function engaged(ctx: any, sessionID: string): Promise<string | undefined> {
  const session = await ctx.session.get({ sessionID })
  // A sub-agent copies the tag when it starts, so one started before its lead became an engagement has none, and a
  // client may drop one. The nearest tagged session above it then decides.
  let tagged = session
  while (!tagged.metadata?.opensploit && tagged.parentID) tagged = await ctx.session.get({ sessionID: tagged.parentID })
  const box = tagged.metadata?.opensploit
  // Held only through a session above it, it gets the tag too, so a fork of it, which has no parent, stays held.
  if (box && tagged !== session) await hold(ctx, session, box)
  return box
}

/** A session, then those that started it, up to the lead's, which you talk to. */
export async function lineage(ctx: any, sessionID: string) {
  const sessions = [await ctx.session.get({ sessionID })]
  while (sessions.at(-1).parentID) sessions.push(await ctx.session.get({ sessionID: sessions.at(-1).parentID }))
  return sessions
}

/** The engagement's box id, as engaged gives it. A root session on our agent becomes an engagement on its first use. */
export async function engage(ctx: any, sessionID: string) {
  const session = await ctx.session.get({ sessionID })
  if (!session.parentID && session.agent === AGENT && !session.metadata?.opensploit) await hold(ctx, session, session.id)
  return engaged(ctx, sessionID)
}

/**
 * Asks you before a tool call. OpenCode shows a request it doesn't know as "Call tool <action>", so the action says what
 * it does. Marked required, which auto-accept never approves, and never saved, so "always" asks again next time.
 */
export const ask = (ctx: any, context: any, action: string, resources: string[]) =>
  ctx.permission.assert({
    sessionID: context.sessionID,
    agent: context.agent,
    action,
    resources,
    metadata: { required: true, opensploit: true },
    source: { type: "tool", messageID: context.messageID, id: context.id },
  })

/** A message from the plugin, shown as one line. It reaches the agent at its next step and wakes none. */
export const notice = (ctx: any, sessionID: string, description: string, text: string, delivery?: unknown) =>
  ctx.session.synthetic({ sessionID, description, text, resume: false, delivery }).catch(() => {}) // the session was deleted

// Tags a session as held to the box. A failed update fails its request, so no session in an engagement runs untagged.
async function hold(ctx: any, session: any, box: string) {
  await ctx.session.update({
    sessionID: session.id,
    metadata: { ...session.metadata, opensploit: box },
    // Code Mode doesn't work in the box. Denied, it keeps every tool direct, and V2 stops describing it to the model.
    permissions: [...(session.permissions ?? []), { action: "execute", resource: "*", effect: "deny" }],
  })
}

// What ultrasploit has the lead do, an instruction of its session, as V2 keeps those through compaction and forks and says
// when one ends. Its sub-agents aren't told: each has a task of its own to stop at.
const ULTRA =
  "Ultrasploit is on: don't stop to ask the user anything. Choose what you would recommend, say what you chose, and carry on until the goal is met or nothing is left to try."

/**
 * /ultrasploit: turns it on for an engagement, or off, as does the word in a message, only on. The agent then works on
 * without asking you questions, and what your settings have OpenCode ask about is allowed. Leaving the scope and using
 * your files still ask.
 */
export const ultrasploit = (ctx: any) => ({
  name: "ultrasploit",
  description: "have the agent work on without asking you questions, or stop that",
  async execute(input: any, id: string) {
    await ultra(ctx, id, input.sessionID, !(await settings(ctx, id)).ultra, input.delivery)
  },
})

export async function ultra(ctx: any, id: string, sessionID: string, on: boolean, delivery?: unknown) {
  if (on === !!(await settings(ctx, id)).ultra) return
  await keep(ctx, id, { ultra: on })
  const entry = { sessionID: (await lineage(ctx, sessionID)).at(-1).id, key: "ultrasploit" }
  await (on ? ctx.session.instructions.entry.put({ ...entry, value: ULTRA }) : ctx.session.instructions.entry.remove(entry))
  notice(ctx, sessionID, `Ultrasploit ${on ? "on: no more questions" : "off"}`, `The user turned ultrasploit ${on ? "on" : "off"}.`, delivery)
}

/**
 * Permission hook: in ultrasploit, what your settings would have OpenCode ask about is allowed, and a question to you is
 * refused. Refused, not left out of the offer, as a change to the tools would lose the model's cached context.
 */
export async function unasked(ctx: any, event: any) {
  const question = event.action === "question"
  if ((event.effect !== "ask" && !question) || event.metadata?.opensploit) return
  const id = await engaged(ctx, event.sessionID)
  if (id && (await settings(ctx, id)).ultra) Object.assign(event, question ? { effect: "deny", message: ULTRA } : { effect: "allow" })
}

/** Text cut to a length, marked as cut. */
export const cut = (text: string, most: number) => (text.length > most ? `${text.slice(0, most)}…` : text)

// The data can't close its own tag, whatever its case or spacing.
export const data = (text: string) => `<data>\n${text.replace(/<(?=\s*\/\s*data)/gi, "&lt;")}\n</data>`

/**
 * Text as a terminal leaves it, for the model to read and proofs to quote: without colours or other control codes, with
 * Windows line ends, and of a line rewritten with carriage returns, as by a progress bar, only what the last one left.
 */
export const plain = (text: string) =>
  stripVTControlCharacters(text)
    .split("\n")
    .map((line) => {
      const ended = line.replace(/\r+$/, "")
      return ended.slice(ended.lastIndexOf("\r") + 1).replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "")
    })
    .join("\n")

const asData = (parts: any[]) => parts.map((part) => (part.type === "text" ? { ...part, text: data(part.text) } : part))
// A tool's result with a target's words tagged as data. V2 hands it to the model as one text, as parts when there are
// images or several, or as an error, whose message can quote a file, as edit's does when the text to replace nearly
// matches.
function asResult(name: string, result: any) {
  const { type, value } = result
  // Your answers and skills aren't a target's words.
  if (name === "question" || name === "skill") return result
  // A terminal's text ends with our line about its command, which stays outside the tags, and its errors are ours.
  const terminal = name === "bash" || name === "send"
  if (type === "text") {
    const end = terminal ? value.lastIndexOf("\n") : value.length
    return { type, value: data(value.slice(0, end)) + value.slice(end) }
  }
  if (type === "content") return { type, value: asData(value) }
  if (type === "error" && !terminal && typeof value?.error?.message === "string")
    return { type, value: { ...value, error: { ...value.error, message: data(value.error.message) }, content: asData(value.content ?? []) } }
  return result
}

// How a compaction begins each message it keeps as text.
const KEPT = "\\[(?:(?:User|Assistant|Assistant tool call|Tool result|Tool error|Synthetic context|Shell)\\]: |Skill activated: )"
/** Output none of whose lines can pass for the start of such a message. */
export const unlikeKept = (text: string) => text.replace(new RegExp(`^(?=${KEPT})`, "gm"), " ")
// What a compaction kept, with its tools' and sub-agents' results, now only text, tagged too, but not your answers and
// skills.
function asKept(text: string) {
  if (!text.startsWith("<conversation-checkpoint>")) return text
  const parts = text.split(new RegExp(`\\n(?=${KEPT}|</recent-context>)`))
  return parts
    .map((part, i) => {
      const start = /^\[Tool result\]: |^\[Synthetic context\]: (?=<background-result kind="subagent")/.exec(part)?.[0]
      return start && !/^\[Assistant tool call\]: (question|skill)\(/.test(parts[i - 1] ?? "") ? start + data(part.slice(start.length)) : part
    })
    .join("\n")
}

/**
 * Context hook: an engagement is offered only what is above, and a file tool only while its wrap holds. Its tools' and
 * sub-agents' results reach the model as data, as they may carry a target's words. Other sessions get everything but
 * our tools, with OpenCode's file tools as they were, and our agents get nothing in a session never tagged, as when the
 * lead is the default agent of a headless run.
 */
export async function offer(ctx: any, event: { sessionID: string; agent: string; tools: Record<string, any>; messages: any[] }) {
  if (!(await engaged(ctx, event.sessionID))) {
    for (const [name, tool] of Object.entries(event.tools))
      if (OURS.includes(name) || event.agent.startsWith(AGENT)) delete event.tools[name]
      else if (FILES.includes(name)) {
        tool.description = tool.description?.replace(NOTE, "")
        delete tool.input?.properties?.host
      }
    return
  }
  // Only the lead asks you, or starts sub-agents, though V2 lets those start their own.
  const sub = (await ctx.session.get({ sessionID: event.sessionID })).parentID
  for (const [name, tool] of Object.entries(event.tools)) {
    const lost = FILES.includes(name) && !tool.description?.includes(NOTE)
    if (!OFFERED.includes(name) || lost || (sub && ["subagent", "question"].includes(name))) delete event.tools[name]
    // In place of V2's list, which your own rules, as they come after a plugin's, may fill with OpenCode's agents.
    else if (name === "subagent") tool.description = tool.description.split("\n\nAvailable subagents:")[0] + LISTED
  }
  if (event.tools.run) event.tools.bash = event.tools.run
  delete event.tools.run
  // Copies, as the messages may be the ones V2 keeps, and wrapping those would wrap them again on the next request.
  event.messages.forEach((message, i) => {
    if (message.metadata?.source === "subagent") event.messages[i] = { ...message, content: asData(message.content) }
    else if (message.role === "user")
      event.messages[i] = { ...message, content: message.content.map((part: any) => (part.type === "text" ? { ...part, text: asKept(part.text) } : part)) }
    else if (message.role === "tool")
      event.messages[i] = { ...message, content: message.content.map((part: any) => (part.type === "tool-result" ? { ...part, result: asResult(part.name, part.result) } : part)) }
  })
}
