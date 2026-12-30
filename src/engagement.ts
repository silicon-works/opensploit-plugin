// An engagement is a session started with the OpenSploit agent, and every session in it. The tag in its metadata names
// its box, and V2 copies a session's metadata and permissions into the sub-agents it starts and the forks it makes, so a
// fork carries on in the box its conversation used.
import { stripVTControlCharacters } from "node:util"

export const AGENT = "opensploit"

// OpenCode's file tools, wrapped to work on the box's files. The wrap adds this note to a tool's description, and every
// request checks it, as V2 rebuilds its tools whenever they change.
export const FILES = ["read", "write", "edit", "patch", "glob", "grep"]
export const NOTE = "\n\nIn an OpenSploit engagement, this works on the files in the Kali box, where relative paths start in /root/work and ~ is /root."

// The plugin's own tools, which only an engagement has.
const OURS = ["run", "send", "record"]

// What an engagement is offered: the box, the record, the wrapped file tools, and OpenCode's tools that change nothing on
// your computer. The rest is left out, and V2 refuses calls to tools a request doesn't offer. Your own permission
// settings decide whether these ask, but the box's files never ask, though a deny in your settings still blocks them. By
// default V2 lets web fetches through, and the wall keeps them to the internet and the scope.
const OFFERED = [...OURS, "question", "subagent", "skill", "webfetch", "websearch", ...FILES]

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
// A tool's result as V2 hands it to the model: one text, parts when there are images or several, or an error, whose
// message can quote a file, as edit's does when the text to replace nearly matches.
function asResult(result: any) {
  const { type, value } = result
  if (type === "text") return { type, value: data(String(value)) }
  if (type === "content") return { type, value: asData(value) }
  if (type === "error" && typeof value?.error?.message === "string")
    return { type, value: { ...value, error: { ...value.error, message: data(value.error.message) }, content: asData(value.content ?? []) } }
  return result
}
// Results that aren't a target's words: your answers and skills. run and send tag their own output.
const UNTAGGED = ["question", "skill", "run", "send"]

/**
 * Context hook: an engagement is offered only what is above, and a file tool only while its wrap holds. Its tools' and
 * sub-agents' results reach the model as data, as they may carry a target's words. Other sessions get everything but
 * our tools, with OpenCode's file tools as they were, and our agent gets nothing in a session never tagged, as when it
 * is the default agent of a headless run.
 */
export async function offer(ctx: any, event: { sessionID: string; agent: string; tools: Record<string, any>; messages: any[] }) {
  const engagement = await engaged(ctx, event.sessionID)
  // Only the lead starts sub-agents, though V2 lets them start their own.
  const sub = engagement && (await ctx.session.get({ sessionID: event.sessionID })).parentID
  for (const [name, tool] of Object.entries(event.tools)) {
    const lost = FILES.includes(name) && !tool.description?.includes(NOTE)
    if (engagement ? !OFFERED.includes(name) || lost || (sub && name === "subagent") : OURS.includes(name) || event.agent === AGENT)
      delete event.tools[name]
    else if (!engagement && FILES.includes(name)) {
      tool.description = tool.description?.replace(NOTE, "")
      delete tool.input?.properties?.host
    }
  }
  // Copies, as the messages may be the ones V2 keeps, and wrapping those would wrap them again on the next request.
  if (engagement)
    event.messages.forEach((message, i) => {
      if (message.metadata?.source === "subagent") event.messages[i] = { ...message, content: asData(message.content) }
      else if (message.role === "tool")
        event.messages[i] = { ...message, content: message.content.map((part: any) => (part.type === "tool-result" && !UNTAGGED.includes(part.name) ? { ...part, result: asResult(part.result) } : part)) }
    })
}
