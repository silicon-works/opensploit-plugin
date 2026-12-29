// An engagement is a session started with the OpenSploit agent, and every session in it. The tag in its metadata names
// its box, and V2 copies a session's metadata and permissions into the sub-agents it starts and the forks it makes, so a
// fork carries on in the box its conversation used.
export const AGENT = "opensploit"

// What an engagement is offered: the box, and OpenCode's tools that change nothing on your computer. The rest is left
// out, and V2 refuses calls to tools a request doesn't offer. Your own permission settings decide whether these ask,
// and by default V2 lets web fetches through. Until the wall checks them, they can reach any address, your own network
// included.
const OFFERED = ["run", "send", "question", "subagent", "skill", "webfetch", "websearch"]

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

/** Prompt hook: a root session on our agent becomes an engagement before its first model call. */
export async function tag(ctx: any, event: { sessionID: string }) {
  const session = await ctx.session.get({ sessionID: event.sessionID })
  if (!session.parentID && session.agent === AGENT && !session.metadata?.opensploit) await hold(ctx, session, session.id)
}

// Tags a session as held to the box. A failed update fails its request, so no session in an engagement runs untagged.
async function hold(ctx: any, session: any, box: string) {
  await ctx.session.update({
    sessionID: session.id,
    metadata: { ...session.metadata, opensploit: box },
    // Code Mode doesn't work in the box. Denied, it keeps every tool direct, and V2 stops describing it to the model.
    permissions: [...(session.permissions ?? []), { action: "execute", resource: "*", effect: "deny" }],
  })
}

// The data can't close its own tag, whatever its case or spacing.
export const data = (text: string) => `<data>\n${text.replace(/<(?=\s*\/\s*data)/gi, "&lt;")}\n</data>`

/**
 * Context hook: an engagement is offered only what is above, and its sub-agents' results reach the lead as data, as
 * their text may carry a target's words. Other sessions get everything but run and send, and our agent gets nothing in
 * a session never tagged, as when it is the default agent of a headless run.
 */
export async function offer(ctx: any, event: { sessionID: string; agent: string; tools: Record<string, unknown>; messages: any[] }) {
  const engagement = await engaged(ctx, event.sessionID)
  // Only the lead starts sub-agents, though V2 lets them start their own.
  const sub = engagement && (await ctx.session.get({ sessionID: event.sessionID })).parentID
  for (const name of Object.keys(event.tools))
    if (engagement ? !OFFERED.includes(name) || (sub && name === "subagent") : name === "run" || name === "send" || event.agent === AGENT)
      delete event.tools[name]
  // Copies, as the messages may be the ones V2 keeps, and wrapping those would wrap them again on the next request.
  if (engagement)
    event.messages.forEach((message, i) => {
      if (message.metadata?.source === "subagent")
        event.messages[i] = { ...message, content: message.content.map((part: any) => (part.type === "text" ? { ...part, text: data(part.text) } : part)) }
    })
}
