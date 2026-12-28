// An engagement is a session started with the OpenSploit agent, and every session in it: V2 copies a session's metadata
// and permissions into the sub-agents it starts and the forks it makes. Its top session's id names its box, so a fork,
// which has no parent, is an engagement of its own.
export const AGENT = "opensploit"

// What an engagement is offered: the box, and OpenCode's tools that never touch your computer. The rest is left out, and
// V2 refuses calls to tools a request doesn't offer. Your own permission settings still decide whether these ask. Web
// fetches wait for the wall, which checks every address they reach: V2 follows redirects without asking.
const OFFERED = ["run", "question", "subagent", "websearch"]

/** The engagement's root session id, or undefined for any other session. */
export async function engaged(ctx: any, sessionID: string): Promise<string | undefined> {
  const session = await ctx.session.get({ sessionID })
  // A session is held to the box when it or any session above it carries the tag. A sub-agent copies the tag when it
  // starts, so one started before its lead became an engagement has none, and a parent may lose its own. The top
  // session decides which box.
  let top = session
  let tagged = Boolean(session.metadata?.opensploit)
  while (top.parentID) {
    top = await ctx.session.get({ sessionID: top.parentID })
    tagged ||= Boolean(top.metadata?.opensploit)
  }
  if (!tagged) return
  // Held only through a session above it, it gets the tag too, so a fork of it, which has no parent, stays held.
  if (!session.metadata?.opensploit) await hold(ctx, session)
  return top.id
}

/** Prompt hook: a root session on our agent becomes an engagement before its first model call. */
export async function tag(ctx: any, event: { sessionID: string }) {
  const session = await ctx.session.get({ sessionID: event.sessionID })
  if (!session.parentID && session.agent === AGENT && !session.metadata?.opensploit) await hold(ctx, session)
}

// Tags a session as held to the box. A failed update fails its request, so no session in an engagement runs untagged.
async function hold(ctx: any, session: any) {
  await ctx.session.update({
    sessionID: session.id,
    metadata: { ...session.metadata, opensploit: true },
    // Neither works in the box. Denied, Code Mode keeps every tool direct, and V2 stops describing it and the skills to
    // the model.
    permissions: [
      ...(session.permissions ?? []),
      { action: "execute", resource: "*", effect: "deny" },
      { action: "skill", resource: "*", effect: "deny" },
    ],
  })
}

/**
 * Context hook: an engagement is offered only what is above. Other sessions get everything but run, and our agent gets
 * nothing in a session never tagged, as when it is the default agent of a headless run.
 */
export async function offer(ctx: any, event: { sessionID: string; agent: string; tools: Record<string, unknown> }) {
  const engagement = await engaged(ctx, event.sessionID)
  for (const name of Object.keys(event.tools))
    if (engagement ? !OFFERED.includes(name) : name === "run" || event.agent === AGENT) delete event.tools[name]
}
