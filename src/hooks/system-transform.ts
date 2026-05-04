/**
 * experimental.chat.system.transform hook.
 *
 * Injects engagement state into every agent's system prompt on every LLM
 * turn so sub-agents always see the latest state — including discoveries
 * made by sibling sub-agents in parallel — and so the state survives any
 * compaction without separate replay logic.
 *
 * What gets appended to the system prompt:
 *   - Session working directory path (the agent's only legal write location)
 *   - Delegation guidance (whether the agent can spawn sub-agents)
 *   - Full engagement state YAML (target, ports, creds, vulns, attack plan)
 */

import { getEngagementStateForInjection } from "../tools/engagement-state.js"
import { getRootSession, isLeafSubagent, hydrateHierarchy } from "../session/hierarchy.js"
import * as SessionDirectory from "../session/directory.js"
import { createLog } from "../util/log.js"

const log = createLog("hook.system-transform")

/**
 * Minimal SDK shape used to look up a session's parentID after process
 * restart. Typed loosely so we don't leak the full opencode SDK surface
 * into every consumer of this hook.
 */
export interface SessionLookupClient {
  session: {
    get: (options: { path: { id: string }; throwOnError?: boolean }) => Promise<{ data?: { parentID?: string | null } } | undefined>
  }
}

export async function systemTransformHook(
  input: { sessionID?: string; model: any },
  output: { system: string[] },
  client?: SessionLookupClient,
): Promise<void> {
  try {
    if (!input.sessionID) return

    // Hydrate the hierarchy map from the DB if this session isn't known
    // (e.g., resumed sub-agent after a `bun run dev` restart). Without
    // this, the Delegation block would tell a depth-2+ leaf "you can
    // spawn pentest/*" because the in-memory map shows no parent.
    if (client) {
      await hydrateHierarchy(input.sessionID, async (id) => {
        const r = await client.session
          .get({ path: { id }, throwOnError: false })
          .catch(() => undefined)
        return r?.data ?? undefined
      })
    }

    const rootSessionID = getRootSession(input.sessionID)

    // Session dir is always injected first so the agent knows its workspace
    // from message one, even before any engagement state has been written.
    const parts: string[] = []
    const sessionDir = SessionDirectory.get(rootSessionID)
    parts.push(
      `## Session Working Directory\n` +
      `${sessionDir}\n\n` +
      `This is your sole legal write location. ALL files you create — scans, ` +
      `dumps, scripts, payloads, reverse shells, HTTP servers, findings — go here. ` +
      `Use \`/session/...\` virtual paths in tool arguments (they translate to ` +
      `${sessionDir}/...). For raw bash, \`cd ${sessionDir}\` first; do NOT run ` +
      `commands from \`/tmp\` or any other location.`
    )

    // Delegation guidance — tells the agent whether it can spawn further
    // pentest/* sub-agents. Re-injected every turn so the information
    // survives compaction. The actual spawn enforcement lives in the
    // permission rules built by tool/task.ts.
    if (isLeafSubagent(input.sessionID)) {
      parts.push(
        `## Delegation\n` +
        `You are a leaf agent — your direct parent is itself a sub-agent, so ` +
        `standard pentest/* spawns are denied. EXCEPTION: you may delegate a ` +
        `single tool call to pentest/tool-runner via ` +
        `Task(subagent_type="pentest/tool-runner", prompt="…") for context ` +
        `isolation (e.g., a noisy nmap scan, a verbose hashcat session). For ` +
        `anything else, work within your context or return findings to your ` +
        `parent so they can re-orchestrate.`
      )
    } else {
      parts.push(
        `## Delegation\n` +
        `You CAN spawn pentest/* sub-agents for focused sub-tasks. Use ` +
        `Task(subagent_type="pentest/<name>", prompt="…"). Sub-agents you ` +
        `spawn become leaves — they cannot recurse on standard pentest/*, ` +
        `but they can delegate single tool calls to pentest/tool-runner. ` +
        `Give them complete task context up front.`
      )
    }

    // Engagement state (ports, creds, vulns, attack plan, failed attempts).
    // The state.yaml's `objective` field is engagement-wide context, not a
    // per-agent objective — per-agent objectives live in the conversation
    // (master's user prompt, sub-agent's session.objective). The agent reads
    // the engagement-level objective inline as one field in the YAML below.
    const engagementState = await getEngagementStateForInjection(rootSessionID)
    if (engagementState) {
      parts.push(engagementState)
    }

    output.system.push(parts.join("\n\n"))
    log.info("injected system context", {
      sessionID: input.sessionID.slice(-8),
      rootSessionID: rootSessionID.slice(-8),
      hasEngagementState: !!engagementState,
    })
  } catch (error) {
    log.error("hook failed, proceeding without modification", {
      error: error instanceof Error ? error.message : String(error),
    })
  }
}
