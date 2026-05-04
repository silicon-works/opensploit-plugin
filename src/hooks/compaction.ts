/**
 * experimental.session.compacting hook
 *
 * Injects the engagement state YAML (ports, credentials, vulnerabilities,
 * attack plan, failed attempts) into the compaction prompt so the summarizer
 * preserves discoveries verbatim instead of paraphrasing them away.
 *
 * Per-agent objective and todos are NOT injected here — they live in the DB
 * and are injected app-side (each agent's `session.objective` for sub-agents
 * and that agent's todos via Todo.get). state.yaml is engagement-wide
 * context, not anyone's per-agent objective.
 */

import { getEngagementStateForInjection } from "../tools/engagement-state.js"
import { getRootSession } from "../session/hierarchy.js"
import { createLog } from "../util/log.js"

const log = createLog("hook.compaction")

export async function compactionHook(
  input: { sessionID: string },
  output: { context: string[]; prompt?: string },
): Promise<void> {
  try {
    const rootSessionID = getRootSession(input.sessionID)

    const engagementState = await getEngagementStateForInjection(rootSessionID)
    if (engagementState) {
      output.context.push(
        `ENGAGEMENT STATE — PRESERVE ALL DISCOVERIES:\n` +
        `The following contains ALL discoveries made during this penetration test. ` +
        `This data MUST be preserved in the summary — losing it means re-scanning ` +
        `targets and losing credentials, vulnerabilities, and attack progress.\n\n` +
        engagementState
      )
    }

    log.info("injected compaction context", {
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
