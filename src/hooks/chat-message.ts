/**
 * chat.message hook
 *
 * Detects the "ultrasploit" keyword in user messages and ENABLES auto-approve
 * mode. The mode is disabled via the `/ultrasploit` TUI command, never via
 * keyword (avoids ambiguous phrases like "ultrasploit, no questions please"
 * accidentally toggling it off).
 *
 * IMPORTANT: this hook does NOT strip the keyword from output.parts. After
 * this hook returns, opencode persists `parts` to storage (sessions.updatePart).
 * Mutating text here would erase the word from the user's UI message — they
 * type "ultrasploit pentest 10.10.10.5" and see only "pentest 10.10.10.5",
 * which feels broken.
 *
 * The keyword strip for the LLM (so the model doesn't fixate on a word
 * that means something only to opensploit) lives in the
 * `experimental.chat.messages.transform` hook (chat-messages-transform.ts).
 * That hook fires when messages are about to be sent to the model and
 * mutations are in-transit (not stored), so the UI keeps the original text.
 */

import { setUltrasploit, isUltrasploitEnabled } from "./ultrasploit.js"
import { createLog } from "../util/log.js"

const log = createLog("hook.chat-message")

// Non-`g` regex for detection — no `lastIndex` state to track across calls.
const KEYWORD_REGEX = /\bultrasploit\b/i

export async function chatMessageHook(
  input: {
    sessionID: string
    agent?: string
    model?: { providerID: string; modelID: string }
    messageID?: string
    variant?: string
  },
  output: { message: any; parts: any[] },
): Promise<void> {
  try {
    // The keyword in any user message ENABLES the mode. Disabling is done
    // explicitly via the TUI `/ultrasploit` toggle (see TUI command in
    // src/tui-rainbow.ts) — disable-by-keyword was too easy to trigger
    // accidentally with phrases like "ultrasploit, no questions please".
    const hasKeyword = output.parts.some(
      (p: any) => p.type === "text" && typeof p.text === "string" && KEYWORD_REGEX.test(p.text),
    )
    if (!hasKeyword) return

    if (!isUltrasploitEnabled()) {
      setUltrasploit(true)
      log.info("ultrasploit mode activated", { sessionID: input.sessionID })
    }

    // Intentionally NOT stripping output.parts — see module docstring.
    // The strip happens in chat-messages-transform.ts for LLM-bound messages only.
  } catch (error) {
    log.error("hook failed, proceeding without modification", {
      error: error instanceof Error ? error.message : String(error),
    })
  }
}
