/**
 * Strips the "ultrasploit" keyword from messages going to the LLM, leaving
 * the persisted message (visible in the UI) intact. Activation is handled in
 * chat.message; mutating text there would erase the word from history too,
 * because parts are persisted right after that hook fires.
 */

import { createLog } from "../util/log.js"

const log = createLog("hook.chat-messages-transform")

const KEYWORD = "ultrasploit"
const KEYWORD_PATTERN = `\\b${KEYWORD}\\b`

export async function chatMessagesTransformHook(
  _input: {},
  output: {
    messages: Array<{
      info: { role?: string; [k: string]: unknown }
      parts: Array<{ type?: string; text?: string; [k: string]: unknown }>
    }>
  },
): Promise<void> {
  try {
    let stripped = 0
    for (const message of output.messages ?? []) {
      // Skip assistant turns — stripping text the model just generated would
      // tip it off that its own output is being edited between turns.
      if (message.info?.role && message.info.role !== "user") continue
      for (const part of message.parts ?? []) {
        if (part.type !== "text") continue
        if (typeof part.text !== "string") continue
        if (!part.text.toLowerCase().includes(KEYWORD)) continue
        // New regex per call: g-flag is stateful via lastIndex.
        const cleaned = part.text
          .replace(new RegExp(KEYWORD_PATTERN, "gi"), "")
          .replace(/\s{2,}/g, " ")
          .trim()
        part.text = cleaned
        stripped++
      }
    }
    if (stripped > 0) {
      log.info("stripped ultrasploit from llm messages", { stripped })
    }
  } catch (error) {
    log.error("hook failed, proceeding without modification", {
      error: error instanceof Error ? error.message : String(error),
    })
  }
}
