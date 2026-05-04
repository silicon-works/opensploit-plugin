/**
 * Tests for experimental.chat.messages.transform hook.
 *
 * Verifies the in-transit strip of "ultrasploit" from LLM-bound messages.
 * The user-facing UI / stored parts are NOT touched by this hook (that's
 * chat.message's responsibility to leave alone).
 */

import { describe, test, expect } from "bun:test"
import { chatMessagesTransformHook } from "../../src/hooks/chat-messages-transform"

function userMsg(text: string) {
  return {
    info: { role: "user" as const },
    parts: [{ type: "text", text }],
  }
}

function assistantMsg(text: string) {
  return {
    info: { role: "assistant" as const },
    parts: [{ type: "text", text }],
  }
}

describe("hook.chat-messages-transform", () => {
  test("strips ultrasploit from user message text", async () => {
    const output = { messages: [userMsg("ultrasploit pentest 10.10.10.5")] }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("pentest 10.10.10.5")
  })

  test("preserves text when keyword absent", async () => {
    const output = { messages: [userMsg("scan 10.10.10.5 for open ports")] }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("scan 10.10.10.5 for open ports")
  })

  test("collapses double-space left after strip", async () => {
    const output = { messages: [userMsg("please ultrasploit scan target")] }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("please scan target")
  })

  test("strips multiple occurrences in one message", async () => {
    const output = { messages: [userMsg("ultrasploit start ultrasploit run ultrasploit")] }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("start run")
  })

  test("case-insensitive strip", async () => {
    const output = { messages: [userMsg("ULTRASPLOIT pentest")] }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("pentest")
  })

  test("does not touch assistant messages", async () => {
    // Even if (for some reason) the keyword shows up in an assistant turn,
    // we leave it alone — the model would notice mid-context censorship.
    const output = {
      messages: [
        assistantMsg("running ultrasploit checks"),
      ],
    }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("running ultrasploit checks")
  })

  test("handles empty messages array", async () => {
    const output = { messages: [] }
    await expect(chatMessagesTransformHook({}, output)).resolves.toBeUndefined()
  })

  test("handles messages with no parts", async () => {
    const output = { messages: [{ info: { role: "user" as const }, parts: [] }] }
    await expect(chatMessagesTransformHook({}, output)).resolves.toBeUndefined()
  })

  test("ignores non-text parts", async () => {
    const output = {
      messages: [
        {
          info: { role: "user" as const },
          parts: [
            { type: "file" as const, path: "/tmp/ultrasploit.txt" } as any,
            { type: "text", text: "ultrasploit check" },
          ],
        },
      ],
    }
    await chatMessagesTransformHook({}, output)
    // file part untouched
    expect((output.messages[0].parts[0] as any).path).toBe("/tmp/ultrasploit.txt")
    // text part stripped
    expect(output.messages[0].parts[1].text).toBe("check")
  })

  test("strips across multiple user messages in conversation", async () => {
    const output = {
      messages: [
        userMsg("ultrasploit pentest 10.10.10.5"),
        assistantMsg("starting recon"),
        userMsg("ultrasploit continue"),
      ],
    }
    await chatMessagesTransformHook({}, output)
    expect(output.messages[0].parts[0].text).toBe("pentest 10.10.10.5")
    expect(output.messages[1].parts[0].text).toBe("starting recon") // assistant untouched
    expect(output.messages[2].parts[0].text).toBe("continue")
  })

  test("does not throw on malformed input", async () => {
    // Forward-compat: opencode could change the shape; never crash the host
    await expect(
      chatMessagesTransformHook({}, { messages: undefined as any }),
    ).resolves.toBeUndefined()
    await expect(
      chatMessagesTransformHook({}, { messages: [{ info: {}, parts: undefined as any }] }),
    ).resolves.toBeUndefined()
  })
})
