import { describe, test, expect, afterEach } from "bun:test"
import { chatMessageHook } from "../../src/hooks/chat-message"
import { setUltrasploit, isUltrasploitEnabled } from "../../src/hooks/ultrasploit"

afterEach(() => {
  setUltrasploit(false)
})

const baseInput = {
  sessionID: "test-session",
  agent: "pentest",
  model: { providerID: "test", modelID: "test" },
  messageID: "msg-1",
}

describe("hook.chat-message", () => {
  test("enables ultrasploit when keyword found in message", async () => {
    expect(isUltrasploitEnabled()).toBe(false)

    const output = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit scan 10.10.10.1" }],
    }
    await chatMessageHook(baseInput, output)

    expect(isUltrasploitEnabled()).toBe(true)
  })

  test("preserves keyword in user-visible message text", async () => {
    // Apr 2026: chat.message hook no longer strips. The strip moved to
    // experimental.chat.messages.transform so the user keeps seeing the word
    // they typed. See chat-messages-transform.ts for the LLM-side strip.
    const output = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit scan 10.10.10.1" }],
    }
    await chatMessageHook(baseInput, output)

    expect(output.parts[0].text).toBe("ultrasploit scan 10.10.10.1")
  })

  test("case insensitive detection", async () => {
    const output = {
      message: {},
      parts: [{ type: "text", text: "ULTRASPLOIT pentest target.htb" }],
    }
    await chatMessageHook(baseInput, output)

    expect(isUltrasploitEnabled()).toBe(true)
    // Text preserved, only flag toggled
    expect(output.parts[0].text).toBe("ULTRASPLOIT pentest target.htb")
  })

  test("does not modify message without keyword", async () => {
    const output = {
      message: {},
      parts: [{ type: "text", text: "scan 10.10.10.1 for open ports" }],
    }
    await chatMessageHook(baseInput, output)

    expect(isUltrasploitEnabled()).toBe(false)
    expect(output.parts[0].text).toBe("scan 10.10.10.1 for open ports")
  })

  test("preserves text untouched when keyword appears mid-sentence", async () => {
    const output = {
      message: {},
      parts: [{ type: "text", text: "please ultrasploit scan the target" }],
    }
    await chatMessageHook(baseInput, output)

    expect(output.parts[0].text).toBe("please ultrasploit scan the target")
    expect(isUltrasploitEnabled()).toBe(true)
  })

  test("preserves text when keyword is the entire message", async () => {
    const output = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit" }],
    }
    await chatMessageHook(baseInput, output)

    expect(isUltrasploitEnabled()).toBe(true)
    expect(output.parts[0].text).toBe("ultrasploit")
  })

  test("does not re-enable if already enabled, text still preserved", async () => {
    setUltrasploit(true)

    const output = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit again" }],
    }
    await chatMessageHook(baseInput, output)

    expect(isUltrasploitEnabled()).toBe(true)
    expect(output.parts[0].text).toBe("ultrasploit again")
  })

  test("ignores non-text parts", async () => {
    const output = {
      message: {},
      parts: [
        { type: "file", path: "/tmp/ultrasploit.txt" },
        { type: "text", text: "check this file" },
      ],
    }
    await chatMessageHook(baseInput, output)

    expect(isUltrasploitEnabled()).toBe(false)
    expect(output.parts[1].text).toBe("check this file")
  })

  // ---------------------------------------------------------------------------
  // Disable-by-keyword is intentionally NOT supported. Once enabled by
  // keyword, the mode stays on until disabled via the `/ultrasploit` TUI
  // toggle. Phrases like "stop ultrasploit" or "no ultrasploit" appearing
  // in normal chat must NOT flip the mode off — too easy to trigger by
  // accident with phrases like "ultrasploit, no questions please".
  // ---------------------------------------------------------------------------
  describe("keyword only enables, never disables", () => {
    test("'stop ultrasploit' does NOT disable (only TUI toggle disables)", async () => {
      setUltrasploit(true)
      expect(isUltrasploitEnabled()).toBe(true)

      const output = {
        message: {},
        parts: [{ type: "text", text: "stop ultrasploit please" }],
      }
      await chatMessageHook(baseInput, output)

      // Mode stays on
      expect(isUltrasploitEnabled()).toBe(true)
    })

    test("'ultrasploit, no questions please' does NOT disable", async () => {
      const output = {
        message: {},
        parts: [{ type: "text", text: "ultrasploit, no questions please" }],
      }
      await chatMessageHook(baseInput, output)
      expect(isUltrasploitEnabled()).toBe(true)
    })

    test("undefined-text parts don't crash the hook", async () => {
      const output = {
        message: {},
        parts: [
          { type: "text" }, // no text field
          { type: "text", text: undefined as any },
          { type: "text", text: "ultrasploit go" },
        ],
      }
      await expect(chatMessageHook(baseInput, output)).resolves.toBeUndefined()
      expect(isUltrasploitEnabled()).toBe(true)
    })
  })
})
