/**
 * Integration test: full ultrasploit activation chain.
 *
 * Tests the end-to-end flow as OpenCode would invoke it:
 *   user types "ultrasploit" in chat → chat.message hook enables auto-approve
 *   → messages.transform strips the keyword from LLM-bound messages (UI keeps original)
 *   → permission.ask hook auto-approves all subsequent requests.
 *
 * Unlike the unit tests (chat-message.test.ts, permission.test.ts,
 * chat-messages-transform.test.ts) which test each hook in isolation,
 * these tests verify the hooks cooperate through shared ultrasploit state.
 */
import { describe, test, expect, afterEach } from "bun:test"
import { existsSync } from "fs"
import { homedir } from "os"
import { join } from "path"
import { chatMessageHook } from "../../src/hooks/chat-message"
import { chatMessagesTransformHook } from "../../src/hooks/chat-messages-transform"
import { permissionHook } from "../../src/hooks/permission"
import {
  setUltrasploit,
  isUltrasploitEnabled,
  toggleUltrasploit,
} from "../../src/hooks/ultrasploit"

const FLAG_PATH = join(homedir(), ".opensploit", "ultrasploit.flag")

afterEach(() => {
  setUltrasploit(false)
})

const baseInput = {
  sessionID: "integration-test-session",
  agent: "pentest",
  model: { providerID: "test", modelID: "test" },
  messageID: "msg-int-1",
}

// =============================================================================
// 1. Full activation chain
// =============================================================================

describe("full activation chain", () => {
  test("chat message with keyword activates ultrasploit; UI text preserved; LLM transform strips; permission hook auto-approves", async () => {
    expect(isUltrasploitEnabled()).toBe(false)

    // User types "ultrasploit scan target"
    const chatOutput = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit scan target" }],
    }
    await chatMessageHook(baseInput, chatOutput)

    // After chat.message hook: the text is UNCHANGED (user sees their original
    // word in the UI). Only the activation flag flipped.
    expect(chatOutput.parts[0].text).toBe("ultrasploit scan target")
    expect(isUltrasploitEnabled()).toBe(true)

    // Now simulate the LLM-bound transform pass — opencode calls this right
    // before sending messages to the model. Mutates a transient copy.
    const llmMessages = {
      messages: [
        {
          info: { role: "user" as const },
          parts: chatOutput.parts.map((p) => ({ ...p })),
        },
      ],
    }
    await chatMessagesTransformHook({}, llmMessages)
    // LLM sees the cleaned version
    expect(llmMessages.messages[0].parts[0].text).toBe("scan target")
    // UI parts (chatOutput) still pristine
    expect(chatOutput.parts[0].text).toBe("ultrasploit scan target")

    // Permission hook auto-approves (still inactive on opencode's side, but
    // the hook itself is correct — see ultrasploit-auto-approve for the
    // bus-event path that actually runs end-to-end).
    const permOutput = { status: "ask" as "ask" | "deny" | "allow" }
    await permissionHook(
      { permission: "bash", pattern: "nmap -sV 10.10.10.1" },
      permOutput,
    )
    expect(permOutput.status).toBe("allow")
  })
})

// =============================================================================
// 2. Deactivation via /ultrasploit toggle
// =============================================================================

describe("deactivation via toggle", () => {
  test("toggleUltrasploit disables after activation, permission hook stops auto-approving", async () => {
    // Enable via chat message
    const chatOutput = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit run nmap" }],
    }
    await chatMessageHook(baseInput, chatOutput)
    expect(isUltrasploitEnabled()).toBe(true)

    // Simulate /ultrasploit command toggling it off
    const result = toggleUltrasploit()
    expect(result).toBe(false)
    expect(isUltrasploitEnabled()).toBe(false)

    // Permission hook should NOT auto-approve anymore
    const permOutput = { status: "ask" as "ask" | "deny" | "allow" }
    await permissionHook(
      { permission: "bash", pattern: "sqlmap -u http://target/login" },
      permOutput,
    )
    expect(permOutput.status).toBe("ask")
  })
})

// =============================================================================
// 3. Keyword in subsequent messages doesn't break anything
// =============================================================================

describe("keyword persistence across messages", () => {
  test("ultrasploit persists across messages; UI text untouched (LLM strip happens elsewhere)", async () => {
    // First message activates ultrasploit
    const chatOutput1 = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit enumerate services" }],
    }
    await chatMessageHook(baseInput, chatOutput1)

    expect(isUltrasploitEnabled()).toBe(true)
    // UI text preserved verbatim
    expect(chatOutput1.parts[0].text).toBe("ultrasploit enumerate services")

    // Second message also contains "ultrasploit" — still enabled, text still preserved
    const chatOutput2 = {
      message: {},
      parts: [{ type: "text", text: "ultrasploit try sql injection" }],
    }
    await chatMessageHook(baseInput, chatOutput2)

    expect(isUltrasploitEnabled()).toBe(true)
    expect(chatOutput2.parts[0].text).toBe("ultrasploit try sql injection")

    // Third message WITHOUT keyword — ultrasploit still enabled (persists)
    const chatOutput3 = {
      message: {},
      parts: [{ type: "text", text: "check for privilege escalation vectors" }],
    }
    await chatMessageHook(baseInput, chatOutput3)

    expect(isUltrasploitEnabled()).toBe(true)
    expect(chatOutput3.parts[0].text).toBe(
      "check for privilege escalation vectors",
    )

    // Now run the LLM-side transform — strip applies only to user msgs
    // that contain the keyword.
    const llmBundle = {
      messages: [
        { info: { role: "user" as const }, parts: [{ ...chatOutput1.parts[0] }] },
        { info: { role: "user" as const }, parts: [{ ...chatOutput2.parts[0] }] },
        { info: { role: "user" as const }, parts: [{ ...chatOutput3.parts[0] }] },
      ],
    }
    await chatMessagesTransformHook({}, llmBundle)
    expect(llmBundle.messages[0].parts[0].text).toBe("enumerate services")
    expect(llmBundle.messages[1].parts[0].text).toBe("try sql injection")
    expect(llmBundle.messages[2].parts[0].text).toBe(
      "check for privilege escalation vectors",
    )
  })
})

// =============================================================================
// 4. Multiple parts with keyword
// =============================================================================

// =============================================================================
// 5. File-backed cross-process state
// =============================================================================

describe("flag file persistence (cross-process)", () => {
  // The TUI plugin and server plugin run in separate Bun processes, so
  // module-scoped state can't propagate between them. The toggle must be
  // file-backed: setUltrasploit() writes (or deletes) the flag file, and
  // every isUltrasploitEnabled() call re-reads it. Without this, the TUI
  // /ultrasploit command appears to do nothing — the server keeps prompting.
  test("setUltrasploit(true) creates the flag file at the documented path", () => {
    setUltrasploit(true)
    expect(existsSync(FLAG_PATH)).toBe(true)
  })

  test("setUltrasploit(false) removes the flag file", () => {
    setUltrasploit(true)
    expect(existsSync(FLAG_PATH)).toBe(true)
    setUltrasploit(false)
    expect(existsSync(FLAG_PATH)).toBe(false)
  })

  test("isUltrasploitEnabled() reflects file state on every call", () => {
    setUltrasploit(false)
    expect(isUltrasploitEnabled()).toBe(false)
    setUltrasploit(true)
    expect(isUltrasploitEnabled()).toBe(true)
    setUltrasploit(false)
    expect(isUltrasploitEnabled()).toBe(false)
  })
})

describe("multiple parts with keyword", () => {
  test("UI parts preserved; LLM transform strips only the part containing the keyword", async () => {
    const chatOutput = {
      message: {},
      parts: [
        { type: "text", text: "first part without keyword" },
        { type: "text", text: "ultrasploit scan the network" },
      ],
    }
    await chatMessageHook(baseInput, chatOutput)

    // Both UI parts unchanged after chat.message hook
    expect(chatOutput.parts[0].text).toBe("first part without keyword")
    expect(chatOutput.parts[1].text).toBe("ultrasploit scan the network")

    // Now LLM-side transform — only the second part gets cleaned
    const llmBundle = {
      messages: [
        {
          info: { role: "user" as const },
          parts: chatOutput.parts.map((p) => ({ ...p })),
        },
      ],
    }
    await chatMessagesTransformHook({}, llmBundle)
    expect(llmBundle.messages[0].parts[0].text).toBe("first part without keyword")
    expect(llmBundle.messages[0].parts[1].text).toBe("scan the network")

    // Auto-approve is enabled
    expect(isUltrasploitEnabled()).toBe(true)

    // Verify permission hook works after multi-part activation
    const permOutput = { status: "ask" as "ask" | "deny" | "allow" }
    await permissionHook(
      { permission: "mcp_tool", pattern: "nmap.port_scan" },
      permOutput,
    )
    expect(permOutput.status).toBe("allow")
  })
})
