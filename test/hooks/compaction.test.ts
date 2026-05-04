import { describe, test, expect, afterEach } from "bun:test"
import { compactionHook } from "../../src/hooks/compaction"
import * as SessionDirectory from "../../src/session/directory"
import { saveEngagementState } from "../../src/tools/engagement-state"
import { unregister } from "../../src/session/hierarchy"

const ROOT = "test-compaction-root"

afterEach(() => {
  SessionDirectory.cleanup(ROOT)
  unregister(ROOT)
})

describe("hook.compaction", () => {
  test("does nothing when no engagement state exists", async () => {
    const output = { context: ["existing context"], prompt: undefined }
    await compactionHook({ sessionID: ROOT }, output)
    expect(output.context).toHaveLength(1)
    expect(output.context[0]).toBe("existing context")
  })

  test("injects engagement state into compaction context", async () => {
    SessionDirectory.create(ROOT)
    await saveEngagementState(ROOT, {
      target: { ip: "10.10.10.1", hostname: "target.htb" },
      ports: [
        { port: 22, protocol: "tcp", service: "ssh", state: "open" },
      ],
      credentials: [
        { username: "admin", password: "pass123", service: "ssh" },
      ],
      accessLevel: "user",
    })

    const output = { context: [] as string[], prompt: undefined }
    await compactionHook({ sessionID: ROOT }, output)

    // Should inject engagement state
    const stateEntry = output.context.find(c => c.includes("ENGAGEMENT STATE"))
    expect(stateEntry).toBeDefined()
    expect(stateEntry).toContain("PRESERVE ALL DISCOVERIES")
    expect(stateEntry).toContain("10.10.10.1")
    expect(stateEntry).toContain("admin")
    expect(stateEntry).toContain("22")
  })

  test("includes objective field inline within engagement state when present", async () => {
    // The yaml's `objective` is engagement-wide context (one field of the
    // formatted YAML), not a per-agent objective. Per-agent objectives live
    // in the conversation/session.objective and are handled by the app side.
    SessionDirectory.create(ROOT)
    await saveEngagementState(ROOT, {
      objective: "get root on target.htb",
      currentPhase: "exploitation",
      target: { ip: "10.10.10.1", hostname: "target.htb" },
    })

    const output = { context: [] as string[], prompt: undefined }
    await compactionHook({ sessionID: ROOT }, output)

    // The engagement state block contains the objective as a yaml field — but
    // there is no separate "OBJECTIVE" or "CURRENT PHASE" header block.
    const stateEntry = output.context.find(c => c.includes("ENGAGEMENT STATE"))
    expect(stateEntry).toBeDefined()
    expect(stateEntry).toContain("get root on target.htb")
    expect(output.context.some(c => /^CRITICAL — OBJECTIVE/m.test(c))).toBe(false)
    expect(output.context.some(c => /^CURRENT PHASE:/m.test(c))).toBe(false)
  })

  test("preserves existing context entries", async () => {
    SessionDirectory.create(ROOT)
    await saveEngagementState(ROOT, { target: { ip: "10.10.10.1" } })

    const output = { context: ["pre-existing context"], prompt: undefined }
    await compactionHook({ sessionID: ROOT }, output)

    expect(output.context[0]).toBe("pre-existing context")
    expect(output.context.length).toBeGreaterThan(1)
  })

  test("does not replace prompt", async () => {
    SessionDirectory.create(ROOT)
    await saveEngagementState(ROOT, { target: { ip: "10.10.10.1" } })

    const output = { context: [], prompt: "custom prompt" as string | undefined }
    await compactionHook({ sessionID: ROOT }, output)

    expect(output.prompt).toBe("custom prompt")
  })

  test("does not inject todos (handled by app side)", async () => {
    // Todos are per-agent and injected app-side from the DB. The plugin
    // doesn't touch todos.
    SessionDirectory.create(ROOT)
    await saveEngagementState(ROOT, {
      target: { ip: "10.10.10.1" },
    })

    const output = { context: [] as string[], prompt: undefined }
    await compactionHook({ sessionID: ROOT }, output)

    expect(output.context.some(c => c.includes("TASK PROGRESS"))).toBe(false)
  })
})
