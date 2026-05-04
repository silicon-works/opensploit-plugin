/**
 * Unit tests for ultrasploit bus-event auto-approve.
 *
 * Covers the predicate, the dispatch (with an injected fake client), and the
 * no-op paths without standing up an actual opencode server.
 */

import { describe, test, expect, beforeEach, afterAll } from "bun:test"
import {
  shouldAutoApprove,
  tryAutoApproveOnEvent,
  type PermissionReplyClient,
} from "../../src/hooks/ultrasploit-auto-approve"
import { setUltrasploit } from "../../src/hooks/ultrasploit"

// ---------------------------------------------------------------------------
// Test client — records every reply call and lets tests inject failures
// ---------------------------------------------------------------------------
function makeClient(opts: { fail?: Error } = {}): PermissionReplyClient & {
  calls: Array<{ id: string; permissionID: string; response: string }>
} {
  const calls: Array<{ id: string; permissionID: string; response: string }> = []
  return {
    calls,
    async postSessionIdPermissionsPermissionId(args) {
      if (opts.fail) throw opts.fail
      calls.push({
        id: args.path.id,
        permissionID: args.path.permissionID,
        response: args.body.response,
      })
    },
  }
}

const validEvent = {
  type: "permission.asked",
  properties: {
    id: "per_test_request_id",
    sessionID: "ses_test_session_id",
    permission: "external_directory",
    patterns: ["/tmp/opensploit-session-XYZ/output/*"],
    metadata: {},
    always: ["/tmp/opensploit-session-XYZ/output/*"],
  },
}

beforeEach(() => {
  setUltrasploit(false)
})

afterAll(() => {
  setUltrasploit(false)
})

// ---------------------------------------------------------------------------
// shouldAutoApprove — pure predicate
// ---------------------------------------------------------------------------

describe("shouldAutoApprove", () => {
  test("returns false when ultrasploit is disabled", () => {
    setUltrasploit(false)
    expect(shouldAutoApprove(validEvent)).toBe(false)
  })

  test("returns true for a valid permission.asked event when ultrasploit is on", () => {
    setUltrasploit(true)
    expect(shouldAutoApprove(validEvent)).toBe(true)
  })

  test("returns false for non-permission events even when ultrasploit is on", () => {
    setUltrasploit(true)
    expect(shouldAutoApprove({ type: "session.created", properties: {} })).toBe(false)
    expect(shouldAutoApprove({ type: "message.updated", properties: {} })).toBe(false)
    expect(shouldAutoApprove({ type: "tool.execute.before", properties: {} })).toBe(false)
  })

  test("returns false when properties are missing", () => {
    setUltrasploit(true)
    expect(shouldAutoApprove({ type: "permission.asked" })).toBe(false)
    expect(shouldAutoApprove({ type: "permission.asked", properties: {} })).toBe(false)
    expect(
      shouldAutoApprove({ type: "permission.asked", properties: { id: "x" } }),
    ).toBe(false)
    expect(
      shouldAutoApprove({ type: "permission.asked", properties: { sessionID: "x" } }),
    ).toBe(false)
  })

  test("returns false for null/undefined/non-object inputs", () => {
    setUltrasploit(true)
    expect(shouldAutoApprove(null)).toBe(false)
    expect(shouldAutoApprove(undefined)).toBe(false)
    expect(shouldAutoApprove("permission.asked")).toBe(false)
    expect(shouldAutoApprove(42)).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// tryAutoApproveOnEvent — fires reply via injected client
// ---------------------------------------------------------------------------

describe("tryAutoApproveOnEvent", () => {
  test("calls postSessionIdPermissionsPermissionId with always when ultrasploit on", async () => {
    setUltrasploit(true)
    const client = makeClient()
    const acted = await tryAutoApproveOnEvent(validEvent, client)
    expect(acted).toBe(true)
    expect(client.calls).toEqual([
      {
        id: "ses_test_session_id",
        permissionID: "per_test_request_id",
        response: "always",
      },
    ])
  })

  test("does not call client when ultrasploit is off", async () => {
    setUltrasploit(false)
    const client = makeClient()
    const acted = await tryAutoApproveOnEvent(validEvent, client)
    expect(acted).toBe(false)
    expect(client.calls).toEqual([])
  })

  test("does not call client for non-permission events", async () => {
    setUltrasploit(true)
    const client = makeClient()
    await tryAutoApproveOnEvent(
      { type: "session.created", properties: { info: { id: "x" } } },
      client,
    )
    await tryAutoApproveOnEvent(
      { type: "message.part.updated", properties: { part: {} } },
      client,
    )
    expect(client.calls).toEqual([])
  })

  test("does not throw when the SDK call fails — error is logged, not propagated", async () => {
    setUltrasploit(true)
    const client = makeClient({ fail: new Error("network down") })
    // Must resolve, not reject — auto-approve is best-effort
    await expect(tryAutoApproveOnEvent(validEvent, client)).resolves.toBe(true)
  })

  test("uses sessionID and permission ID from event.properties", async () => {
    setUltrasploit(true)
    const client = makeClient()
    await tryAutoApproveOnEvent(
      {
        type: "permission.asked",
        properties: {
          id: "per_a",
          sessionID: "ses_a",
          permission: "edit",
          patterns: ["/etc/hosts"],
          metadata: {},
          always: ["/etc/hosts"],
        },
      },
      client,
    )
    await tryAutoApproveOnEvent(
      {
        type: "permission.asked",
        properties: {
          id: "per_b",
          sessionID: "ses_b",
          permission: "bash",
          patterns: ["echo *"],
          metadata: {},
          always: ["echo *"],
        },
      },
      client,
    )
    expect(client.calls).toEqual([
      { id: "ses_a", permissionID: "per_a", response: "always" },
      { id: "ses_b", permissionID: "per_b", response: "always" },
    ])
  })

  // Contract markers — these tests document and lock the assumed shape of
  // upstream opencode's permission API. If any of these break after an
  // opencode upgrade, ultrasploit auto-approve has gone silent and needs
  // an investigation BEFORE the engagement runs blind.
  describe("opencode integration contract", () => {
    test("event type string is exactly 'permission.asked'", () => {
      // shouldAutoApprove pattern-matches this exact string. If opencode
      // renames to 'permission.requested' (or anything else), the predicate
      // returns false silently and ultrasploit goes inert.
      setUltrasploit(true)
      expect(shouldAutoApprove({ type: "permission.asked", properties: { id: "x", sessionID: "y" } })).toBe(true)
      expect(shouldAutoApprove({ type: "permission.requested", properties: { id: "x", sessionID: "y" } })).toBe(false)
      expect(shouldAutoApprove({ type: "perm.ask", properties: { id: "x", sessionID: "y" } })).toBe(false)
    })

    test("HTTP body uses v1 SDK 'response' field, not v2 'reply'", async () => {
      // v1 deprecated route accepts { response: "always" }
      // v2 route accepts { reply: "always" }
      // We use v1 because the plugin SDK still receives it. If opencode
      // removes the v1 route, this assertion is the trail back to where to fix.
      setUltrasploit(true)
      const client = makeClient()
      await tryAutoApproveOnEvent(validEvent, client)
      expect(client.calls[0].response).toBe("always")
      expect((client.calls[0] as any).reply).toBeUndefined()
    })

    test("uses 'always' (not 'once') so subsequent matching asks resolve to allow without firing", async () => {
      // The whole point of ultrasploit during long autonomous engagements
      // is to NOT fire the bus event repeatedly for the same pattern. 'always'
      // adds the pattern to opencode's approved ruleset so re-asks short-circuit.
      setUltrasploit(true)
      const client = makeClient()
      await tryAutoApproveOnEvent(validEvent, client)
      expect(client.calls[0].response).toBe("always")
    })
  })
})
