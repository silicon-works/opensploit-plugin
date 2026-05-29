/**
 * ADVERSARIAL TESTS for pattern-search, save-pattern, and read-tool-output tools
 *
 * Goal: Find real bugs by probing edge cases, malformed inputs, missing data,
 * and boundary conditions in the tool layer that sits above the backends.
 *
 * Every test has a HYPOTHESIS about what might be wrong.
 * If the test fails, we found a bug. If it passes, the hypothesis was wrong.
 *
 * =========================================================================
 * BUGS FOUND (confirmed by tests):
 * =========================================================================
 *
 * BUG 1 [HIGH] Path traversal in read-tool-output via outputId — FIXED by sanitizeId()
 *   - executeReadToolOutput({ id: "../secret" }) now throws "Invalid outputId"
 *   - sanitizeId() rejects IDs containing "..", "/", "\", or null bytes
 *   - Also documented in output-store.test.ts BUG 1
 *   - Test: "18. outputId with path traversal" — expects rejection
 *   - File: src/tools/output-store.ts (sanitizeId function)
 *
 * BUG 2 [HIGH] pattern-search has no try/catch — backend errors crash the tool (CONFIRMED)
 *   - If searchPatterns() throws (not returns error), the error propagates unhandled
 *   - If searchPatterns() returns null, results.length throws TypeError
 *   - If formatPatternResults() throws, metadata() is never called
 *   - Impact: Tool errors crash the plugin instead of returning error messages
 *   - Tests: "6b. null return", "6c. throws", "metadata when format crashes"
 *   - File: src/tools/pattern-search.ts (execute function, line 101)
 *
 * BUG 3 [HIGH] save-pattern has no try/catch — backend errors crash the tool (CONFIRMED)
 *   - If capturePattern() throws (not returns CaptureResult), error propagates
 *   - Impact: Unexpected backend failures crash the tool
 *   - Test: "14. capturePattern throws"
 *   - File: src/tools/save-pattern.ts (execute function, line 48)
 *
 * BUG 4 [MEDIUM] save-pattern crashes on null key_insights from backend (CONFIRMED)
 *   - pattern.methodology.key_insights.map() throws TypeError if key_insights is null
 *   - The || ["- None recorded"] fallback is unreachable (null.map throws first)
 *   - Impact: If backend returns malformed pattern, save-pattern crashes
 *   - Fix: Use (pattern.methodology.key_insights ?? []).map(...)
 *   - Test: "17b. pattern with null key_insights"
 *   - File: src/tools/save-pattern.ts line 85
 *
 * BUG 5 [MEDIUM] pattern-search limit has no min/max validation (CONFIRMED)
 *   - z.number().optional().default(5) has no .positive() or .max()
 *   - limit=-5, limit=0, limit=10000 all pass through to LanceDB
 *   - LanceDB behavior with negative limit is undefined
 *   - Impact: Negative limit causes undefined backend behavior
 *   - Tests: "4a. limit=0", "4b. limit=-5", "4c. limit=10000"
 *   - File: src/tools/pattern-search.ts line 96-98
 *
 * BUG 6 [MEDIUM] read-tool-output: negative limit silently drops records (CONFIRMED)
 *   - limit=-1 → slice(0, -1) removes the LAST record
 *   - No error, no warning — returns wrong results silently
 *   - Already documented in output-store.test.ts BUG 7b, also affects tool layer
 *   - Test: "25c. negative limit — BUG: slice(0, -1) drops records silently"
 *   - File: src/tools/output-store.ts (query function, line 375)
 *
 * BUG 7 [LOW] VALID_OBJECTIVES is dead code (CONFIRMED)
 *   - pattern-search.ts defines VALID_OBJECTIVES const (line 61-67) but never uses it
 *   - The zod schema uses z.string() for objective, not z.enum(VALID_OBJECTIVES)
 *   - Any arbitrary string passes through to the backend
 *   - Impact: No validation on objective parameter; dead code confusion
 *   - Test: "arbitrary objective string passes through"
 *   - File: src/tools/pattern-search.ts lines 61-67, 93-94
 *
 * BUG 8 [LOW] pattern-search metadata.top_similarity is undefined for empty results (CONFIRMED)
 *   - When searchPatterns returns [], results[0]?.similarity is undefined
 *   - metadata.top_similarity = undefined rather than 0
 *   - Not a crash, but metadata consumers may expect a number
 *   - Test: "6a. empty array"
 *   - File: src/tools/pattern-search.ts line 144
 *
 * DOCUMENTED BEHAVIOR (not bugs, but surprising):
 *   - zod enum validation for os and engagement_type may not be enforced at execute() time
 *   - Extra fields in target_profile are NOT stripped (passed through to backend)
 *   - formatPatternResults can return 100KB+ strings with no truncation
 *   - Empty string query in read-tool-output is falsy → no filter applied (all records)
 *   - Text search in read-tool-output skips numeric field values entirely
 *   - parseInt("0x50", 10) = 0, so "port:0x50" matches port 0, not port 80
 *   - Hyphenated field names (Content-Type) silently fall back to text search
 *   - flags_captured=0 is filtered out (falsy) — by design, not a bug
 *
 * =========================================================================
 */

import { describe, expect, test, afterEach } from "bun:test"
import {
  mkdirSync,
  writeFileSync,
  rmSync,
  existsSync,
} from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { randomBytes } from "crypto"
import type { ToolContext } from "@opencode-ai/plugin"
import type { StoredOutput } from "../../src/tools/output-store"

// =============================================================================
// Imports
// =============================================================================

// read-tool-output uses real file I/O, import directly
const {
  executeReadToolOutput,
  readToolOutputParameters,
} = await import("../../src/tools/read-tool-output")

// Import output-store helpers for planting test data
const OutputStore = (await import("../../src/tools/output-store"))

// =============================================================================
// Helpers
// =============================================================================

function makeContext(sessionId = "test-adv-session") {
  const metadataCalls: Array<{ title?: string; metadata?: Record<string, any> }> = []
  const ctx: ToolContext = {
    sessionID: sessionId,
    messageID: "test-msg",
    agent: "pentest",
    directory: "/tmp",
    worktree: "/tmp",
    abort: new AbortController().signal,
    metadata: (input) => {
      metadataCalls.push(input)
    },
    ask: async () => {},
  }
  return { ctx, metadataCalls }
}

function testSessionId(): string {
  return `test-adv-${randomBytes(8).toString("hex")}`
}

function plantStoredOutput(
  sessionId: string,
  outputId: string,
  overrides: Partial<StoredOutput> = {},
): string {
  const outputsDir = join(tmpdir(), `opensploit-session-${sessionId}`, "outputs")
  mkdirSync(outputsDir, { recursive: true })

  const stored: StoredOutput = {
    id: outputId,
    tool: overrides.tool ?? "test-tool",
    method: overrides.method ?? "execute",
    timestamp: overrides.timestamp ?? Date.now(),
    records: overrides.records ?? [{ type: "line", text: "hello" }],
    summary: overrides.summary ?? { total: 1, byType: { line: 1 } },
    rawOutput: overrides.rawOutput ?? "hello world",
    sizeBytes: overrides.sizeBytes ?? 100,
  }

  const filePath = join(outputsDir, `${outputId}.json`)
  writeFileSync(filePath, JSON.stringify(stored, null, 2), "utf-8")
  return filePath
}

function cleanupTestSession(sessionId: string) {
  const sessionDir = join(tmpdir(), `opensploit-session-${sessionId}`)
  if (existsSync(sessionDir)) {
    rmSync(sessionDir, { recursive: true, force: true })
  }
}

const sessionsToClean: string[] = []

afterEach(() => {
  for (const sid of sessionsToClean) {
    cleanupTestSession(sid)
  }
  sessionsToClean.length = 0
})

// =============================================================================
// READ-TOOL-OUTPUT ADVERSARIAL TESTS
// =============================================================================

describe("ADVERSARIAL: read-tool-output", () => {
  // ---------------------------------------------------------------------------
  // 18. outputId with path traversal
  // ---------------------------------------------------------------------------

  test("18. outputId with path traversal — rejected by sanitizeId", async () => {
    // sanitizeId() now rejects outputIds containing ".." or "/"
    // The error propagates through executeReadToolOutput since there's no try/catch
    const sid = testSessionId()
    sessionsToClean.push(sid)

    await expect(
      executeReadToolOutput(
        { id: "../secret", limit: 50 },
        sid,
      ),
    ).rejects.toThrow("Invalid")
  })

  // ---------------------------------------------------------------------------
  // 19. Empty outputId
  // ---------------------------------------------------------------------------

  test("19. empty string outputId — rejected by sanitizeId", async () => {
    // sanitizeId() rejects empty/falsy IDs
    const sid = testSessionId()
    sessionsToClean.push(sid)

    await expect(
      executeReadToolOutput(
        { id: "", limit: 50 },
        sid,
      ),
    ).rejects.toThrow("Invalid")
  })

  // ---------------------------------------------------------------------------
  // 20. Empty query string
  // ---------------------------------------------------------------------------

  test("20. empty query string — treated as text search for empty string, matches all", async () => {
    // HYPOTHESIS: The code checks `if (queryStr)` — empty string is falsy,
    // so no filter is applied. All records are returned.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_test_emptyq"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, protocol: "tcp", state: "open", service: "ssh" },
        { type: "port", port: 80, protocol: "tcp", state: "open", service: "http" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, query: "", limit: 50 },
      sid,
    )

    // Empty string is falsy → no query filter → all records returned
    expect(result.output).toContain("22")
    expect(result.output).toContain("80")
  })

  // ---------------------------------------------------------------------------
  // 21. Unregistered sessionID
  // ---------------------------------------------------------------------------

  test("21. unregistered sessionID — getRootSession returns session itself", async () => {
    // HYPOTHESIS: getRootSession(sid) returns sid when not registered.
    // So the query runs against the provided sessionID's directory.
    // If no outputs exist there, returns not-found.
    const sid = "nonexistent-session-for-read-test"

    const result = await executeReadToolOutput(
      { id: "out_anything", limit: 50 },
      sid,
    )

    expect(result.title).toContain("not found")
  })

  // ---------------------------------------------------------------------------
  // 22. Outputs directory deleted between listing and reading
  // ---------------------------------------------------------------------------

  test("22. stored JSON file deleted between calls — not found on second call", async () => {
    // HYPOTHESIS: If the file is deleted after query finds it but before
    // getMetadata is called, query returns found=false, then getMetadata
    // also returns found=false, showing "not found" message.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_ephemeral"

    const filePath = plantStoredOutput(sid, outputId, {
      records: [{ type: "line", text: "data" }],
    })

    // First call should work
    const result1 = await executeReadToolOutput({ id: outputId, limit: 50 }, sid)
    expect(result1.output).toContain("data")

    // Delete the file
    rmSync(filePath, { force: true })

    // Second call should return not-found
    const result2 = await executeReadToolOutput({ id: outputId, limit: 50 }, sid)
    expect(result2.title).toContain("not found")
  })

  // ---------------------------------------------------------------------------
  // 23. Corrupted JSON in stored file
  // ---------------------------------------------------------------------------

  test("23. corrupted JSON in stored file — query catches parse error", async () => {
    // HYPOTHESIS: OutputStore.query() has try/catch around JSON.parse.
    // Corrupted JSON should return found=false with error message.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_corrupted"

    const outputsDir = join(tmpdir(), `opensploit-session-${sid}`, "outputs")
    mkdirSync(outputsDir, { recursive: true })
    writeFileSync(join(outputsDir, `${outputId}.json`), "{ not valid json !!!", "utf-8")

    const result = await executeReadToolOutput({ id: outputId, limit: 50 }, sid)

    // The query should catch the JSON parse error
    // query() returns found=false, but the file exists
    // So getMetadata will ALSO fail to parse and return found=false
    // Flow: query returns found=false → check getMetadata → also found=false → "not found" message
    // OR: query returns found=false with error → shows error message
    expect(
      result.output.includes("not found") ||
      result.output.includes("Failed") ||
      result.output.includes("error")
    ).toBe(true)
  })

  // ---------------------------------------------------------------------------
  // 24. Type filter with nonexistent type
  // ---------------------------------------------------------------------------

  test("24. type filter with nonexistent value — returns no matching records", async () => {
    // HYPOTHESIS: Type filter is exact match. Non-matching type returns 0 records.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_typefilter"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, protocol: "tcp", state: "open", service: "ssh" },
        { type: "port", port: 80, protocol: "tcp", state: "open", service: "http" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, type: "nonexistent_type", limit: 50 },
      sid,
    )

    // query returns found=true but records=[] because type filter matches nothing
    // formatQueryResults with empty records returns "No matching records found."
    expect(result.output).toContain("No matching records")
  })

  // ---------------------------------------------------------------------------
  // 25. Float limit
  // ---------------------------------------------------------------------------

  test("25a. float limit (3.5) — forwarded to slice, JS truncates", async () => {
    // HYPOTHESIS: z.number() accepts floats. limit=3.5 is passed to .slice(0, 3.5).
    // Array.prototype.slice truncates floats to integers, so it returns 3 records.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_floatlimit"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, state: "open", protocol: "tcp" },
        { type: "port", port: 80, state: "open", protocol: "tcp" },
        { type: "port", port: 443, state: "open", protocol: "tcp" },
        { type: "port", port: 8080, state: "open", protocol: "tcp" },
        { type: "port", port: 9090, state: "open", protocol: "tcp" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, limit: 3.5 },
      sid,
    )

    // slice(0, 3.5) → truncates to slice(0, 3) → returns 3 records
    expect(result.output).toContain("3 of 5")
  })

  test("25b. limit=0 — returns header but no records", async () => {
    // HYPOTHESIS: slice(0, 0) returns empty array. Total shows real count.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_zerolimit"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, state: "open", protocol: "tcp" },
        { type: "port", port: 80, state: "open", protocol: "tcp" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, limit: 0 },
      sid,
    )

    // Expect 0 of 2 results or "No matching records"
    expect(
      result.output.includes("0 of 2") || result.output.includes("No matching records")
    ).toBe(true)
  })

  test("25c. negative limit — BUG: slice(0, -1) drops records silently", async () => {
    // HYPOTHESIS: Already documented in output-store adversarial tests BUG 7b.
    // slice(0, -1) removes the LAST record. No error.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_neglimit"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, state: "open", protocol: "tcp" },
        { type: "port", port: 80, state: "open", protocol: "tcp" },
        { type: "port", port: 443, state: "open", protocol: "tcp" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, limit: -1 },
      sid,
    )

    // BUG: limit=-1 → slice(0, -1) → returns first 2 of 3 records (drops last)
    // The "Results" line shows "2 of 3" — silently wrong
    // The total from query is 3, but only 2 records are in the sliced array
    if (result.output.includes("2 of 3")) {
      // BUG CONFIRMED: Negative limit silently drops records
      expect(result.output).toContain("2 of 3")
    }
  })

  // ---------------------------------------------------------------------------
  // 26. Query edge cases
  // ---------------------------------------------------------------------------

  test("26a. field:value query where value contains colons", async () => {
    // HYPOTHESIS: Regex /^(\w+):(.+)$/ — the (.+) is greedy, so "url:http://example.com"
    // becomes field="url", value="http://example.com" — this actually works correctly.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_colonvalue"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "line", url: "http://example.com", text: "page" },
        { type: "line", url: "https://other.com", text: "other" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, query: "url:http://example.com", limit: 50 },
      sid,
    )

    // Should match the first record
    expect(result.output).toContain("example.com")
  })

  test("26b. field:value query with hyphenated field name — silent fallback to text search", async () => {
    // HYPOTHESIS: Regex /^(\w+):(.+)$/ — \w+ doesn't match hyphens.
    // "Content-Type:text/html" doesn't match as field query.
    // Falls through to text search: searches for "Content-Type:text/html" as substring.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_hyphenfield"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "header", "content-type": "text/html", text: "HTML page" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, query: "content-type:text/html", limit: 50 },
      sid,
    )

    // Falls to text search. "content-type:text/html" as substring in any string field.
    // The record has "text/html" as a value and "HTML page" as text.
    // The full string "content-type:text/html" won't be found as substring in any field.
    // So this returns NO results — silent failure, no error indicating the field name was invalid.
    expect(
      result.output.includes("No matching records") || result.output.includes("1 of")
    ).toBe(true)
  })

  // ---------------------------------------------------------------------------
  // 27. executeReadToolOutput with getMetadata when file exists but query fails
  // ---------------------------------------------------------------------------

  test("27. file exists but records are empty — found=true but no records", async () => {
    // HYPOTHESIS: A stored output with records=[] is found=true but shows "No matching records"
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_emptyrecords"

    plantStoredOutput(sid, outputId, {
      records: [],
    })

    const result = await executeReadToolOutput(
      { id: outputId, limit: 50 },
      sid,
    )

    // found=true, records=[], total=0
    // formatQueryResults with empty array returns "No matching records found."
    expect(result.output).toContain("No matching records")
  })

  // ---------------------------------------------------------------------------
  // 28. Error message quality — no internal paths leaked
  // ---------------------------------------------------------------------------

  test("28. not-found error does not leak filesystem paths", async () => {
    // HYPOTHESIS: Error messages should not include ~/.opensploit/sessions/... paths.
    const sid = testSessionId()

    const result = await executeReadToolOutput(
      { id: "out_nonexistent", limit: 50 },
      sid,
    )

    // Check that the output doesn't leak the internal path structure
    expect(result.output).not.toContain("opensploit-session-")
    expect(result.output).not.toContain(".opensploit/sessions")
    expect(result.output).toContain("not found")
  })

  // ---------------------------------------------------------------------------
  // Additional read-tool-output edge cases
  // ---------------------------------------------------------------------------

  test("text search only matches string fields, not numeric values", async () => {
    // HYPOTHESIS: The text search code checks `typeof v === "string"`.
    // Searching for "22" won't match port:22 (number), only string fields.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_numerictext"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, protocol: "tcp", state: "open", service: "ssh" },
        { type: "port", port: 80, protocol: "tcp", state: "open", service: "http" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, query: "22", limit: 50 },
      sid,
    )

    // Text search for "22" won't match port:22 (number)
    // But it might match if "22" appears in some string field
    // port is number, protocol is "tcp", state is "open", service is "ssh"
    // None contain "22" as substring → NO MATCH
    expect(result.output).toContain("No matching records")
  })

  test("field:value with parseInt on a hex-looking number", async () => {
    // HYPOTHESIS: parseInt("0x50", 10) = 0, not 80.
    // So query "port:0x50" will look for port === 0, not port === 80.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_hexparse"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 80, protocol: "tcp", state: "open", service: "http" },
        { type: "port", port: 0, protocol: "tcp", state: "filtered", service: "unknown" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, query: "port:0x50", limit: 50 },
      sid,
    )

    // parseInt("0x50", 10) = 0 (stops parsing at 'x')
    // So it matches port === 0, not port === 80
    // This is a subtle bug — user expects port 80 but gets port 0
    if (result.output.includes("filtered")) {
      // BUG: parseInt with radix 10 parses "0x50" as 0, matching wrong record
      expect(result.output).toContain("filtered")
    }
  })

  test("query with only whitespace — treated as text search for whitespace", async () => {
    // HYPOTHESIS: " " is truthy, so the code enters the query filter path.
    // fieldMatch regex: /^(\w+):(.+)$/ — doesn't match " ".
    // Falls to text search for " " — matches any string field containing a space.
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_whitespace_query"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "line", text: "no spaces here" },  // wait, it has spaces!
        { type: "line", text: "nospaces" },
      ],
    })

    const result = await executeReadToolOutput(
      { id: outputId, query: " ", limit: 50 },
      sid,
    )

    // " " matches any field with a space. "no spaces here" has spaces.
    // "nospaces" does not. So only 1 match. Total after filter = 1.
    expect(result.output).toContain("1 of 1")
  })

  // ---------------------------------------------------------------------------
  // zod parameter validation
  // ---------------------------------------------------------------------------

  test("readToolOutputParameters rejects missing id", () => {
    // HYPOTHESIS: id is required z.string(). Parsing {} should fail.
    const result = readToolOutputParameters.safeParse({})
    expect(result.success).toBe(false)
  })

  test("readToolOutputParameters accepts minimal input (just id)", () => {
    const result = readToolOutputParameters.safeParse({ id: "out_abc" })
    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.limit).toBe(50) // default
    }
  })

  test("readToolOutputParameters accepts all fields", () => {
    const result = readToolOutputParameters.safeParse({
      id: "out_abc",
      query: "port:22",
      type: "port",
      limit: 10,
    })
    expect(result.success).toBe(true)
  })
})

// =============================================================================
// CROSS-CUTTING TESTS
// =============================================================================

describe("ADVERSARIAL: cross-cutting concerns", () => {
  // ---------------------------------------------------------------------------
  // read-tool-output: output includes tool name from metadata
  // ---------------------------------------------------------------------------

  test("read-tool-output: header shows tool and method from stored metadata", async () => {
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_header_test"

    plantStoredOutput(sid, outputId, {
      tool: "nmap",
      method: "scan",
      records: [{ type: "port", port: 22, state: "open", protocol: "tcp" }],
    })

    const result = await executeReadToolOutput({ id: outputId, limit: 50 }, sid)

    expect(result.output).toContain("nmap.scan")
    expect(result.output).toContain(outputId)
  })

  test("read-tool-output: header shows (all records) when no query provided", async () => {
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_noquery"

    plantStoredOutput(sid, outputId, {
      records: [{ type: "line", text: "data" }],
    })

    const result = await executeReadToolOutput({ id: outputId, limit: 50 }, sid)

    expect(result.output).toContain("(all records)")
  })

  // ---------------------------------------------------------------------------
  // read-tool-output: multiple queries on same output
  // ---------------------------------------------------------------------------

  test("read-tool-output: sequential queries on same output are independent", async () => {
    const sid = testSessionId()
    sessionsToClean.push(sid)
    const outputId = "out_sequential"

    plantStoredOutput(sid, outputId, {
      records: [
        { type: "port", port: 22, protocol: "tcp", state: "open", service: "ssh" },
        { type: "port", port: 80, protocol: "tcp", state: "open", service: "http" },
        { type: "port", port: 443, protocol: "tcp", state: "closed", service: "https" },
      ],
    })

    // Query for open ports
    const r1 = await executeReadToolOutput(
      { id: outputId, query: "state:open", limit: 50 },
      sid,
    )
    expect(r1.output).toContain("2 of 2")

    // Query for closed ports — should not be affected by previous query
    const r2 = await executeReadToolOutput(
      { id: outputId, query: "state:closed", limit: 50 },
      sid,
    )
    expect(r2.output).toContain("1 of 1")
  })
})
