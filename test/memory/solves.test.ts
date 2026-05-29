/**
 * Integration tests for src/memory/solves.ts (Doc 36 v3.3 surface).
 *
 * Covers:
 *  - `formatSolveResults` — pure-function rendering (empty + non-empty,
 *    with/without distance, multi-hit separators).
 *  - `saveValidationFailure` — table auto-creation + row persistence + same-id
 *    replacement.
 *  - Cross-cleanup symmetry — failure-after-solve removes the prior solve;
 *    solve-after-failure removes the prior failure.
 *  - `searchSolves` `maxDistance` cutoff — vector hits below the threshold
 *    are kept, above are dropped, and the FTS fallback path is never filtered
 *    by `maxDistance`.
 *
 * Strategy: mock the `database.ts` module to point `getConnection()` at a
 * per-run tmp LanceDB, and mock `embedding.ts` to return deterministic unit
 * vectors so we can control vector distances precisely. The real
 * `@lancedb/lancedb` package is used so the tests exercise the actual
 * search / delete / index codepaths.
 */

import { describe, test, expect, afterAll, mock } from "bun:test"
import * as lancedb from "@lancedb/lancedb"
import * as path from "path"
import * as os from "os"
import * as fsp from "fs/promises"

// ---------------------------------------------------------------------------
// Test fixtures — set up BEFORE the code-under-test is imported so mock.module
// intercepts the database / embedding deps inside solves.ts.
// ---------------------------------------------------------------------------

const TEST_DB_PATH = path.join(
  os.tmpdir(),
  `opensploit-test-solves-${Date.now()}-${Math.random().toString(36).slice(2)}`,
)

let testConn: any = null

mock.module("../../src/memory/database", () => ({
  OPENSPLOIT_LANCE_PATH: TEST_DB_PATH,
  getConnection: async () => {
    if (!testConn) {
      await fsp.mkdir(TEST_DB_PATH, { recursive: true })
      testConn = await lancedb.connect(TEST_DB_PATH)
    }
    return testConn
  },
  closeConnection: async () => {
    testConn = null
  },
  getToolsTable: async () => {
    throw new Error("getToolsTable not used in solves tests")
  },
}))

// Deterministic 1024-dim unit-axis vectors. L2 distance between two unit
// vectors along ORTHOGONAL axes is √2 ≈ 1.414 (above the production 1.5
// default cutoff for borderline cases, below it for tight test cutoffs).
// Same-axis distance is 0.
const VECTOR_DIM = 1024
function unitVector(axis: number): number[] {
  const v = new Array(VECTOR_DIM).fill(0)
  v[axis] = 1.0
  return v
}

// Test-controllable embedding behaviour.
let mockEmbedAxis = 0
let mockEmbedNull = false

mock.module("../../src/memory/embedding", () => ({
  getEmbeddingService: () => ({
    embedForStorage: async () => unitVector(mockEmbedAxis),
    embed: async () => {
      if (mockEmbedNull) return null
      return { dense: unitVector(mockEmbedAxis), sparse: {} }
    },
  }),
}))

// Import the code under test AFTER the mocks are registered.
const {
  saveSolve,
  saveValidationFailure,
  searchSolves,
  formatSolveResults,
  SOLVES_TABLE_NAME,
  SOLVE_FAILURES_TABLE_NAME,
} = await import("../../src/memory/solves")

afterAll(async () => {
  testConn = null
  await fsp.rm(TEST_DB_PATH, { recursive: true, force: true })
})

/**
 * Read rows by id with a FRESH connection / table reference each call. The
 * production code reopens the table per save, so callers don't trip over
 * stale-cache effects; tests do the same to mirror that contract.
 */
async function rowsById(tableName: string, id: string): Promise<any[]> {
  const conn = await lancedb.connect(TEST_DB_PATH)
  const tables = await conn.tableNames()
  if (!tables.includes(tableName)) return []
  const table = await conn.openTable(tableName)
  return await table.query().where(`id = '${id}'`).toArray()
}

// ---------------------------------------------------------------------------
// formatSolveResults — pure function, no I/O.
// ---------------------------------------------------------------------------

describe("formatSolveResults", () => {
  test("empty hits returns no-matches message including the query", () => {
    const result = formatSolveResults([], "LimeSurvey RCE")
    expect(result).toContain('No prior solve-docs match "LimeSurvey RCE"')
    expect(result).toContain("expected early on")
  })

  test("single hit formats with index, title, distance, target, objective, doc body", () => {
    const result = formatSolveResults(
      [
        {
          id: "ses_x",
          session_id: "ses_x",
          target: "Target string",
          objective: "Get root",
          title: "Title A",
          doc: "Body A — the walkthrough",
          created_at: "2026-05-28T00:00:00Z",
          distance: 0.421,
        },
      ],
      "q",
    )
    expect(result).toContain("Found 1 prior solve-doc")
    expect(result).toContain("### 1. Title A")
    expect(result).toContain("(distance 0.421)")
    expect(result).toContain("- Target: Target string")
    expect(result).toContain("- Objective: Get root")
    expect(result).toContain("Body A — the walkthrough")
  })

  test("hits without distance render without the (distance ...) suffix", () => {
    const result = formatSolveResults(
      [
        {
          id: "x",
          session_id: "x",
          target: "T",
          objective: "O",
          title: "FtsTitle",
          doc: "B",
          created_at: "z",
        },
      ],
      "q",
    )
    expect(result).toContain("FtsTitle")
    expect(result).not.toContain("(distance")
  })

  test("multiple hits are separated by --- divider blocks", () => {
    const result = formatSolveResults(
      [
        {
          id: "x1",
          session_id: "x1",
          target: "T1",
          objective: "O1",
          title: "First",
          doc: "D1",
          created_at: "z",
          distance: 0.1,
        },
        {
          id: "x2",
          session_id: "x2",
          target: "T2",
          objective: "O2",
          title: "Second",
          doc: "D2",
          created_at: "z",
          distance: 0.5,
        },
      ],
      "q",
    )
    expect(result).toContain("Found 2 prior solve-doc")
    expect(result).toContain("First")
    expect(result).toContain("Second")
    expect(result).toContain("---")
  })
})

// ---------------------------------------------------------------------------
// saveValidationFailure — round-trip + replacement + cross-cleanup.
// ---------------------------------------------------------------------------

describe("saveValidationFailure", () => {
  test("creates the solve_failures table on first call and persists the row", async () => {
    const id = `t_create_${Date.now()}_${Math.random().toString(36).slice(2)}`
    const result = await saveValidationFailure({
      id,
      sessionID: id,
      target: "smoke target",
      objective: "smoke objective",
      failedStep: "Step 1: foothold",
      divergence: "Observed X, expected Y",
    })
    expect(result.id).toBe(id)

    const rows = await rowsById(SOLVE_FAILURES_TABLE_NAME, id)
    expect(rows.length).toBe(1)
    expect(rows[0].failed_step).toBe("Step 1: foothold")
    expect(rows[0].divergence).toBe("Observed X, expected Y")
    expect(rows[0].target).toBe("smoke target")
    expect(rows[0].objective).toBe("smoke objective")
    expect(rows[0].session_id).toBe(id)
    expect(typeof rows[0].created_at).toBe("string")
    expect(rows[0].created_at.length).toBeGreaterThan(0)
  })

  test("second call for the same id replaces the prior failure record", async () => {
    const id = `t_replace_${Date.now()}_${Math.random().toString(36).slice(2)}`
    await saveValidationFailure({
      id,
      sessionID: id,
      target: "t",
      objective: "o",
      failedStep: "Step A",
      divergence: "first attempt",
    })
    await saveValidationFailure({
      id,
      sessionID: id,
      target: "t",
      objective: "o",
      failedStep: "Step B",
      divergence: "second attempt",
    })
    const rows = await rowsById(SOLVE_FAILURES_TABLE_NAME, id)
    expect(rows.length).toBe(1)
    expect(rows[0].failed_step).toBe("Step B")
    expect(rows[0].divergence).toBe("second attempt")
  })

  test("invalidates any prior solve-doc for the same engagement id (failure → cleared solve)", async () => {
    const id = `t_cross_fail_${Date.now()}_${Math.random().toString(36).slice(2)}`

    mockEmbedAxis = 0
    await saveSolve({
      id,
      sessionID: id,
      target: "t",
      objective: "o",
      title: "to be invalidated",
      doc: "winning path",
    })
    expect((await rowsById(SOLVES_TABLE_NAME, id)).length).toBe(1)

    await saveValidationFailure({
      id,
      sessionID: id,
      target: "t",
      objective: "o",
      failedStep: "Step 1",
      divergence: "did not reproduce",
    })

    expect((await rowsById(SOLVES_TABLE_NAME, id)).length).toBe(0)
    expect((await rowsById(SOLVE_FAILURES_TABLE_NAME, id)).length).toBe(1)
  })
})

// ---------------------------------------------------------------------------
// saveSolve cross-cleanup symmetry (the OTHER direction).
// ---------------------------------------------------------------------------

describe("saveSolve cross-cleanup", () => {
  test("invalidates any prior failure record for the same engagement id (solve → cleared failure)", async () => {
    const id = `t_cross_solve_${Date.now()}_${Math.random().toString(36).slice(2)}`

    await saveValidationFailure({
      id,
      sessionID: id,
      target: "t",
      objective: "o",
      failedStep: "Step 1",
      divergence: "first attempt failed",
    })
    expect((await rowsById(SOLVE_FAILURES_TABLE_NAME, id)).length).toBe(1)

    mockEmbedAxis = 0
    await saveSolve({
      id,
      sessionID: id,
      target: "t",
      objective: "o",
      title: "now succeeds",
      doc: "winning path",
    })

    expect((await rowsById(SOLVE_FAILURES_TABLE_NAME, id)).length).toBe(0)
    expect((await rowsById(SOLVES_TABLE_NAME, id)).length).toBe(1)
  })
})

// ---------------------------------------------------------------------------
// searchSolves maxDistance cutoff + FTS-fallback exemption.
// ---------------------------------------------------------------------------

describe("searchSolves maxDistance filter", () => {
  test("keeps vector hits whose distance is below the cutoff (same-axis ≈ 0)", async () => {
    const id = `t_pass_${Date.now()}_${Math.random().toString(36).slice(2)}`
    mockEmbedAxis = 0
    await saveSolve({
      id,
      sessionID: id,
      target: "match target",
      objective: "o",
      title: "axis-0 doc",
      doc: "axis-0 body",
    })

    // Query embedding on the SAME axis → distance ≈ 0, well under 1.5.
    mockEmbedAxis = 0
    mockEmbedNull = false
    const hits = await searchSolves("anything", 10, 1.5)
    const hit = hits.find((h) => h.id === id)
    expect(hit).toBeDefined()
    expect(hit!.distance).toBeLessThan(1.5)
  })

  test("drops vector hits whose distance exceeds the cutoff (orthogonal ≈ √2)", async () => {
    const id = `t_drop_${Date.now()}_${Math.random().toString(36).slice(2)}`
    mockEmbedAxis = 1
    await saveSolve({
      id,
      sessionID: id,
      target: "orthogonal target",
      objective: "o",
      title: "axis-1 doc",
      doc: "axis-1 body",
    })

    // Query along a third axis: L2 distance to axis-1 stored doc is √2 ≈ 1.414.
    // With maxDistance=1.0 the hit must be dropped.
    mockEmbedAxis = 2
    mockEmbedNull = false
    const hits = await searchSolves("orthogonal query", 10, 1.0)
    expect(hits.find((h) => h.id === id)).toBeUndefined()
  })

  test("FTS fallback (embedding service returns null) is NOT filtered by maxDistance", async () => {
    // The FTS path is taken when embed() returns null. FTS rows have no
    // `_distance`, so the maxDistance filter must let them through.
    const unique = `UniqueFtsWord${Date.now()}${Math.random().toString(36).slice(2)}`
    const id = `t_fts_${Date.now()}_${Math.random().toString(36).slice(2)}`
    mockEmbedAxis = 0
    await saveSolve({
      id,
      sessionID: id,
      target: `${unique} target`,
      objective: "o",
      title: `${unique} title`,
      doc: `${unique} body`,
    })

    mockEmbedNull = true
    // Even with a 0.0 cutoff (which would drop all vector hits), FTS hits come back.
    const hits = await searchSolves(unique, 10, 0.0)
    mockEmbedNull = false
    const hit = hits.find((h) => h.id === id)
    expect(hit).toBeDefined()
    // FTS hits have no distance attached.
    expect(hit!.distance).toBeUndefined()
  })

  test("a query orthogonal to every stored doc, with a tight cutoff, returns []", async () => {
    // Query at axis 50 — orthogonal to every doc stored above (axes 0, 1).
    // Distance to all stored docs is √2; with maxDistance=0.5 every vector
    // hit is filtered, so the visible result set collapses to [].
    mockEmbedAxis = 50
    mockEmbedNull = false
    const hits = await searchSolves("nothing-matches-this-query", 10, 0.5)
    expect(hits).toEqual([])
  })
})
