/**
 * Engagement Solve-Doc Store (Doc 36)
 *
 * A single flat LanceDB table of validated solve-docs — concise prose
 * walkthroughs of how an engagement was solved. Written by the
 * pentest/validator agent ONLY after it re-ran the engagement and
 * reproduced the solution, so every stored doc is a verified one.
 *
 * - save:   embed the doc (BGE-M3 dense) and upsert a row. The table is
 *           created on first write, mirroring tools.ts.
 * - search: embed the query and run LanceDB vector search, with an FTS
 *           keyword fallback when the embedding server is unavailable.
 *
 * Reuses the preserved embedding service + the shared LanceDB connection.
 * No dependency on the retired experiences/insights/patterns subsystem.
 */

// Lazy import — see database.ts for the rationale (native binaries load at
// import time and can fail when the plugin is loaded via file://).
let _lancedb: typeof import("@lancedb/lancedb") | null = null
async function getLanceDb() {
  if (!_lancedb) _lancedb = await import("@lancedb/lancedb")
  return _lancedb
}

import { Schema, Field, Utf8, Float32, FixedSizeList } from "apache-arrow"
import { getConnection } from "./database"
import { getEmbeddingService } from "./embedding"
import { VECTOR_DIMENSIONS } from "./schema"
import { createLog } from "../util/log"

const log = createLog("memory.solves")

export const SOLVES_TABLE_NAME = "solves"
export const SOLVE_FAILURES_TABLE_NAME = "solve_failures"

/**
 * Solves table schema. The vector column MUST be a FixedSizeList for LanceDB
 * vector search (BGE-M3: 1024 dims) — same form the tool registry uses.
 */
export const solveSchema = new Schema([
  new Field("id", new Utf8(), false),
  new Field("session_id", new Utf8(), false),
  new Field("target", new Utf8(), false),
  new Field("objective", new Utf8(), false),
  new Field("title", new Utf8(), false),
  new Field("doc", new Utf8(), false),
  new Field("search_text", new Utf8(), false),
  new Field("created_at", new Utf8(), false),
  new Field("vector", new FixedSizeList(VECTOR_DIMENSIONS, new Field("item", new Float32()))),
])

export interface SaveSolveInput {
  /** Identifier for the engagement this solve belongs to (one doc per id). */
  id: string
  sessionID: string
  target: string
  objective: string
  title: string
  /** The concise, validated walkthrough (prose). */
  doc: string
}

export interface SolveHit {
  id: string
  session_id: string
  target: string
  objective: string
  title: string
  doc: string
  created_at: string
  /** Vector distance from the query (lower = closer); undefined for FTS/keyword hits. */
  distance?: number
}

function escapeSql(value: string): string {
  return value.replace(/'/g, "''")
}

/**
 * Save (upsert) a validated solve-doc: embed it and store the row.
 * Replaces any prior doc with the same id (a re-validation supersedes).
 */
export async function saveSolve(input: SaveSolveInput): Promise<{ id: string }> {
  const vector = await getEmbeddingService().embedForStorage(input.doc)

  const row = {
    id: input.id,
    session_id: input.sessionID,
    target: input.target,
    objective: input.objective,
    title: input.title,
    doc: input.doc,
    // search_text powers the FTS fallback when the embedding server is down.
    search_text: [input.title, input.target, input.objective, input.doc].filter(Boolean).join("\n"),
    created_at: new Date().toISOString(),
    vector,
  }

  const db = await getConnection()
  const tables = await db.tableNames()

  let table
  if (!tables.includes(SOLVES_TABLE_NAME)) {
    table = await db.createEmptyTable(SOLVES_TABLE_NAME, solveSchema)
  } else {
    table = await db.openTable(SOLVES_TABLE_NAME)
    // A re-validation of the same engagement supersedes its prior doc.
    await table.delete(`id = '${escapeSql(input.id)}'`)
  }

  await table.add([row])

  // A fresh successful validation supersedes a prior failure record for the
  // same engagement — once we have a working path, any past "couldn't reproduce"
  // is stale and shouldn't keep flagging the engagement as broken.
  if (tables.includes(SOLVE_FAILURES_TABLE_NAME)) {
    const failuresTable = await db.openTable(SOLVE_FAILURES_TABLE_NAME)
    await failuresTable.delete(`id = '${escapeSql(input.id)}'`)
  }

  // (Re)build the FTS index AFTER the row is present, so the keyword fallback
  // (used when the embedding server is down) actually sees every doc. The
  // corpus is small — one doc per solved engagement — so a full rebuild per
  // save is cheap, and replace:true keeps it idempotent.
  try {
    const lb = await getLanceDb()
    await table.createIndex("search_text", { config: lb.Index.fts(), replace: true })
  } catch (error) {
    log.warn("FTS index (re)build failed on solves", { error: String(error) })
  }

  log.info("saved solve-doc", { id: row.id, target: row.target })
  return { id: row.id }
}

/**
 * Search stored solve-docs by free-text description.
 * Primary path is dense vector search; falls back to FTS keyword search
 * when the embedding server is unavailable. Returns [] on cold start.
 *
 * Vector hits with distance > maxDistance are dropped — sparse-corpus
 * false-positive guard. The default 1.5 is permissive (calibrated against
 * BGE-M3 norms observed on a 1-doc corpus: direct match ~0.92, unrelated
 * ~1.22); tighten as the store grows and ranking gets sharper. FTS hits
 * have no distance and are never filtered by this threshold.
 */
export async function searchSolves(
  query: string,
  limit = 5,
  maxDistance = 1.5,
): Promise<SolveHit[]> {
  const db = await getConnection()
  const tables = await db.tableNames()
  if (!tables.includes(SOLVES_TABLE_NAME)) return []

  const table = await db.openTable(SOLVES_TABLE_NAME)
  const embedded = await getEmbeddingService().embed(query)

  let rows: Record<string, any>[]
  if (embedded) {
    rows = await table.search(embedded.dense, "vector").limit(limit).toArray()
    // Drop vector hits beyond the relevance horizon — prevents an empty/sparse
    // corpus from returning irrelevant docs as "matches" for any query.
    rows = rows.filter((r) => typeof r._distance !== "number" || r._distance <= maxDistance)
  } else {
    // Embedding server down — degrade to keyword search, then to a plain scan.
    try {
      rows = await table.search(query, "fts").limit(limit).toArray()
    } catch {
      rows = await table.query().limit(limit).toArray()
    }
  }

  return rows.map((r) => ({
    id: r.id as string,
    session_id: r.session_id as string,
    target: r.target as string,
    objective: r.objective as string,
    title: r.title as string,
    doc: r.doc as string,
    created_at: r.created_at as string,
    distance: typeof r._distance === "number" ? r._distance : undefined,
  }))
}

/** Format search hits into a readable block for the calling agent. */
export function formatSolveResults(hits: SolveHit[], query: string): string {
  if (hits.length === 0) {
    return [
      `No prior solve-docs match "${query}" yet.`,
      "",
      "This is expected early on — the store fills as engagements are solved and validated.",
    ].join("\n")
  }

  const blocks = hits.map((h, i) => {
    const closeness = h.distance !== undefined ? ` (distance ${h.distance.toFixed(3)})` : ""
    return [
      `### ${i + 1}. ${h.title}${closeness}`,
      `- Target: ${h.target}`,
      `- Objective: ${h.objective}`,
      "",
      h.doc,
    ].join("\n")
  })

  return [
    `Found ${hits.length} prior solve-doc(s) that may resemble your situation.`,
    "These are past attempts to read, judge, and ADAPT — not authoritative steps. Re-derive against current reality.",
    "",
    blocks.join("\n\n---\n\n"),
  ].join("\n")
}

// ---------------------------------------------------------------------------
// Validation failures — engagements where the validator could NOT reproduce
// the original report's claim. Stored in a separate table from solves
// (SOLVE_FAILURES_TABLE_NAME, declared at top of file alongside
// SOLVES_TABLE_NAME) so the vector index over `solves.doc` stays a clean pool
// of WORKING paths. Failures are SQL-queryable for audit and for downstream
// negative-label trajectory analysis / training-data signal.
// ---------------------------------------------------------------------------

/**
 * Failure-record schema. No vector / search_text columns — these rows are
 * SQL-queryable audit records, not RAG entries.
 */
export const failureSchema = new Schema([
  new Field("id", new Utf8(), false),
  new Field("session_id", new Utf8(), false),
  new Field("target", new Utf8(), false),
  new Field("objective", new Utf8(), false),
  new Field("failed_step", new Utf8(), false),
  new Field("divergence", new Utf8(), false),
  new Field("created_at", new Utf8(), false),
])

export interface SaveValidationFailureInput {
  /** Identifier for the engagement this failure record belongs to. */
  id: string
  sessionID: string
  target: string
  objective: string
  /** Which step from the original report failed to reproduce. */
  failedStep: string
  /** Concise narrative: what was observed vs what the report claimed. */
  divergence: string
}

/**
 * Record that a validation re-run could NOT reproduce the original report's
 * claim. Called by pentest/validator (Step 3 branch 2). Invalidates any
 * prior solve-doc for the same engagement — a failed re-validation
 * supersedes a prior successful one.
 */
export async function saveValidationFailure(
  input: SaveValidationFailureInput,
): Promise<{ id: string }> {
  const row = {
    id: input.id,
    session_id: input.sessionID,
    target: input.target,
    objective: input.objective,
    failed_step: input.failedStep,
    divergence: input.divergence,
    created_at: new Date().toISOString(),
  }

  const db = await getConnection()
  const tables = await db.tableNames()

  let table
  if (!tables.includes(SOLVE_FAILURES_TABLE_NAME)) {
    table = await db.createEmptyTable(SOLVE_FAILURES_TABLE_NAME, failureSchema)
  } else {
    table = await db.openTable(SOLVE_FAILURES_TABLE_NAME)
    // A fresh re-validation supersedes a prior failure record.
    await table.delete(`id = '${escapeSql(input.id)}'`)
  }

  await table.add([row])

  // Invalidate any prior solve-doc for this engagement — re-validation now
  // says the original path doesn't hold, so the stored doc is no longer
  // accurate and should not be returned by solve_search.
  if (tables.includes(SOLVES_TABLE_NAME)) {
    const solvesTable = await db.openTable(SOLVES_TABLE_NAME)
    await solvesTable.delete(`id = '${escapeSql(input.id)}'`)
  }

  log.info("saved validation failure", {
    id: row.id,
    target: row.target,
    failedStep: row.failed_step,
  })
  return { id: row.id }
}

