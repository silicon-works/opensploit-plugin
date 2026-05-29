/**
 * LanceDB connection + tools-table access.
 *
 * Holds the shared LanceDB connection (OPENSPLOIT_LANCE_PATH) used by the tool
 * registry (tools.ts), the embedding-backed solve-doc store (solves.ts), and
 * tool_registry_search. The experiences/insights/patterns subsystem that once
 * lived here was retired (Doc 36) — the tools table is created directly by
 * tools.ts (importFromLance / importFromYAML), not by an init step.
 */

// Suppress LanceDB Rust-level warnings that corrupt the TUI (writes to stderr)
if (!process.env["LANCE_LOG"]) {
  process.env["LANCE_LOG"] = "error"
}

// Lazy import — LanceDB loads native binaries at import time which can fail
// when the plugin is loaded via file:// from a different project's process.
// Dynamic import defers native module resolution to first actual use.
let _lancedb: typeof import("@lancedb/lancedb") | null = null
async function getLanceDb() {
  if (!_lancedb) _lancedb = await import("@lancedb/lancedb")
  return _lancedb
}
import * as fs from "fs/promises"
import * as path from "path"
import * as os from "os"
import { TOOLS_TABLE_NAME } from "./tools"

/** LanceDB database path - Doc 22 §Part 6 */
export const OPENSPLOIT_LANCE_PATH = path.join(
  os.homedir(),
  ".opensploit",
  "opensploit.lance"
)

/** Cached database connection */
let dbConnection: any | null = null

/**
 * Get or create the LanceDB connection.
 *
 * Uses a singleton pattern to reuse the connection across calls.
 */
export async function getConnection() {
  if (dbConnection) {
    return dbConnection
  }

  // Ensure directory exists
  await fs.mkdir(path.dirname(OPENSPLOIT_LANCE_PATH), { recursive: true })

  const lancedb = await getLanceDb()
  dbConnection = await lancedb.connect(OPENSPLOIT_LANCE_PATH)
  return dbConnection
}

/**
 * Close the database connection.
 *
 * Call this during shutdown to clean up resources.
 */
export async function closeConnection(): Promise<void> {
  if (dbConnection) {
    // LanceDB connections are automatically cleaned up
    // but we null the reference to force re-connection if needed
    dbConnection = null
  }
}

/**
 * Get the tools table.
 *
 * @throws Error if table doesn't exist (import tools first via importFromLance/importFromYAML)
 */
export async function getToolsTable(): Promise<any> {
  const db = await getConnection()
  return await db.openTable(TOOLS_TABLE_NAME)
}
