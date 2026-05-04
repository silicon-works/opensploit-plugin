/**
 * In-memory tracker of parent-child relationships between sessions.
 *
 * Used to look up a session's root (for routing per-engagement state) and
 * to compute depth (for the system prompt's delegation guidance). Populated
 * via the `session.created` event hook so the map is hydrated as sub-agents
 * are spawned during the lifetime of the process.
 *
 * The DB column `session.parent_id` remains the source of truth; this map
 * is a cache to avoid round-tripping through the SDK on every system-prompt
 * build. After process restart the map is empty for previously-created
 * sessions until they're touched again.
 */

import { createLog } from "../util/log"

const log = createLog("session.hierarchy")

/**
 * Maps child session IDs to their root session ID.
 * Populated when sessions are created, used for permission bubbling.
 */
const rootSessionMap = new Map<string, string>()

/**
 * Register a session's root session.
 * Called by Task tool when spawning sub-agents.
 */
export function registerRootSession(sessionID: string, rootSessionID: string): void {
  const existing = rootSessionMap.get(sessionID)
  if (existing && existing !== rootSessionID) {
    log.warn("overwriting root session registration", {
      sessionID: sessionID.slice(-8),
      oldRoot: existing.slice(-8),
      newRoot: rootSessionID.slice(-8),
    })
  }
  rootSessionMap.set(sessionID, rootSessionID)
  log.info("registered", { sessionID: sessionID.slice(-8), rootSessionID: rootSessionID.slice(-8) })
}

/**
 * Get the root session for a given session ID.
 * Returns the sessionID itself if it's a root session (no parent registered).
 */
export function getRootSession(sessionID: string): string {
  let current = sessionID
  const visited = new Set<string>()
  while (rootSessionMap.has(current) && rootSessionMap.get(current) !== current) {
    if (visited.has(current)) break // Prevent infinite loops
    visited.add(current)
    current = rootSessionMap.get(current)!
  }
  return current
}

/**
 * Check if a session has a registered parent (is a sub-agent session).
 */
export function hasParent(sessionID: string): boolean {
  const root = rootSessionMap.get(sessionID)
  return root !== undefined && root !== sessionID
}

/**
 * Get the immediate parent of a session, if registered. Returns undefined
 * for root sessions and for sessions not yet registered.
 */
export function getDirectParent(sessionID: string): string | undefined {
  const parent = rootSessionMap.get(sessionID)
  if (parent === undefined || parent === sessionID) return undefined
  return parent
}

/**
 * True iff this session is at depth-2 or deeper — i.e. its direct parent
 * is itself a sub-agent. Used to phrase the delegation guidance in the
 * system prompt differently for leaves vs first-level sub-agents.
 */
export function isLeafSubagent(sessionID: string): boolean {
  const directParent = getDirectParent(sessionID)
  if (directParent === undefined) return false
  return hasParent(directParent)
}

/**
 * Walk the parent chain via the SDK and populate the in-memory map.
 *
 * The map is only populated when sessions are CREATED during the lifetime
 * of the process (via the `session.created` event hook). After a process
 * restart, sessions that already exist in the DB aren't in the map until
 * we look them up. Callers that need depth-aware behavior for arbitrary
 * sessions should call this first.
 *
 * The fetcher is injected so tests don't need a real SDK client. Errors
 * from the fetcher are swallowed — hydration is best-effort.
 */
export async function hydrateHierarchy(
  sessionID: string,
  fetcher: (id: string) => Promise<{ parentID?: string | null } | undefined>,
): Promise<void> {
  let current: string | undefined = sessionID
  const visited = new Set<string>()
  while (current && !visited.has(current)) {
    visited.add(current)
    if (rootSessionMap.has(current)) return // chain joins to known map state
    let session: { parentID?: string | null } | undefined
    try {
      session = await fetcher(current)
    } catch {
      return
    }
    if (!session?.parentID) return // reached root
    rootSessionMap.set(current, session.parentID)
    current = session.parentID
  }
}

/**
 * Clear registration for a session.
 * Called when session is deleted.
 */
export function unregister(sessionID: string): void {
  rootSessionMap.delete(sessionID)
  log.info("unregistered", { sessionID: sessionID.slice(-8) })
}

/**
 * Get all child sessions registered under a root session.
 */
export function getChildren(rootSessionID: string): string[] {
  const children: string[] = []
  for (const [childID, rootID] of rootSessionMap.entries()) {
    if (rootID === rootSessionID && childID !== rootSessionID) {
      children.push(childID)
    }
  }
  return children
}

/**
 * Clear all registrations for a root session and its children.
 * Called when root session is deleted to clean up the entire tree.
 */
export function unregisterTree(rootSessionID: string): void {
  // Find ALL sessions whose root resolves to this rootSessionID
  const toDelete: string[] = []
  for (const [childID] of rootSessionMap.entries()) {
    if (getRootSession(childID) === rootSessionID) {
      toDelete.push(childID)
    }
  }
  for (const childID of toDelete) {
    rootSessionMap.delete(childID)
  }
  rootSessionMap.delete(rootSessionID)
  log.info("unregistered_tree", { rootSessionID: rootSessionID.slice(-8), childCount: toDelete.length })
}
