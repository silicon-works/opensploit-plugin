/**
 * Ultrasploit auto-approve.
 *
 * OpenCode doesn't invoke the `permission.ask` plugin hook, so we listen on
 * the `permission.asked` bus event and reply via HTTP. Permission.ask() blocks
 * on a Deferred that the reply resolves, so the tool call unblocks normally.
 *
 * Reply with "always" instead of "once" so the matching glob is added to the
 * approved ruleset — subsequent matching asks short-circuit without firing.
 *
 * The plugin SDK is v1, which uses `response` as the body field; v2 uses
 * `reply`. Both routes hit the same server handler.
 */

import { isUltrasploitEnabled } from "./ultrasploit.js"
import { createLog } from "../util/log.js"

const log = createLog("ultrasploit.auto-approve")

export interface PermissionReplyClient {
  postSessionIdPermissionsPermissionId(args: {
    path: { id: string; permissionID: string }
    body: { response: "once" | "always" | "reject" }
  }): Promise<unknown>
}

export function shouldAutoApprove(event: unknown): boolean {
  if (!event || typeof event !== "object") return false
  const e = event as { type?: string; properties?: { id?: string; sessionID?: string } }
  if (e.type !== "permission.asked") return false
  if (!e.properties?.id) return false
  if (!e.properties?.sessionID) return false
  return isUltrasploitEnabled()
}

/**
 * Returns true if a reply was attempted, false if the event was ignored.
 * Reply errors are logged but never rethrown so a transient HTTP failure
 * doesn't propagate up the bus-event chain.
 */
export async function tryAutoApproveOnEvent(
  event: unknown,
  client: PermissionReplyClient,
): Promise<boolean> {
  if (!shouldAutoApprove(event)) return false

  const props = (event as { properties: { id: string; sessionID: string; permission?: string; patterns?: string[] } }).properties

  try {
    await client.postSessionIdPermissionsPermissionId({
      path: {
        id: props.sessionID,
        permissionID: props.id,
      },
      body: { response: "always" },
    })
    log.info("auto-approved permission", {
      id: props.id,
      permission: props.permission,
      patterns: props.patterns,
    })
  } catch (e) {
    log.error("auto-approve failed", {
      error: e instanceof Error ? e.message : String(e),
      requestID: props.id,
      sessionID: props.sessionID,
    })
  }
  return true
}
