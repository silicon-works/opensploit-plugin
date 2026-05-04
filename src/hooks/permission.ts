/**
 * permission.ask hook.
 *
 * Currently inactive: opencode doesn't trigger this hook, so the live
 * ultrasploit auto-approve runs through the `event` hook (see
 * ultrasploit-auto-approve.ts). Kept registered so it engages automatically
 * if upstream ever wires plugin.trigger for permission.ask.
 */

import { isUltrasploitEnabled } from "./ultrasploit.js"
import { createLog } from "../util/log.js"

const log = createLog("hook.permission")

export async function permissionHook(
  input: any, // Permission object
  output: { status: "ask" | "deny" | "allow" },
): Promise<void> {
  if (isUltrasploitEnabled()) {
    output.status = "allow"
    log.info("ultrasploit auto-approved", {
      permission: input?.permission,
      pattern: input?.pattern,
    })
  }
}
