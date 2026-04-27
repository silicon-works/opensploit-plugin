/**
 * Ultrasploit mode — auto-approve all permission requests.
 *
 * When enabled, the permission.ask hook sets status to "allow" for every
 * permission request, bypassing user confirmation. Used for fast iteration
 * during CTF/HTB engagements.
 *
 * Cross-process state via a flag file
 * -----------------------------------
 * The TUI plugin (TUI process) and the server plugin (server process) load
 * separate copies of this module — module-scoped variables don't propagate
 * between them. So we persist the toggle to a flag file and re-read it on
 * every isUltrasploitEnabled() call. That way:
 *   - TUI /ultrasploit command → writes the flag → server's permission.ask
 *     hook sees the new value on its next invocation
 *   - chat keyword "ultrasploit" → writes the flag → same propagation
 *   - OPENSPLOIT_ULTRASPLOIT=true env var → forces on regardless of file
 *
 * Cost: one fs.existsSync per permission check. Microseconds. The toggle
 * is rare and the read is cheap — no caching needed.
 */

import { existsSync, mkdirSync, writeFileSync, unlinkSync } from "fs"
import { homedir } from "os"
import { join, dirname } from "path"

const FLAG_PATH = join(homedir(), ".opensploit", "ultrasploit.flag")

function readFlag(): boolean {
  try {
    return existsSync(FLAG_PATH)
  } catch {
    return false
  }
}

function writeFlag(value: boolean): void {
  try {
    if (value) {
      mkdirSync(dirname(FLAG_PATH), { recursive: true })
      writeFileSync(FLAG_PATH, "")
    } else if (existsSync(FLAG_PATH)) {
      unlinkSync(FLAG_PATH)
    }
  } catch {
    // Persistence failure is non-fatal — the toggle just won't propagate
    // across processes for this invocation. Surfacing the error would be
    // disruptive in the middle of an engagement.
  }
}

export function isUltrasploitEnabled(): boolean {
  // Re-read every call so cross-process toggles propagate. Env var is a
  // hard force-on — it short-circuits the file check.
  if (process.env["OPENSPLOIT_ULTRASPLOIT"] === "true") return true
  return readFlag()
}

export function setUltrasploit(value: boolean): void {
  writeFlag(value)
}

export function toggleUltrasploit(): boolean {
  const next = !isUltrasploitEnabled()
  setUltrasploit(next)
  return next
}
