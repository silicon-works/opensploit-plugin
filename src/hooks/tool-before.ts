/**
 * tool.execute.before hook.
 *
 * Two responsibilities:
 *   1. Translate the agent's virtual `/session/...` paths to the real
 *      session temp directory in tool arguments (file tools + bash).
 *   2. Document a soft block on security tools in bash. The hard block
 *      lives in the agent permission rules — these patterns are kept here
 *      as a reference for which tools must be invoked through the registry
 *      (`cli_in_container` / `mcp_tool`) rather than raw bash.
 */

import { translateSessionPath } from "../session/directory.js"
import { createLog } from "../util/log.js"

const log = createLog("hook.tool-before")

const FILE_TOOLS = new Set(["read", "write", "edit", "glob", "grep", "list"])

export async function toolBeforeHook(
  input: { tool: string; sessionID: string; callID: string },
  output: { args: any },
): Promise<void> {
  try {
    const { tool, sessionID } = input

    // -------------------------------------------------------------------------
    // 1. /session/ path rewriting for file tools
    // -------------------------------------------------------------------------
    if (FILE_TOOLS.has(tool)) {
      // These tools typically have a filePath or path argument
      if (output.args?.filePath && typeof output.args.filePath === "string") {
        const translated = translateSessionPath(output.args.filePath, sessionID)
        if (translated !== output.args.filePath) {
          log.info("translated session path", { tool, original: output.args.filePath, translated })
          output.args.filePath = translated
        }
      }
      if (output.args?.path && typeof output.args.path === "string") {
        const translated = translateSessionPath(output.args.path, sessionID)
        if (translated !== output.args.path) {
          log.info("translated session path", { tool, original: output.args.path, translated })
          output.args.path = translated
        }
      }
      // glob's `pattern` arg is itself a path-glob (e.g. /session/**/*.py) and
      // needs the same translation, or `/session/...` globs silently match
      // nothing on the host. (grep's `pattern` is a search REGEX, not a path —
      // its directory comes in via `path`, handled above — so leave it alone.)
      if (tool === "glob" && output.args?.pattern && typeof output.args.pattern === "string") {
        const translated = translateSessionPath(output.args.pattern, sessionID)
        if (translated !== output.args.pattern) {
          log.info("translated session path", { tool, original: output.args.pattern, translated })
          output.args.pattern = translated
        }
      }
    }

    // -------------------------------------------------------------------------
    // 2. /session/ path rewriting for bash commands
    // -------------------------------------------------------------------------
    if (tool === "bash" && output.args?.command && typeof output.args.command === "string") {
      const command = output.args.command
      if (command.includes("/session/")) {
        const translated = translateSessionPath("/session/placeholder", sessionID)
        const sessionDir = translated.replace("/placeholder", "")
        output.args.command = command.replaceAll("/session/", sessionDir + "/")
        log.info("translated session paths in bash command", { sessionID: sessionID.slice(-8) })
      }

      // Also handle workdir
      if (output.args.workdir && typeof output.args.workdir === "string" && output.args.workdir.startsWith("/session/")) {
        output.args.workdir = translateSessionPath(output.args.workdir, sessionID)
      }
    }

    // (Bash blocking for security tools — nmap, sqlmap, etc. — is enforced
    // by the agent permission rules in src/agents/index.ts, not here.)
  } catch (error) {
    log.error("hook failed, proceeding without modification", {
      error: error instanceof Error ? error.message : String(error),
    })
  }
}
