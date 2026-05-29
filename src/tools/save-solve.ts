/**
 * save_solve — persist a validated solve-doc (Doc 36).
 *
 * Called by the pentest/validator agent after it has re-run an engagement
 * and reproduced the objective. Stores the concise walkthrough and embeds it
 * for later retrieval via solve_search.
 */

import { z } from "zod"
import { tool } from "@opencode-ai/plugin"
import { saveSolve } from "../memory/solves"
import { getRootSession } from "../session/hierarchy"
import { createLog } from "../util/log"

const log = createLog("tool.save-solve")

const DESCRIPTION = `Save a VALIDATED solve-doc for the current engagement.

Call this only after re-running the engagement and confirming the solution
reproduces the objective (this is the pentest/validator's job). The doc is
embedded and becomes searchable by future engagements via solve_search.

**What to pass:**
- target: short description of the target (name / stack / what it is)
- objective: what was achieved (e.g., "root", "domain admin", "user+root flags")
- title: one-line summary of the path (e.g., "Tomcat manager WAR upload -> sudo GTFOBin")
- doc: the concise, validated walkthrough in prose. **Prefix the doc with two
  header lines and a blank line, then the numbered winning steps:**

      Applies when: <one sentence — what conditions a target must satisfy>
      Stack: <comma-separated tags: framework+version, CVE id(s), OS, container layer, language — anything an agent might search for>

  Then the ordered winning steps. Clean minimal path, no dead-ends.

A re-validation of the same engagement supersedes its prior doc. A successful
save also clears any prior failure record for the same engagement (symmetric
with save_validation_failure invalidating any prior solve-doc).`

export function createSaveSolveTool() {
  return tool({
    description: DESCRIPTION,
    args: {
      target: z.string().describe("Short description of the target (name / stack)"),
      objective: z.string().describe("What was achieved (e.g., root, domain admin, flags)"),
      title: z.string().describe("One-line summary of the working path"),
      doc: z.string().describe("The concise validated walkthrough (prose)"),
    },
    async execute(params, ctx): Promise<string> {
      try {
        // Key the doc to the ROOT engagement, not the throwaway validator
        // session, so a re-validation of the same engagement supersedes it.
        const engagementId = getRootSession(ctx.sessionID)
        const { id } = await saveSolve({
          id: engagementId,
          sessionID: engagementId,
          target: params.target,
          objective: params.objective,
          title: params.title,
          doc: params.doc,
        })
        ctx.metadata({
          title: "Solve-doc saved",
          metadata: { id, target: params.target, objective: params.objective },
        })
        return `Solve-doc saved (id: ${id}) for target "${params.target}". It is now searchable via solve_search.`
      } catch (error) {
        log.error("save_solve failed", { error })
        return `save_solve error: ${error instanceof Error ? error.message : String(error)}`
      }
    },
  })
}
