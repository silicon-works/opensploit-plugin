/**
 * save_validation_failure — record that a validation re-run could NOT
 * reproduce the original report's claim (Doc 36).
 *
 * Called by pentest/validator ONLY, in Step 3 branch 2 of validator.txt
 * (objective did NOT reproduce). Persists a queryable record so:
 *   - the original report's reliability can be audited after the fact, and
 *   - the failure is available as a negative-label signal for downstream
 *     trajectory analysis / training-data labelling.
 *
 * Failures live in a separate table from solves so the solve_search vector
 * index stays a clean pool of WORKING paths — never returns broken claims.
 */

import { z } from "zod"
import { tool } from "@opencode-ai/plugin"
import { saveValidationFailure } from "../memory/solves"
import { getRootSession } from "../session/hierarchy"
import { createLog } from "../util/log"

const log = createLog("tool.save-validation-failure")

const DESCRIPTION = `Record that a validation re-run could NOT reproduce the
engagement's claimed solve. Call this ONLY from pentest/validator, in Step 3
branch 2 (objective did not reproduce). Does NOT create a solve-doc — the
engagement didn't actually solve, so there is no validated path to store.

If a prior solve-doc existed for this same engagement, calling this tool
invalidates it (a failed re-validation supersedes a prior successful one).

**What to pass:**
- target: the target the original engagement claimed to have solved
- objective: what the original engagement claimed to have achieved
- failedStep: which specific step from the original report failed to reproduce
  (e.g., "Step 4: reverse-shell callback")
- divergence: concise narrative — what was observed during validation vs what
  the report claimed would happen

A re-validation supersedes its prior failure record for the same engagement.`

export function createSaveValidationFailureTool() {
  return tool({
    description: DESCRIPTION,
    args: {
      target: z
        .string()
        .describe("Target the original engagement claimed to have solved"),
      objective: z
        .string()
        .describe("Objective the original engagement claimed to have achieved"),
      failedStep: z
        .string()
        .describe(
          "Which step from the original report failed to reproduce (e.g., 'Step 4: reverse-shell callback')",
        ),
      divergence: z
        .string()
        .describe(
          "Concise narrative: what was observed during validation vs what the report claimed",
        ),
    },
    async execute(params, ctx): Promise<string> {
      try {
        // Key the failure record to the ROOT engagement, same convention as
        // save_solve — the validator's throwaway sub-session ID would lose
        // the link to the original engagement otherwise.
        const engagementId = getRootSession(ctx.sessionID)
        const { id } = await saveValidationFailure({
          id: engagementId,
          sessionID: engagementId,
          target: params.target,
          objective: params.objective,
          failedStep: params.failedStep,
          divergence: params.divergence,
        })
        ctx.metadata({
          title: "Validation failure recorded",
          metadata: { id, failedStep: params.failedStep },
        })
        return `Validation failure recorded (id: ${id}). The original report's claim has been flagged as unreproducible; any prior solve-doc for this engagement has been removed.`
      } catch (error) {
        log.error("save_validation_failure failed", { error })
        return `save_validation_failure error: ${error instanceof Error ? error.message : String(error)}`
      }
    },
  })
}
