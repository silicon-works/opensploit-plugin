/**
 * solve_search — retrieve prior validated solve-docs (Doc 36).
 *
 * Callable by ANY agent at any time, on its own initiative — whenever the
 * current target / situation / blocker might resemble a past engagement, the
 * way a human checks their notes. Returned docs are references to adapt, not
 * authoritative playbooks.
 */

import { z } from "zod"
import { tool } from "@opencode-ai/plugin"
import { searchSolves, formatSolveResults } from "../memory/solves"
import { createLog } from "../util/log"

const log = createLog("tool.solve-search")

const DESCRIPTION = `Search past VALIDATED solve-docs for engagements that resemble your current one.

Use this freely and often — at engagement start, when you hit a blocker, when a
target's stack or behaviour feels familiar. It returns concise walkthroughs of
how similar machines were solved (each re-run and verified before being stored).

**Treat results as references, not gospel:** read, judge, and adapt them to the
target in front of you. Re-derive against current reality; diverge when you must.

**Input:** a free-text description of your current target / situation / blocker
(e.g., "Linux box, Apache + Tomcat 9, manager exposed, looking for foothold").`

export function createSolveSearchTool() {
  return tool({
    description: DESCRIPTION,
    args: {
      query: z
        .string()
        .describe("Free-text description of your current target / situation / blocker"),
      limit: z.number().optional().default(5).describe("Max solve-docs to return (default 5)"),
    },
    async execute(params, ctx): Promise<string> {
      const limit = params.limit ?? 5
      log.info("solve_search requested", { sessionID: ctx.sessionID, limit })

      try {
        const hits = await searchSolves(params.query, Math.max(1, limit))
        ctx.metadata({
          title: hits.length > 0 ? `solve_search: ${hits.length} match(es)` : "solve_search: no matches yet",
          metadata: { results_count: hits.length, top_distance: hits[0]?.distance },
        })
        return formatSolveResults(hits, params.query)
      } catch (error) {
        log.error("solve_search failed", { error })
        return `solve_search error: ${error instanceof Error ? error.message : String(error)}`
      }
    },
  })
}
