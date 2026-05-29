import { describe, test, expect, afterEach } from "bun:test"

// sparse.ts
import {
  sparseDotProduct,
  sparseCosineSimilarity,
  parseSparseJson,
  serializeSparse,
  type SparseVector,
} from "../../src/memory/sparse"

// context.ts
import {
  createToolContext,
  getToolContext,
  clearToolContext,
  stopCleanupInterval,
  updateSearchContext,
  recordToolTried,
  recordToolSuccess,
  recordToolFailure,
  clearPreviousFailure,
  getPreviousFailure,
  setCurrentPhase,
  getContextSummary,
} from "../../src/memory/context"

// schema.ts
import { VECTOR_DIMENSIONS } from "../../src/memory/schema"

// =============================================================================
// sparse.ts
// =============================================================================

describe("memory/sparse", () => {
  describe("sparseDotProduct", () => {
    test("returns 0 for empty vectors", () => {
      expect(sparseDotProduct({}, {})).toBe(0)
    })

    test("returns 0 when vectors share no keys", () => {
      const a: SparseVector = { "1": 1.0, "2": 2.0 }
      const b: SparseVector = { "3": 3.0, "4": 4.0 }
      expect(sparseDotProduct(a, b)).toBe(0)
    })

    test("computes dot product for overlapping keys", () => {
      const a: SparseVector = { "1": 2.0, "2": 3.0 }
      const b: SparseVector = { "1": 4.0, "2": 5.0 }
      // 2*4 + 3*5 = 8 + 15 = 23
      expect(sparseDotProduct(a, b)).toBe(23)
    })

    test("handles partial overlap", () => {
      const a: SparseVector = { "1": 2.0, "2": 3.0, "99": 10.0 }
      const b: SparseVector = { "1": 4.0, "3": 5.0 }
      // only key "1" overlaps: 2*4 = 8
      expect(sparseDotProduct(a, b)).toBe(8)
    })

    test("is commutative", () => {
      const a: SparseVector = { "1": 2.0, "2": 3.0 }
      const b: SparseVector = { "2": 5.0, "3": 7.0 }
      expect(sparseDotProduct(a, b)).toBe(sparseDotProduct(b, a))
    })

    test("iterates over the smaller vector for efficiency (asymmetric sizes)", () => {
      const small: SparseVector = { "5": 1.0 }
      const large: SparseVector = {}
      for (let i = 0; i < 1000; i++) large[String(i)] = 1.0
      // key "5" overlaps: 1*1 = 1
      expect(sparseDotProduct(small, large)).toBe(1)
      expect(sparseDotProduct(large, small)).toBe(1)
    })

    test("handles negative weights", () => {
      const a: SparseVector = { "1": -2.0, "2": 3.0 }
      const b: SparseVector = { "1": 4.0, "2": -1.0 }
      // -2*4 + 3*(-1) = -8 + -3 = -11
      expect(sparseDotProduct(a, b)).toBe(-11)
    })
  })

  describe("sparseCosineSimilarity", () => {
    test("returns 0 for empty vectors", () => {
      expect(sparseCosineSimilarity({}, {})).toBe(0)
    })

    test("returns 0 when one vector is empty", () => {
      expect(sparseCosineSimilarity({ "1": 1.0 }, {})).toBe(0)
      expect(sparseCosineSimilarity({}, { "1": 1.0 })).toBe(0)
    })

    test("returns 0 when vectors share no keys", () => {
      const a: SparseVector = { "1": 1.0 }
      const b: SparseVector = { "2": 1.0 }
      expect(sparseCosineSimilarity(a, b)).toBe(0)
    })

    test("returns 1 for identical vectors", () => {
      const v: SparseVector = { "1": 3.0, "2": 4.0 }
      expect(sparseCosineSimilarity(v, v)).toBeCloseTo(1.0, 10)
    })

    test("returns 1 for proportional vectors", () => {
      const a: SparseVector = { "1": 1.0, "2": 2.0 }
      const b: SparseVector = { "1": 10.0, "2": 20.0 }
      expect(sparseCosineSimilarity(a, b)).toBeCloseTo(1.0, 10)
    })

    test("returns value between 0 and 1 for non-negative vectors", () => {
      const a: SparseVector = { "1": 1.0, "2": 0.5 }
      const b: SparseVector = { "2": 0.8, "3": 1.0 }
      const sim = sparseCosineSimilarity(a, b)
      expect(sim).toBeGreaterThan(0)
      expect(sim).toBeLessThan(1)
    })

    test("is commutative", () => {
      const a: SparseVector = { "1": 1.0, "2": 3.0 }
      const b: SparseVector = { "2": 2.0, "3": 5.0 }
      expect(sparseCosineSimilarity(a, b)).toBe(sparseCosineSimilarity(b, a))
    })

    test("computes known value", () => {
      // a = (3, 4), b = (4, 3)
      // dot = 12+12 = 24, |a| = 5, |b| = 5
      // cosine = 24/25 = 0.96
      const a: SparseVector = { "1": 3.0, "2": 4.0 }
      const b: SparseVector = { "1": 4.0, "2": 3.0 }
      expect(sparseCosineSimilarity(a, b)).toBeCloseTo(0.96, 10)
    })
  })

  describe("parseSparseJson", () => {
    test("returns empty object for null", () => {
      expect(parseSparseJson(null)).toEqual({})
    })

    test("returns empty object for undefined", () => {
      expect(parseSparseJson(undefined)).toEqual({})
    })

    test("returns empty object for empty string", () => {
      expect(parseSparseJson("")).toEqual({})
    })

    test("parses valid JSON object", () => {
      const json = '{"1": 0.5, "42": 1.2}'
      expect(parseSparseJson(json)).toEqual({ "1": 0.5, "42": 1.2 })
    })

    test("returns empty object for JSON array", () => {
      expect(parseSparseJson("[1, 2, 3]")).toEqual({})
    })

    test("returns empty object for JSON string", () => {
      expect(parseSparseJson('"hello"')).toEqual({})
    })

    test("returns empty object for JSON number", () => {
      expect(parseSparseJson("42")).toEqual({})
    })

    test("returns empty object for JSON null", () => {
      expect(parseSparseJson("null")).toEqual({})
    })

    test("returns empty object for invalid JSON", () => {
      expect(parseSparseJson("{not valid json}")).toEqual({})
    })
  })

  describe("serializeSparse", () => {
    test("returns empty string for null", () => {
      expect(serializeSparse(null)).toBe("")
    })

    test("returns empty string for undefined", () => {
      expect(serializeSparse(undefined)).toBe("")
    })

    test("returns empty string for empty object", () => {
      expect(serializeSparse({})).toBe("")
    })

    test("serializes non-empty object to JSON", () => {
      const v: SparseVector = { "1": 0.5, "42": 1.2 }
      const result = serializeSparse(v)
      expect(JSON.parse(result)).toEqual(v)
    })

    test("roundtrips with parseSparseJson", () => {
      const original: SparseVector = { "10": 3.14, "20": 2.71 }
      const serialized = serializeSparse(original)
      const parsed = parseSparseJson(serialized)
      expect(parsed).toEqual(original)
    })
  })
})

// =============================================================================
// context.ts
// =============================================================================

describe("memory/context", () => {
  const sessionId = "test-session-ctx-" + Date.now()

  afterEach(() => {
    clearToolContext(sessionId)
    stopCleanupInterval()
  })

  describe("createToolContext", () => {
    test("returns fresh context with all default values", () => {
      const ctx = createToolContext()
      expect(ctx.lastSearchQuery).toBeNull()
      expect(ctx.lastSearchResults).toEqual([])
      expect(ctx.currentPhase).toBeNull()
      expect(ctx.toolsTried).toEqual([])
      expect(ctx.recentSuccesses).toEqual([])
      expect(ctx.previousFailure).toBeNull()
      expect(ctx.lastAccessTime).toBeGreaterThan(0)
    })
  })

  describe("getToolContext", () => {
    test("creates a new context for unknown session", () => {
      const ctx = getToolContext(sessionId)
      expect(ctx.lastSearchQuery).toBeNull()
      expect(ctx.toolsTried).toEqual([])
    })

    test("returns the same context for the same session", () => {
      const ctx1 = getToolContext(sessionId)
      ctx1.currentPhase = "recon"
      const ctx2 = getToolContext(sessionId)
      expect(ctx2.currentPhase).toBe("recon")
    })

    test("updates lastAccessTime on each access", () => {
      const ctx1 = getToolContext(sessionId)
      const t1 = ctx1.lastAccessTime
      // Ensure at least 1ms passes
      const start = Date.now()
      while (Date.now() === start) {}
      const ctx2 = getToolContext(sessionId)
      expect(ctx2.lastAccessTime).toBeGreaterThanOrEqual(t1)
    })
  })

  describe("updateSearchContext", () => {
    test("updates query and results", () => {
      updateSearchContext(sessionId, "port scanning tool", [
        { tool: "nmap", score: 0.95 },
        { tool: "masscan", score: 0.82, method: "quick_scan" },
      ])
      const ctx = getToolContext(sessionId)
      expect(ctx.lastSearchQuery).toBe("port scanning tool")
      expect(ctx.lastSearchResults).toHaveLength(2)
      expect(ctx.lastSearchResults[0].tool).toBe("nmap")
      expect(ctx.lastSearchResults[1].method).toBe("quick_scan")
    })
  })

  describe("recordToolTried", () => {
    test("adds tool to toolsTried", () => {
      recordToolTried(sessionId, "nmap")
      const ctx = getToolContext(sessionId)
      expect(ctx.toolsTried).toContain("nmap")
    })

    test("does not duplicate tools", () => {
      recordToolTried(sessionId, "nmap")
      recordToolTried(sessionId, "nmap")
      const ctx = getToolContext(sessionId)
      expect(ctx.toolsTried.filter((t) => t === "nmap")).toHaveLength(1)
    })

    test("evicts oldest when at capacity", () => {
      // Fill to capacity (100)
      for (let i = 0; i < 100; i++) {
        recordToolTried(sessionId, `tool-${i}`)
      }
      const ctx = getToolContext(sessionId)
      expect(ctx.toolsTried).toHaveLength(100)
      expect(ctx.toolsTried[0]).toBe("tool-0")

      // Add one more
      recordToolTried(sessionId, "tool-overflow")
      expect(ctx.toolsTried).toHaveLength(100)
      expect(ctx.toolsTried).not.toContain("tool-0")
      expect(ctx.toolsTried[ctx.toolsTried.length - 1]).toBe("tool-overflow")
    })
  })

  describe("recordToolSuccess", () => {
    test("adds tool to recentSuccesses", () => {
      recordToolSuccess(sessionId, "sqlmap")
      const ctx = getToolContext(sessionId)
      expect(ctx.recentSuccesses).toContain("sqlmap")
    })

    test("does not duplicate tools", () => {
      recordToolSuccess(sessionId, "sqlmap")
      recordToolSuccess(sessionId, "sqlmap")
      const ctx = getToolContext(sessionId)
      expect(ctx.recentSuccesses.filter((t) => t === "sqlmap")).toHaveLength(1)
    })

    test("evicts oldest when at capacity", () => {
      for (let i = 0; i < 100; i++) {
        recordToolSuccess(sessionId, `success-${i}`)
      }
      const ctx = getToolContext(sessionId)
      expect(ctx.recentSuccesses).toHaveLength(100)

      recordToolSuccess(sessionId, "success-overflow")
      expect(ctx.recentSuccesses).toHaveLength(100)
      expect(ctx.recentSuccesses).not.toContain("success-0")
      expect(ctx.recentSuccesses[ctx.recentSuccesses.length - 1]).toBe("success-overflow")
    })
  })

  describe("recordToolFailure / getPreviousFailure / clearPreviousFailure", () => {
    test("records failure information", () => {
      recordToolFailure(sessionId, "exp_123_abc", "nmap", "connection timeout")
      const failure = getPreviousFailure(sessionId)
      expect(failure).not.toBeNull()
      expect(failure!.experienceId).toBe("exp_123_abc")
      expect(failure!.tool).toBe("nmap")
      expect(failure!.reason).toBe("connection timeout")
    })

    test("overwrites previous failure", () => {
      recordToolFailure(sessionId, "exp_1", "nmap", "timeout")
      recordToolFailure(sessionId, "exp_2", "sqlmap", "auth error")
      const failure = getPreviousFailure(sessionId)
      expect(failure!.experienceId).toBe("exp_2")
      expect(failure!.tool).toBe("sqlmap")
    })

    test("clearPreviousFailure removes the failure", () => {
      recordToolFailure(sessionId, "exp_1", "nmap", "timeout")
      clearPreviousFailure(sessionId)
      expect(getPreviousFailure(sessionId)).toBeNull()
    })
  })

  describe("setCurrentPhase", () => {
    test("sets the current phase", () => {
      setCurrentPhase(sessionId, "exploitation")
      const ctx = getToolContext(sessionId)
      expect(ctx.currentPhase).toBe("exploitation")
    })

    test("overwrites previous phase", () => {
      setCurrentPhase(sessionId, "reconnaissance")
      setCurrentPhase(sessionId, "enumeration")
      const ctx = getToolContext(sessionId)
      expect(ctx.currentPhase).toBe("enumeration")
    })
  })

  describe("clearToolContext", () => {
    test("removes the session context entirely", () => {
      recordToolTried(sessionId, "nmap")
      setCurrentPhase(sessionId, "recon")
      clearToolContext(sessionId)
      // Getting the context after clear should return a fresh one
      const ctx = getToolContext(sessionId)
      expect(ctx.toolsTried).toEqual([])
      expect(ctx.currentPhase).toBeNull()
    })
  })

  describe("getContextSummary", () => {
    test("returns summary of a fresh context", () => {
      const summary = getContextSummary(sessionId)
      expect(summary.hasLastSearch).toBe(false)
      expect(summary.lastSearchResultCount).toBe(0)
      expect(summary.currentPhase).toBeNull()
      expect(summary.toolsTriedCount).toBe(0)
      expect(summary.recentSuccessCount).toBe(0)
      expect(summary.hasPreviousFailure).toBe(false)
    })

    test("reflects state changes", () => {
      updateSearchContext(sessionId, "scan", [{ tool: "nmap", score: 0.9 }])
      recordToolTried(sessionId, "nmap")
      recordToolSuccess(sessionId, "nmap")
      setCurrentPhase(sessionId, "enumeration")
      recordToolFailure(sessionId, "exp_1", "ffuf", "not found")

      const summary = getContextSummary(sessionId)
      expect(summary.hasLastSearch).toBe(true)
      expect(summary.lastSearchResultCount).toBe(1)
      expect(summary.currentPhase).toBe("enumeration")
      expect(summary.toolsTriedCount).toBe(1)
      expect(summary.recentSuccessCount).toBe(1)
      expect(summary.hasPreviousFailure).toBe(true)
    })
  })
})

// =============================================================================
// schema.ts
// =============================================================================

describe("memory/schema", () => {
  describe("constants", () => {
    test("VECTOR_DIMENSIONS is 1024 (BGE-M3)", () => {
      expect(VECTOR_DIMENSIONS).toBe(1024)
    })
  })
})
