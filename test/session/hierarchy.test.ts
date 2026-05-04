import { describe, expect, test, beforeEach, afterEach } from "bun:test"
import {
  registerRootSession,
  getRootSession,
  hasParent,
  isLeafSubagent,
  hydrateHierarchy,
  unregister,
  getChildren,
  unregisterTree,
} from "../../src/session/hierarchy"

describe("session.hierarchy", () => {
  // Clean up after each test
  afterEach(() => {
    // Unregister all test sessions
    unregister("child-1")
    unregister("child-2")
    unregister("grandchild-1")
    unregister("root-1")
  })

  test("getRootSession returns sessionID for unregistered sessions", () => {
    const result = getRootSession("unknown-session")
    expect(result).toBe("unknown-session")
  })

  test("registerRootSession and getRootSession work correctly", () => {
    registerRootSession("child-1", "root-1")
    expect(getRootSession("child-1")).toBe("root-1")
  })

  test("hasParent returns false for root sessions", () => {
    expect(hasParent("root-1")).toBe(false)
  })

  test("hasParent returns true for child sessions", () => {
    registerRootSession("child-1", "root-1")
    expect(hasParent("child-1")).toBe(true)
  })

  test("unregister removes session from map", () => {
    registerRootSession("child-1", "root-1")
    expect(getRootSession("child-1")).toBe("root-1")

    unregister("child-1")
    expect(getRootSession("child-1")).toBe("child-1") // Falls back to self
  })

  test("getChildren returns all children of a root session", () => {
    registerRootSession("child-1", "root-1")
    registerRootSession("child-2", "root-1")
    registerRootSession("grandchild-1", "root-1")

    const children = getChildren("root-1")
    expect(children).toContain("child-1")
    expect(children).toContain("child-2")
    expect(children).toContain("grandchild-1")
    expect(children.length).toBe(3)
  })

  test("getChildren returns empty array for session with no children", () => {
    const children = getChildren("root-1")
    expect(children).toEqual([])
  })

  test("unregisterTree removes root and all children", () => {
    registerRootSession("child-1", "root-1")
    registerRootSession("child-2", "root-1")

    unregisterTree("root-1")

    // All should now return themselves (not in map)
    expect(getRootSession("child-1")).toBe("child-1")
    expect(getRootSession("child-2")).toBe("child-2")
    expect(getChildren("root-1")).toEqual([])
  })

  test("nested hierarchy tracks all to root", () => {
    // root-1 -> child-1 -> grandchild-1
    // All should map to root-1
    registerRootSession("child-1", "root-1")
    registerRootSession("grandchild-1", "root-1")

    expect(getRootSession("child-1")).toBe("root-1")
    expect(getRootSession("grandchild-1")).toBe("root-1")
  })

  // ---------------------------------------------------------------------------
  // hydrateHierarchy — fills the in-memory map from a SDK-shaped fetcher
  // when a session isn't already known. Used after process restart, when
  // the map is empty for sessions that were created in a previous run.
  // ---------------------------------------------------------------------------
  describe("hydrateHierarchy", () => {
    const HM = "hydrate-master"
    const HC1 = "hydrate-child-1"
    const HC2 = "hydrate-child-2"

    afterEach(() => {
      unregister(HM)
      unregister(HC1)
      unregister(HC2)
    })

    test("populates the map by walking the parent chain via the fetcher", async () => {
      // Pretend DB state: master has no parent, HC1 has parent=master, HC2 has parent=HC1
      const dbParents: Record<string, string | null> = {
        [HM]: null,
        [HC1]: HM,
        [HC2]: HC1,
      }
      const fetcher = async (id: string) => ({ parentID: dbParents[id] ?? null })

      // Map starts empty for these sessions
      expect(hasParent(HC2)).toBe(false)
      expect(isLeafSubagent(HC2)).toBe(false) // wrong before hydration!

      await hydrateHierarchy(HC2, fetcher)

      // After hydration, the leaf check is correct
      expect(hasParent(HC2)).toBe(true)
      expect(hasParent(HC1)).toBe(true)
      expect(isLeafSubagent(HC2)).toBe(true) // depth-2+, parent has parent
      expect(isLeafSubagent(HC1)).toBe(false) // depth-1, parent is master
    })

    test("returns silently when fetcher throws", async () => {
      const fetcher = async () => {
        throw new Error("SDK unavailable")
      }
      // Should not throw
      await expect(hydrateHierarchy(HC1, fetcher)).resolves.toBeUndefined()
      // Map still empty
      expect(hasParent(HC1)).toBe(false)
    })

    test("stops walking when chain joins to known map state", async () => {
      // Pre-populate one link
      registerRootSession(HC1, HM)
      let fetcherCalls = 0
      const fetcher = async (id: string) => {
        fetcherCalls++
        if (id === HC2) return { parentID: HC1 }
        // Should never be called for HC1 — already in map
        return undefined
      }
      await hydrateHierarchy(HC2, fetcher)
      expect(fetcherCalls).toBe(1)
      expect(getRootSession(HC2)).toBe(HM)
    })

    test("handles fetcher returning undefined (root reached)", async () => {
      const fetcher = async () => ({ parentID: null })
      await hydrateHierarchy(HM, fetcher)
      expect(hasParent(HM)).toBe(false)
    })
  })
})
