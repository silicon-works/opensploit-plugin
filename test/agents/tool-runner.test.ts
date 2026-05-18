/**
 * pentest/tool-runner sub-agent registration tests.
 *
 * Verifies the agent is registered correctly and its prompt is loadable.
 * Does NOT invoke the sub-agent with an LLM — that requires the OpenCode
 * runtime's Task spawn path and is exercised by the full-stack integration
 * test (run outside this suite, via the opensploit CLI).
 */

import { describe, expect, test } from "bun:test"
import { loadAgents } from "../../src/agents/index"

describe("agents.pentest/tool-runner", () => {
  const agents = loadAgents()

  test("pentest/tool-runner is registered as a subagent", () => {
    const agent = agents["pentest/tool-runner"]
    expect(agent).toBeDefined()
    expect(agent.mode).toBe("subagent")
    expect(agent.hidden).toBe(true)
  })

  test("prompt is loadable and substantive", () => {
    const agent = agents["pentest/tool-runner"]
    expect(agent.prompt.length).toBeGreaterThan(500)
  })

  test("prompt concatenates leaf base + role-specific prompt", () => {
    // Tool-runner uses pentest-base-leaf.txt (slim, leaf-executor mechanics
    // only) plus its role contract from pentest/tool-runner.txt. Strings
    // below are unique to tool-runner.txt — proving the role contract is
    // present.
    const agent = agents["pentest/tool-runner"]
    expect(agent.prompt).toContain("tool runner")
    expect(agent.prompt).toContain("exact_command")
    // tool-runner.txt names cli_in_container / mcp_tool because the leaf
    // executor invokes them directly per its contract.
    expect(agent.prompt).toContain("cli_in_container")
    expect(agent.prompt).toContain("mcp_tool")
  })

  test("low temperature for deterministic tool operation", () => {
    const agent = agents["pentest/tool-runner"]
    expect(agent.temperature).toBeLessThanOrEqual(0.2)
  })

  test("has execution-appropriate permissions (bash restricted)", () => {
    const agent = agents["pentest/tool-runner"]
    expect(agent.permission).toBeDefined()
    // Bash should have security denials (inherits pentestPermission)
    expect(agent.permission?.bash).toBeDefined()
  })

  test("uses slim leaf base, not the full pentest-base", () => {
    // Phase 6 (May 2026): tool-runner switched to pentest-base-leaf.txt to
    // cut per-internal-turn input cost ~56%. The leaf base intentionally
    // omits orchestration sections (TVAR rituals, todo tracking, sub-agent
    // delegation, the tool-runner mandate, captcha rules) since tool-runner
    // does none of those. Guard against accidental revert.
    const agent = agents["pentest/tool-runner"]
    // Leaf-specific phrasing — only present in pentest-base-leaf.txt
    expect(agent.prompt).toContain("You are a leaf executor")
    // Mandate text from full pentest-base must NOT be inherited
    expect(agent.prompt).not.toContain(
      "Tool Execution: Delegate to pentest/tool-runner",
    )
    // CAPTCHA spawn rule is full-base-only — leaf shouldn't carry it
    expect(agent.prompt).not.toContain("Spawn pentest/captcha")
  })

  test("has internal-turn cap (steps) to bound runaway loops", () => {
    // Empirical: Forest engagement saw 17/13/12-turn pathologies (strategy
    // drift, hallucination loops). Cap forces tool-runner to return whatever
    // it has rather than spin indefinitely. Range chosen wide to allow
    // legitimate complex recoveries (multi-step impacket chains, gcc
    // compile + execute) while still bounding pathology.
    const agent = agents["pentest/tool-runner"]
    expect(agent.steps).toBeDefined()
    expect(agent.steps).toBeGreaterThanOrEqual(10)
    expect(agent.steps).toBeLessThanOrEqual(30)
  })

  test("other existing agents still load correctly (no regressions)", () => {
    for (const name of [
      "pentest",
      "pentest/recon",
      "pentest/enum",
      "pentest/exploit",
      "pentest/captcha",
    ]) {
      expect(agents[name]).toBeDefined()
      expect(agents[name].prompt.length).toBeGreaterThan(100)
    }
  })
})
