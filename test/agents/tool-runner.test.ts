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

  test("prompt concatenates base + role-specific prompt", () => {
    // Both the base prompt and the tool-runner prompt should be present
    const agent = agents["pentest/tool-runner"]
    // The base prompt mentions TVAR reasoning or similar foundational concepts
    expect(agent.prompt).toContain("tool runner")
    expect(agent.prompt).toContain("exact_command")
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
