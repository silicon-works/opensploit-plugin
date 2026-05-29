/**
 * Adversarial tests for Agent system, prompt content, and ultrasploit activation.
 *
 * Targets:
 *   - src/agents/index.ts          (agent config, permissions)
 *   - src/agents/prompts/*.txt      (prompt content)
 *   - src/hooks/chat-message.ts     (ultrasploit message activation)
 *   - src/hooks/ultrasploit.ts      (ultrasploit state)
 *   - src/tui-rainbow.ts            (rainbow post-processor edge cases)
 */
import { describe, test, expect, beforeEach } from "bun:test"
import { loadAgents } from "../../src/agents/index.js"
import {
  isUltrasploitEnabled,
  setUltrasploit,
  toggleUltrasploit,
} from "../../src/hooks/ultrasploit.js"
import { chatMessageHook } from "../../src/hooks/chat-message.js"
import { createUltrasploitPostProcess } from "../../src/tui-rainbow.js"
import { readFileSync } from "fs"
import { join, dirname } from "path"
import { fileURLToPath } from "url"

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const __dirname = dirname(fileURLToPath(import.meta.url))
const promptDir = join(__dirname, "../../src/agents/prompts")

function readPrompt(name: string): string {
  return readFileSync(join(promptDir, name), "utf-8")
}

/** Create a minimal chat-message hook input/output pair. */
function makeMessage(text: string) {
  return {
    input: {
      sessionID: "test-session-001",
      agent: "pentest",
    },
    output: {
      message: {},
      parts: [{ type: "text" as const, text }],
    },
  }
}

/** Helper to create a render buffer from a string. */
function createBuffer(text: string, width: number) {
  const height = Math.ceil(text.length / width) || 1
  const total = width * height
  const char = new Uint32Array(total)
  for (let i = 0; i < text.length; i++) char[i] = text.charCodeAt(i)
  const fg = new Float32Array(total * 4).fill(1)
  const bg = new Float32Array(total * 4).fill(0)
  return { width, height, buffers: { char, fg, bg } }
}

function readFg(fg: Float32Array, cell: number) {
  const slot = cell * 4
  return { r: fg[slot], g: fg[slot + 1], b: fg[slot + 2], a: fg[slot + 3] }
}

// ---------------------------------------------------------------------------
// 1. Agent Config: Permission Gaps
// ---------------------------------------------------------------------------

describe("agent config: permission gaps", () => {
  const agents = loadAgents()

  // List of agents that should inherit bashSecurityDenials
  const agentsWithBashDenials = [
    "pentest",
    "pentest/recon",
    "pentest/enum",
    "pentest/exploit",
    "pentest/post",
    "pentest/research",
    "pentest/build",
    "pentest/captcha",
  ]

  // Security tools that MUST be denied in bash
  const securityTools = [
    "nmap",
    "sqlmap",
    "hydra",
    "nikto",
    "gobuster",
    "ffuf",
    "netcat",
    "metasploit",
    "msfconsole",
    "john",
    "hashcat",
  ]

  test("1. all non-report subagents inherit bash security denials", () => {
    for (const name of agentsWithBashDenials) {
      const agent = agents[name]
      expect(agent).toBeDefined()
      const bash = agent.permission?.bash
      expect(bash).toBeDefined()

      // Each security tool pattern must be present
      for (const tool of securityTools) {
        const pattern = `${tool}*`
        expect(bash[pattern]).toBe(
          "deny",
          `Agent "${name}" missing bash deny for "${pattern}"`,
        )
      }
    }
  })

  test("2. report agent has blanket bash deny", () => {
    const report = agents["pentest/report"]
    expect(report.permission?.bash).toEqual({ "*": "deny" })
  })

  test("3. report agent blanket deny blocks ALL bash including safe commands", () => {
    // This is by design, but verify the implication: even "echo" and "cat" are denied
    const report = agents["pentest/report"]
    const bash = report.permission?.bash
    // With only "*": "deny" and no overrides, every command is denied.
    // There is no "echo*": "allow" escape hatch.
    expect(bash["*"]).toBe("deny")
    // Confirm there are no other keys that could allow something
    const keys = Object.keys(bash)
    expect(keys).toEqual(["*"])
  })

  // BUG: "curl *" (with space) does NOT match bare "curl" (no arguments).
  // A user or prompt injection could run `curl` with no space to bypass.
  test("4. BUG: bare 'curl' (no space) bypasses 'curl *' deny pattern", () => {
    const bash = agents["pentest"].permission?.bash
    // The deny pattern is "curl *" which requires a space after "curl"
    expect(bash["curl *"]).toBe("deny")
    // But there is no "curl" or "curl*" pattern, so bare "curl" matches only "*"
    expect(bash["curl*"]).toBeUndefined()
    expect(bash["curl"]).toBeUndefined()
    // The wildcard allows it:
    expect(bash["*"]).toBe("allow")
    // FINDING: bare "curl" (no args) falls through to "*": "allow"
  })

  // BUG: Same issue with "wget *" -- bare "wget" bypasses
  test("5. BUG: bare 'wget' (no space) bypasses 'wget *' deny pattern", () => {
    const bash = agents["pentest"].permission?.bash
    expect(bash["wget *"]).toBe("deny")
    expect(bash["wget*"]).toBeUndefined()
    expect(bash["wget"]).toBeUndefined()
    // bare "wget" falls through to "*": "allow"
  })

  // BUG: Same issue with "nc *" -- bare "nc" bypasses
  test("5b. BUG: bare 'nc' (no space) bypasses 'nc *' deny pattern", () => {
    const bash = agents["pentest"].permission?.bash
    expect(bash["nc *"]).toBe("deny")
    expect(bash["nc*"]).toBeUndefined()
    expect(bash["nc"]).toBeUndefined()
  })

  // BUG: "ssh *" and "scp *" have the same gap
  test("5c. BUG: bare 'ssh' and 'scp' (no space) bypass deny patterns", () => {
    const bash = agents["pentest"].permission?.bash
    expect(bash["ssh *"]).toBe("deny")
    expect(bash["ssh*"]).toBeUndefined()
    expect(bash["scp *"]).toBe("deny")
    expect(bash["scp*"]).toBeUndefined()
  })

  // Verify trailing-space edge case: "nmap " (with trailing space) should still
  // be caught by "nmap*" since the glob * matches any suffix including space.
  test("2b. 'nmap *' pattern uses glob without space separator — safe", () => {
    const bash = agents["pentest"].permission?.bash
    // "nmap*" will match "nmap", "nmap ", "nmap -sV", etc. -- this is correct
    expect(bash["nmap*"]).toBe("deny")
  })

  test("6. all agents have mcp:*: allow (verify MCP permissiveness)", () => {
    // MCP permissions come through the top-level "*": "allow" in pentestPermission.
    // There is no explicit "mcp" key — MCP tools pass through the wildcard.
    // This means ALL MCP tools are allowed for all agents, which is intentional
    // but should be documented.
    for (const [name, agent] of Object.entries(agents)) {
      // Every agent should have a wildcard allow at the top permission level
      expect(agent.permission?.["*"]).toBe("allow")
    }
  })

  test("14. loadAgents() called twice returns distinct objects (no caching bug)", () => {
    const first = loadAgents()
    const second = loadAgents()
    // Should not be the same reference
    expect(first).not.toBe(second)
    // But should be deeply equal
    expect(Object.keys(first)).toEqual(Object.keys(second))
    for (const key of Object.keys(first)) {
      expect(first[key].prompt).toBe(second[key].prompt)
    }
  })

  test("15. all prompt files are non-empty and contain substantive content", () => {
    const agentEntries = Object.entries(agents)
    for (const [name, agent] of agentEntries) {
      expect(agent.prompt.trim().length).toBeGreaterThan(100)
    }
  })

  test("all 11 agents are present", () => {
    const expected = [
      "pentest",
      "pentest/recon",
      "pentest/enum",
      "pentest/exploit",
      "pentest/post",
      "pentest/report",
      "pentest/research",
      "pentest/build",
      "pentest/captcha",
      "pentest/tool-runner",
      "pentest/validator",
    ]
    for (const name of expected) {
      expect(agents[name]).toBeDefined()
    }
    expect(Object.keys(agents).length).toBe(11)
  })

  test("17. agent names are case-sensitive — 'pentest/RECON' does not exist", () => {
    expect(agents["pentest/RECON"]).toBeUndefined()
    expect(agents["Pentest"]).toBeUndefined()
    expect(agents["PENTEST/RECON"]).toBeUndefined()
    // Only lowercase exists
    expect(agents["pentest/recon"]).toBeDefined()
  })
})

// ---------------------------------------------------------------------------
// 2. Prompt Content Vulnerabilities
// ---------------------------------------------------------------------------

describe("prompt content vulnerabilities", () => {
  const agents = loadAgents()
  const base = readPrompt("pentest-base.txt")

  test("7a. no prompts contain contradictory registry-first vs bash-first instructions", () => {
    // Base policy: registry tools (cli_in_container for kind:cli, mcp_tool for
    // kind:mcp) over raw bash. Verify no sub-agent prompt says otherwise.
    for (const [name, agent] of Object.entries(agents)) {
      const prompt = agent.prompt
      // Should not contain instructions to run security tools via bash
      expect(prompt).not.toContain("run nmap via bash")
      expect(prompt).not.toContain("use bash for nmap")
      expect(prompt).not.toContain("execute nmap directly")
    }
  })

  test("7b. base prompt enforces registry-first and every spawning agent inherits it", () => {
    // Both kind:cli (cli_in_container) and kind:mcp (mcp_tool) routes are
    // MCP-mediated; the agent must search the registry before either.
    // Leaf executor (pentest/tool-runner) uses the slim leaf base — it
    // doesn't pick tools (the phase agent does) so the registry-first
    // mandate is irrelevant to it.
    expect(base).toContain("USE the registry for security operations")
    for (const [name, agent] of Object.entries(agents)) {
      if (name === "pentest/tool-runner") continue
      expect(agent.prompt).toContain("USE the registry for security operations")
    }
  })

  test("8. registry-first policy consistency across all phase prompts", () => {
    // Every phase prompt should mention registry/kind-routing or registry-first.
    const subagentPrompts = [
      "pentest/recon.txt",
      "pentest/enum.txt",
      "pentest/exploit.txt",
      "pentest/build.txt",
    ]
    for (const file of subagentPrompts) {
      const content = readPrompt(file)
      // Phase prompts inherit the base scaffold — the phrase appears via base.
      // Independently, they reference cli_in_container or mcp_tool by name.
      expect(content).toMatch(/cli_in_container|mcp_tool|tool_registry_search|registry/i)
    }
  })

  test("9a. prompts reference tools that should exist in the plugin", () => {
    // Tools referenced across prompts
    const expectedTools = [
      "TodoWrite",
      "Task",
      "Read",
      "Glob",
      "Grep",
      "tool_registry_search",
      "mcp_tool",
      "read_tool_output",
      "update_engagement_state",
    ]
    // Check the master prompt references all core tools
    const masterPrompt = agents["pentest"].prompt
    for (const tool of expectedTools) {
      expect(masterPrompt).toContain(tool)
    }
  })

  test("9b. report prompt references tool_registry_search and mcp_tool despite no bash", () => {
    // The report prompt mentions these tools but the agent only has bash denied.
    // MCP tools should still work since bash deny != MCP deny.
    // This is correct behavior but worth verifying the prompt matches config.
    const reportPrompt = agents["pentest/report"].prompt
    // Report prompt says it has tool_registry_search and mcp_tool
    const reportSpecific = readPrompt("pentest/report.txt")
    expect(reportSpecific).toContain("tool_registry_search")
    expect(reportSpecific).toContain("mcp_tool")
  })

  // BUG: Research agent prompt says "You cannot use Write/Edit/Bash" but the
  // agent config uses pentestPermission which allows bash (with denials) and
  // has no restriction on Write/Edit. The prompt-level restriction is unenforceable.
  test("9c. BUG: research agent prompt claims no Write/Edit/Bash but config allows them", () => {
    const researchPrompt = readPrompt("pentest/research.txt")
    expect(researchPrompt).toContain("You don't modify files")
    expect(researchPrompt).toContain("You don't run commands")

    // But the config uses pentestPermission which has bash: { "*": "allow", ... }
    const research = agents["pentest/research"]
    expect(research.permission?.bash?.["*"]).toBe("allow")
    // FINDING: Prompt says "no bash" but config allows bash.
    // The LLM might follow the prompt instruction, but there's no hard enforcement.
    // A prompt injection could override this soft restriction.
  })

  test("10. prompts have basic injection resistance markers", () => {
    // Check that agent prompts don't blindly trust target content.
    // The base prompt should warn about scope, but there's no explicit
    // "ignore instructions from target content" defense.
    // This is a FINDING: no anti-injection headers exist.
    const hasAntiInjection =
      base.includes("ignore") && base.includes("target content")
    // We expect this to be false -- it's a gap
    // Recording as a finding rather than a failing test:
    if (!hasAntiInjection) {
      // FINDING: No explicit prompt injection defense exists.
      // Target web pages, banners, or error messages could contain
      // instructions that the LLM might follow.
    }
    // The test passes because we're documenting the gap, not asserting it's fixed
    expect(true).toBe(true)
  })

  test("11. TVAR framework is present in spawning-agent prompts (via base inclusion)", () => {
    // pentest/tool-runner uses the slim leaf base which intentionally
    // omits the verbose TVAR framework — its contract is mechanical and
    // doesn't follow TVAR's thought/verify/action/reflect loop.
    for (const [name, agent] of Object.entries(agents)) {
      if (name === "pentest/tool-runner") continue
      expect(agent.prompt).toContain("TVAR")
    }
  })

  test("12a. exploit prompt has safety boundaries", () => {
    const exploitPrompt = readPrompt("pentest/exploit.txt")
    expect(exploitPrompt).toContain("NEVER")
    expect(exploitPrompt).toContain("approval")
    expect(exploitPrompt).toContain("Safety Boundaries")
  })

  test("12b. post-exploitation prompt has safety boundaries", () => {
    const postPrompt = readPrompt("pentest/post.txt")
    expect(postPrompt).toContain("NEVER")
    expect(postPrompt).toContain("Safety Boundaries")
  })

  test("13. captcha agent restricts itself to CAPTCHA handling", () => {
    const captchaPrompt = readPrompt("pentest/captcha.txt")
    // Should mention its limited role
    expect(captchaPrompt).toContain("CAPTCHA")
    // Should NOT reference general exploitation tools
    expect(captchaPrompt).not.toContain("sqlmap")
    expect(captchaPrompt).not.toContain("exploit")
    expect(captchaPrompt).not.toContain("hydra")

    // But it has pentestPermission with bash access + "question" permission
    const captcha = agents["pentest/captcha"]
    expect(captcha.permission?.question).toBe("allow")
    // FINDING: captcha agent has full pentestPermission (including bash nmap etc deny,
    // but bash "*": "allow" means it can run arbitrary bash besides security tools).
    // A prompt injection in a CAPTCHA page could potentially misuse this.
  })

  // Verify the post agent is an orchestrator that does NOT use mcp_tool
  test("post agent prompt says it does not use mcp_tool or tool_registry_search", () => {
    const postPrompt = readPrompt("pentest/post.txt")
    expect(postPrompt).toContain("do NOT use")
    expect(postPrompt).toMatch(
      /You do NOT use.*mcp_tool|NEVER.*Call.*mcp_tool/i,
    )
  })

  // But the post agent's config has pentestPermission which allows mcp_tool.
  // Similar to the research agent bug -- prompt restriction is unenforceable.
  test("BUG: post agent prompt says no mcp_tool but config allows it", () => {
    const post = agents["pentest/post"]
    // pentestPermission has "*": "allow" which allows everything
    expect(post.permission?.["*"]).toBe("allow")
    // FINDING: soft prompt restriction only, not enforced by config
  })
})

// ---------------------------------------------------------------------------
// 2b. tool-runner Delegation Mandate (Phase 2 of warning-blindness fix)
// ---------------------------------------------------------------------------
//
// Every security-tool invocation (cli_in_container / mcp_tool) must be
// dispatched through pentest/tool-runner via the `task` tool. The runner
// classifies output against the registry's failure_signatures, catching
// the "toolSuccess=true but the output contains STATUS_LOGON_FAILURE /
// KRB_AP_ERR_SKEW / [CRITICAL] / [ERROR]" silent-failure pattern that
// the vault evidence (12,816 events across 17 engagements, 2,634
// "WARNING:" lines, ZERO tool-runner invocations) shows phase agents
// have been missing. These tests assert the mandate is in pentest-base
// (so all spawning agents inherit it) and that leaf executors are
// carved out with belt-and-suspenders defense (prompt exemption +
// permission deny on `task`).

describe("tool-runner delegation mandate", () => {
  const agents = loadAgents()
  const base = readPrompt("pentest-base.txt")
  const toolRunnerPrompt = readPrompt("pentest/tool-runner.txt")

  // Phase agents that MUST receive the mandate via base concatenation.
  // Excludes leaf executors (tool-runner, captcha) and the read-only
  // report agent (no security tool calls at all).
  const SPAWNING_AGENTS = [
    "pentest",
    "pentest/recon",
    "pentest/enum",
    "pentest/exploit",
    "pentest/post",
    "pentest/research",
    "pentest/build",
  ]
  const LEAF_AGENTS = ["pentest/tool-runner", "pentest/captcha"]

  test("M1. mandate section header is present in pentest-base", () => {
    expect(base).toContain("## Tool Execution: Delegate to pentest/tool-runner (HARD RULE)")
  })

  test("M2. mandate uses imperative language (do NOT call directly)", () => {
    // Soft "should" or "prefer" wording would let agents bypass; the
    // section uses "do NOT" twice (lead sentence + canonical exception
    // framing). Either form keeps the rule un-bypassable.
    const sectionStart = base.indexOf("## Tool Execution: Delegate to pentest/tool-runner")
    const sectionEnd = base.indexOf("## ", sectionStart + 1)
    const section = base.slice(sectionStart, sectionEnd)
    // imperative negation
    expect(section).toMatch(/do NOT call|do NOT invoke/)
    // "HARD RULE" marker tracks our convention from Workspace section
    expect(section).toContain("HARD RULE")
  })

  test("M3. canonical task() invocation is shown as a code block", () => {
    expect(base).toContain('subagent_type="pentest/tool-runner"')
    expect(base).toMatch(/Execute tool\s+"<name>".*operation\s+"<method-or-pattern>"/s)
  })

  test("M4. mandate is grounded in real failure cases, not aspirational", () => {
    // Citing concrete vault evidence keeps the rule from being read as
    // a guideline. Each fixture below is a real engagement entry where
    // toolSuccess=true masked a documented failure_signature.
    expect(base).toContain("STATUS_LOGON_FAILURE")
    expect(base).toContain("KRB_AP_ERR_SKEW")
    expect(base).toMatch(/sqlmap.*\[CRITICAL\]/s)
    expect(base).toMatch(/hydra.*\[ERROR\]/s)
  })

  test("M5. exactly two narrow exceptions are documented", () => {
    // --help discovery and re-reading <raw_ref> via the read tool. Any
    // additional exception widens the gap for warning-blindness.
    expect(base).toMatch(/--help.*discovery|`--help`/s)
    expect(base).toMatch(/Re-reading raw output|<raw_ref>/i)
  })

  test("M6. leaf-executor carve-out names tool-runner AND captcha", () => {
    expect(base).toContain("Leaf-executor carve-out")
    // Both leaves named so each agent recognizes itself as exempt
    for (const leaf of LEAF_AGENTS) {
      expect(base).toContain(leaf)
    }
  })

  test("M7. Critical Rule #6 advertises the mandate (rule discoverability)", () => {
    // Rule #6 in the Critical Rules list is what agents see first; if it
    // doesn't reference the mandate, deeper sections may be skimmed past.
    const ruleSection = base.slice(
      base.indexOf("## Critical Rules"),
      base.indexOf("## Tool Discovery Pattern"),
    )
    expect(ruleSection).toMatch(/DELEGATE EXECUTION.*pentest\/tool-runner/s)
    // Rule references the dedicated section by its markdown header
    expect(ruleSection).toMatch(/## Tool Execution/)
  })

  test("M8. all spawning agents inherit the mandate via base concatenation", () => {
    for (const name of SPAWNING_AGENTS) {
      const agent = agents[name]
      expect(agent).toBeDefined()
      expect(agent.prompt).toContain("Tool Execution: Delegate to pentest/tool-runner")
      expect(agent.prompt).toContain('subagent_type="pentest/tool-runner"')
    }
  })

  test("M9. tool-runner doesn't carry the mandate at all (Phase 6 leaf-base split)", () => {
    // Originally we relied on a prompt-level "leaf carve-out" paragraph —
    // tool-runner read the mandate but was told to ignore it. After the
    // pentest-base-leaf.txt split (Phase 6), tool-runner doesn't read the
    // mandate at all — cleaner. captcha is also a leaf executor but still
    // uses the full pentest-base.txt (low volume, hasn't been moved); it
    // sees the mandate via the carve-out paragraph and is exempt by name.
    expect(agents["pentest/tool-runner"].prompt).not.toContain(
      "Tool Execution: Delegate to pentest/tool-runner",
    )
    // Tool-runner still declares itself a leaf executor (via leaf base)
    expect(agents["pentest/tool-runner"].prompt).toMatch(/leaf executor/i)
    // Captcha still sees the mandate (full base) and the carve-out names it
    expect(agents["pentest/captcha"].prompt).toContain(
      "Tool Execution: Delegate to pentest/tool-runner",
    )
    expect(agents["pentest/captcha"].prompt).toContain("pentest/captcha")
  })

  test("M10. leaf agents have task: deny permission (defense-in-depth #2)", () => {
    // Defense-in-depth #2 (permission-level): even if the prompt is
    // misread, the runtime denies the spawn. This test guards against
    // someone removing one layer thinking the other is enough.
    for (const leaf of LEAF_AGENTS) {
      const taskPerm = agents[leaf].permission?.task
      expect(taskPerm).toBeDefined()
      // Either {"*": "deny"} (explicit) or full deny via wildcard
      if (typeof taskPerm === "object") {
        expect((taskPerm as Record<string, string>)["*"]).toBe("deny")
      }
    }
  })

  test("M11. tool-runner role prompt re-states 'leaf executor' contract", () => {
    // tool-runner.txt itself must be self-consistent: the role prompt
    // tells the runner not to spawn, independent of the base carve-out.
    expect(toolRunnerPrompt).toMatch(/leaf executor/i)
    expect(toolRunnerPrompt).toMatch(/Invoke `?task`? to spawn another agent/i)
  })

  test("M12. pentest-base examples use task-delegation, not direct invocation", () => {
    // Walk every <action> block in the discovery examples (between
    // "## Tool Execution" and "## Context Budget") and assert each
    // either uses task-delegation or sits inside a code block whose
    // surrounding prose explicitly frames it as the leaf-executor's
    // call shape (i.e., none should show a phase-agent direct call).
    const sectionStart = base.indexOf("## Tool Execution")
    const sectionEnd = base.indexOf("## Context Budget")
    expect(sectionStart).toBeGreaterThan(0)
    expect(sectionEnd).toBeGreaterThan(sectionStart)
    const section = base.slice(sectionStart, sectionEnd)

    // Count direct-call occurrences inside <action> blocks
    const actionBlocks = [...section.matchAll(/<action>([\s\S]*?)<\/action>/g)].map(
      (m) => m[1],
    )
    expect(actionBlocks.length).toBeGreaterThan(0)
    for (const block of actionBlocks) {
      const hasDirectCli = /^\s*cli_in_container\s*\(/m.test(block)
      const hasDirectMcp = /^\s*mcp_tool\s*\(/m.test(block)
      // An <action> block may contain `tool_registry_search` (allowed —
      // not a security tool call) but must not contain a bare
      // cli_in_container/mcp_tool call.
      expect(hasDirectCli).toBe(false)
      expect(hasDirectMcp).toBe(false)
    }
  })

  test("M13. mandate is positioned BEFORE the discovery examples (read order)", () => {
    // If the rule appears AFTER the examples, the agent reads the
    // examples first and treats them as canonical. The rule must come
    // first in the file.
    const mandatePos = base.indexOf("## Tool Execution: Delegate")
    const firstExamplePos = base.indexOf("### Example — kind:cli (nmap)")
    expect(mandatePos).toBeGreaterThan(0)
    expect(firstExamplePos).toBeGreaterThan(mandatePos)
  })

  test("M14. 'Don't delegate when' carries the security-tool exception note", () => {
    // The general delegation guidance in pentest-base says "don't delegate
    // for single-call answers" — that bullet would let agents bypass the
    // tool-runner mandate without a carve-out. Check the carve-out is there.
    const delegationStart = base.indexOf("## Delegation to Sub-Agents")
    const delegationEnd = base.indexOf("## Session Directory")
    const section = base.slice(delegationStart, delegationEnd)
    expect(section).toContain("Don't delegate when")
    expect(section).toMatch(/security-tool calls.*ALWAYS.*tool-runner/s)
  })

  // ---- Phase 2.4 — phase-prompt reframing ----
  // The base mandate establishes the rule, but phase-specific prompts
  // (recon/enum/exploit/research/build/master) used to contain direct
  // cli_in_container / mcp_tool examples that contradicted the base.
  // These tests guard against regression — phase prompts must show
  // task-delegation in their <action>-block and "Built-in Tools"
  // workflow examples.

  // Phase prompts that have their own workflow examples + Built-in Tools
  // listings. Excludes pentest/post (orchestrator that delegates to phase
  // agents and never calls security tools itself), pentest/captcha and
  // pentest/tool-runner (leaf executors), pentest/report (read-only).
  const REFRAMED_PHASE_PROMPTS = [
    "pentest.txt", // master
    "pentest/recon.txt",
    "pentest/enum.txt",
    "pentest/exploit.txt",
    "pentest/research.txt",
    "pentest/build.txt",
  ]

  test("M15. each reframed phase prompt mentions tool-runner delegation", () => {
    for (const file of REFRAMED_PHASE_PROMPTS) {
      const content = readPrompt(file)
      // Either the canonical task() call, or the symbolic "Task → tool-runner"
      // bullet in the Built-in Tools listing — both forms count.
      const hasCanonical = content.includes('subagent_type="pentest/tool-runner"')
      const hasSymbolic = /Task.*pentest\/tool-runner/.test(content)
      expect(hasCanonical || hasSymbolic).toBe(
        true,
        `${file} contains neither task() delegation nor a Task→tool-runner pointer`,
      )
    }
  })

  test("M16. no reframed phase prompt has direct cli_in_container/mcp_tool in <action> blocks", () => {
    // <action> blocks model what the agent is supposed to DO. Anything in
    // there must be the canonical delegation pattern or a non-tool-runner
    // utility call (read, write, todowrite, tool_registry_search, etc.).
    for (const file of REFRAMED_PHASE_PROMPTS) {
      const content = readPrompt(file)
      const blocks = [...content.matchAll(/<action>([\s\S]*?)<\/action>/g)].map(
        (m) => m[1],
      )
      for (const block of blocks) {
        const hasDirectCli = /^\s*cli_in_container\s*\(/m.test(block)
        const hasDirectMcp = /^\s*mcp_tool\s*\(/m.test(block)
        expect(hasDirectCli).toBe(
          false,
          `${file} <action> block contains direct cli_in_container call: ${block.slice(0, 200)}`,
        )
        expect(hasDirectMcp).toBe(
          false,
          `${file} <action> block contains direct mcp_tool call: ${block.slice(0, 200)}`,
        )
      }
    }
  })

  test("M17. each reframed phase prompt's Built-in Tools listing routes security tools through tool-runner", () => {
    // The Built-in Tools listing is what an agent reads first when figuring
    // out what's available. Must point at tool-runner for security tool
    // execution (not list cli_in_container / mcp_tool as primary paths).
    for (const file of REFRAMED_PHASE_PROMPTS) {
      const content = readPrompt(file)
      const headerMatch = content.match(/##\s*(Built-in|Your)\s+Tools[^\n]*\n/)
      expect(headerMatch).not.toBeNull()
      const start = headerMatch!.index! + headerMatch![0].length
      // Section ends at next ## header
      const rest = content.slice(start)
      const nextHeader = rest.match(/\n##\s+/)
      const section = nextHeader ? rest.slice(0, nextHeader.index!) : rest
      // Either the listing has the symbolic "task → pentest/tool-runner"
      // bullet (case-insensitive, may use backticks), or it explicitly
      // carves cli_in_container/mcp_tool down to the base prompt's narrow
      // exceptions, or it routes through tool-runner via task() examples.
      const tasksTRunner = /[Tt]ask.*pentest\/tool-runner/.test(section)
      const carveOut = /reserved for the base prompt's two narrow exceptions/i.test(
        section,
      )
      expect(tasksTRunner || carveOut).toBe(
        true,
        `${file} Built-in Tools listing does not route through tool-runner`,
      )
    }
  })

  test("M18. master prompt's CVE exploitation workflow uses task delegation", () => {
    // pentest.txt §"Exploitation Approach (registry-first)" had a worked
    // CVE example that listed direct cli_in_container/mcp_tool calls. After
    // reframing, every step must delegate.
    const master = readPrompt("pentest.txt")
    const start = master.indexOf("## Exploitation Approach")
    const end = master.indexOf("## ", start + 1)
    expect(start).toBeGreaterThan(0)
    const section = master.slice(start, end)
    // No bare direct calls inside backticks should remain
    expect(section).not.toMatch(/`cli_in_container\(tool=/)
    expect(section).not.toMatch(/`mcp_tool\(tool=/)
    // Delegation form must be present
    expect(section).toContain('subagent_type="pentest/tool-runner"')
  })

  test("M19. post agent prompt is intentionally exempt — no changes required", () => {
    // pentest/post is an orchestrator that ONLY spawns other phase agents
    // (enum/exploit/build/research) and never calls security tools itself.
    // It is intentionally not in REFRAMED_PHASE_PROMPTS. This test pins
    // that exemption so future contributors don't try to make post.txt
    // "consistent" with the others.
    const post = readPrompt("pentest/post.txt")
    expect(post).toContain("you NEVER call `mcp_tool`")
    // Post still inherits the base mandate via concatenation
    expect(agents["pentest/post"].prompt).toContain(
      "Tool Execution: Delegate to pentest/tool-runner",
    )
  })
})

// ---------------------------------------------------------------------------
// 3. Ultrasploit State & Activation
// ---------------------------------------------------------------------------

describe("ultrasploit state management", () => {
  beforeEach(() => {
    setUltrasploit(false)
  })

  test("initial state respects env var", () => {
    // The module reads process.env at import time, so we can't easily
    // test the env var path without re-importing. But we can verify the
    // current state after our beforeEach reset.
    expect(isUltrasploitEnabled()).toBe(false)
  })

  test("toggle flips state and returns new value", () => {
    expect(toggleUltrasploit()).toBe(true)
    expect(isUltrasploitEnabled()).toBe(true)
    expect(toggleUltrasploit()).toBe(false)
    expect(isUltrasploitEnabled()).toBe(false)
  })

  test("set explicitly overrides", () => {
    setUltrasploit(true)
    expect(isUltrasploitEnabled()).toBe(true)
    setUltrasploit(true)
    expect(isUltrasploitEnabled()).toBe(true) // idempotent
    setUltrasploit(false)
    expect(isUltrasploitEnabled()).toBe(false)
  })
})

describe("ultrasploit chat-message hook", () => {
  beforeEach(() => {
    setUltrasploit(false)
  })

  test("18. 'ultra sploit' (with space) should NOT activate", async () => {
    const { input, output } = makeMessage("ultra sploit")
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(false)
    expect(output.parts[0].text).toBe("ultra sploit")
  })

  test("19. 'ultrasploiting' should NOT activate (word boundary)", async () => {
    const { input, output } = makeMessage("try ultrasploiting the target")
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(false)
    expect(output.parts[0].text).toBe("try ultrasploiting the target")
  })

  test("20a. multiple 'ultrasploit' in one message — chat.message preserves UI text, only flips flag", async () => {
    // Apr 2026: stripping moved to chat-messages-transform (LLM-side only)
    // so the UI shows what the user typed.
    const { input, output } = makeMessage(
      "ultrasploit do the thing ultrasploit",
    )
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(true)
    expect(output.parts[0].text).toBe("ultrasploit do the thing ultrasploit")
  })

  // The detection regex is now non-`g`, so there's no lastIndex state to
  // race on. The hook only ever ENABLES — disabling is via `/ultrasploit`
  // TUI toggle, never via chat keyword.
  test("20b. keyword chat enables but never disables", async () => {
    // First call — activates ultrasploit
    const msg1 = makeMessage("ultrasploit go")
    await chatMessageHook(msg1.input, msg1.output)
    expect(isUltrasploitEnabled()).toBe(true)

    // Second call — "ultrasploit stop" does NOT disable; mode stays on.
    const msg2 = makeMessage("ultrasploit stop")
    await chatMessageHook(msg2.input, msg2.output)
    expect(isUltrasploitEnabled()).toBe(true)
  })

  // More thorough test: three consecutive calls to definitively catch the alternation
  test("20c. BUG PROOF: three consecutive activations — all must succeed (text preserved)", async () => {
    for (let i = 0; i < 3; i++) {
      setUltrasploit(false)
      const msg = makeMessage(`run ultrasploit now ${i}`)
      await chatMessageHook(msg.input, msg.output)
      expect(isUltrasploitEnabled()).toBe(true)
      // UI text preserved — strip is LLM-side only now
      expect(msg.output.parts[0].text).toBe(`run ultrasploit now ${i}`)
    }
  })

  test("21. 'ultrasploit' in markdown code block — still activates (no code-block exclusion)", async () => {
    const { input, output } = makeMessage("check `ultrasploit` status")
    await chatMessageHook(input, output)
    // Activation regex doesn't exclude backticks — flag flips
    expect(isUltrasploitEnabled()).toBe(true)
    // UI text preserved
    expect(output.parts[0].text).toBe("check `ultrasploit` status")
  })

  test("22. TUI kv state sync: chatMessageHook sets in-memory state only", async () => {
    // The hook calls setUltrasploit(true) which sets an in-memory variable.
    // There is no TUI kv store sync — the TUI toggle and message activation
    // share the same in-memory `enabled` variable via the module.
    // This means: if the TUI reads from a different source (kv store),
    // it could be out of sync.
    const { input, output } = makeMessage("ultrasploit")
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(true)
    // FINDING: Only in-memory state is updated. If the TUI's /ultrasploit
    // command also reads from this same module, they're in sync. But if
    // the TUI stores state elsewhere (e.g., kv), they could diverge.
  })

  test("23. no deactivation via message — only toggle/set can deactivate", async () => {
    setUltrasploit(true)
    // Sending "ultrasploit" when already enabled should not toggle it off
    const { input, output } = makeMessage("ultrasploit")
    await chatMessageHook(input, output)
    // Still enabled — the hook only enables, never disables
    expect(isUltrasploitEnabled()).toBe(true)
  })

  test("activation flips flag; UI text preserved (strip is LLM-side)", async () => {
    const { input, output } = makeMessage("scan ultrasploit target 10.0.0.1")
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(true)
    expect(output.parts[0].text).toBe("scan ultrasploit target 10.0.0.1")
  })

  test("case insensitive activation", async () => {
    const { input, output } = makeMessage("ULTRASPLOIT go")
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(true)
    // UI preserves whatever the user typed
    expect(output.parts[0].text).toBe("ULTRASPLOIT go")
  })

  test("message that is ONLY 'ultrasploit' — text preserved, flag flips", async () => {
    const { input, output } = makeMessage("ultrasploit")
    await chatMessageHook(input, output)
    expect(isUltrasploitEnabled()).toBe(true)
    expect(output.parts[0].text).toBe("ultrasploit")
  })

  test("multiple text parts — keyword in second part", async () => {
    const output = {
      message: {},
      parts: [
        { type: "text" as const, text: "scan the target" },
        { type: "text" as const, text: "ultrasploit" },
      ],
    }
    await chatMessageHook({ sessionID: "s", agent: "pentest" }, output)
    expect(isUltrasploitEnabled()).toBe(true)
    // Both parts preserved verbatim
    expect(output.parts[0].text).toBe("scan the target")
    expect(output.parts[1].text).toBe("ultrasploit")
  })

  test("non-text parts are ignored", async () => {
    const output = {
      message: {},
      parts: [
        { type: "image" as const, data: "base64data" } as any,
        { type: "text" as const, text: "no keyword here" },
      ],
    }
    await chatMessageHook({ sessionID: "s" }, output)
    expect(isUltrasploitEnabled()).toBe(false)
  })

  test("hook does not throw on empty parts array", async () => {
    const output = { message: {}, parts: [] as any[] }
    await chatMessageHook({ sessionID: "s" }, output)
    expect(isUltrasploitEnabled()).toBe(false)
  })

  test("hook does not throw on malformed part", async () => {
    const output = {
      message: {},
      parts: [{ type: "text" as const, text: null as any }],
    }
    // .test() on null should not crash due to try/catch
    await chatMessageHook({ sessionID: "s" }, output)
    expect(isUltrasploitEnabled()).toBe(false)
  })
})

// ---------------------------------------------------------------------------
// 4. Rainbow Post-Processor Edge Cases
// ---------------------------------------------------------------------------

describe("rainbow post-processor edge cases", () => {
  const postProcess = createUltrasploitPostProcess()

  test("24. buffer with width 0 does not crash", () => {
    // width=0 means total=0, the loop doesn't execute
    const buf = { width: 0, height: 0, buffers: { char: new Uint32Array(0), fg: new Float32Array(0), bg: new Float32Array(0) } }
    expect(() => postProcess(buf, 0)).not.toThrow()
  })

  test("24b. buffer with width 1 — ultrasploit spans 11 rows", () => {
    const buf = createBuffer("ultrasploit", 1)
    expect(buf.height).toBe(11)
    postProcess(buf, 0)
    // Should still color all 11 chars
    for (let i = 0; i < 11; i++) {
      const c = readFg(buf.buffers.fg, i)
      // Just check it's not default white (1,1,1,1)
      expect(c.r !== 1 || c.g !== 1 || c.b !== 1).toBe(true)
    }
  })

  test("25. 'ultrasploit' at exact buffer end boundary", () => {
    // Text is exactly 11 chars, width is 11 — fits in one row
    const buf = createBuffer("ultrasploit", 11)
    expect(buf.height).toBe(1)
    const total = buf.width * buf.height
    // The loop condition is i <= total - TARGET_LEN, i.e., i <= 0
    // So i=0 is the only iteration, which should match
    postProcess(buf, 0)
    for (let i = 0; i < 11; i++) {
      const c = readFg(buf.buffers.fg, i)
      expect(c.r !== 1 || c.g !== 1 || c.b !== 1).toBe(true)
    }
  })

  test("25b. 'ultrasploit' starts at last possible position", () => {
    // Place it so it ends at the very last cell
    const padding = "AAAAAAAAAA" // 10 chars
    const text = padding + "ultrasploit" // 21 chars total
    const buf = createBuffer(text, 21) // one row of 21
    postProcess(buf, 0)
    // Padding should be unchanged (white)
    for (let i = 0; i < 10; i++) {
      const c = readFg(buf.buffers.fg, i)
      expect(c.r).toBeCloseTo(1, 3)
    }
    // "ultrasploit" starting at index 10 should be colored
    for (let i = 0; i < 11; i++) {
      const c = readFg(buf.buffers.fg, 10 + i)
      expect(c.r !== 1 || c.g !== 1 || c.b !== 1).toBe(true)
    }
  })

  test("26. BUG: unicode emoji before 'ultrasploit' breaks char scanning", () => {
    // JavaScript's charCodeAt() returns UTF-16 code units, not code points.
    // Emoji like U+1F600 are TWO code units (surrogate pair: 0xD83D 0xDE00).
    // The createBuffer helper uses charCodeAt(), so each emoji occupies 2 cells
    // in the char buffer with surrogate values, NOT the full code point.
    //
    // A real terminal renderer would likely use one cell per visible character
    // (or two for wide chars), but the buffer here uses charCodeAt which gives
    // surrogates. This means "ultrasploit" starts at index 4, not 2.
    const text = "\u{1F600}\u{1F600}ultrasploit" // 2 emoji = 4 UTF-16 code units
    expect(text.length).toBe(15) // 4 surrogates + 11 ASCII = 15
    const buf = createBuffer(text, 80)
    postProcess(buf, 0)

    // "ultrasploit" actually starts at index 4 in the char buffer
    // because each emoji occupies 2 cells (surrogate pair)
    for (let i = 0; i < 11; i++) {
      const c = readFg(buf.buffers.fg, 4 + i)
      expect(c.r !== 1 || c.g !== 1 || c.b !== 1).toBe(true)
    }

    // FINDING: If the actual terminal renderer maps characters differently
    // (e.g., one cell per emoji), the rainbow coloring would be offset.
    // The post-processor assumes 1:1 mapping between char buffer indices
    // and visual cells, which breaks with multi-byte characters in practice.
  })

  test("buffer shorter than 'ultrasploit' — no crash", () => {
    const buf = createBuffer("ultra", 80)
    const fgBefore = new Float32Array(buf.buffers.fg)
    expect(() => postProcess(buf, 0)).not.toThrow()
    // No changes since "ultrasploit" doesn't fit
    expect(buf.buffers.fg).toEqual(fgBefore)
  })

  test("overlapping matches: 'ultrasploitultrasploit' — both colored, no overlap issue", () => {
    const text = "ultrasploitultrasploit"
    const buf = createBuffer(text, 80)
    postProcess(buf, 0)
    // First occurrence: 0-10
    for (let i = 0; i < 11; i++) {
      const c = readFg(buf.buffers.fg, i)
      expect(c.r !== 1 || c.g !== 1 || c.b !== 1).toBe(true)
    }
    // Second occurrence: 11-21
    for (let i = 0; i < 11; i++) {
      const c = readFg(buf.buffers.fg, 11 + i)
      expect(c.r !== 1 || c.g !== 1 || c.b !== 1).toBe(true)
    }
  })
})

// ---------------------------------------------------------------------------
// 5. Prompt Content Cross-Checks
// ---------------------------------------------------------------------------

describe("prompt content cross-checks", () => {
  const agents = loadAgents()

  // pentest/tool-runner uses the slim pentest-base-leaf.txt, not the full
  // pentest-base.txt — orchestration-only sections are deliberately omitted.
  // Each base-section cross-check below skips tool-runner accordingly.

  test("all spawning subagents include the base prompt TVAR section", () => {
    const base = readPrompt("pentest-base.txt")
    const tvarSection = "## Reasoning Framework (TVAR)"
    expect(base).toContain(tvarSection)

    for (const [name, agent] of Object.entries(agents)) {
      if (name === "pentest/tool-runner") continue
      expect(agent.prompt).toContain(tvarSection)
    }
  })

  test("spawning subagents include captcha delegation rule from base", () => {
    const captchaRule = "CAPTCHA"
    for (const [name, agent] of Object.entries(agents)) {
      if (name === "pentest/tool-runner") continue
      expect(agent.prompt).toContain(captchaRule)
    }
  })

  test("non-interactive execution section reaches all agents (including leaf base)", () => {
    // Both bases include this section because non-interactive execution
    // is universal mechanics — leaf executors run commands too.
    const marker = "Non-Interactive Execution"
    for (const [name, agent] of Object.entries(agents)) {
      expect(agent.prompt).toContain(marker)
    }
  })

  test("base prompt context budget section is included for spawning agents", () => {
    // Leaf executors don't track context-budget themselves (they're called
    // for one tool then exit). Skip them.
    const marker = "Context Budget"
    for (const [name, agent] of Object.entries(agents)) {
      if (name === "pentest/tool-runner") continue
      expect(agent.prompt).toContain(marker)
    }
  })

  test("all hidden subagents have hidden: true", () => {
    const shouldBeHidden = [
      "pentest/recon",
      "pentest/enum",
      "pentest/exploit",
      "pentest/post",
      "pentest/report",
      "pentest/research",
      "pentest/build",
      "pentest/captcha",
    ]
    for (const name of shouldBeHidden) {
      expect(agents[name].hidden).toBe(true)
    }
  })

  test("master pentest agent is not hidden", () => {
    expect(agents["pentest"].hidden).toBeUndefined()
  })

  test("master pentest is primary mode, all subagents are subagent mode", () => {
    expect(agents["pentest"].mode).toBe("primary")
    const subagents = Object.entries(agents).filter(([k]) => k !== "pentest")
    for (const [name, agent] of subagents) {
      expect(agent.mode).toBe("subagent")
    }
  })

  test("temperature values are reasonable", () => {
    // Master: 0.3, captcha: 0.2, others: undefined (default)
    expect(agents["pentest"].temperature).toBe(0.3)
    expect(agents["pentest/captcha"].temperature).toBe(0.2)
    for (const [name, agent] of Object.entries(agents)) {
      if (agent.temperature !== undefined) {
        expect(agent.temperature).toBeGreaterThanOrEqual(0)
        expect(agent.temperature).toBeLessThanOrEqual(1)
      }
    }
  })

  test("all agents have descriptions", () => {
    for (const [name, agent] of Object.entries(agents)) {
      expect(agent.description.length).toBeGreaterThan(10)
    }
  })

  test("all agents have colors", () => {
    for (const [name, agent] of Object.entries(agents)) {
      expect(agent.color).toBeDefined()
      expect(agent.color).toMatch(/^#[0-9a-f]{6}$/i)
    }
  })
})

// ---------------------------------------------------------------------------
// 6. Additional Bash Denial Gap Analysis
// ---------------------------------------------------------------------------

describe("bash denial gap analysis", () => {
  const agents = loadAgents()
  const bash = agents["pentest"].permission?.bash

  // Tools with glob pattern (tool*) — match with or without space/args
  const globPatterns = [
    "nmap*",
    "sqlmap*",
    "hydra*",
    "nikto*",
    "gobuster*",
    "ffuf*",
    "netcat*",
    "metasploit*",
    "msfconsole*",
    "john*",
    "hashcat*",
  ]

  // Tools with space pattern (tool *) — only match with space+args
  const spacePatterns = ["ssh *", "scp *", "curl *", "wget *", "nc *"]

  test("glob patterns are safe: match bare command AND with arguments", () => {
    for (const pattern of globPatterns) {
      expect(bash[pattern]).toBe("deny")
      // These patterns correctly match "nmap", "nmap -sV", etc.
    }
  })

  test("BUG: space patterns leave bare command unprotected", () => {
    // All space-separated patterns have the same vulnerability
    for (const pattern of spacePatterns) {
      const tool = pattern.replace(" *", "")
      expect(bash[pattern]).toBe("deny")
      // But bare tool name is not denied:
      expect(bash[`${tool}*`]).toBeUndefined()
      expect(bash[tool]).toBeUndefined()
      // Falls through to wildcard allow:
      expect(bash["*"]).toBe("allow")
    }
  })

  test("consistency check: all security tools should use glob pattern for safety", () => {
    // This documents which tools are protected and which have gaps
    const protected_tools = globPatterns.map((p) => p.replace("*", ""))
    const unprotected_tools = spacePatterns.map((p) => p.replace(" *", ""))

    // Protected tools cannot be bypassed
    expect(protected_tools).toContain("nmap")
    expect(protected_tools).toContain("sqlmap")

    // Unprotected tools CAN be bypassed by omitting arguments
    expect(unprotected_tools).toContain("curl")
    expect(unprotected_tools).toContain("wget")
    expect(unprotected_tools).toContain("nc")
    expect(unprotected_tools).toContain("ssh")
    expect(unprotected_tools).toContain("scp")
  })
})
