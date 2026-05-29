import { describe, expect, test } from "bun:test"
import { loadAgents } from "../../src/agents/index"

describe("agents.loadAgents", () => {
  const agents = loadAgents()
  const agentNames = Object.keys(agents)
  const subagentNames = agentNames.filter((n) => n !== "pentest")

  // --- Structural: catches missing/added agents ---

  test("returns exactly 11 agents", () => {
    expect(agentNames.length).toBe(11)
  })

  test("contains all expected agent names", () => {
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
      expect(agentNames).toContain(name)
    }
  })

  // --- Behavioral: primary vs subagent mode ---

  test("master agent is primary mode", () => {
    expect(agents["pentest"].mode).toBe("primary")
  })

  test("all sub-agents are subagent mode", () => {
    for (const name of subagentNames) {
      expect(agents[name].mode).toBe("subagent")
    }
  })

  test("all sub-agents are hidden", () => {
    for (const name of subagentNames) {
      expect(agents[name].hidden).toBe(true)
    }
  })

  // --- Security-critical: permission rules ---

  test("master agent allows question permission", () => {
    expect(agents["pentest"].permission?.question).toBe("allow")
  })

  test("report agent denies all bash", () => {
    expect(agents["pentest/report"].permission?.bash).toEqual({ "*": "deny" })
  })

  test("non-report agents deny security tools in bash but allow general commands", () => {
    const recon = agents["pentest/recon"]
    expect(recon.permission?.bash?.["*"]).toBe("allow")
    expect(recon.permission?.bash?.["nmap*"]).toBe("deny")
    expect(recon.permission?.bash?.["sqlmap*"]).toBe("deny")
    expect(recon.permission?.bash?.["hydra*"]).toBe("deny")
    expect(recon.permission?.bash?.["ssh *"]).toBe("deny")
    expect(recon.permission?.bash?.["curl *"]).toBe("deny")
  })

  test("session directory is allowed in external_directory permissions", () => {
    const recon = agents["pentest/recon"]
    expect(recon.permission?.external_directory?.["/tmp/opensploit-session-*"]).toBe("allow")
  })

  // Belt-and-suspenders: the permission system can see either the virtual
  // /session/* path (pre-translation) or the host /tmp/opensploit-session-*
  // path (post-translation). Both forms must be allow-listed or the agent
  // gets prompted on every file write during an engagement.
  test("both /session/* and /session/** are allowed for every pentest agent", () => {
    for (const [name, agent] of Object.entries(agents)) {
      const ext = agent.permission?.external_directory
      expect(ext?.["/session/*"]).toBe("allow")
      expect(ext?.["/session/**"]).toBe("allow")
      expect(ext?.["/tmp/opensploit-session-*"]).toBe("allow")
      expect(ext?.["/tmp/opensploit-session-*/**"]).toBe("allow")
      // unrelated external paths still gated
      expect(ext?.["*"]).toBe("ask")
    }
  })

  // --- Integration: prompts load correctly ---

  test("all agents have non-trivial prompts", () => {
    for (const [name, agent] of Object.entries(agents)) {
      expect(agent.prompt.length).toBeGreaterThan(100)
    }
  })

  test("all spawning agents include TVAR reasoning framework from pentest-base", () => {
    // Leaf executors (pentest/tool-runner) use a slim leaf base that does
    // NOT inherit the verbose TVAR framework — their contract is mechanical
    // (lookup → execute → classify → emit) and the full TVAR rituals don't
    // apply. Other agents must still inherit it.
    for (const [name, agent] of Object.entries(agents)) {
      if (name === "pentest/tool-runner") continue
      expect(agent.prompt).toContain("TVAR")
    }
  })

  test("every pentest agent has explicit todowrite:allow so opencode's task.ts canTodo check passes", () => {
    // opencode's tool/task.ts:62 has `canTodo = next.permission.some(rule =>
    // rule.permission === "todowrite")`. If false, the spawned sub-agent
    // gets `todowrite: deny` injected. The match is literal string equality
    // — a global `*: allow` rule does NOT satisfy it. Without this, sub-agents
    // can't track their own task list despite pentest-base.txt instructing
    // them to use it.
    for (const [name, agent] of Object.entries(agents)) {
      expect(agent.permission?.todowrite).toBe("allow")
    }
  })

  test("every pentest agent has an explicit `task` rule so canTask check passes", () => {
    // Same defaulting bug as todowrite — `canTask = next.permission.some(r =>
    // r.permission === "task")`. Without an explicit rule, the lean fork's
    // task.ts injects `task: deny` and excludes the task tool from the
    // sub-agent's tools list. Master gets `task: "allow"` (string) so it can
    // spawn anything; sub-agents get `task: { ... }` (object) restricting
    // them to pentest/* (or fully denied for the leaf `report` agent).
    for (const [name, agent] of Object.entries(agents)) {
      const taskRule = agent.permission?.task
      expect(taskRule).toBeDefined()
    }
  })

  test("master agent task rule allows spawning any agent type", () => {
    // Mirrors fat-fork behavior — master's permission was minimal; only
    // sub-agent sessions had restricted task rules injected.
    expect(agents["pentest"].permission?.task).toBe("allow")
  })

  test("non-master pentest sub-agents are restricted to spawning pentest/* (or none)", () => {
    // Either { "*": "deny", "pentest/*": "allow" } for first-level subs that
    // recursively delegate, or { "*": "deny" } for leaf agents like report.
    const subagents = Object.entries(agents).filter(([n]) => n !== "pentest")
    for (const [name, agent] of subagents) {
      const t = agent.permission?.task
      expect(typeof t).toBe("object")
      expect(t["*"]).toBe("deny")
    }
  })

  test("all agents inherit the workspace HARD RULE — writes outside session dir are scope violations", () => {
    // Apr 2026: pentest-base.txt has a top-of-prompt section that hard-rules
    // the session dir as the only legal write location, applied to bash,
    // kind:cli, and kind:mcp invocations alike. Every agent inherits it
    // because the base prompt is prepended to all phase prompts.
    for (const agent of Object.values(agents)) {
      expect(agent.prompt).toContain("Workspace (HARD RULE")
      expect(agent.prompt).toContain("session working directory")
      expect(agent.prompt).toContain("scope violation")
    }
  })

  test("master prompt contains orchestration keywords", () => {
    const prompt = agents["pentest"].prompt
    expect(prompt).toContain("Master Penetration Testing Agent")
    expect(prompt).toContain("CAPTCHA")
  })

  test("report prompt contains reporting instructions", () => {
    expect(agents["pentest/report"].prompt).toContain("Reporting Subagent")
  })

  // --- Temperature: models that matter ---

  test("captcha agent has low temperature for precision", () => {
    expect(agents["pentest/captcha"].temperature).toBe(0.2)
  })

  test("master agent has low temperature for reliability", () => {
    expect(agents["pentest"].temperature).toBe(0.3)
  })
})
