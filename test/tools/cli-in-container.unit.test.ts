/**
 * Pure-unit tests for cli_in_container — no Docker required.
 *
 * Covers:
 *   - Helper functions: commandUsesFlag, resolveTimeouts, parseRunCliResult
 *   - Pre-container-call paths in execute(): registry validation,
 *     kind:mcp dispatch, missing image, missing binary, multi-target
 *     rejection, reject_flags gate, target_extraction warnings
 *
 * Integration tests that require Docker + a built image live in
 * cli-in-container.test.ts and skip when the prereqs are missing.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import {
  createCliInContainerTool,
  commandUsesFlag,
  resolveTimeouts,
  parseRunCliResult,
} from "../../src/tools/cli-in-container"
import type { ToolContext } from "@opencode-ai/plugin"
import yaml from "js-yaml"
import { writeFileSync, mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"

// ─────────────────────────────────────────────────────────────────────────
// Setup: dev registry pointing at a fictitious tool entry — these tests
// never reach the container layer so the image string is irrelevant.
// ─────────────────────────────────────────────────────────────────────────
let tempDir: string
let devRegistryPath: string

function writeRegistry(tools: Record<string, any>): void {
  writeFileSync(
    devRegistryPath,
    yaml.dump({
      version: "2.0",
      updated_at: new Date().toISOString(),
      tools,
    }),
  )
}

beforeAll(() => {
  tempDir = mkdtempSync(join(tmpdir(), "opensploit-cli-unit-"))
  devRegistryPath = join(tempDir, "registry.yaml")
  process.env["OPENSPLOIT_REGISTRY_DEV_PATH"] = devRegistryPath
})

afterAll(() => {
  if (tempDir) rmSync(tempDir, { recursive: true, force: true })
  delete process.env["OPENSPLOIT_REGISTRY_DEV_PATH"]
})

function makeContext(overrides: Partial<ToolContext> = {}): ToolContext {
  return {
    sessionID: `unit-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    messageID: "test-msg",
    agent: "pentest",
    directory: "/tmp",
    worktree: "/tmp",
    abort: new AbortController().signal,
    metadata: () => {},
    ask: async () => {},
    ...overrides,
  } as unknown as ToolContext
}

// ─────────────────────────────────────────────────────────────────────────
// commandUsesFlag — exhaustive
// ─────────────────────────────────────────────────────────────────────────
describe("commandUsesFlag", () => {
  test("space-separated short flag", () => {
    expect(commandUsesFlag(["-r", "file.txt"], "-r")).toBe(true)
  })

  test("space-separated long flag", () => {
    expect(commandUsesFlag(["--load-cookies", "file.txt"], "--load-cookies")).toBe(true)
  })

  test("concatenated two-char short flag", () => {
    // sqlmap accepts -rfile.txt — must not slip past reject_flags
    expect(commandUsesFlag(["-rfile.txt"], "-r")).toBe(true)
  })

  test("long flag with =value form", () => {
    expect(
      commandUsesFlag(["--load-cookies=file.txt"], "--load-cookies"),
    ).toBe(true)
  })

  test("does NOT match unrelated short flag (different letter)", () => {
    expect(commandUsesFlag(["-l", "file.txt"], "-r")).toBe(false)
  })

  test("does NOT match prefix of long flag without =", () => {
    expect(
      commandUsesFlag(["--load-cookies-other", "x"], "--load-cookies"),
    ).toBe(false)
  })

  test("does NOT match three-char short flag concatenation (-rf would not match -rf as a single grouped flag)", () => {
    // Multi-char short flags like "-rf" aren't treated as concatenation —
    // helper only checks two-char shorts, conservative by design.
    expect(commandUsesFlag(["-rf", "file.txt"], "-rf")).toBe(true) // exact
    expect(commandUsesFlag(["-rfile"], "-rf")).toBe(false) // not two-char short
  })

  test("empty tokens => no match", () => {
    expect(commandUsesFlag([], "-r")).toBe(false)
  })
})

// ─────────────────────────────────────────────────────────────────────────
// resolveTimeouts — backwards compat + defaults
// ─────────────────────────────────────────────────────────────────────────
describe("resolveTimeouts", () => {
  test("uses defaults when both fields absent", () => {
    const r = resolveTimeouts({})
    expect(r.idleMs).toBe(600_000)
    expect(r.maxRuntimeMs).toBe(86_400_000)
  })

  test("idle_timeout_seconds and max_runtime_seconds preferred", () => {
    const r = resolveTimeouts({
      idle_timeout_seconds: 30,
      max_runtime_seconds: 120,
    })
    expect(r.idleMs).toBe(30_000)
    expect(r.maxRuntimeMs).toBe(120_000)
  })

  test("legacy timeout_seconds maps to max_runtime_seconds when new field absent", () => {
    const r = resolveTimeouts({ timeout_seconds: 600 })
    expect(r.maxRuntimeMs).toBe(600_000)
    expect(r.idleMs).toBe(600_000) // default
  })

  test("max_runtime_seconds wins over legacy timeout_seconds", () => {
    const r = resolveTimeouts({ timeout_seconds: 60, max_runtime_seconds: 7200 })
    expect(r.maxRuntimeMs).toBe(7_200_000)
  })

  test("zero or negative values fall back to defaults (defensive)", () => {
    const r = resolveTimeouts({
      idle_timeout_seconds: 0,
      max_runtime_seconds: -1,
    })
    expect(r.idleMs).toBe(600_000)
    expect(r.maxRuntimeMs).toBe(86_400_000)
  })

  test("non-number types ignored", () => {
    const r = resolveTimeouts({
      idle_timeout_seconds: "30" as any,
      max_runtime_seconds: null as any,
    })
    expect(r.idleMs).toBe(600_000)
    expect(r.maxRuntimeMs).toBe(86_400_000)
  })
})

// ─────────────────────────────────────────────────────────────────────────
// parseRunCliResult — MCP response shapes
// ─────────────────────────────────────────────────────────────────────────
describe("parseRunCliResult", () => {
  test("parses successful run_cli JSON response", () => {
    const mcpResponse = {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            exit_code: 0,
            stdout: "hello world\n",
            stderr: "",
            binary: "echo",
            args: ["hello", "world"],
            completed: true,
          }),
        },
      ],
    }
    const r = parseRunCliResult(mcpResponse)
    expect(r.ok).toBe(true)
    expect(r.exit_code).toBe(0)
    expect(r.stdout).toBe("hello world\n")
    expect(r.stderr).toBe("")
  })

  test("parses non-zero exit (still success at MCP level)", () => {
    const mcpResponse = {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            exit_code: 6,
            stdout: "",
            stderr: "Could not resolve host",
            binary: "curl",
            args: ["-sS", "https://bad.invalid"],
          }),
        },
      ],
    }
    const r = parseRunCliResult(mcpResponse)
    expect(r.ok).toBe(true)
    expect(r.exit_code).toBe(6)
    expect(r.stderr).toContain("Could not resolve host")
  })

  test("isError=true => ok=false", () => {
    const mcpResponse = {
      isError: true,
      content: [{ type: "text", text: "Error: Command timed out after 60 seconds" }],
    }
    const r = parseRunCliResult(mcpResponse)
    expect(r.ok).toBe(false)
    expect(r.error).toContain("timed out")
  })

  test("non-JSON text falls back to raw output (not run_cli path)", () => {
    const mcpResponse = {
      content: [{ type: "text", text: "raw arbitrary text from a tool" }],
    }
    const r = parseRunCliResult(mcpResponse)
    expect(r.ok).toBe(true)
    expect(r.raw).toBe("raw arbitrary text from a tool")
    expect(r.stdout).toBe("raw arbitrary text from a tool")
  })

  test("non-object response is rejected", () => {
    expect(parseRunCliResult(null).ok).toBe(false)
    expect(parseRunCliResult("string").ok).toBe(false)
    expect(parseRunCliResult(42).ok).toBe(false)
  })
})

// ─────────────────────────────────────────────────────────────────────────
// execute() — pre-container paths (no Docker needed)
// ─────────────────────────────────────────────────────────────────────────
describe("execute() — registry & pre-container validation", () => {
  test("has description and args schema", () => {
    const t = createCliInContainerTool()
    expect(t.description).toBeDefined()
    expect(t.description.length).toBeGreaterThan(100)
    expect(t.args).toBeDefined()
  })

  test("rejects unknown tool", async () => {
    writeRegistry({})
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const result = (await t.execute(
      { tool: "nonexistent", command: "--version" },
      ctx,
    )) as string
    const r = JSON.parse(result)
    expect(r.status).toBe("error")
    expect(r.error).toContain("not found in registry")
    expect(r.error).toContain("tool_registry_search")
  })

  test("rejects kind:mcp tool with mcp_tool dispatch hint", async () => {
    writeRegistry({
      foo: {
        kind: "mcp",
        name: "foo",
        image: "foo:latest",
        methods: { ping: { description: "ping" } },
      },
    })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute({ tool: "foo", command: "--help" }, ctx)) as string,
    )
    expect(r.status).toBe("error")
    expect(r.error).toContain("kind:mcp")
    expect(r.error).toContain("mcp_tool")
  })

  test("rejects when image field missing on kind:cli entry", async () => {
    writeRegistry({
      bar: { kind: "cli", binary: "bar" },
    })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute({ tool: "bar", command: "" }, ctx)) as string,
    )
    expect(r.status).toBe("error")
    expect(r.error).toContain("'image' field")
  })

  test("rejects when no binary (toolDef.binary missing AND no override)", async () => {
    writeRegistry({
      kit: { kind: "cli", image: "kit:latest" },
    })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute({ tool: "kit", command: "" }, ctx)) as string,
    )
    expect(r.status).toBe("error")
    expect(r.error).toContain("no binary to invoke")
    expect(r.error).toContain("multi-sub-binary")
  })

  test("reject_flags fires before container call (sqlmap -r exact)", async () => {
    writeRegistry({
      sqlmap: {
        kind: "cli",
        image: "sqlmap:latest",
        binary: "sqlmap",
        reject_flags: ["-r", "-l", "-m", "-g"],
        reject_flags_reason: "loads targets from external sources",
      },
    })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        { tool: "sqlmap", command: "-r request.txt --batch" },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_flag).toBe("-r")
    expect(r.error).toContain("loads targets from external sources")
  })

  test("reject_flags catches concatenated form (-rrequest.txt)", async () => {
    writeRegistry({
      sqlmap: {
        kind: "cli",
        image: "sqlmap:latest",
        binary: "sqlmap",
        reject_flags: ["-r"],
      },
    })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        { tool: "sqlmap", command: "-rrequest.txt --batch" },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_flag).toBe("-r")
  })

  test("multi-target rejected before container call", async () => {
    writeRegistry({
      curl: {
        kind: "cli",
        image: "curl:latest",
        binary: "curl",
        target_extraction: [
          {
            rule: "positional_match",
            pattern: "^(https?)://([^/]+)",
            group: 2,
          },
        ],
      },
    })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        { tool: "curl", command: "http://10.0.0.1/a http://10.0.0.2/b" },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.multi_target_detected).toBe(true)
    expect(r.error).toContain("multiple targets")
  })
})

// `env` arg passthrough. Tool-process env vars must be declared in the
// tool's `allowed_env`; container knobs (FAKETIME, FAKETIME_DONT_FAKE_MONOTONIC)
// are recognized for hoisting only. Accepted-env tests use `image: ""` so
// they exit at the missing-image bailout — proves the env layer didn't
// reject first. Refused-env tests short-circuit before any container call.

describe("execute() — env arg passthrough", () => {
  function writeMyToolEnv(extra: Record<string, unknown> = {}): void {
    writeRegistry({
      mytool: {
        kind: "cli",
        image: "",
        binary: "mytool",
        ...extra,
      },
    })
  }

  test("KRB5CCNAME accepted when declared in tool.yaml allowed_env", async () => {
    writeMyToolEnv({ allowed_env: ["KRB5CCNAME"] })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5 -d corp.local",
          env: '{"KRB5CCNAME":"/session/output/admin.ccache"}',
        },
        ctx,
      )) as string,
    )
    expect(r.error).toContain("'image' field")
    expect(r.rejected_shape).toBeUndefined()
  })

  test("KRB5CCNAME refused when NOT declared in tool.yaml (no global allowlist)", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5 -d corp.local",
          env: '{"KRB5CCNAME":"/session/output/admin.ccache"}',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_not_allowed")
    expect(r.rejected_key).toBe("KRB5CCNAME")
  })

  test("FAKETIME (container knob) accepted always, hoisted to clockOffset", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"FAKETIME":"+5h"}',
        },
        ctx,
      )) as string,
    )
    expect(r.error).toContain("'image' field")
    expect(r.rejected_shape).toBeUndefined()
  })

  test("LD_PRELOAD (NOT allowlisted) is refused", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"LD_PRELOAD":"/tmp/evil.so"}',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_not_allowed")
    expect(r.rejected_key).toBe("LD_PRELOAD")
  })

  test("PATH (NOT allowlisted) is refused", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"PATH":"/tmp:/usr/bin"}',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_not_allowed")
    expect(r.rejected_key).toBe("PATH")
  })

  test("HTTP_PROXY (NOT allowlisted) is refused — exfil channel blocked", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"HTTP_PROXY":"http://attacker.evil:8080"}',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_not_allowed")
  })

  test("tool.yaml allowed_env permits per-tool vars", async () => {
    writeMyToolEnv({ allowed_env: ["MSSQL_HOST", "MSSQL_DATABASE"] })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"MSSQL_HOST":"db.corp.local"}',
        },
        ctx,
      )) as string,
    )
    expect(r.error).toContain("'image' field")
    expect(r.rejected_shape).toBeUndefined()
  })

  test("tool.yaml allowed_env does NOT widen for vars OUTSIDE its extension", async () => {
    writeMyToolEnv({ allowed_env: ["MSSQL_HOST"] })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"LD_PRELOAD":"/tmp/evil.so"}',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_not_allowed")
  })

  test("invalid JSON in env arg is rejected with clear error", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: "{not valid json",
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_invalid_json")
  })

  test("env as JSON array is rejected (must be object)", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '["KRB5CCNAME","/some/path"]',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_not_object")
  })

  test("env value that's not a string is rejected", async () => {
    writeMyToolEnv({ allowed_env: ["KRB5CCNAME"] })
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "mytool",
          command: "-ns 10.10.10.5",
          env: '{"KRB5CCNAME":123}',
        },
        ctx,
      )) as string,
    )
    expect(r.status).toBe("error")
    expect(r.rejected_shape).toBe("env_value_not_string")
  })

  test("empty env arg is treated as no env (passes through)", async () => {
    writeMyToolEnv()
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const r = JSON.parse(
      (await t.execute(
        { tool: "mytool", command: "-ns 10.10.10.5", env: "" },
        ctx,
      )) as string,
    )
    expect(r.error).toContain("'image' field")
    expect(r.rejected_shape).toBeUndefined()
  })
})
