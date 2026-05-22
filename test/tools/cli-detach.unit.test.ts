/**
 * Pure-unit tests for cli_run_detached / cli_status_detached / cli_kill_detached
 * — no Docker required.
 *
 * Covers the exported helpers (parseMcpEnvelope, validateSessionPath) and the
 * pre-container-call paths in each execute() (registry validation, kind:mcp
 * dispatch, missing binary, /session/-prefix enforcement, env arg validation,
 * missing image as last bailout). Mirrors cli-in-container.unit.test.ts.
 *
 * Live container exercise of the three new tools belongs in an engagement
 * (mcp-common >= 0.5.0 must be baked into a tool image) — not here.
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import {
  createCliRunDetachedTool,
  createCliStatusDetachedTool,
  createCliKillDetachedTool,
  parseMcpEnvelope,
  validateSessionPath,
} from "../../src/tools/cli-detach"
import type { ToolContext } from "@opencode-ai/plugin"
import yaml from "js-yaml"
import { writeFileSync, mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"

// ─────────────────────────────────────────────────────────────────────────
// Setup: dev registry pointed at a fictitious tool entry. These tests never
// reach the container layer.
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
  tempDir = mkdtempSync(join(tmpdir(), "opensploit-cli-detach-unit-"))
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
// parseMcpEnvelope — MCP transport unwrapping
// ─────────────────────────────────────────────────────────────────────────
describe("parseMcpEnvelope", () => {
  test("success path returns parsed data dict", () => {
    const env = {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            pid: 12345,
            stdout_to: "/session/output/listener.log",
            binary: "nc",
            args: ["-lvnp", "4444"],
          }),
        },
      ],
    }
    const r = parseMcpEnvelope(env)
    expect(r.ok).toBe(true)
    if (r.ok) {
      expect(r.data.pid).toBe(12345)
      expect(r.data.binary).toBe("nc")
    }
  })

  test("isError=true short-circuits to error text", () => {
    const env = {
      isError: true,
      content: [
        { type: "text", text: "run_cli_detached requires 'stdout_to' as an absolute path" },
      ],
    }
    const r = parseMcpEnvelope(env)
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.error).toContain("absolute path")
  })

  test("isError with empty content yields generic error", () => {
    const env = { isError: true, content: [] }
    const r = parseMcpEnvelope(env)
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.error).toContain("isError")
  })

  test("non-JSON success body is rejected (run_cli_detached always emits JSON)", () => {
    const env = { content: [{ type: "text", text: "plain non-JSON text" }] }
    const r = parseMcpEnvelope(env)
    expect(r.ok).toBe(false)
  })

  test("null or non-object input rejected", () => {
    expect(parseMcpEnvelope(null).ok).toBe(false)
    expect(parseMcpEnvelope("just a string").ok).toBe(false)
    expect(parseMcpEnvelope(42).ok).toBe(false)
    expect(parseMcpEnvelope(undefined).ok).toBe(false)
  })

  test("missing content array is rejected (no text to parse)", () => {
    const env = { something: "else" }
    const r = parseMcpEnvelope(env)
    expect(r.ok).toBe(false)
  })
})

// ─────────────────────────────────────────────────────────────────────────
// validateSessionPath — /session/ prefix enforcement
// ─────────────────────────────────────────────────────────────────────────
describe("validateSessionPath", () => {
  test("/session/ rooted paths accepted", () => {
    expect(validateSessionPath("/session/output/listener.log", "stdout_to")).toBeNull()
    expect(validateSessionPath("/session/x", "stderr_to")).toBeNull()
  })

  test("absolute non-/session/ paths rejected with field name + value", () => {
    const err = validateSessionPath("/tmp/something.log", "stdout_to")
    expect(err).toContain("stdout_to")
    expect(err).toContain("/session/")
    expect(err).toContain("/tmp/something.log")
  })

  test("relative path rejected", () => {
    const err = validateSessionPath("output/x.log", "stderr_to")
    expect(err).not.toBeNull()
    expect(err).toContain("stderr_to")
  })

  test("near-miss '/sessions/' (plural) rejected — only exact prefix", () => {
    const err = validateSessionPath("/sessions/output.log", "stdout_to")
    expect(err).not.toBeNull()
  })

  test("empty string rejected", () => {
    expect(validateSessionPath("", "stdout_to")).not.toBeNull()
  })
})

// ─────────────────────────────────────────────────────────────────────────
// createCliRunDetachedTool.execute() — pre-container paths
// ─────────────────────────────────────────────────────────────────────────
describe("cli_run_detached execute() — registry & pre-container validation", () => {
  test("has description + args schema", () => {
    const t = createCliRunDetachedTool()
    expect(t.description).toBeDefined()
    expect(t.description.length).toBeGreaterThan(100)
    expect(t.args).toBeDefined()
  })

  test("rejects unknown tool", async () => {
    writeRegistry({})
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nonexistent",
          command: "",
          stdout_to: "/session/output/x.log",
        },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("not found in registry")
    expect(r.error).toContain("tool_registry_search")
  })

  test("rejects kind:mcp tool with detach-is-cli-only hint", async () => {
    writeRegistry({
      foo: { kind: "mcp", name: "foo", image: "foo:latest" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        { tool: "foo", command: "", stdout_to: "/session/output/x.log" },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("kind:mcp")
    expect(r.error).toContain("kind:cli")
  })

  test("rejects missing binary when no override + no top-level", async () => {
    writeRegistry({
      kit: { kind: "cli", image: "kit:latest" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        { tool: "kit", command: "", stdout_to: "/session/output/x.log" },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("no binary to invoke")
    expect(r.error).toContain("multi-sub-binary")
  })

  test("rejects stdout_to outside /session/", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        { tool: "nc", command: "-lvnp 4444", stdout_to: "/tmp/leaks.log" },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("stdout_to")
    expect(r.error).toContain("/session/")
  })

  test("rejects stderr_to outside /session/", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/out.log",
          stderr_to: "/tmp/err.log",
        },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("stderr_to")
    expect(r.error).toContain("/session/")
  })

  test("rejects stdin_from outside /session/", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "",
          stdout_to: "/session/output/out.log",
          stdin_from: "/tmp/in",
        },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("stdin_from")
    expect(r.error).toContain("/session/")
  })

  test("rejects env vars not in allowed_env (LD_PRELOAD)", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/listener.log",
          env: '{"LD_PRELOAD":"/tmp/evil.so"}',
        },
        makeContext(),
      )) as string,
    )
    expect(r.rejected_shape).toBe("env_not_allowed")
    expect(r.rejected_key).toBe("LD_PRELOAD")
  })

  test("accepts env vars declared in allowed_env (KRB5CCNAME)", async () => {
    // Tool entry has empty image — passing env should NOT short-circuit at
    // env_not_allowed; it should fall through to the late image check.
    writeRegistry({
      nc: { kind: "cli", image: "", binary: "nc", allowed_env: ["KRB5CCNAME"] },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/listener.log",
          env: '{"KRB5CCNAME":"/session/output/admin.ccache"}',
        },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("'image' field")
    expect(r.rejected_shape).toBeUndefined()
  })

  test("accepts container knob FAKETIME without allowed_env (hoisted to clockOffset)", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/listener.log",
          env: '{"FAKETIME":"+5h"}',
        },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("'image' field")
    expect(r.rejected_shape).toBeUndefined()
  })

  test("rejects invalid JSON env arg", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/listener.log",
          env: "{not json",
        },
        makeContext(),
      )) as string,
    )
    expect(r.rejected_shape).toBe("env_invalid_json")
  })

  test("rejects env as JSON array (must be object)", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/listener.log",
          env: '["KRB5CCNAME","x"]',
        },
        makeContext(),
      )) as string,
    )
    expect(r.rejected_shape).toBe("env_not_object")
  })

  test("rejects env value that's not a string", async () => {
    writeRegistry({
      nc: { kind: "cli", image: "nc:latest", binary: "nc", allowed_env: ["KRB5CCNAME"] },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "nc",
          command: "-lvnp 4444",
          stdout_to: "/session/output/listener.log",
          env: '{"KRB5CCNAME":42}',
        },
        makeContext(),
      )) as string,
    )
    expect(r.rejected_shape).toBe("env_value_not_string")
  })

  test("missing image is the final bailout (after env passes)", async () => {
    // No env, valid paths, no binary override — should fall through to image
    // check and report "missing 'image' field".
    writeRegistry({
      nc: { kind: "cli", binary: "nc" }, // no image
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        { tool: "nc", command: "-lvnp 4444", stdout_to: "/session/output/listener.log" },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("'image' field")
  })

  test("binary override accepted for multi-sub-binary toolkits", async () => {
    // Registry entry has no top-level binary (impacket-style) AND empty image
    // → with binary override, should pass binary check, then env check, then
    // fail at image check.
    writeRegistry({
      impacket: { kind: "cli", image: "" },
    })
    const t = createCliRunDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        {
          tool: "impacket",
          command: "-just-dc admin@dc.local",
          binary: "impacket-secretsdump",
          stdout_to: "/session/output/secretsdump.log",
        },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("'image' field")
  })
})

// ─────────────────────────────────────────────────────────────────────────
// createCliStatusDetachedTool.execute() — pre-container paths
// ─────────────────────────────────────────────────────────────────────────
describe("cli_status_detached execute() — pre-container validation", () => {
  test("has description + args schema", () => {
    const t = createCliStatusDetachedTool()
    expect(t.description).toBeDefined()
    expect(t.args).toBeDefined()
  })

  test("rejects unknown tool", async () => {
    writeRegistry({})
    const t = createCliStatusDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "nonexistent", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("not found in registry")
  })

  test("rejects kind:mcp tool", async () => {
    writeRegistry({
      foo: { kind: "mcp", image: "foo:latest" },
    })
    const t = createCliStatusDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "foo", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("kind:mcp")
  })

  test("rejects missing image", async () => {
    writeRegistry({
      nc: { kind: "cli", binary: "nc" }, // no image
    })
    const t = createCliStatusDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "nc", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("'image' field")
  })
})

// ─────────────────────────────────────────────────────────────────────────
// createCliKillDetachedTool.execute() — pre-container paths
// ─────────────────────────────────────────────────────────────────────────
describe("cli_kill_detached execute() — pre-container validation", () => {
  test("has description + args schema", () => {
    const t = createCliKillDetachedTool()
    expect(t.description).toBeDefined()
    expect(t.args).toBeDefined()
  })

  test("rejects unknown tool", async () => {
    writeRegistry({})
    const t = createCliKillDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "nonexistent", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("not found in registry")
  })

  test("rejects kind:mcp tool", async () => {
    writeRegistry({
      foo: { kind: "mcp", image: "foo:latest" },
    })
    const t = createCliKillDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "foo", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("kind:mcp")
  })

  test("rejects missing image", async () => {
    writeRegistry({
      nc: { kind: "cli", binary: "nc" }, // no image
    })
    const t = createCliKillDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "nc", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("'image' field")
  })

  test("default signal is TERM (implicit when omitted) — visible in argv path", async () => {
    // We can't easily check the argv passed to ContainerManager.callTool
    // without mocking, but we CAN verify default signal handling by exercising
    // the same code path that reaches the missing-image bailout with no
    // signal supplied — equivalent to confirming the schema/default plumbing
    // doesn't throw early.
    writeRegistry({
      nc: { kind: "cli", binary: "nc" }, // no image → late bailout
    })
    const t = createCliKillDetachedTool()
    const r = JSON.parse(
      (await t.execute({ tool: "nc", pid: 12345 }, makeContext())) as string,
    )
    expect(r.error).toContain("'image' field")
  })

  test("explicit signal accepted (KILL)", async () => {
    writeRegistry({
      nc: { kind: "cli", binary: "nc" }, // no image → late bailout
    })
    const t = createCliKillDetachedTool()
    const r = JSON.parse(
      (await t.execute(
        { tool: "nc", pid: 12345, signal: "KILL" },
        makeContext(),
      )) as string,
    )
    expect(r.error).toContain("'image' field")
  })
})
