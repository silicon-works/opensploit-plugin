/**
 * cli_in_container — integration tests against a real MCP container.
 *
 * Runs against the production curl image (which inherits BaseMCPServer +
 * run_cli automatically). Skips gracefully when Docker or the image is
 * unavailable.
 *
 * Pure-unit tests (registry validation, target extraction, helper functions)
 * live in cli-in-container.unit.test.ts and run without Docker.
 *
 * To enable these tests locally:
 *   docker pull ghcr.io/silicon-works/mcp-tools-curl:latest
 */

import { afterAll, beforeAll, describe, expect, test } from "bun:test"
import { createCliInContainerTool } from "../../src/tools/cli-in-container"
import type { ToolContext } from "@opencode-ai/plugin"
import yaml from "js-yaml"
import { readFileSync, writeFileSync, existsSync, mkdtempSync, rmSync } from "fs"
import { join } from "path"
import { tmpdir } from "os"
import { spawnSync } from "bun"
import { ContainerManager } from "../../src/container/manager"

const MCP_TOOLS_CURL_YAML =
  "/home/nightshade/silicon-works/mcp-tools/tools/curl/tool.yaml"

// Use the production image — it has the MCP server with auto-registered run_cli.
const PROD_IMAGE = "ghcr.io/silicon-works/mcp-tools-curl:latest"

function dockerAvailable(): boolean {
  try {
    const res = spawnSync({
      cmd: ["docker", "version", "--format", "{{.Server.Version}}"],
    })
    return res.exitCode === 0
  } catch {
    return false
  }
}

function imageExists(name: string): boolean {
  try {
    const res = spawnSync({ cmd: ["docker", "image", "inspect", name] })
    return res.exitCode === 0
  } catch {
    return false
  }
}

let tempDir: string
let devRegistryPath: string
let dockerReady = false

beforeAll(() => {
  if (!dockerAvailable()) {
    console.warn("[cli-in-container.integration] Docker not available; tests will skip")
    return
  }
  if (!imageExists(PROD_IMAGE)) {
    console.warn(
      `[cli-in-container.integration] ${PROD_IMAGE} not local; run 'docker pull' to enable. Skipping.`,
    )
    return
  }
  if (!existsSync(MCP_TOOLS_CURL_YAML)) {
    console.warn("[cli-in-container.integration] curl tool.yaml not found; skipping")
    return
  }
  dockerReady = true

  tempDir = mkdtempSync(join(tmpdir(), "opensploit-cli-int-"))
  const parsed = yaml.load(readFileSync(MCP_TOOLS_CURL_YAML, "utf-8")) as Record<string, any>
  // Override image to the prod path explicitly (paranoia in case yaml drifts).
  parsed.image = PROD_IMAGE
  // Tighten timeouts for tests so we don't sit on 24-hour caps.
  parsed.idle_timeout_seconds = 30
  parsed.max_runtime_seconds = 60

  devRegistryPath = join(tempDir, "registry.yaml")
  writeFileSync(
    devRegistryPath,
    yaml.dump({
      version: "2.0",
      updated_at: new Date().toISOString(),
      tools: { curl: parsed },
    }),
  )
  process.env["OPENSPLOIT_REGISTRY_DEV_PATH"] = devRegistryPath
})

afterAll(async () => {
  if (dockerReady) {
    try {
      await ContainerManager.stopAll()
    } catch {
      // Best-effort.
    }
  }
  if (tempDir) rmSync(tempDir, { recursive: true, force: true })
  delete process.env["OPENSPLOIT_REGISTRY_DEV_PATH"]
})

function makeContext(overrides: Partial<ToolContext> = {}): ToolContext {
  return {
    sessionID: `int-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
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

describe("cli_in_container — MCP integration", () => {
  // Auto-detect: image must contain run_cli (BaseMCPServer >= post-Feature-35).
  // Old images return 'error' with "Unknown method: 'run_cli'". We probe once
  // and skip the entire suite with a clear message if the image is stale.
  let imageHasRunCli = false

  beforeAll(async () => {
    if (!dockerReady) return
    const t = createCliInContainerTool()
    const probe = (await t.execute(
      { tool: "curl", command: "--version" },
      makeContext({ sessionID: "probe-img-version" }),
    )) as string
    const r = JSON.parse(probe)
    if (r.status === "error" && /Unknown method.*run_cli/.test(r.error ?? "")) {
      console.warn(
        "[cli-in-container.integration] Image lacks run_cli — needs rebuild after BaseMCPServer change.\n" +
          "  cd ~/silicon-works/mcp-tools && docker build -t ghcr.io/silicon-works/mcp-tools-curl:latest tools/curl/\n" +
          "Skipping integration tests until then.",
      )
      imageHasRunCli = false
    } else {
      imageHasRunCli = true
    }
    // Tear down the probe container so each real test gets a clean state.
    try {
      await ContainerManager.stopContainer("curl")
    } catch {}
  }, 30_000) // 30s for docker probe

  test("curl --version against persistent MCP container", async () => {
    if (!dockerReady || !imageHasRunCli) return
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const result = (await t.execute(
      { tool: "curl", command: "--version" },
      ctx,
    )) as string
    const r = JSON.parse(result)
    expect(r.status).toBe("success")
    expect(r.exit_code).toBe(0)
    expect(r.tool).toBe("curl")
    expect(r.exact_command).toBe("curl --version")
    expect(r.target).toBeNull()
    expect(r.stdout).toContain("curl")
    expect(r.stdout.length).toBeGreaterThan(50)
  }, 60000)

  test("curl fetch extracts target and reports DNS failure cleanly", async () => {
    if (!dockerReady || !imageHasRunCli) return
    const t = createCliInContainerTool()
    const ctx = makeContext()
    const result = (await t.execute(
      {
        tool: "curl",
        command: "-sS --max-time 5 https://nonexistent-host.invalid.localdomain/",
      },
      ctx,
    )) as string
    const r = JSON.parse(result)
    expect(r.status).toBe("non_zero_exit")
    expect(r.exit_code).toBe(6)
    expect(r.target).toBe("nonexistent-host.invalid.localdomain")
    expect(r.stderr).toContain("Could not resolve host")
  }, 60000)

  test("hard cap fires when tool runs longer than max_runtime_seconds", async () => {
    if (!dockerReady || !imageHasRunCli) return
    // Tighten max_runtime to 3s for this test so we don't wait forever.
    // We do this by bypassing the cached registry — write a separate temp
    // registry just for this test.
    const subTempDir = mkdtempSync(join(tmpdir(), "opensploit-cli-int-cap-"))
    const subRegistry = join(subTempDir, "registry.yaml")
    const tightYaml = yaml.load(readFileSync(MCP_TOOLS_CURL_YAML, "utf-8")) as any
    tightYaml.image = PROD_IMAGE
    tightYaml.idle_timeout_seconds = 30
    tightYaml.max_runtime_seconds = 3 // 3s cap
    writeFileSync(
      subRegistry,
      yaml.dump({
        version: "2.0",
        updated_at: new Date().toISOString(),
        tools: { curl: tightYaml },
      }),
    )
    const oldPath = process.env["OPENSPLOIT_REGISTRY_DEV_PATH"]
    process.env["OPENSPLOIT_REGISTRY_DEV_PATH"] = subRegistry

    try {
      const t = createCliInContainerTool()
      const ctx = makeContext()
      // Run a curl against a black-hole IP with --max-time 30 (> cap).
      // The container's run_cli max_runtime should fire at 3s.
      const result = (await t.execute(
        {
          tool: "curl",
          command: "-sS --max-time 30 --connect-timeout 30 http://10.255.255.254:80/",
        },
        ctx,
      )) as string
      const r = JSON.parse(result)
      // Either the server returned a timeout ToolResult, or the client backstop
      // fired. Both are acceptable timeout outcomes.
      expect(["timeout", "non_zero_exit", "error"]).toContain(r.status)
      // duration_ms should be ~3-15s (cap + some slack), NOT 30s+.
      expect(r.duration_ms).toBeLessThan(20_000)
    } finally {
      process.env["OPENSPLOIT_REGISTRY_DEV_PATH"] = oldPath
      rmSync(subTempDir, { recursive: true, force: true })
      // Force-stop the container so the next test gets a fresh one
      // (the run_cli with bad max_runtime tightened on this container).
      try {
        await ContainerManager.stopContainer("curl")
      } catch {}
    }
  }, 60000)
})
