/**
 * cli_in_container — thin wrapper that runs a kind:cli registry tool's binary
 * inside its persistent MCP-managed Docker container.
 *
 * Architecture (Feature 35, post-rewrite):
 *   - tool_runner sub-agent invokes this tool with {tool, command, binary?}
 *   - The plugin handles target extraction / scope validation / reject_flags
 *     (since those need access to in-process state the MCP server can't see)
 *   - Then forwards `{binary, args, stdin_data?}` to the tool's MCP container
 *     via ContainerManager.callTool's "run_cli" generic method
 *   - The container is persistent (image pull amortizes; one-shot pull cost
 *     gone); heartbeat-driven idle timeout + hard-cap wall-clock both apply
 *   - Raw stdout/stderr/exit_code returned to tool_runner for parsing
 *
 * Why we kept this primitive (vs collapsing into mcp_tool):
 *   The kind:cli "raw argv, no schema" gate is the hallucination prevention
 *   win from Feature 35. mcp_tool is for kind:mcp (curated per-tool methods).
 *   Both go through the same container transport — that part was the bug.
 */

import { tool, type ToolContext } from "@opencode-ai/plugin"
import { createLog } from "../util/log"
import { getRegistry } from "./mcp-tool"
import { getRootSession } from "../session/hierarchy"
import * as SessionDirectory from "../session/directory"
import { ContainerManager } from "../container/manager"
import {
  extractTarget,
  tokenize,
  DEFAULT_VALUE_FLAGS,
  type TargetExtractionRule,
} from "../util/target-extraction"
import { TargetValidation } from "../util/target-validation"

const log = createLog("tool.cli-in-container")

// ── Defaults ──────────────────────────────────────────────────────────────
//
// Correctness > latency: caps are GENEROUS so legitimate long-running scans
// (sqlmap deep-enum, hydra brute, nuclei full-template against /24) never
// trip them mid-run. Per-tool yaml tightens these for tools we know are fast.

/**
 * Default idle timeout — milliseconds of silence (no MCP progress
 * notifications) before the client gives up on the call. Server emits
 * heartbeats every 30 s, so 10 min idle = 20 missed heartbeats = the server
 * is genuinely dead, not just slow.
 */
const DEFAULT_IDLE_TIMEOUT_MS = 600_000

/**
 * Default hard wall-clock cap — milliseconds from call start to forced
 * container kill. Never resets on heartbeat. 24 h covers every legitimate
 * scan we run. Per-tool yaml may set this longer (hashcat) or shorter (curl).
 */
const DEFAULT_MAX_RUNTIME_MS = 86_400_000

/**
 * Does the tokenized command use this flag in any of its standard forms?
 *
 *   space-separated:   ["-r", "file.txt"]            → matches -r
 *   short concatenated: ["-rfile.txt"]                → matches -r (only for
 *                        two-char short flags like -r/-l/-m/-g)
 *   long with =value:   ["--load-cookies=file.txt"]   → matches --load-cookies
 *
 * tokens.includes(flag) catches only the first form, so sqlmap's
 * `-rfile.txt` would slip past the reject_flags gate. This helper closes
 * that gap.
 *
 * Exported for unit tests; exhaustive coverage in cli-in-container.test.ts.
 */
export function commandUsesFlag(tokens: string[], flag: string): boolean {
  const isShort = flag.length === 2 && flag[0] === "-" && flag[1] !== "-"
  const isLong = flag.startsWith("--") && flag.length > 2
  for (const token of tokens) {
    if (token === flag) return true
    if (isShort && token.length > 2 && token.startsWith(flag)) return true
    if (isLong && token.startsWith(flag + "=")) return true
  }
  return false
}

/**
 * Extract idle/hard-cap milliseconds from a tool.yaml entry, with backwards
 * compat: legacy `timeout_seconds` is treated as `max_runtime_seconds` if the
 * new field is missing, so unmigrated yaml continues to work.
 *
 * Exported for unit tests.
 */
export function resolveTimeouts(toolDef: Record<string, any>): {
  idleMs: number
  maxRuntimeMs: number
} {
  const idleSec =
    typeof toolDef.idle_timeout_seconds === "number"
      ? toolDef.idle_timeout_seconds
      : null
  // Prefer max_runtime_seconds; fall back to legacy timeout_seconds if present.
  const maxSec =
    typeof toolDef.max_runtime_seconds === "number"
      ? toolDef.max_runtime_seconds
      : typeof toolDef.timeout_seconds === "number"
        ? toolDef.timeout_seconds
        : null

  return {
    idleMs: idleSec !== null && idleSec > 0 ? idleSec * 1000 : DEFAULT_IDLE_TIMEOUT_MS,
    maxRuntimeMs:
      maxSec !== null && maxSec > 0 ? maxSec * 1000 : DEFAULT_MAX_RUNTIME_MS,
  }
}

/**
 * Parse the MCP response from the run_cli generic method into our shape.
 * Exported for unit tests.
 */
export function parseRunCliResult(
  result: unknown,
): {
  ok: boolean
  exit_code?: number
  stdout?: string
  stderr?: string
  raw?: string
  error?: string
} {
  if (typeof result !== "object" || result === null) {
    return { ok: false, error: `Unexpected MCP response shape: ${typeof result}` }
  }
  const r = result as Record<string, unknown>
  const isError = r.isError === true
  const content = Array.isArray(r.content) ? r.content : []
  const text = content
    .filter(
      (c: any): c is { type: "text"; text: string } =>
        c && c.type === "text" && typeof c.text === "string",
    )
    .map((c) => c.text)
    .join("\n")

  if (isError) {
    return { ok: false, error: text || "MCP isError=true with no text" }
  }

  // Success: ToolResult.to_content emits json.dumps(result.data) when
  // success=True. Parse that back to recover exit_code/stdout/stderr.
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>
    return {
      ok: true,
      exit_code: typeof parsed.exit_code === "number" ? parsed.exit_code : undefined,
      stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
      stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
      raw: text,
    }
  } catch {
    // Not JSON — server might be a tool that doesn't go through run_cli's
    // structured path. Fall through to raw text.
    return { ok: true, raw: text, stdout: text, stderr: "", exit_code: undefined }
  }
}

const DESCRIPTION = `Execute a kind:cli registry tool's binary in its Docker container.

For tools declared as kind:cli in the OpenSploit registry (curl, sqlmap, nmap,
etc.), this primitive forwards the command to a persistent MCP container via
the generic 'run_cli' method.

Usage pattern (from the pentest/tool-runner sub-agent):
  1. Registry already picked the tool and usage_pattern
  2. Template is filled with args to produce a full command
  3. For single-binary tools (curl, sqlmap, nmap):
       cli_in_container({tool: "curl", command: "<args>"})
     For multi-binary toolkits (impacket — has impacket-secretsdump,
     impacket-psexec, impacket-getuserspns, etc., 47 sub-binaries sharing
     one image), the registry entry omits top-level binary; pass the chosen
     sub-binary from the picked usage_pattern binary field:
       cli_in_container({tool: "impacket", binary: "impacket-secretsdump", command: "<args>"})
  4. Receive structured result {exit_code, stdout, stderr, exact_command, target}

Target extraction happens via the tool's target_extraction rules in tool.yaml,
in the plugin (before docker spawns). The tool rejects multi-target commands.
Scope validation fires via the tool.execute.before hook.

The command string is the tool's arguments — do NOT include the binary name.
For curl: command = "-sS -o /session/out https://example.com"
NOT       command = "curl -sS -o /session/out https://example.com"

Timeouts (dual clock):
  - idle_timeout_seconds — silence between heartbeats; default 600 s (10 min)
  - max_runtime_seconds — hard wall-clock cap; default 86400 s (24 h)
Set generously per tool in tool.yaml; these are safety nets, not deadlines.

The tool mounts the session working directory at /session inside the container.
Output files written to /session/... persist for follow-up tool calls.

Returns JSON containing:
  - tool, exact_command, target, exit_code, duration_ms, stdout, stderr,
    session_dir, warnings[]

Do NOT use this tool for kind:mcp registry entries — use mcp_tool for those.
Do NOT use for ad-hoc bash — use the bash tool.`

export function createCliInContainerTool() {
  return tool({
    description: DESCRIPTION,
    args: {
      tool: tool.schema
        .string()
        .describe(
          "Registry tool name. Must have kind:cli in its tool.yaml (e.g., 'curl').",
        ),
      command: tool.schema
        .string()
        .describe(
          "Command-line arguments to pass to the tool's binary. Do NOT prefix with the binary name. Example for curl: '-sS -o /session/out https://example.com'",
        ),
      binary: tool.schema
        .string()
        .optional()
        .describe(
          "Optional binary override. For multi-sub-binary toolkits (impacket — has impacket-secretsdump, impacket-psexec, etc., each as a separate executable), the registry entry omits top-level 'binary:' and each usage_patterns[] declares its own binary field. Pass that value here. For single-binary tools (curl, sqlmap), omit this — the registry's top-level binary is used.",
        ),
      env: tool.schema
        .string()
        .optional()
        .describe(
          "Optional JSON object of environment variables for the tool subprocess. Use this for Kerberos KRB5CCNAME and clock-skew FAKETIME instead of bash -c wrappers. Example: '{\"KRB5CCNAME\":\"/session/output/credentials/admin.ccache\"}'. Allowed keys: container knobs FAKETIME and FAKETIME_DONT_FAKE_MONOTONIC, plus per-tool extras declared in that tool's tool.yaml under `allowed_env` (e.g. KRB5CCNAME, KRB5_CONFIG for the Kerberos tools). FAKETIME is hoisted to the container's clockOffset and may restart the container if the offset changes.",
        ),
    },
    async execute(params, ctx: ToolContext): Promise<string> {
      const toolName = params.tool.trim()
      const commandStr = params.command
      const binaryOverride = params.binary?.trim()
      const envParam = (params as { env?: string }).env
      const warnings: string[] = []
      const startTime = Date.now()

      // ── Registry lookup ──────────────────────────────────────
      const registry = await getRegistry()
      const toolDef = (registry?.tools as any)?.[toolName]
      if (!toolDef) {
        return JSON.stringify(
          {
            status: "error",
            error: `Tool "${toolName}" not found in registry. Use tool_registry_search to find available tools.`,
          },
          null,
          2,
        )
      }

      const kind = toolDef.kind ?? "mcp"
      if (kind !== "cli") {
        return JSON.stringify(
          {
            status: "error",
            error: `Tool "${toolName}" is kind:${kind}, not kind:cli. Use mcp_tool for kind:mcp tools.`,
          },
          null,
          2,
        )
      }

      // ── env arg validation ──────────────────────────────────
      // Two categories:
      //   - Container knobs (CONTAINER_KNOB_KEYS): hoisted to ContainerOptions,
      //     never passed to the tool subprocess. FAKETIME's value drives the
      //     container's libfaketime clock offset.
      //   - Tool-process env: must be declared in the tool's tool.yaml under
      //     `allowed_env`. No global allowlist — every tool-facing env var is
      //     a registry decision, visible in that tool's yaml.
      const CONTAINER_KNOB_KEYS = new Set(["FAKETIME", "FAKETIME_DONT_FAKE_MONOTONIC"])
      let envArg: Record<string, string> | undefined
      let clockOffsetFromEnv: string | undefined

      if (envParam && envParam.trim()) {
        let parsed: unknown
        try {
          parsed = JSON.parse(envParam)
        } catch (e) {
          return JSON.stringify(
            {
              status: "error",
              tool: toolName,
              error: `env arg is not valid JSON: ${e instanceof Error ? e.message : String(e)}`,
              rejected_shape: "env_invalid_json",
            },
            null,
            2,
          )
        }
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
          return JSON.stringify(
            {
              status: "error",
              tool: toolName,
              error: `env arg must be a JSON object (got ${Array.isArray(parsed) ? "array" : typeof parsed})`,
              rejected_shape: "env_not_object",
            },
            null,
            2,
          )
        }
        const envObj = parsed as Record<string, unknown>
        const toolAllow = new Set((toolDef.allowed_env ?? []) as string[])
        for (const key of Object.keys(envObj)) {
          if (!CONTAINER_KNOB_KEYS.has(key) && !toolAllow.has(key)) {
            return JSON.stringify(
              {
                status: "error",
                tool: toolName,
                error: `env var "${key}" not allowed for tool "${toolName}". Declare it in this tool's tool.yaml under \`allowed_env\`.`,
                rejected_shape: "env_not_allowed",
                rejected_key: key,
                allowed_for_this_tool: [...toolAllow].sort(),
                container_knobs: [...CONTAINER_KNOB_KEYS].sort(),
              },
              null,
              2,
            )
          }
          if (typeof envObj[key] !== "string") {
            return JSON.stringify(
              {
                status: "error",
                tool: toolName,
                error: `env arg values must be strings; got ${typeof envObj[key]} for key "${key}"`,
                rejected_shape: "env_value_not_string",
              },
              null,
              2,
            )
          }
        }
        const envClean = envObj as Record<string, string>
        if (envClean.FAKETIME !== undefined) clockOffsetFromEnv = envClean.FAKETIME
        for (const knob of CONTAINER_KNOB_KEYS) delete envClean[knob]
        if (Object.keys(envClean).length > 0) envArg = envClean
      }

      if (!toolDef.image) {
        return JSON.stringify(
          {
            status: "error",
            error: `Tool "${toolName}" (kind:cli) is missing the 'image' field in its tool.yaml.`,
          },
          null,
          2,
        )
      }

      // Binary resolution: explicit override > top-level toolDef.binary.
      const binary = binaryOverride || toolDef.binary
      if (!binary) {
        return JSON.stringify(
          {
            status: "error",
            error: `Tool "${toolName}" has no binary to invoke. The registry entry has no top-level 'binary:' AND no 'binary' was passed in the call. For multi-sub-binary tools (impacket), pass the chosen sub-binary explicitly via the 'binary' arg.`,
          },
          null,
          2,
        )
      }

      // ── Reject-flags early bailout ───────────────────────────
      const rejectFlags = (toolDef.reject_flags ?? []) as string[]
      if (rejectFlags.length > 0) {
        const tokens = tokenize(commandStr)
        const found = rejectFlags.find((f) => commandUsesFlag(tokens, f))
        if (found) {
          const reason =
            (toolDef.reject_flags_reason as string | undefined) ??
            `Flag "${found}" puts the target outside the command line, where scope validation cannot reach it.`
          return JSON.stringify(
            {
              status: "error",
              tool: toolName,
              error: `Command uses rejected flag "${found}". ${reason} Extract the target into a regular -u/--url/-t value and retry.`,
              rejected_flag: found,
            },
            null,
            2,
          )
        }
      }

      // ── Target extraction ────────────────────────────────────
      const extractionRules = (toolDef.target_extraction ?? []) as TargetExtractionRule[]
      const yamlValueFlags = (toolDef.value_flags ?? []) as string[]
      const effectiveValueFlags =
        yamlValueFlags.length > 0
          ? new Set<string>([...DEFAULT_VALUE_FLAGS, ...yamlValueFlags])
          : DEFAULT_VALUE_FLAGS
      const extraction =
        extractionRules.length > 0
          ? extractTarget(commandStr, extractionRules, { valueFlags: effectiveValueFlags })
          : { target: null, multi_target_detected: false }

      if (extraction.parse_error) {
        warnings.push(
          `target_extraction parse_error: ${extraction.parse_error} — check tool.yaml regex syntax.`,
        )
      }

      if (extractionRules.length === 0) {
        warnings.push(
          `tool.yaml for "${toolName}" has no target_extraction rules — target scope cannot be verified.`,
        )
      }

      if (extraction.multi_target_detected && !toolDef.allow_multi_target) {
        return JSON.stringify(
          {
            status: "error",
            tool: toolName,
            error: `Command contains multiple targets. Split into separate invocations — one target per call.`,
            extracted_target: extraction.target,
            multi_target_detected: true,
          },
          null,
          2,
        )
      }

      // ── Target scope validation ──────────────────────────────
      if (extraction.target) {
        const info = TargetValidation.classifyTarget(extraction.target)
        log.info("target classified", {
          tool: toolName,
          target: extraction.target,
          type: info.type,
          isExternal: info.isExternal,
        })
        if (info.isExternal) {
          warnings.push(
            `EXTERNAL TARGET: ${extraction.target} (${info.type}). Confirm authorization.`,
          )
        }
      }

      // ── Session directory ────────────────────────────────────
      const rootSessionId = getRootSession(ctx.sessionID)
      if (!SessionDirectory.exists(rootSessionId)) {
        SessionDirectory.create(rootSessionId)
      }
      const sessionDir = SessionDirectory.get(rootSessionId)

      // ── Forward to MCP container ─────────────────────────────
      const cmdTokens = tokenize(commandStr)
      const exactCommand = `${binary} ${commandStr}`.trim()
      const { idleMs, maxRuntimeMs } = resolveTimeouts(toolDef)
      // Server-side max_runtime is in seconds; bias slightly so server fires
      // first and gives a clean ToolError rather than the client backstop.
      const serverMaxRuntimeSec = Math.floor(maxRuntimeMs / 1000)

      log.info("forwarding cli call to MCP container", {
        tool: toolName,
        image: toolDef.image,
        binary,
        idle_ms: idleMs,
        max_runtime_ms: maxRuntimeMs,
        target: extraction.target,
      })

      let mcpResult: unknown
      try {
        mcpResult = await ContainerManager.callTool(
          toolName,
          toolDef.image,
          "run_cli",
          {
            binary,
            args: cmdTokens,
            max_runtime: serverMaxRuntimeSec,
            ...(envArg ? { env: envArg } : {}),
          },
          {
            sessionDir,
            privileged: toolDef.requirements?.privileged ?? false,
            resources: toolDef.resources,
            timeout: idleMs,
            // Client backstop = server cap + 60 s grace (server should fire first).
            maxRuntime: maxRuntimeMs + 60_000,
            idleTimeout: idleMs,
            // FAKETIME from agent env arg becomes ContainerOptions.clockOffset,
            // which the container manager wires into libfaketime. The
            // container restarts if the offset changes between calls.
            ...(clockOffsetFromEnv ? { clockOffset: clockOffsetFromEnv } : {}),
          },
        )
      } catch (error: any) {
        const duration = Date.now() - startTime
        const msg = error instanceof Error ? error.message : String(error)
        const isTimeout = /max_runtime|exceeded|timeout/i.test(msg)
        return JSON.stringify(
          {
            status: isTimeout ? "timeout" : "error",
            tool: toolName,
            exact_command: exactCommand,
            target: extraction.target,
            duration_ms: duration,
            error: msg,
            warnings,
          },
          null,
          2,
        )
      }

      const parsed = parseRunCliResult(mcpResult)
      const duration = Date.now() - startTime

      if (!parsed.ok) {
        // Server returned isError=true — could be a hard cap timeout
        // (run_cli's own ToolResult error path) or another tool error.
        const isTimeout = /timeout|exceeded/i.test(parsed.error ?? "")
        return JSON.stringify(
          {
            status: isTimeout ? "timeout" : "error",
            tool: toolName,
            exact_command: exactCommand,
            target: extraction.target,
            duration_ms: duration,
            error: parsed.error,
            warnings,
          },
          null,
          2,
        )
      }

      const exitCode = parsed.exit_code ?? 0
      return JSON.stringify(
        {
          status: exitCode === 0 ? "success" : "non_zero_exit",
          tool: toolName,
          exact_command: exactCommand,
          target: extraction.target,
          multi_target_detected: extraction.multi_target_detected,
          exit_code: exitCode,
          duration_ms: duration,
          stdout: parsed.stdout ?? "",
          stderr: parsed.stderr ?? "",
          session_dir: sessionDir,
          warnings,
        },
        null,
        2,
      )
    },
  })
}
