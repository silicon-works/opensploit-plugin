/**
 * `cli_run_detached` / `cli_status_detached` / `cli_kill_detached` — start,
 * inspect, and signal a long-running process inside a kind:cli tool's
 * persistent Docker container.
 *
 * Foreground `cli_in_container` is wrong when the agent needs the process to
 * keep running while it does other work (reverse-shell listener waiting for a
 * callback, an SSH tunnel held open across follow-up scans, etc.). Those calls
 * block until the binary exits, so they either return prematurely (with no
 * useful output) or hit `max_runtime` and kill the container.
 *
 * The trio here:
 *   - cli_run_detached:    spawn + return a PID, stdout/stderr redirected
 *                          to a /session/-rooted file the agent can re-read
 *                          via the `read` tool.
 *   - cli_status_detached: report alive/exit-code/bytes-written for a tracked
 *                          PID. Cheap; safe to poll.
 *   - cli_kill_detached:   send TERM (then KILL on hold-out) to a tracked PID.
 *
 * All three forward to the BaseMCPServer-side `run_cli_detached` /
 * `status_detached` / `kill_detached` methods (mcp-common >= 0.5.0). Image
 * pull, container reuse, env validation, allowed_env enforcement, and
 * /session/ mount are inherited from the same ContainerManager path
 * `cli_in_container` already uses.
 *
 * Held-resource interaction with container idle timeout:
 *   The container has its own idle reaper (5 min default; per-tool override
 *   from registry idle_timeout_seconds). If the agent spawns a process and
 *   then never polls status, the container will reap on idle and the held
 *   process dies with it. Pollers stay alive: a `cli_status_detached` call
 *   every <idle> resets the container idle clock. Prompts teach this.
 */

import { tool, type ToolContext } from "@opencode-ai/plugin"
import { createLog } from "../util/log"
import { getRegistry } from "./mcp-tool"
import { resolveTimeouts } from "./cli-in-container"
import { getRootSession } from "../session/hierarchy"
import * as SessionDirectory from "../session/directory"
import { ContainerManager } from "../container/manager"
import { tokenize } from "../util/shell-tokenize"

const log = createLog("tool.cli-detach")

// ── RPC timeouts ──────────────────────────────────────────────────────────
//
// These bound the MCP RPC itself, NOT the spawned process. Detached spawn
// returns in ~1 ms in our verification; status/kill are stat-level cheap.
// We pick caps that fail loudly on a hung MCP server without burning real
// engagement time.

/** Spawn RPC: 30 s idle, 60 s hard. RPC is ~1 ms; cap is for MCP-side hangs. */
const SPAWN_IDLE_MS = 30_000
const SPAWN_MAX_RUNTIME_MS = 60_000

/** Status RPC: 10 s idle, 30 s hard. Stat-cheap; should never approach this. */
const STATUS_IDLE_MS = 10_000
const STATUS_MAX_RUNTIME_MS = 30_000

/** Kill RPC: 30 s idle, 60 s hard. Server may wait up to 3 s for TERM+KILL. */
const KILL_IDLE_MS = 30_000
const KILL_MAX_RUNTIME_MS = 60_000

// ── Helpers ───────────────────────────────────────────────────────────────
//
// NOTE: resolve-tool, env-validate, parse-mcp-envelope are duplicated from
// cli-in-container.ts shape-wise. Factoring them out into a shared
// `cli-shared.ts` is a follow-up cleanup; intentionally not bundled with
// this feature to keep the review surface tight.

/**
 * Look up a kind:cli registry entry by name. Returns just the registry entry
 * (kind-checked) on success; caller validates `image` later so env/path
 * rejections surface BEFORE a registry-incomplete error — matches the
 * cli_in_container ordering so missing-image is the last bailout before the
 * Docker call.
 */
async function lookupCliKindTool(
  toolName: string,
): Promise<{ toolDef: Record<string, any> } | { error: string }> {
  const registry = await getRegistry()
  const toolDef = (registry?.tools as any)?.[toolName]
  if (!toolDef) {
    return {
      error: `Tool "${toolName}" not found in registry. Use tool_registry_search to find available tools.`,
    }
  }
  const kind = toolDef.kind ?? "mcp"
  if (kind !== "cli") {
    return {
      error: `Tool "${toolName}" is kind:${kind}, not kind:cli. Detach is for kind:cli tools only.`,
    }
  }
  return { toolDef }
}

/** Inline image check used after env/path validation. Returns null on OK. */
function checkImage(toolName: string, toolDef: Record<string, any>): string | null {
  if (!toolDef.image) {
    return `Tool "${toolName}" (kind:cli) is missing the 'image' field in its tool.yaml.`
  }
  return null
}

interface ValidatedEnv {
  /** Tool-process env vars (filtered to allowed_env). */
  envArg: Record<string, string> | undefined
  /** FAKETIME value hoisted to ContainerOptions.clockOffset. */
  clockOffsetFromEnv: string | undefined
}

/**
 * Same env-validation surface as cli_in_container: container knobs
 * (FAKETIME, FAKETIME_DONT_FAKE_MONOTONIC) are hoisted out; everything else
 * must be in the tool's allowed_env. Returns either the cleaned values or
 * a structured error envelope for the caller to JSON.stringify.
 */
function validateEnv(
  envParam: string | undefined,
  toolName: string,
  toolDef: Record<string, any>,
): ValidatedEnv | { error: Record<string, unknown> } {
  const CONTAINER_KNOB_KEYS = new Set(["FAKETIME", "FAKETIME_DONT_FAKE_MONOTONIC"])

  if (!envParam || !envParam.trim()) {
    return { envArg: undefined, clockOffsetFromEnv: undefined }
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(envParam)
  } catch (e) {
    return {
      error: {
        tool: toolName,
        error: `env arg is not valid JSON: ${e instanceof Error ? e.message : String(e)}`,
        rejected_shape: "env_invalid_json",
      },
    }
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return {
      error: {
        tool: toolName,
        error: `env arg must be a JSON object (got ${Array.isArray(parsed) ? "array" : typeof parsed})`,
        rejected_shape: "env_not_object",
      },
    }
  }
  const envObj = parsed as Record<string, unknown>
  const toolAllow = new Set((toolDef.allowed_env ?? []) as string[])
  for (const key of Object.keys(envObj)) {
    if (!CONTAINER_KNOB_KEYS.has(key) && !toolAllow.has(key)) {
      return {
        error: {
          tool: toolName,
          error: `env var "${key}" not allowed for tool "${toolName}". Declare it in this tool's tool.yaml under \`allowed_env\`.`,
          rejected_shape: "env_not_allowed",
          rejected_key: key,
          allowed_for_this_tool: [...toolAllow].sort(),
          container_knobs: [...CONTAINER_KNOB_KEYS].sort(),
        },
      }
    }
    if (typeof envObj[key] !== "string") {
      return {
        error: {
          tool: toolName,
          error: `env arg values must be strings; got ${typeof envObj[key]} for key "${key}"`,
          rejected_shape: "env_value_not_string",
        },
      }
    }
  }
  const envClean = envObj as Record<string, string>
  const clockOffsetFromEnv = envClean.FAKETIME
  for (const knob of CONTAINER_KNOB_KEYS) delete envClean[knob]
  return {
    envArg: Object.keys(envClean).length > 0 ? envClean : undefined,
    clockOffsetFromEnv,
  }
}

/**
 * Strip the MCP transport envelope. mcp-common emits
 * `{content: [{type: "text", text: <JSON of ToolResult.data>}], isError?}`.
 * On success returns the parsed data object; on isError returns the text.
 *
 * Exported for unit tests.
 */
export function parseMcpEnvelope(
  result: unknown,
): { ok: true; data: Record<string, unknown> } | { ok: false; error: string } {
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
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>
    return { ok: true, data: parsed }
  } catch {
    return { ok: false, error: `Non-JSON success body: ${text.slice(0, 200)}` }
  }
}

/**
 * Ensure stdout_to is rooted under /session/ — the only host-persisted volume.
 *
 * Exported for unit tests.
 */
export function validateSessionPath(p: string, field: string): string | null {
  if (!p.startsWith("/session/")) {
    return `${field} must start with '/session/' (the only volume mounted on the host). Got: ${p}`
  }
  return null
}

// ── cli_run_detached ──────────────────────────────────────────────────────

const SPAWN_DESCRIPTION = `Start a long-running process inside a kind:cli tool's container, return immediately with a PID.

Use this — not cli_in_container — when the process must stay alive while you do other work:
  - Reverse-shell listeners waiting for a callback (nc -lvnp, ncat -lvnp, metasploit handlers).
  - SSH tunnels / SOCKS proxies held open across follow-up scans (ssh -D, chisel client).
  - File-server / HTTP-server daemons serving payloads to a victim (python3 -m http.server).
  - Any pipe-line that uses 'tail -f' or 'exec' on a held FIFO.

What you get back:
  {pid, binary, exact_command, stdout_to, stderr_to, stdin_from, duration_ms, session_dir}

What you do next:
  - Poll cli_status_detached({tool, pid}) every <idle_timeout_seconds> seconds
    while waiting; reading status keeps the container alive AND tells you when
    the held process exits (e.g., callback received → handler bound and dropped).
  - Read the captured output file via the standard 'read' tool — stdout_to is
    a real path on the host session dir (mounted at /session/ inside container).
  - Kill the process with cli_kill_detached({tool, pid}) once you're done.

stdout_to MUST be an absolute path under /session/ (the only host-persisted
volume). Example: stdout_to = "/session/output/listener-4444.log".

For interactive/stdin-driven holders (rare): pass stdin_from with a path that
already has a writer (a regular file, NOT a FIFO — FIFO 'open' blocks until a
writer connects, which deadlocks the spawn). The usual pattern is a
shell-pipeline command like:
  binary = "bash"
  command = "-c 'exec tail -f /session/cmd.fifo | ncat -lvnp 4444 > /session/out'"
where the bash -c is itself the held process and manages its own pipeline.

Held resources do NOT survive container reaping. If you stop polling for >5
minutes (or the per-tool idle_timeout_seconds), the container goes down and
the held process dies. Build status polling into your wait loop.

Do NOT use for foreground commands — use cli_in_container.
Do NOT use for kind:mcp tools — use mcp_tool.`

export function createCliRunDetachedTool() {
  return tool({
    description: SPAWN_DESCRIPTION,
    args: {
      tool: tool.schema
        .string()
        .describe(
          "Registry tool name. Must have kind:cli in its tool.yaml (e.g., 'nc', 'ssh', 'chisel').",
        ),
      command: tool.schema
        .string()
        .describe(
          "Command-line arguments to pass to the tool's binary. Do NOT prefix with the binary name. For bash-pipeline holders use binary='bash' and command='-c \"<pipeline>\"'.",
        ),
      stdout_to: tool.schema
        .string()
        .describe(
          "Absolute path under /session/ where the held process's stdout (and stderr by default) gets written. Example: '/session/output/listener-4444.log'.",
        ),
      stderr_to: tool.schema
        .string()
        .optional()
        .describe(
          "Optional separate path for stderr. Defaults to merging into stdout_to. Must also be under /session/.",
        ),
      stdin_from: tool.schema
        .string()
        .optional()
        .describe(
          "Optional regular file to pipe into the process's stdin. Must be under /session/. Do NOT pass a FIFO — open() blocks until a writer connects.",
        ),
      binary: tool.schema
        .string()
        .optional()
        .describe(
          "Optional binary override. For multi-sub-binary toolkits, pass the chosen sub-binary explicitly.",
        ),
      env: tool.schema
        .string()
        .optional()
        .describe(
          "Optional JSON object of environment variables. Allowed keys: container knobs FAKETIME and FAKETIME_DONT_FAKE_MONOTONIC, plus per-tool extras declared in that tool's tool.yaml under `allowed_env`.",
        ),
    },
    async execute(params, ctx: ToolContext): Promise<string> {
      const toolName = params.tool.trim()
      const commandStr = params.command
      const stdoutTo = params.stdout_to.trim()
      const stderrTo = (params as { stderr_to?: string }).stderr_to?.trim()
      const stdinFrom = (params as { stdin_from?: string }).stdin_from?.trim()
      const binaryOverride = params.binary?.trim()
      const envParam = (params as { env?: string }).env
      const warnings: string[] = []
      const startTime = Date.now()

      // ── Registry lookup (kind only — image checked later) ───
      const lookup = await lookupCliKindTool(toolName)
      if ("error" in lookup) {
        return JSON.stringify({ tool: toolName, error: lookup.error, warnings }, null, 2)
      }
      const { toolDef } = lookup

      // ── Binary resolution ────────────────────────────────────
      const binary = binaryOverride || toolDef.binary
      if (!binary) {
        return JSON.stringify(
          {
            tool: toolName,
            error: `Tool "${toolName}" has no binary to invoke. The registry entry has no top-level 'binary:' AND no 'binary' was passed. For multi-sub-binary tools (impacket), pass the chosen sub-binary explicitly via the 'binary' arg.`,
            warnings,
          },
          null,
          2,
        )
      }

      // ── Path validation ──────────────────────────────────────
      const stdoutErr = validateSessionPath(stdoutTo, "stdout_to")
      if (stdoutErr) {
        return JSON.stringify({ tool: toolName, error: stdoutErr, warnings }, null, 2)
      }
      if (stderrTo) {
        const stderrErr = validateSessionPath(stderrTo, "stderr_to")
        if (stderrErr) {
          return JSON.stringify({ tool: toolName, error: stderrErr, warnings }, null, 2)
        }
      }
      if (stdinFrom) {
        const stdinErr = validateSessionPath(stdinFrom, "stdin_from")
        if (stdinErr) {
          return JSON.stringify({ tool: toolName, error: stdinErr, warnings }, null, 2)
        }
      }

      // ── Env validation ───────────────────────────────────────
      const envValidation = validateEnv(envParam, toolName, toolDef)
      if ("error" in envValidation) {
        return JSON.stringify(envValidation.error, null, 2)
      }
      const { envArg, clockOffsetFromEnv } = envValidation

      // ── Image check (last bailout before Docker) ─────────────
      const imageErr = checkImage(toolName, toolDef)
      if (imageErr) {
        return JSON.stringify({ tool: toolName, error: imageErr, warnings }, null, 2)
      }
      const image = toolDef.image as string

      // ── Session directory ────────────────────────────────────
      const rootSessionId = getRootSession(ctx.sessionID)
      if (!SessionDirectory.exists(rootSessionId)) {
        SessionDirectory.create(rootSessionId)
      }
      const sessionDir = SessionDirectory.get(rootSessionId)

      // ── Forward to MCP server ────────────────────────────────
      const cmdTokens = tokenize(commandStr)
      const exactCommand = `${binary} ${commandStr}`.trim()

      log.info("spawning detached process via MCP", {
        tool: toolName,
        image,
        binary,
        stdout_to: stdoutTo,
      })

      // Container's idle reaper must use the registry's per-tool value
      // (e.g., 600s for nc), NOT the tight SPAWN_IDLE_MS that bounds the
      // RPC itself. Only matters when this spawn is the FIRST call to
      // this tool's container (idleTimeout is set once at creation),
      // which IS the case when an engagement starts with a held listener.
      const { idleMs: containerIdleMs } = resolveTimeouts(toolDef)

      let mcpResult: unknown
      try {
        mcpResult = await ContainerManager.callTool(
          toolName,
          image,
          "run_cli_detached",
          {
            binary,
            args: cmdTokens,
            stdout_to: stdoutTo,
            ...(stderrTo ? { stderr_to: stderrTo } : {}),
            ...(stdinFrom ? { stdin_from: stdinFrom } : {}),
            ...(envArg ? { env: envArg } : {}),
          },
          {
            sessionDir,
            privileged: toolDef.requirements?.privileged ?? false,
            resources: toolDef.resources,
            timeout: SPAWN_IDLE_MS,
            maxRuntime: SPAWN_MAX_RUNTIME_MS,
            idleTimeout: containerIdleMs,
            ...(clockOffsetFromEnv ? { clockOffset: clockOffsetFromEnv } : {}),
          },
        )
      } catch (error: any) {
        const duration = Date.now() - startTime
        const msg = error instanceof Error ? error.message : String(error)
        return JSON.stringify(
          {
            tool: toolName,
            exact_command: exactCommand,
            duration_ms: duration,
            error: msg,
            warnings,
          },
          null,
          2,
        )
      }

      const parsed = parseMcpEnvelope(mcpResult)
      const duration = Date.now() - startTime

      if (!parsed.ok) {
        return JSON.stringify(
          {
            tool: toolName,
            exact_command: exactCommand,
            duration_ms: duration,
            error: parsed.error,
            warnings,
          },
          null,
          2,
        )
      }

      // Success body shape from BaseMCPServer.run_cli_detached:
      // {pid, stdout_to, stderr_to, stdin_from, binary, args}
      return JSON.stringify(
        {
          tool: toolName,
          pid: parsed.data.pid,
          binary: parsed.data.binary,
          exact_command: exactCommand,
          stdout_to: parsed.data.stdout_to,
          stderr_to: parsed.data.stderr_to,
          stdin_from: parsed.data.stdin_from,
          duration_ms: duration,
          session_dir: sessionDir,
          warnings,
        },
        null,
        2,
      )
    },
  })
}

// ── cli_status_detached ───────────────────────────────────────────────────

const STATUS_DESCRIPTION = `Check whether a previously spawned detached process is still alive.

Returns:
  {pid, alive, since, stdout_to, stdout_bytes, exit_code, tracked}

- alive: true if process still running, false if it has exited
- since: unix-time spawn moment (only present while tracked)
- stdout_bytes: how much output the process has produced so far (cheap poll
  for callback detection — bytes growing means listener is doing something)
- exit_code: present once the process has exited AND was tracked from spawn
- tracked: true if this PID is in the MCP server's _detached registry. False
  means either (a) the container was reaped and a new server lost the
  registry, or (b) the PID was never spawned through this server.

Cheap to call — safe to poll every few seconds while waiting on a callback.
Polling also keeps the container alive (resets idle reaper) so the held
process doesn't get killed under you.`

export function createCliStatusDetachedTool() {
  return tool({
    description: STATUS_DESCRIPTION,
    args: {
      tool: tool.schema
        .string()
        .describe(
          "Same registry tool name passed to cli_run_detached. Used to address the persistent container.",
        ),
      pid: tool.schema
        .number()
        .describe("PID returned by cli_run_detached for this tool."),
    },
    async execute(params, ctx: ToolContext): Promise<string> {
      const toolName = params.tool.trim()
      const pid = params.pid
      const startTime = Date.now()

      const lookup = await lookupCliKindTool(toolName)
      if ("error" in lookup) {
        return JSON.stringify({ tool: toolName, error: lookup.error }, null, 2)
      }
      const { toolDef } = lookup

      const imageErr = checkImage(toolName, toolDef)
      if (imageErr) {
        return JSON.stringify({ tool: toolName, error: imageErr }, null, 2)
      }
      const image = toolDef.image as string

      const rootSessionId = getRootSession(ctx.sessionID)
      if (!SessionDirectory.exists(rootSessionId)) {
        SessionDirectory.create(rootSessionId)
      }
      const sessionDir = SessionDirectory.get(rootSessionId)

      // Container idle uses the registry's per-tool value (matters if this
      // status call lands on a container that just respawned — first-call
      // semantics from ContainerManager).
      const { idleMs: containerIdleMs } = resolveTimeouts(toolDef)

      let mcpResult: unknown
      try {
        mcpResult = await ContainerManager.callTool(
          toolName,
          image,
          "status_detached",
          { pid },
          {
            sessionDir,
            privileged: toolDef.requirements?.privileged ?? false,
            resources: toolDef.resources,
            timeout: STATUS_IDLE_MS,
            maxRuntime: STATUS_MAX_RUNTIME_MS,
            idleTimeout: containerIdleMs,
          },
        )
      } catch (error: any) {
        const duration = Date.now() - startTime
        const msg = error instanceof Error ? error.message : String(error)
        return JSON.stringify(
          { tool: toolName, pid, duration_ms: duration, error: msg },
          null,
          2,
        )
      }

      const parsed = parseMcpEnvelope(mcpResult)
      const duration = Date.now() - startTime

      if (!parsed.ok) {
        return JSON.stringify(
          { tool: toolName, pid, duration_ms: duration, error: parsed.error },
          null,
          2,
        )
      }

      // status_detached returns {pid, alive, since, stdout_to, stdout_bytes,
      // exit_code, tracked}. Pass through verbatim plus tool name.
      return JSON.stringify({ tool: toolName, ...parsed.data, duration_ms: duration }, null, 2)
    },
  })
}

// ── cli_kill_detached ─────────────────────────────────────────────────────

const KILL_DESCRIPTION = `Send a signal to a previously spawned detached process.

Default signal is TERM. The MCP server first sends TERM, waits up to 2 s for
clean exit, then escalates to KILL if the process is still alive. Returns
{killed, signal, pid, exit_code} on a successful kill, or
{killed: false, reason: "already exited"} on a no-op.

Use this to clean up listeners/tunnels once their job is done — leaving
processes running pollutes the container and may exhaust the tool's resource
limits before the engagement ends.`

export function createCliKillDetachedTool() {
  return tool({
    description: KILL_DESCRIPTION,
    args: {
      tool: tool.schema
        .string()
        .describe("Same registry tool name passed to cli_run_detached."),
      pid: tool.schema
        .number()
        .describe("PID returned by cli_run_detached for this tool."),
      signal: tool.schema
        .string()
        .optional()
        .describe("Signal name (TERM, KILL, INT, HUP). Default: TERM."),
    },
    async execute(params, ctx: ToolContext): Promise<string> {
      const toolName = params.tool.trim()
      const pid = params.pid
      const signal = (params as { signal?: string }).signal?.trim() || "TERM"
      const startTime = Date.now()

      const lookup = await lookupCliKindTool(toolName)
      if ("error" in lookup) {
        return JSON.stringify({ tool: toolName, error: lookup.error }, null, 2)
      }
      const { toolDef } = lookup

      const imageErr = checkImage(toolName, toolDef)
      if (imageErr) {
        return JSON.stringify({ tool: toolName, error: imageErr }, null, 2)
      }
      const image = toolDef.image as string

      const rootSessionId = getRootSession(ctx.sessionID)
      if (!SessionDirectory.exists(rootSessionId)) {
        SessionDirectory.create(rootSessionId)
      }
      const sessionDir = SessionDirectory.get(rootSessionId)

      // Container idle uses the registry's per-tool value (see spawn / status
      // for rationale — same first-call-creates-container semantics).
      const { idleMs: containerIdleMs } = resolveTimeouts(toolDef)

      let mcpResult: unknown
      try {
        mcpResult = await ContainerManager.callTool(
          toolName,
          image,
          "kill_detached",
          { pid, signal },
          {
            sessionDir,
            privileged: toolDef.requirements?.privileged ?? false,
            resources: toolDef.resources,
            timeout: KILL_IDLE_MS,
            maxRuntime: KILL_MAX_RUNTIME_MS,
            idleTimeout: containerIdleMs,
          },
        )
      } catch (error: any) {
        const duration = Date.now() - startTime
        const msg = error instanceof Error ? error.message : String(error)
        return JSON.stringify(
          { tool: toolName, pid, signal, duration_ms: duration, error: msg },
          null,
          2,
        )
      }

      const parsed = parseMcpEnvelope(mcpResult)
      const duration = Date.now() - startTime

      if (!parsed.ok) {
        return JSON.stringify(
          { tool: toolName, pid, signal, duration_ms: duration, error: parsed.error },
          null,
          2,
        )
      }

      return JSON.stringify({ tool: toolName, ...parsed.data, duration_ms: duration }, null, 2)
    },
  })
}
