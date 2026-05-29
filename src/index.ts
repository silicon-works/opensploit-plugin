import type { Plugin, Config } from "@opencode-ai/plugin"
import { loadAgents } from "./agents/index.js"
import { createMcpTool } from "./tools/mcp-tool.js"
import { createCliInContainerTool } from "./tools/cli-in-container.js"
import {
  createCliRunDetachedTool,
  createCliStatusDetachedTool,
  createCliKillDetachedTool,
} from "./tools/cli-detach.js"
import { createUpdateEngagementStateTool, createReadEngagementStateTool } from "./tools/engagement-state.js"
import { createBrowserHeadedTool } from "./tools/browser-headed.js"
import { createHostsTool } from "./tools/hosts.js"
import { createToolRegistrySearchTool } from "./tools/tool-registry-search.js"
import { createSaveSolveTool } from "./tools/save-solve.js"
import { createSaveValidationFailureTool } from "./tools/save-validation-failure.js"
import { createSolveSearchTool } from "./tools/solve-search.js"
import { systemTransformHook } from "./hooks/system-transform.js"
import { toolBeforeHook } from "./hooks/tool-before.js"
import { permissionHook } from "./hooks/permission.js"
import { compactionHook } from "./hooks/compaction.js"
import { eventHook } from "./hooks/event.js"
import { chatMessageHook } from "./hooks/chat-message.js"
import { chatMessagesTransformHook } from "./hooks/chat-messages-transform.js"
import { tryAutoApproveOnEvent } from "./hooks/ultrasploit-auto-approve.js"

/**
 * OpenSploit - Autonomous penetration testing plugin for OpenCode.
 *
 * Server-side entry point. Registers pentest agents, custom tools, and hooks.
 *
 * IMPORTANT: Only export `default` — the plugin loader calls every export.
 */
const OpenSploitPlugin: Plugin = async (ctx, options) => {
  const shell = ctx.$
  const client = ctx.client

  const eventHookWithUltrasploit = async (input: { event: any }) => {
    await tryAutoApproveOnEvent(input?.event, client as any)
    await eventHook(input)
  }

  return {
    config: async (config: Config) => {
      // Register pentest agents via config mutation (proven pattern: orchestrator, magic-context, beads)
      const agents = loadAgents()
      config.agent = { ...config.agent, ...agents }

      // Set default agent to pentest if not explicitly configured.
      // The runtime config object has default_agent but the SDK type doesn't expose it.
      const cfg = config as Record<string, unknown>
      if (!cfg.default_agent) {
        cfg.default_agent = "pentest"
      }
    },

    tool: {
      mcp_tool: createMcpTool(),
      cli_in_container: createCliInContainerTool(),
      cli_run_detached: createCliRunDetachedTool(),
      cli_status_detached: createCliStatusDetachedTool(),
      cli_kill_detached: createCliKillDetachedTool(),
      update_engagement_state: createUpdateEngagementStateTool(),
      read_engagement_state: createReadEngagementStateTool(),
      browser_headed_mode: createBrowserHeadedTool(),
      hosts: createHostsTool(),
      tool_registry_search: createToolRegistrySearchTool(),
      save_solve: createSaveSolveTool(),
      save_validation_failure: createSaveValidationFailureTool(),
      solve_search: createSolveSearchTool(),
    },

    event: eventHookWithUltrasploit,

    "chat.message": chatMessageHook,

    "experimental.chat.system.transform": (input: { sessionID?: string; model: any }, output: { system: string[] }) =>
      systemTransformHook(input, output, client as any),

    "experimental.chat.messages.transform": chatMessagesTransformHook,

    "tool.execute.before": toolBeforeHook,

    // tool.execute.after: Output store interception is handled INSIDE mcp_tool.execute()
    // directly (line 395 of mcp-tool.ts). No separate hook needed.

    "permission.ask": permissionHook,

    "experimental.session.compacting": compactionHook,
  }
}

export default OpenSploitPlugin
