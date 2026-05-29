/**
 * Tool registry types shared across the memory layer.
 *
 * Trimmed to the tools-table essentials. The experiences/insights/patterns
 * schemas, factories, and dedup constants that used to live here were retired
 * with the pattern-learning subsystem (Doc 36).
 */

/**
 * Method-level row in the tools table.
 *
 * Each row represents a single method within a tool. A tool with 9 methods
 * produces 9 rows, each with method-specific search_text and method_vector.
 * This enables fine-grained search that suggests the right method, not just
 * the right tool.
 */
export interface MethodRow {
  /** Composite ID: "tool_id:method_name" (e.g., "nmap:port_scan") */
  id: string
  /** Tool ID (e.g., "nmap") */
  tool_id: string
  /** Method name (e.g., "port_scan") */
  method_name: string
  /** Tool display name */
  tool_name: string
  /** Tool description */
  tool_description: string
  /** Method description */
  method_description: string
  /** Method when_to_use hint */
  when_to_use: string
  /** Focused method-level search text for FTS */
  search_text: string
  /** Tool phases as JSON array */
  phases_json: string
  /** Tool capabilities as JSON array */
  capabilities_json: string
  /** Tool routing as JSON object */
  routing_json: string
  /** ALL tool methods as JSON (for reconstruction) */
  methods_json: string
  /** Tool requirements as JSON (optional) */
  requirements_json: string
  /** Tool resources as JSON (optional) */
  resources_json: string
  /** Full tool entry as JSON (for loadRegistry reconstruction) */
  raw_json: string
  /** Tool see_also as JSON array of tool IDs */
  see_also_json: string
  /** SHA-256 content hash for freshness */
  registry_hash: string
  /** Dense BGE-M3 embedding (1024 dims), present when imported from .lance */
  method_vector?: number[]
  /** Sparse vector as JSON Record<string, number> */
  sparse_json?: string
}

/** BGE-M3 embedding dimension */
export const VECTOR_DIMENSIONS = 1024
