/**
 * Memory System Module
 *
 * LanceDB-backed memory: the tool registry (tools.ts) + the embedding service
 * (BGE-M3). The experiences/insights/patterns subsystem (Doc 13 / Doc 22
 * patterns half) was retired in favour of the validated solve-doc store
 * (Doc 36, see memory/solves.ts).
 */

// Database connection
export {
  OPENSPLOIT_LANCE_PATH,
  getConnection,
  closeConnection,
  getToolsTable,
} from "./database"

// Schema types
export {
  type MethodRow,
  VECTOR_DIMENSIONS,
} from "./schema"

// Embedding service
export {
  EmbeddingService,
  getEmbeddingService,
  shutdownEmbeddingService,
  type EmbeddingResult,
} from "./embedding"

// Tool context (session-scoped state)
export {
  type ToolContext,
  type PreviousFailure,
  type SearchResult,
  createToolContext,
  getToolContext,
  updateSearchContext,
  recordToolTried,
  recordToolSuccess,
  recordToolFailure,
  clearPreviousFailure,
  getPreviousFailure,
  setCurrentPhase,
  clearToolContext,
  stopCleanupInterval,
  getContextSummary,
} from "./context"

// Tool registry storage (LanceDB with hybrid search support)
export {
  type ToolRow,
  toolSchema,
  TOOLS_TABLE_NAME,
  importFromLance,
  importFromYAML,
  loadRegistry as loadToolsFromLanceDB,
  getStoredHash,
  needsUpdate as toolsNeedUpdate,
  hasVectors as toolsHaveVectors,
  buildMethodSearchText,
} from "./tools"

// Sparse vector scoring utilities
export {
  type SparseVector,
  sparseDotProduct,
  sparseCosineSimilarity,
  parseSparseJson,
  serializeSparse,
} from "./sparse"
