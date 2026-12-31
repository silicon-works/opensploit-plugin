# Changelog

## 1.0.0, not released yet

A rewrite for OpenCode 2, published as `opensploit`. The versions below were `@opensploit/core`, for OpenCode 1.

- **One Kali box per engagement** replaces the tool containers, MCP servers and tool registry. The agent works in it with a shell (`bash`), running terminals (`send`) and OpenCode's file tools, and reads the web from it. Missing tools install themselves on first use. The VPN, OpenVPN or WireGuard, runs inside the box.
- **The wall:** the scope comes from your first message. The agent asks before a command reaches a private address outside it, or scans or attacks a public one, and what you put off limits is refused.
- **The engagement record:** every agent shares one record, and a claim counts as proven only with a line its command really printed. The sidebar shows it as it grows.
- **Three helpers,** the operator, the validator and the reporter, replace the ten phase agents.
- **Commands:** `/scope`, `/vpn`, `/browser`, `/report`, `/download` and `/ultrasploit`.
- **Removed:** the tool-runner, the memory of past solves with its vector database, the trajectory log, the hosts tool, and the terminal logo.

## [0.2.0] — 2026-05-29

### Breaking
- Retire the `pattern_search` and `save_pattern` tools and the underlying
  pattern / experience / insight subsystem (~7,100 lines of code + tests).
  Consumers calling these tools must migrate to `solve_search` / `save_solve`.
  Supersedes Doc 13; amends Doc 22.

### Added
- **Doc 36 v3.3 — validated-engagement memory.**
  - New hidden sub-agent `pentest/validator` that re-runs a solved engagement
    against the target to verify each reported step reproduces the objective,
    then captures a clean canonical solve-doc.
  - New tools: `save_solve`, `solve_search`, `save_validation_failure`.
  - New LanceDB tables: `solves` (embedded via BGE-M3, RAG-retrievable) and
    `solve_failures` (audit-only, SQL-queryable — never returned by
    `solve_search`). Mutually exclusive per engagement id via cross-table
    cleanup.
  - Master prompt: Phase 8 (Validation) auto-spawn after the report agent;
    Phase 1 proactive `solve_search` cue.
  - Solve-doc body format: two-line `Applies when:` + `Stack:` header
    convention before the numbered winning steps.
  - `searchSolves` `maxDistance` cutoff (default 1.5) to suppress
    sparse-corpus false-positive vector hits.
- Glob `pattern` arg translation for `/session/...` paths in the
  `tool.execute.before` hook (enables validator's `/session/output/`
  script-reuse workflow).

### Internal
- Removed ~7,100 lines of dead pattern / experience / insight code + tests
  with all consumer references severed.

## [0.1.0] — 2026-04

- Initial publish.
