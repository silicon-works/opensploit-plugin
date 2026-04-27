/**
 * Target-extraction DSL for kind:cli tools.
 *
 * Given an LLM-generated CLI command and a set of extraction rules declared
 * in a tool's tool.yaml `target_extraction` array, pulls the target host
 * (IP, hostname, FQDN) from the command for pre-exec scope validation.
 *
 * Security invariants:
 *   1. Target is the CONNECTION TARGET — the URL authority in a positional
 *      or the value of --url. Never from `-H 'Host: ...'` or similar header
 *      overrides. Scope validation operates on network destination, not
 *      requested-host headers, so an LLM can't SSRF an in-scope IP and
 *      pretend it's targeting an out-of-scope domain.
 *   2. IPv6 addresses are returned WITHOUT brackets. `[2001:db8::1]` → `2001:db8::1`.
 *   3. Multi-target commands (two+ positional URLs) are flagged; the caller
 *      (cli_in_container primitive) rejects by default. Phase agents split
 *      into separate calls.
 *
 * Three rule types:
 *   - first_non_flag_positional: take the first argv token not matching a flag
 *   - flag_value: take the value of a specific flag (e.g., `--url <target>`)
 *   - positional_match: scan each positional with a regex, capture a group
 *
 * Rules are evaluated in order; first successful extraction wins.
 */

import { createLog } from "./log"

const log = createLog("util.target-extraction")

// =============================================================================
// Types
// =============================================================================

export type TargetExtractionRule =
  | {
      rule: "first_non_flag_positional"
      parse_as?: "url_host" | "raw"
    }
  | {
      rule: "flag_value"
      flag: string
      parse_as?: "url_host" | "raw"
    }
  | {
      rule: "positional_match"
      pattern: string
      group?: number
      parse_as?: "url_host" | "raw"
    }

export interface TargetExtractionOptions {
  /**
   * Flags that consume the following token as their value. Defaults cover
   * common curl/bash conventions. Per-tool overrides come from tool.yaml
   * `value_flags`; the cli_in_container primitive merges them into the
   * default set at extraction time.
   */
  valueFlags?: Set<string>
}

export interface TargetExtractionResult {
  /**
   * Extracted target (hostname, IP, or raw string) — canonical form (IPv6
   * brackets stripped, URL host extracted if parse_as was set). `null`
   * when no target is present in the command (e.g., `curl --version`).
   */
  target: string | null
  /**
   * True when more than one positional URL/target was detected in a
   * command and a single rule could produce multiple distinct extractions.
   * cli_in_container rejects multi-target invocations by default.
   */
  multi_target_detected: boolean
  /**
   * Populated when a rule failed to evaluate (e.g., invalid regex in
   * tool.yaml). Does not prevent later rules from firing; surfaces so
   * operators can fix malformed rules.
   */
  parse_error?: string
}

// =============================================================================
// Default value-taking flags (curl — broadest of the kind:cli set)
// =============================================================================

/**
 * curl's value-taking flags, exhaustive per the curl 7.88.1 man page.
 *
 * IMPORTANT: this is CURL-SPECIFIC. Flag conventions vary by tool — `-s` is
 * silent in curl but scan-type in nmap (which takes a value like `-sS`);
 * `-p` is proxytunnel in curl but ports in nmap; `-L` is follow-redirects
 * in curl but login-file in hydra. There is no universal truth.
 *
 * Each tool.yaml that wants different defaults should declare its own
 * `value_flags` list. cli_in_container merges that with this default set
 * at extraction time.
 *
 * Additionally, any flag named in a tool.yaml `flag_value` extraction rule
 * is auto-added to the effective value-flag set at extraction time (so
 * declaring `rule: flag_value, flag: --foo` implicitly tells the tokenizer
 * that --foo takes a value).
 *
 * Booleans that are NOT in this set: -f, -G, -i, -I, -j, -J, -k, -l, -L,
 * -M, -n, -N, -O, -p, -q, -R, -s, -S, -v, -V, -Z, -#, --silent, --verbose,
 * --insecure, --include, --head, --fail, --location, --help, --manual,
 * --version, --remote-name, --compressed, --http1.0, --http1.1, --http2,
 * --http3, --ipv4, --ipv6, --next, --tlsv1.0, --tlsv1.1, --tlsv1.2,
 * --tlsv1.3 (these FORCE a TLS version, no arg).
 */
export const CURL_VALUE_FLAGS = new Set<string>([
  // Short value-taking flags (curl 7.88.1 getopt spec)
  "-A", "-b", "-c", "-C", "-d", "-D", "-e", "-E", "-F", "-H", "-K",
  "-m", "-o", "-P", "-Q", "-r", "-t", "-T", "-u", "-U", "-w", "-x", "-X",
  "-Y", "-y", "-z",
  // Long value-taking flags
  "--data", "--data-binary", "--data-urlencode", "--data-raw", "--data-ascii",
  "--header", "--cookie", "--cookie-jar", "--referer", "--user-agent",
  "--proxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
  "--user", "--proxy-user", "--url", "--output", "--request",
  "--upload-file", "--form", "--form-string", "--form-escape",
  "--max-time", "--connect-timeout", "--retry", "--retry-delay",
  "--retry-max-time", "--max-filesize", "--limit-rate",
  "--ciphers", "--cert", "--key", "--cacert", "--capath",
  "--cert-type", "--key-type", "--pass",
  "--max-redirs", "--trace", "--trace-ascii", "--trace-config",
  "--tls-max", "--tlspassword", "--tlsuser",
  "--dns-servers", "--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr",
  "--ftp-account", "--ftp-port", "--ftp-alternative-to-user",
  "--doh-url",
  "--hostpubmd5", "--hostpubsha256",
  "--interface", "--local-port", "--login-options",
  "--noproxy", "--output-dir", "--oauth2-bearer", "--aws-sigv4",
  "--preproxy", "--proxy-header", "--proxy-cacert",
  "--pubkey", "--quote", "--range", "--resolve",
  "--service-name", "--speed-limit", "--speed-time",
  "--telnet-option", "--tftp-blksize", "--time-cond",
  "--unix-socket", "--write-out", "--expect100-timeout",
  "--config", "--continue-at", "--engine", "--krb", "--libcurl",
  "--netrc-file", "--pinnedpubkey", "--proxy-pinnedpubkey", "--proxy-tlspassword",
  "--proxy-tlsuser", "--proxy-ciphers", "--proxy-crlfile", "--proxy-service-name",
  "--proxy-tls13-ciphers", "--proxy-tlsv1", "--random-file", "--egd-file",
  "--proxy-capath", "--proxy-cert", "--proxy-cert-type",
  "--proxy-insecure", "--proxy-key", "--proxy-key-type",
  "--ssl-reqd", "--stderr", "--tls13-ciphers",
])

/**
 * Default value-flag set. Curl-tuned (broadest of the kind:cli tools).
 * Per-tool overrides are merged in via tool.yaml `value_flags`.
 */
export const DEFAULT_VALUE_FLAGS = CURL_VALUE_FLAGS

// =============================================================================
// Tokenization
// =============================================================================

/**
 * Shell-lex the command string into argv-style tokens.
 *
 * Handles single-quoted strings (no escape), double-quoted strings (with
 * backslash escape of `"` and `\`), backslash outside quotes, and
 * whitespace-delimited tokens. Does NOT expand `$vars`, globs, or
 * subshells — LLM-generated commands don't use those here.
 *
 * Input can be a pre-split argv array; in that case it's returned as-is.
 */
export function tokenize(command: string | string[]): string[] {
  if (Array.isArray(command)) return command
  const input = command
  const out: string[] = []
  let cur = ""
  let inSingle = false
  let inDouble = false
  let escaped = false
  let hasContent = false

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    if (escaped) {
      cur += ch
      escaped = false
      hasContent = true
      continue
    }
    if (ch === "\\" && !inSingle) {
      escaped = true
      continue
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle
      hasContent = true
      continue
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble
      hasContent = true
      continue
    }
    if (/\s/.test(ch) && !inSingle && !inDouble) {
      if (hasContent) {
        out.push(cur)
        cur = ""
        hasContent = false
      }
      continue
    }
    cur += ch
    hasContent = true
  }
  if (hasContent) out.push(cur)
  return out
}

// =============================================================================
// Classification: flag vs positional
// =============================================================================

/**
 * Classify argv tokens into positionals vs. flags+flag-values.
 *
 * Uses a conservative heuristic:
 *   - A token starting with `--` is a long flag. If it's in valueFlags,
 *     the next token is its value; otherwise it's boolean.
 *   - `--flag=value` is one token with inline value. Treated as flag
 *     (value is attached).
 *   - A token starting with `-` (but not `-`) is a short flag or short
 *     flag cluster. If it's in valueFlags, next token is its value;
 *     otherwise it's boolean/cluster.
 *   - A token that doesn't start with `-` AND is not a flag value is a
 *     positional.
 *
 * Tokens that are flag values are RECORDED so callers can look up
 * `--url` values without re-parsing.
 */
export function classifyTokens(
  tokens: string[],
  valueFlags: Set<string>
): {
  positionals: string[]
  positionalIndexes: number[]
  flagValues: Map<string, string>
} {
  const positionals: string[] = []
  const positionalIndexes: number[] = []
  const flagValues = new Map<string, string>()
  let skipNext = false
  let prevFlag: string | null = null

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]
    if (skipNext) {
      if (prevFlag) {
        flagValues.set(prevFlag, tok)
        prevFlag = null
      }
      skipNext = false
      continue
    }

    // Long flag with inline =value form
    if (tok.startsWith("--") && tok.includes("=")) {
      const eqIdx = tok.indexOf("=")
      const flagName = tok.slice(0, eqIdx)
      const flagVal = tok.slice(eqIdx + 1)
      flagValues.set(flagName, flagVal)
      continue
    }

    // Long flag
    if (tok.startsWith("--") && tok.length > 2) {
      if (valueFlags.has(tok) && i + 1 < tokens.length) {
        prevFlag = tok
        skipNext = true
      }
      continue
    }

    // Short flag (single or clustered)
    if (tok.startsWith("-") && tok.length > 1 && !/^\d|^-\d|^-\./.test(tok)) {
      // Clustered short flags like "-sSI" — check each char for value-taking.
      // Only the LAST char can take a value (e.g., `-sSo /output` == `-s -S -o /output`).
      const lastChar = "-" + tok[tok.length - 1]
      if (valueFlags.has(lastChar) && i + 1 < tokens.length) {
        prevFlag = tok
        skipNext = true
      } else if (valueFlags.has(tok) && i + 1 < tokens.length) {
        // Exact long-short match (e.g., "-url" treated as a single flag name)
        prevFlag = tok
        skipNext = true
      }
      continue
    }

    // Positional
    positionals.push(tok)
    positionalIndexes.push(i)
  }

  return { positionals, positionalIndexes, flagValues }
}

// =============================================================================
// Post-processing: URL host, IPv6 brackets
// =============================================================================

/**
 * Parse a URL-like string and return its host, canonical (no userinfo, no
 * port, no brackets). Returns null if the string can't be parsed or has
 * no host (e.g., file:// with empty authority).
 *
 * Case preservation: WHATWG URL parser lowercases hostnames. We look up
 * the lowercased host in the original input and return the original-case
 * substring so operators see what the LLM wrote. Scope validation is
 * case-insensitive downstream, so this is purely for transparency. If
 * lookup fails (no case ambiguity in input), returns the lowercased form.
 *
 * Userinfo handling: URL parser correctly extracts host from
 * `scheme://user:pass@host:port/path` — the userinfo is stripped naturally,
 * which fixes the regex pitfall where `[^:/?#]+` stops at the colon inside
 * userinfo (case 8 in the curl target-extraction tests).
 */
function canonicalUrlHost(input: string): string | null {
  try {
    const url = new URL(input)
    let host = url.hostname
    if (!host) return null
    // URL keeps IPv6 brackets in .hostname — strip them for canonical form
    if (host.startsWith("[") && host.endsWith("]")) {
      host = host.slice(1, -1)
    }
    // Preserve original case by looking up the host in the input. WHATWG
    // URL parsers lowercase by spec, but operators want to see what the
    // LLM actually wrote.
    const hostLower = host.toLowerCase()
    const inputLower = input.toLowerCase()
    const idx = inputLower.indexOf(hostLower)
    if (idx !== -1) {
      return input.slice(idx, idx + host.length)
    }
    return host
  } catch {
    return null
  }
}

/**
 * Post-process a raw extraction based on the rule's parse_as field.
 *
 * - "url_host" — parse input as URL, return canonical host (no userinfo,
 *   no port, IPv6 brackets stripped). If input isn't a parseable URL,
 *   fall back to bracket stripping.
 * - "raw" or undefined — return input with IPv6 brackets stripped only.
 */
function postProcess(raw: string, parseAs?: "url_host" | "raw"): string {
  if (parseAs === "url_host") {
    const host = canonicalUrlHost(raw)
    if (host) return host
    // Fall through: input isn't a full URL, just strip brackets
  }
  // Strip IPv6 brackets if present
  if (raw.startsWith("[") && raw.endsWith("]")) {
    return raw.slice(1, -1)
  }
  return raw
}

// =============================================================================
// Rule evaluators
// =============================================================================

function evaluateFirstNonFlagPositional(
  positionals: string[],
  parseAs?: "url_host" | "raw"
): { matches: string[] } {
  if (positionals.length === 0) return { matches: [] }
  const first = positionals[0]
  return { matches: [postProcess(first, parseAs)] }
}

function evaluateFlagValue(
  flagValues: Map<string, string>,
  flagName: string,
  parseAs?: "url_host" | "raw"
): { matches: string[] } {
  const val = flagValues.get(flagName)
  if (!val) return { matches: [] }
  return { matches: [postProcess(val, parseAs)] }
}

function evaluatePositionalMatch(
  positionals: string[],
  pattern: string,
  group: number,
  parseAs?: "url_host" | "raw"
): { matches: string[]; parse_error?: string } {
  let re: RegExp
  try {
    re = new RegExp(pattern)
  } catch (error) {
    return { matches: [], parse_error: `invalid regex: ${String(error)}` }
  }
  const matches: string[] = []
  for (const tok of positionals) {
    const m = tok.match(re)
    if (m && m[group] !== undefined) {
      if (parseAs === "url_host") {
        // Explicit url_host — post-process the FULL token through URL parser.
        matches.push(postProcess(tok, parseAs))
        continue
      }

      // Safety nets for common regex pitfalls when a URL-shape pattern like
      //   ^(scheme)://([^:/?#]+)
      // is used without parse_as: url_host. Two cases:
      //   1. Userinfo leak: "scheme://user:pass@host/path" captures "user"
      //      (char class stops at the user:pass colon).
      //   2. IPv6 bracket leak: "scheme://[2001:db8::1]/path" captures
      //      "[2001" (char class stops at the first colon inside brackets).
      // When we detect either shape in the source token, URL-parse the whole
      // token. Makes the DSL robust against yaml authors who forget to add
      // parse_as: url_host on URL-shaped positional_match rules. (curl's
      // tool.yaml has this omission as of 2026-04-24.)
      const captured = m[group]
      const schemeSep = tok.indexOf("://")
      if (schemeSep !== -1) {
        const authorityAndRest = tok.slice(schemeSep + 3)
        const atIdx = authorityAndRest.indexOf("@")
        const slashIdx = authorityAndRest.indexOf("/")
        const hasUserinfo =
          atIdx !== -1 && (slashIdx === -1 || atIdx < slashIdx)
        const hasIpv6Bracket = authorityAndRest.startsWith("[")
        if (hasUserinfo || hasIpv6Bracket) {
          const urlHost = postProcess(tok, "url_host")
          if (urlHost && urlHost !== captured) {
            matches.push(urlHost)
            continue
          }
        }
      }

      matches.push(postProcess(captured, parseAs))
    }
  }
  return { matches }
}

// =============================================================================
// Entry point
// =============================================================================

/**
 * Extract target from a command using the given rules.
 *
 * Rules are evaluated in order. The first rule that produces at least one
 * match wins. If that rule produces multiple matches, multi_target_detected
 * is set to true.
 *
 * Dedup within a single rule: identical matches are collapsed (so a
 * regex that captures the same host from two positionals counts as one).
 */
export function extractTarget(
  command: string | string[],
  rules: TargetExtractionRule[],
  options: TargetExtractionOptions = {}
): TargetExtractionResult {
  const tokens = tokenize(command)
  const baseValueFlags = options.valueFlags ?? DEFAULT_VALUE_FLAGS

  // Any flag named in a flag_value rule is implicitly value-taking — if the
  // yaml says "extract target from --target's value", the tokenizer must
  // treat --target as consuming the next token. This avoids making tool.yaml
  // authors maintain a separate value_flags list just to satisfy their
  // extraction rule.
  const implicitValueFlags = new Set<string>()
  for (const rule of rules) {
    if (rule.rule === "flag_value") {
      implicitValueFlags.add(rule.flag)
    }
  }
  const effectiveValueFlags =
    implicitValueFlags.size > 0
      ? new Set<string>([...baseValueFlags, ...implicitValueFlags])
      : baseValueFlags

  const { positionals, flagValues } = classifyTokens(tokens, effectiveValueFlags)

  let lastParseError: string | undefined

  for (const rule of rules) {
    let result: { matches: string[]; parse_error?: string }
    switch (rule.rule) {
      case "first_non_flag_positional":
        result = evaluateFirstNonFlagPositional(positionals, rule.parse_as)
        break
      case "flag_value":
        result = evaluateFlagValue(flagValues, rule.flag, rule.parse_as)
        break
      case "positional_match":
        result = evaluatePositionalMatch(
          positionals,
          rule.pattern,
          rule.group ?? 0,
          rule.parse_as
        )
        break
      default:
        log.warn("unknown target_extraction rule", { rule: (rule as any).rule })
        continue
    }

    if (result.parse_error) {
      lastParseError = result.parse_error
    }

    const uniq = Array.from(new Set(result.matches.filter((m) => m.length > 0)))
    if (uniq.length > 0) {
      return {
        target: uniq[0],
        multi_target_detected: uniq.length > 1,
        parse_error: lastParseError,
      }
    }
  }

  return {
    target: null,
    multi_target_detected: false,
    parse_error: lastParseError,
  }
}
