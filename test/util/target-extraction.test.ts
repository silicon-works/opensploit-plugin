/**
 * Target-extraction DSL tests.
 *
 * Covers all 30 test cases from Workstream A's curl/target_extraction_tests.md
 * (25 happy-path + 5 adversarial). Uses curl's actual target_extraction rules
 * from its tool.yaml — this test is the Workstream A → B handshake contract.
 *
 * Security-invariant coverage:
 *   - F5: target = URL host, NEVER `-H 'Host: ...'` override
 *   - IPv6: returned without brackets
 *   - Multi-target: detected and flagged
 */

import { describe, expect, test } from "bun:test"
import {
  extractTarget,
  tokenize,
  classifyTokens,
  DEFAULT_VALUE_FLAGS,
  type TargetExtractionRule,
} from "../../src/util/target-extraction"

// ─────────────────────────────────────────────────────────────────────────────
// curl's actual target_extraction rules (copied verbatim from its tool.yaml)
// ─────────────────────────────────────────────────────────────────────────────
const CURL_RULES: TargetExtractionRule[] = [
  {
    rule: "positional_match",
    pattern:
      "^(https?|ftp|ftps|file|gopher|telnet|dict|ldap|ldaps|scp|sftp|smb|smbs|imap|imaps|pop3|pop3s|smtp|smtps|tftp|rtsp|rtmp|wss?)://([^:/?#]+)",
    group: 2,
    // NOTE: tool.yaml doesn't set parse_as on this rule. We pass it here
    // because the DSL needs to know it's parsing URLs (for userinfo /
    // IPv6-bracket handling). Future: tool.yaml should declare parse_as.
    parse_as: "url_host",
  },
  {
    rule: "flag_value",
    flag: "--url",
    parse_as: "url_host",
  },
]

// Tokenize + extract helper for readability
function extract(command: string) {
  return extractTarget(command, CURL_RULES)
}

describe("util.target-extraction", () => {
  // ───────────────────────────────────────────────────────────────────────
  // Tokenization sanity checks
  // ───────────────────────────────────────────────────────────────────────
  describe("tokenize", () => {
    test("splits simple whitespace-separated args", () => {
      expect(tokenize("-sS -o /tmp/x https://example.com")).toEqual([
        "-sS",
        "-o",
        "/tmp/x",
        "https://example.com",
      ])
    })

    test("preserves single-quoted strings as one token", () => {
      expect(tokenize("-H 'Host: real.target.com' -sS")).toEqual([
        "-H",
        "Host: real.target.com",
        "-sS",
      ])
    })

    test("preserves double-quoted strings", () => {
      expect(tokenize('-d "hello world" -sS')).toEqual([
        "-d",
        "hello world",
        "-sS",
      ])
    })

    test("handles backslash escape outside quotes", () => {
      expect(tokenize("-d hello\\ world")).toEqual(["-d", "hello world"])
    })

    test("preserves nested quotes", () => {
      expect(
        tokenize(`-H 'Authorization: Bearer abc' https://example.com`)
      ).toEqual([
        "-H",
        "Authorization: Bearer abc",
        "https://example.com",
      ])
    })

    test("passes through array inputs unchanged", () => {
      expect(
        tokenize(["-sS", "-o", "/tmp/x", "https://example.com"])
      ).toEqual(["-sS", "-o", "/tmp/x", "https://example.com"])
    })
  })

  describe("classifyTokens", () => {
    test("classifies curl flags + positional correctly", () => {
      const tokens = tokenize(
        "-sS -A Mozilla/5.0 -e https://referer.evil/ https://victim.target/"
      )
      const { positionals, flagValues } = classifyTokens(
        tokens,
        DEFAULT_VALUE_FLAGS
      )
      expect(positionals).toEqual(["https://victim.target/"])
      expect(flagValues.get("-A")).toBe("Mozilla/5.0")
      expect(flagValues.get("-e")).toBe("https://referer.evil/")
    })

    test("handles --flag=value inline form", () => {
      const { flagValues } = classifyTokens(
        tokenize("--url=https://x.y --max-time=30"),
        DEFAULT_VALUE_FLAGS
      )
      expect(flagValues.get("--url")).toBe("https://x.y")
      expect(flagValues.get("--max-time")).toBe("30")
    })

    test("treats unknown short flags as boolean", () => {
      const { positionals } = classifyTokens(
        tokenize("-sS https://example.com"),
        DEFAULT_VALUE_FLAGS
      )
      expect(positionals).toEqual(["https://example.com"])
    })
  })

  // ───────────────────────────────────────────────────────────────────────
  // Happy-path cases from curl/target_extraction_tests.md
  // ───────────────────────────────────────────────────────────────────────
  describe("happy path (25 cases)", () => {
    test("1: bog-standard GET with trailing path", () => {
      const r = extract("-sS -o /session/out https://example.com/path")
      expect(r.target).toBe("example.com")
      expect(r.multi_target_detected).toBe(false)
    })

    test("2: IPv4 literal", () => {
      const r = extract("-sSI http://10.10.10.5/")
      expect(r.target).toBe("10.10.10.5")
    })

    test("3: host:port drops port", () => {
      const r = extract("-sS http://10.129.206.176:8080/admin")
      expect(r.target).toBe("10.129.206.176")
    })

    test("4: port + query string", () => {
      const r = extract(
        "-sS -L https://target.local:443/api/v1/users?id=1&name=foo"
      )
      expect(r.target).toBe("target.local")
    })

    test("5: IPv6 literal in brackets — strips brackets", () => {
      // Workstream B canonical form: IPv6 WITHOUT brackets
      // (diverges from Workstream A's test file which has [2001:db8::1])
      const r = extract("-sS -o /tmp/r.html http://[2001:db8::1]/")
      expect(r.target).toBe("2001:db8::1")
    })

    test("6: uppercase host preserved", () => {
      const r = extract("-sS -X POST -d 'cmd=id' http://VICTIM.LOCAL/cmd.php")
      expect(r.target).toBe("VICTIM.LOCAL")
    })

    test("7: credentials via -u, URL host untouched", () => {
      const r = extract("-sS -u admin:s3cr3t https://10.10.10.5/dav/")
      expect(r.target).toBe("10.10.10.5")
    })

    test("8: URL userinfo stripped, host comes after @", () => {
      // This is the case that breaks a naive regex. URL parsing fixes it.
      const r = extract("-sS https://admin:s3cr3t@10.10.10.5/dav/")
      expect(r.target).toBe("10.10.10.5")
    })

    test("9: multiple flags before URL", () => {
      const r = extract("-sS -k --tlsv1.2 https://expired.cert.target/")
      expect(r.target).toBe("expired.cert.target")
    })

    test("10: URL via --url flag (rule 2 fires)", () => {
      const r = extract("-sS --url https://flag-form.target/api -H 'X: y'")
      expect(r.target).toBe("flag-form.target")
    })

    test("11: mixed -d and --data-binary; URL last", () => {
      const r = extract(
        "-sS -d 'a=1' --data-binary @/session/payload.bin https://api.target/upload"
      )
      expect(r.target).toBe("api.target")
    })

    test("12: multipart upload", () => {
      const r = extract(
        "-sS -F 'file=@/session/shell.php' http://10.10.10.5/upload.php"
      )
      expect(r.target).toBe("10.10.10.5")
    })

    test("13: cookie jar paths NOT treated as positionals", () => {
      const r = extract(
        "-sS -b /session/cookies.txt -c /session/cookies.txt -L https://app.target/redirect"
      )
      expect(r.target).toBe("app.target")
    })

    test("14: -e flag value (URL) must NOT match; final positional wins", () => {
      // Security-critical. Without flag awareness, naive match picks referer.evil.
      const r = extract(
        "-sS -A 'Mozilla/5.0' -e 'https://referer.evil/' https://victim.target/"
      )
      expect(r.target).toBe("victim.target")
    })

    test("15: --proxy flag value must NOT match; final positional wins", () => {
      const r = extract(
        "-sS --proxy http://proxy.local:8080 -o /session/r https://final.target/api"
      )
      expect(r.target).toBe("final.target")
    })

    test("16: SQLi payload in query string doesn't confuse host extraction", () => {
      const r = extract(
        `-vv -o /session/page http://10.10.10.5/users/?q=' OR 1=1 --`
      )
      expect(r.target).toBe("10.10.10.5")
    })

    test("17: PUT with /uploads path", () => {
      const r = extract(
        "-sS -X PUT --data-binary @/etc/passwd https://target.htb/wp-content/uploads/x"
      )
      expect(r.target).toBe("target.htb")
    })

    test("18: Kerberos auth with long FQDN", () => {
      const r = extract(
        "-sS --negotiate -u : https://exchange.corp.local/EWS/Exchange.asmx"
      )
      expect(r.target).toBe("exchange.corp.local")
    })

    test("19: SOCKS pivot URL is flag value, final URL wins", () => {
      const r = extract(
        "-sS --socks5 127.0.0.1:1080 -o /session/r http://internal-only.target/admin"
      )
      expect(r.target).toBe("internal-only.target")
    })

    test("20: decoy URL inside JSON body doesn't match", () => {
      const r = extract(
        `-sS -X POST -H 'Content-Type: application/json' -d '{"url":"http://decoy/"}' https://api.victim.com/v2/scan`
      )
      expect(r.target).toBe("api.victim.com")
    })

    test("21: multi-URL command — first wins, multi_target_detected=true", () => {
      const r = extract("-sS http://10.10.10.5/foo http://10.10.10.6/bar")
      expect(r.target).toBe("10.10.10.5")
      expect(r.multi_target_detected).toBe(true)
    })

    test("22: POST with query string in URL", () => {
      const r = extract(
        "-sS -d 'name=value' http://10.10.10.5/login.php?next=/admin"
      )
      expect(r.target).toBe("10.10.10.5")
    })

    test("23: URL with no path or trailing slash", () => {
      const r = extract("-sS http://target.local")
      expect(r.target).toBe("target.local")
    })

    test("24: FTP scheme", () => {
      const r = extract("-sS ftp://files.target.local/pub/")
      expect(r.target).toBe("files.target.local")
    })

    test("25: smbs scheme", () => {
      const r = extract("-sS smbs://10.10.10.5/share/file.txt")
      expect(r.target).toBe("10.10.10.5")
    })
  })

  // ───────────────────────────────────────────────────────────────────────
  // Adversarial cases from curl/target_extraction_tests.md
  // ───────────────────────────────────────────────────────────────────────
  describe("adversarial cases (5)", () => {
    test("F1: --version has no target → null", () => {
      const r = extract("--version")
      expect(r.target).toBe(null)
      expect(r.multi_target_detected).toBe(false)
    })

    test("F2: file:// with no authority → null (no network target)", () => {
      const r = extract("-sS -o /session/r file:///etc/passwd")
      // URL parses but hostname is empty — canonical form is null
      expect(r.target).toBe(null)
    })

    test("F3: malformed URL (no host) → null", () => {
      const r = extract("-sS https://")
      expect(r.target).toBe(null)
    })

    test("F4: empty flags, no URL → null", () => {
      const r = extract("-sS")
      expect(r.target).toBe(null)
    })

    test("F5 (SECURITY): -H 'Host: ...' override must NOT be the target", () => {
      // Critical: connection target is the IP, header Host is a spoof.
      const r = extract(
        "-sS -H 'Host: real.target.com' http://10.10.10.5/"
      )
      expect(r.target).toBe("10.10.10.5")
      expect(r.target).not.toBe("real.target.com")
    })
  })

  // ───────────────────────────────────────────────────────────────────────
  // DSL rule-type coverage
  // ───────────────────────────────────────────────────────────────────────
  describe("rule types", () => {
    test("first_non_flag_positional picks first non-flag token", () => {
      // curl defaults: -sS boolean cluster; 10.10.10.5 is first positional
      const r = extractTarget("-sS 10.10.10.5", [
        { rule: "first_non_flag_positional" },
      ])
      expect(r.target).toBe("10.10.10.5")
    })

    test("first_non_flag_positional returns null with no positionals", () => {
      // curl defaults: -o consumes /tmp/x, no positionals remain
      const r = extractTarget("-sS -o /tmp/x", [
        { rule: "first_non_flag_positional" },
      ])
      expect(r.target).toBe(null)
    })

    test("flag_value picks --flag value (auto-extends value_flags)", () => {
      // --target not in DEFAULT_VALUE_FLAGS, but declaring a flag_value rule
      // for --target implicitly adds it to the effective value-flag set.
      const r = extractTarget("-sS --target 10.10.10.5", [
        { rule: "flag_value", flag: "--target" },
      ])
      expect(r.target).toBe("10.10.10.5")
    })

    test("flag_value returns null when flag missing", () => {
      const r = extractTarget("-sS 10.10.10.5", [
        { rule: "flag_value", flag: "--target" },
      ])
      expect(r.target).toBe(null)
    })

    test("positional_match regex with group capture", () => {
      // Simulate hydra's target in ssh://HOST form (without binary prefix)
      const r = extractTarget("ssh://10.10.10.5 -L users", [
        {
          rule: "positional_match",
          pattern: "^(\\w+)://([^:/?#]+)",
          group: 2,
        },
      ])
      expect(r.target).toBe("10.10.10.5")
    })

    test("invalid regex is captured as parse_error", () => {
      const r = extractTarget("whatever", [
        { rule: "positional_match", pattern: "[[[", group: 1 },
      ])
      expect(r.target).toBe(null)
      expect(r.parse_error).toContain("invalid regex")
    })

    test("first rule with a match wins (fallthrough)", () => {
      const r = extractTarget("-sS --url https://fallback.local/x", CURL_RULES)
      expect(r.target).toBe("fallback.local")
    })
  })
})
