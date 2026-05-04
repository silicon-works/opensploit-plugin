/**
 * Shell-style tokenizer.
 *
 * Splits a command string into argv tokens, honouring single quotes
 * (no escape inside), double quotes (with backslash-escape of `"` and
 * `\`), and backslash outside quotes. Does NOT expand `$vars`, globs,
 * or subshells.
 *
 * Pass-through for arrays — if `command` is already a `string[]`, it's
 * returned as-is.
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
