// The wall keeps an engagement to the internet, its scope and the box's own addresses. A command, or keys typed into a
// terminal's local program, that names a non-public address or a name resolving to one outside those asks you first,
// even under auto-accept, and approving adds it to the scope. Web fetches, which run on your computer, are refused
// instead. Recorded credentials and flags go only to the scope. The wall reads what the model types, not the scripts it
// runs: it keeps a model in scope, not a determined one out.
import { lookup } from "node:dns/promises"
import { isIP, isIPv6 } from "node:net"
import { basename } from "node:path"
import { inside, keep, seenAll, settings, writes } from "./box"
import { ask, cut, engage, engaged, notice } from "./engagement"

type Range = { text: string; lo: bigint; hi: bigint; exact: boolean }

// Addresses as numbers in IPv6's space, with IPv4 in ::ffff:0:0/96, so one interval holds either.
const v4 = (octets: number[]) => octets.reduce((n, octet) => (n << 8n) | BigInt(octet), 0xffffn)
function v6(address: string) {
  const tail = /\d+\.\d+\.\d+\.\d+$/.exec(address)?.[0]
  if (tail) {
    const n = v4(tail.split(".").map(Number)) & 0xffffffffn
    address = address.slice(0, -tail.length) + `${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`
  }
  const [head, rest] = address.split("::")
  const left = head ? head.split(":") : []
  const right = rest ? rest.split(":") : []
  const groups = rest === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right]
  return groups.reduce((n, group) => (n << 16n) | BigInt(parseInt(group, 16)), 0n)
}
function one(address: string): Range {
  const n = isIPv6(address) ? v6(address) : v4(address.split(".").map(Number))
  return { text: address, lo: n, hi: n, exact: true }
}
// The addresses a prefix of `bits` bits covers, counted in IPv6's 128.
function prefix(text: string, n: bigint, bits: number): Range {
  const host = (1n << BigInt(128 - bits)) - 1n
  return { text, lo: n & ~host, hi: (n & ~host) | host, exact: true }
}

const URL_HOST = /\b[a-z][\w+.-]*:\/\/(?:[^\s\/?#@]*@)?(\[[^\]\s]*\]|[^\s\/?#:'"`\\),;<>]+)/gi
// An address, a prefix, a range of two addresses, or an nmap-style range like 10.0.0.1-50 or 10.0.*.1, alone or after a
// one-letter option, as in -h10.0.0.1. An octet after the first that the shell fills in, as in 10.0.0.$i or
// 10.0.0.{1..254}, is any.
const IPV4 = /(?:(?<![\w.])|(?<=(?:^|\s)-[a-zA-Z]))(?:(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})|((?:\d{1,3}(?:-\d{1,3})?|\*)(?:\.(?:\d{1,3}(?:-\d{1,3})?|\*|[$`{][^\s.\/]*)){3})(?:\/(\d{1,2}))?)(?!\w|\.\d)/g
const IPV6 = /(?<![\w:.])((?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})?)(?:%[\w.-]+)?(?:\/(\d{1,3}))?(?![\w:]|\.\w)/gi
// A dotted name, alone, after a one-letter option, or as an SMB path's host.
const NAME = /(?:(?<![\w.\/\\-])|(?<=(?:^|\s)-[a-z])|(?<=\/\/|\\\\))((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}))(?![\w-]|\.\w|\()/gi
// Endings of file names, which look like domain names.
const ENDINGS = new Set(
  "txt log md json xml yml yaml html htm php asp aspx jsp js ts py rb pl sh ps psm bat exe dll so zip gz tgz tar bz xz rar pdf doc docx xls xlsx csv sql db sqlite conf cfg ini env ovpn key pem crt cer pub png jpg jpeg gif svg ico css map lock bak old tmp swp service socket out pcap pcapng cap kdbx war jar class java cpp go rs lua hash list lst nse rules nmap gnmap dit elf ccache kirbi pfx ntds pot req".split(" "),
)

/** The addresses and names a text names: addresses and ranges, URLs' hosts, dotted names, localhost and user@host. */
function targets(text: string) {
  const ranges: Range[] = []
  const names = new Set<string>()
  for (const [match, found] of text.matchAll(URL_HOST)) {
    // Parsed as a browser would, which turns forms like http://2130706433 into the address they reach.
    const host = (URL.parse(match)?.hostname ?? found!).toLowerCase().replace(/^\[|\]$/g, "").replace(/%.*/, "")
    // The unspecified address reaches this machine.
    if (isIP(host)) ranges.push(one(host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host))
    else if (host) names.add(host.replace(/\.$/, ""))
  }
  for (const [match, from, to, octets, bits] of text.matchAll(IPV4)) {
    if (from) {
      if (![from, to!].join(".").split(".").every((octet) => Number(octet) <= 255)) continue
      const [lo, hi] = [one(from).lo, one(to!).lo]
      if (lo <= hi) ranges.push({ text: match, lo, hi, exact: true })
      continue
    }
    if (match === "0.0.0.0") continue // a listener's address, not a target
    const parts = octets!.split(".").map((octet) => (/^[*$`{]/.test(octet) ? [0, 255] : octet.split("-").map(Number)))
    const shown = match.replace(/[$`{][^\s.\/]*/g, "*")
    if (parts.some(([a, b = a]) => b! > 255 || a! > b!) || Number(bits ?? 0) > 32) continue
    if (bits) {
      ranges.push({ ...prefix(shown, v4(parts.map(([a]) => a!)), 96 + Number(bits)), exact: parts.every(([a, b = a]) => a === b) })
      continue
    }
    // Octet ranges are a span of the last octet that isn't all of 0-255 for each address the octets before it make, as
    // 10.1-2.0.5 is two addresses. Past 256 spans they are one, with gaps, so inexact.
    const last = Math.max(parts.findLastIndex(([a, b = a]) => a !== 0 || b !== 255), 0)
    let heads: number[][] = [[]]
    for (const [a, b = a] of parts.slice(0, last))
      heads = heads.flatMap((head) => Array.from({ length: b! - a! + 1 }, (_, k) => [...head, a! + k])).slice(0, 257)
    const exact = heads.length <= 256
    for (const head of exact ? heads : [[]]) {
      const tail = parts.slice(head.length)
      ranges.push({ text: shown, lo: v4([...head, ...tail.map(([a]) => a!)]), hi: v4([...head, ...tail.map(([a, b = a]) => b!)]), exact })
    }
  }
  for (const [match, address, bits] of text.matchAll(IPV6)) {
    // :: alone is a listener's address.
    if (!isIPv6(address!) || (address === "::" && !bits) || Number(bits ?? 0) > 128) continue
    ranges.push(bits ? prefix(match, v6(address!), Number(bits)) : one(address!))
  }
  for (const [, name, ending] of text.matchAll(NAME)) if (!ENDINGS.has(ending!.toLowerCase())) names.add(name!.toLowerCase())
  if (/(?<![\w.-])localhost(?![\w-])/i.test(text)) names.add("localhost")
  // user@host, as ssh and scp take it, and an SMB path's host, as in //dc01/share.
  for (const [, name] of text.matchAll(/(?<=\w@|\/\/|\\\\)([a-z][a-z0-9-]*)(?![\w.-])/gi)) names.add(name!.toLowerCase())
  return { ranges, names: [...names] }
}

/** The scope a text names: its addresses, prefixes, ranges without gaps, and names. */
function scopeOf(text: string) {
  const { ranges, names } = targets(text)
  return [...new Set([...ranges.filter((range) => range.exact).map((range) => range.text), ...names])]
}

// A scope's addresses, and its names, which are its other items, single labels like dc01 included. A range with gaps
// allows none of its addresses, as its span would allow the gaps too.
const ofScope = (scope: string[]) => ({
  allowed: targets(scope.join(" ")).ranges.filter((range) => range.exact),
  known: new Set(scope.filter((item) => !targets(item).ranges.length)),
})

// What isn't the internet: this network, private, carrier-grade NAT, loopback, link-local with the cloud metadata
// services, multicast and reserved; in IPv6 unspecified and loopback, unique local, link-local and multicast.
const PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"].map(
  (item) => targets(item).ranges[0]!,
)

// Every address, the internet's included.
const EVERYWHERE = targets("::/0").ranges

/** Whether a range holds an address in `parts`, as those that aren't the internet's, that the allowed ranges don't cover. */
function blocked(range: Range, allowed: Range[], parts: Range[]) {
  const sorted = allowed.toSorted((a, b) => Number(a.lo - b.lo))
  return parts.some((part) => {
    let lo = range.lo > part.lo ? range.lo : part.lo
    const hi = range.hi < part.hi ? range.hi : part.hi
    for (const { lo: from, hi: to } of sorted) if (from <= lo && to >= lo) lo = to + 1n
    return lo <= hi
  })
}

// The words of each simple command in a command line, minding quotes and escapes.
function commands(line: string) {
  const all: string[][] = [[]]
  let word: string | undefined
  const end = () => {
    if (word !== undefined) all.at(-1)!.push(word)
    word = undefined
  }
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!
    if (c === "'") {
      const close = line.indexOf("'", i + 1)
      word = (word ?? "") + line.slice(i + 1, close < 0 ? undefined : close)
      i = close < 0 ? line.length : close
    } else if (c === '"') {
      word ??= ""
      for (i++; i < line.length && line[i] !== '"'; i++) word += line[i] === "\\" && /["\\$`]/.test(line[i + 1] ?? "") ? line[++i] : line[i]
    } else if (c === "\\") word = (word ?? "") + (line[++i] ?? "")
    else if (/[\s;&|()]/.test(c)) {
      end()
      if (!/[ \t]/.test(c)) all.push([])
    } else word = (word ?? "") + c
  }
  end()
  return all
}

// What a command line has the box itself reach: all of it but what ssh runs on the far side and forwards from there.
function local(line: string, depth = 0): string {
  return commands(line)
    .map((words) => {
      // ssh as the command, perhaps after settings and sshpass, timeout, sudo, env or proxychains with their options and
      // values. In nxc ssh, rsync -e ssh or ls /etc/ssh it's only a word.
      const at = words.findIndex(
        (word, i) =>
          basename(word) === "ssh" &&
          words.slice(0, i).every((before, j) => /^(\w+=|-|\d)/.test(before) || /^(sshpass|timeout|sudo|env|proxychains4?)$/.test(basename(before)) || /^-[pfdPu]$/.test(words[j - 1] ?? "")),
      )
      // A word with spaces may be a command line of its own, as with bash -c.
      if (at < 0) return words.map((word) => (depth < 2 && /\s/.test(word) ? local(word, depth + 1) : word)).join(" ")
      const kept = words.slice(0, at)
      for (let i = at + 1, host = false; i < words.length; i++) {
        const option = /^-[1246AaCfGgKkMNnqsTtVvXxYy]*([BbcDEeFIiJLlmOoPpQRSWw])(.*)$/.exec(words[i]!)
        if (option) {
          const value = option[2] || words[++i] || ""
          // Jumps and remote forwards reach from the box, as may a proxy; local forwards, -W and binds don't.
          if ("JR".includes(option[1]!) || (option[1] === "o" && /^proxy(jump|command)/i.test(value))) kept.push(value)
        } else if (!words[i]!.startsWith("-")) {
          // The destination, then options again, as ssh reads them there too, then what runs on the far side.
          if (host) break
          kept.push(words[i]!)
          host = true
        }
      }
      return kept.join(" ")
    })
    .join("\n")
}

// What the box says for a check: r alone if the program in front in the terminal is a remote client, by one of its first
// words; or its addresses, and what names resolve to there, through its /etc/hosts and the tunnel's DNS, or s for a
// name whose lookup took over eight seconds, as the command's own may then get an answer. Eight is past the five a
// lookup waits on a DNS server that doesn't answer before it asks the next.
const CHECK = String.raw`
pane=$1 remote=$2; shift 2
[ -n "$pane" ] && pid=$(tmux display -p -t "=t$pane:" '#{pane_pid}' 2>/dev/null) &&
  ps -o args= -p "$(ps -o tpgid= -p "$pid" | tr -d ' ')" | tr ' ' '\n' | head -3 | sed 's#.*/##' | grep -qE "$remote" && echo r && exit
ip -o addr show | awk '{ sub(/@.*/, "", $2); print "a", $2, $4 }'
for name; do (timeout 8 getent ahosts "$name"; (($? == 124)) && echo slow) | awk -v n="$name" '{ print $1 == "slow" ? "s" : "n", n, $1 }' & done
wait`

// Programs whose input runs on another machine, a shell's or a database's, so what send types into them is left to the
// far side. Clients that read it themselves, like ftp, smbclient or mongosh, may reach elsewhere from the box.
const REMOTE =
  /^(ssh|sshpass|nc|ncat|netcat|socat|telnet|evil-winrm|pwncat-cs|penelope|(impacket-)?((ps|smb|wmi|at|dcom)exec|mssqlclient)(\.py)?|mysql|mariadb|psql|sqlplus|redis-cli)$/

/**
 * What a command line, or keys typed into a terminal, has the box reach outside the scope and the box's own addresses, by
 * address and by what names resolve to in the box. Only what isn't the internet counts, and not what ssh, or a remote
 * client the keys are typed into, runs on the far side; when strict, all of it counts, as do the remote clients typed
 * into the terminal before command `before`. In host mode it refuses interfaces other than the lab's, tun0.
 */
export async function outside(ctx: any, id: string, name: string, line: string, strict: boolean, terminal?: string | number, before = Infinity) {
  // Keys go where their terminal's command reaches, and where remote clients typed into it before them connect.
  if (strict && terminal !== undefined)
    for (const [m, typed] of await seenAll(ctx, id))
      if (m === Number(terminal) || (typed.terminal === Number(terminal) && m < before && commands(typed.command ?? "").some(([word = ""]) => REMOTE.test(basename(word)))))
        line += `\n${typed.command ?? ""}`
  const near = local(line)
  const found = targets(strict ? `${line}\n${near}` : near)
  const { scope = [], network } = await settings(ctx, id)
  // In VPN mode the box's loopback and interfaces are its own. In host mode they are this computer's, but for the lab's,
  // tun0, and so are they for a box whose mode isn't known.
  const vpn = network === "vpn"
  const { allowed, known } = ofScope(scope)
  if (vpn) allowed.push(...targets("127.0.0.0/8 ::1").ranges)
  const parts = strict ? EVERYWHERE : PRIVATE
  const interfaces = vpn
    ? []
    : [...near.matchAll(/(?:^|\s)(?:(?:--interface|--iface|-iface|dev)[\s=]+|-[a-zA-Z]*?[eiI][\s=]*)([\w.:-]+)/g)].map((match) => match[1]!).filter((device) => device !== "tun0")
  const ranges = found.ranges.filter((range) => blocked(range, allowed, parts))
  const names = found.names.filter((host) => !known.has(host) && !(vpn && host === "localhost"))
  // The internet and the scope pass without asking the box.
  if (!ranges.length && !names.length && !interfaces.length) return []
  const said = (await inside(name, CHECK, [strict ? "" : String(terminal ?? ""), REMOTE.source, ...names, ...known])).stdout.toString().split("\n").map((said) => said.split(" "))
  // Keys typed into a remote client run on the far side.
  if (said.some(([kind]) => kind === "r")) return []
  const addresses = said.filter(([kind]) => kind === "a")
  const resolved = (host: string) => said.filter(([kind, of]) => kind === "n" && of === host).map(([, , address]) => one(address!))
  const slow = (host: string) => said.some(([kind, of]) => kind === "s" && of === host)
  allowed.push(
    // The box's own: the tunnel's address, and in VPN mode every address of its own.
    ...addresses.filter(([, device]) => vpn || device === "tun0").map(([, , address]) => one(address!.split("/")[0]!)),
    ...[...known].flatMap(resolved),
  )
  const devices = new Set(addresses.map(([, device]) => device))
  const others = interfaces.filter((device) => device === "any" || devices.has(device))
  if (others.length) throw new Error(`The box shares the user's network, so it works only on the lab's interface, tun0: ${others.join(", ")} is the user's own.`)
  return [
    ...new Set([
      ...ranges.filter((range) => blocked(range, allowed, parts)).map((range) => range.text),
      ...names.filter((host) => slow(host) || resolved(host).some((range) => blocked(range, allowed, parts))),
    ]),
  ]
}

/**
 * Asks you before a command, or keys typed into a terminal's local program, reaches what isn't the internet outside the
 * scope and the box's own addresses, and approving adds it to the scope. One that carries a recorded credential or flag
 * anywhere else, the internet and ssh's far side included, is refused.
 */
export async function wall(ctx: any, id: string, name: string, line: string, context: any, terminal?: string) {
  const leaked = await carried(ctx, id, line)
  const away = await outside(ctx, id, name, line, leaked.length > 0, terminal)
  if (!away.length) return
  if (leaked.length) throw new Error(refusal(leaked, away.join(", ")))
  await ask(ctx, context, `${terminal ? "send" : "run"}, adding ${away.join(", ")} to the scope`, away)
  await keep(ctx, id, { scope: [...new Set([...((await settings(ctx, id)).scope ?? []), ...away])] })
}

// The recorded credentials and flags a text carries, as values any write gave them. Short ones, and a plain word or
// number like tomcat, Password or 123456, turn up in ordinary commands and searches, and leak little, unless long.
const plainly = /^([A-Za-z][a-z]*|[A-Z]+|\d+)$/
async function carried(ctx: any, id: string, text: string) {
  const entries = (await writes(ctx, id)).flatMap((write) => write.entries)
  const guarded = (value: string) => value.length >= 16 || (value.length >= 6 && !plainly.test(value))
  const secrets = entries.filter((entry) => (entry.kind === "credential" || entry.kind === "flag") && guarded(entry.value!) && text.includes(entry.value!))
  return [...new Set(secrets.map((entry) => `the ${entry.kind} ${entry.name}`))]
}

const refusal = (leaked: string[], to: string) =>
  `Refused: this sends ${leaked.join(" and ")} from the record to ${to}, outside the scope. Recorded credentials and flags go only to the scope.`

/**
 * Permission hook: an engagement's web fetches run on your computer, so they reach only the internet, and in host mode,
 * where your computer is on the lab's network, the scope. In VPN mode the lab is behind the box's tunnel, and its
 * addresses on your computer are someone else's. A fetch carrying a recorded credential or flag reaches only the scope,
 * and a web search, which goes to a search engine, never carries one.
 */
export async function fetching(ctx: any, event: any) {
  if (event.action !== "webfetch" && event.action !== "websearch") return
  const id = await engaged(ctx, event.sessionID)
  if (!id) return
  const leaked = await carried(ctx, id, String(event.resources[0]))
  const deny = (message: string) => Object.assign(event, { effect: "deny", message })
  if (event.action === "websearch") return leaked.length ? deny(refusal(leaked, "a search engine")) : undefined
  const { scope = [], network } = await settings(ctx, id)
  const host = network === "host"
  const { allowed, known } = ofScope(host ? scope : [])
  // Only the URL's host: V2 checks the URL before it asks, and asks again for every redirect.
  const url = new URL(event.resources[0])
  const { ranges, names } = targets(`${url.protocol}//${url.host}`)
  const found = await Promise.all(names.filter((host) => !known.has(host)).map((host) => lookup(host, { all: true }).catch(() => undefined)))
  const reaches = (parts: Range[]) => [...ranges, ...found.flat().map((address) => one(address!.address))].some((range) => blocked(range, allowed, parts))
  // A name this computer can't look up may still be reached, as through a proxy, so it counts as not the internet.
  if (found.includes(undefined) || reaches(PRIVATE)) {
    const where = host ? "the internet and this engagement's scope" : "the internet: the lab is reached through the box"
    deny(`Web fetches run on the user's computer and reach only ${where}. Fetch ${url.hostname} from the box with run.`)
  } else if (leaked.length && reaches(EVERYWHERE)) deny(refusal(leaked, url.hostname))
}

/**
 * Prompt hook: a root session on our agent becomes an engagement. Your first message naming targets is its goal, and
 * what it names its scope, unless /scope named it first. The prompts a lead writes its sub-agents set neither.
 */
export async function scoped(ctx: any, event: { sessionID: string; prompt: { text?: string } }) {
  const id = await engage(ctx, event.sessionID)
  if (!id || (await ctx.session.get({ sessionID: event.sessionID })).parentID) return
  const text = event.prompt.text ?? ""
  const scope = scopeOf(text)
  if (!scope.length) return
  const kept = await settings(ctx, id)
  if (kept.goal === undefined) await keep(ctx, id, { goal: cut(text, 1000) })
  if (kept.scope?.length) return
  await keep(ctx, id, { scope })
  // Shown, as the message may also name what to keep away from, which takes /scope to leave out.
  const list = scope.join(", ")
  notice(ctx, event.sessionID, `Scope: ${list}`, `The scope, taken from every address and name in the user's message: ${list}. If the message says any of them are out of scope, tell the user, who changes it with /scope.`)
}

/** /scope: shows the engagement's scope, or sets it. */
export const scoper = (ctx: any) => ({
  name: "scope",
  description: "show or set this engagement's targets [addresses, ranges and names]",
  async execute(input: any) {
    const id = await engage(ctx, input.sessionID)
    if (!id) throw new Error("This session isn't an OpenSploit engagement.")
    const typed = input.prompt.text.trim()
    if (!typed) {
      const scope = (await settings(ctx, id)).scope ?? []
      throw new Error(`Scope: ${scope.length ? scope.join(", ") : "nothing yet"}.\nSet it with /scope followed by addresses, ranges and names.`)
    }
    const scope = scopeOf(typed)
    if (!scope.length) throw new Error(`No addresses, ranges or names in: ${typed}`)
    await keep(ctx, id, { scope })
    notice(ctx, input.sessionID, `Scope: ${scope.join(", ")}`, `The user set this engagement's scope to ${scope.join(", ")}.`, input.delivery)
  },
})
