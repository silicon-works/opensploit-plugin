// The wall keeps an engagement to the internet, its scope and the box's own addresses. A command, or keys typed into a
// terminal's local program, that names a non-public address or a name resolving to one outside those asks you first,
// even under auto-accept, and approving adds it to the scope. So does one that scans or attacks a public address outside
// the scope. What you put off limits, with a ! before it, is refused and never asked. Recorded credentials and flags go
// only to the scope. The wall reads what the model types, not the scripts it runs: it keeps a model in scope, not a
// determined one out.
import { isIP, isIPv6 } from "node:net"
import { basename } from "node:path"
import { inside, seenAll, writes } from "./box"
import { ask, cut, engage, engaged, keep, notice, settings, ultra, type Settings } from "./engagement"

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
// A private network's first three octets alone, ending in a dot or set to a name, as scripts add the last.
const NET = /(?<![\w.])((?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3})\.(?![\w$`{*])|(?<=(?:^|\s)\w+=)((?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3})(?![\w.])/g
const IPV6 = /(?<![\w:.])((?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})?)(?:%[\w.-]+)?(?:\/(\d{1,3}))?(?![\w:]|\.\w)/gi
// A dotted name, alone, after a one-letter option, or as an SMB path's host.
const NAME = /(?:(?<![\w.\/\\-])|(?<=(?:^|\s)-[a-z])|(?<=\/\/|\\\\))((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}))(?![\w-]|\.\w|\()/gi
// Endings of file names, which look like domain names.
const ENDINGS = new Set(
  "txt log md json xml yml yaml html htm php asp aspx jsp js ts py rb pl sh ps psm bat exe dll so zip gz tgz tar bz xz rar pdf doc docx xls xlsx csv sql db sqlite conf cfg ini env ovpn key pem crt cer pub png jpg jpeg gif svg ico css map lock bak old tmp swp service socket out pcap pcapng cap kdbx war jar class java cpp go rs lua hash list lst nse rules nmap gnmap dit elf ccache kirbi pfx ntds pot req".split(" "),
)

// nmap's lists, as 10.0.0.1-4,9, with each octet's address whole.
const spelt = (text: string) => text.replace(/(?<![\w.])((?:\d{1,3}\.){3})(\d{1,3}(?:-\d{1,3})?(?:,\d{1,3}(?:-\d{1,3})?)+)(?![^\s;|&)'"`!])/g, (_, net, octets) => octets.split(",").map((octet: string) => net + octet).join(","))

/** The addresses and names a text names: addresses and ranges, URLs' hosts, dotted names, localhost and user@host. */
function targets(text: string) {
  const ranges: Range[] = []
  const names = new Set<string>()
  for (const [match, found] of text.matchAll(URL_HOST)) {
    // Parsed as a browser would, which turns forms like http://2130706433 into the address they reach.
    const host = (URL.parse(match)?.hostname ?? found!).toLowerCase().replace(/^\[|\]$/g, "").replace(/%.*/, "")
    // The unspecified address reaches this machine.
    if (isIP(host)) ranges.push(one(host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host))
    else if (/^[\w.-]+$/.test(host)) names.add(host.replace(/\.$/, ""))
  }
  for (const found of text.matchAll(IPV4)) {
    const [match, from, to, octets, size] = found
    // After a / or @, as in /dev/tcp/10.0.0.5/22 or a URL, what follows is a port or a path.
    const bits = /[\/@]/.test(text[found.index - 1] ?? "") ? undefined : size
    if (from) {
      if (![from, to!].join(".").split(".").every((octet) => Number(octet) <= 255)) continue
      const [lo, hi] = [one(from).lo, one(to!).lo]
      if (lo <= hi) ranges.push({ text: match, lo, hi, exact: true })
      continue
    }
    if (/^(0\.0\.0\.0|255\.\d+\.\d+\.0)$/.test(match)) continue // a listener's address or a netmask, not a target
    const parts = octets!.split(".").map((octet) => (/^[*$`{]/.test(octet) ? [0, 255] : octet.split("-").map(Number)))
    const shown = (bits ? match : octets!).replace(/[$`{][^\s.\/]*/g, "*")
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
  for (const [, net = "", set] of text.matchAll(NET)) ranges.push({ ...prefix(`${set ?? net}.*`, one(`${set ?? net}.0`).lo, 120) })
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

/** The items a scope keeps of a text: its addresses, prefixes and ranges, its names, and *.example.com's kind. */
function items(text: string) {
  const { ranges, names } = targets(text)
  const wild = [...text.matchAll(/(?<![\w.*-])\*\.(?:[a-z0-9-]+\.)*[a-z]{2,63}(?![\w-]|\.\w)/gi)].map(([item]) => item.toLowerCase())
  return { ranges, names: [...wild, ...names] }
}

/**
 * The scope a text names, and what it puts off limits: what a ! comes before, up to the next space. In a list, as /scope
 * takes, a bare word is a name too, which in a message it may not be, as in !important. A range with gaps is no scope, as
 * its span would allow the gaps, but is off limits whole. What can't be told is unclear, as what is left out of the off
 * limits would be let through.
 */
function scopeOf(text: string, list = false) {
  text = spelt(text)
  const unclear: string[] = []
  // One label, or a name whose country's ending is also a file's, as firma.pl.
  const word = (item: string) => {
    const label = /^(?=[\w-]*[a-z])[a-z0-9](?:[\w-]*[a-z0-9])?(?:(?:\.[\w-]+)*\.(?:md|pl|ps|py|rs|sh|so))?(?=\W*$)/i.exec(item)?.[0].toLowerCase()
    if (!label) unclear.push(item)
    return label ? [label] : []
  }
  const mark = /(?<![^\s,;(["'`*_])!(?!\[[^\]]*\]\()(\S+)/g
  const barred = [...text.matchAll(mark)]
    .flatMap(([, marked]) => marked!.split(/[,;!]+/).filter(Boolean))
    .flatMap((item) => {
      const { ranges, names } = items(item)
      const found = [...ranges.map((range) => range.text), ...names.flatMap((name) => (name.startsWith("*.") ? [name, name.slice(2)] : [name]))]
      if (!found.length && !list && /\w/.test(item)) unclear.push(`!${item}`)
      return found.length || !list ? found : word(item)
    })
  const scope = (list ? text.replace(mark, "").split(/[\s,;()"'`]+/).filter(Boolean) : [text.replace(mark, "")]).flatMap((part) => {
    if (list && part.includes("!")) unclear.push(part)
    const { ranges, names } = items(part)
    const found = [...ranges.filter((range) => range.exact).map((range) => range.text), ...names]
    return found.length || !list ? found : word(part)
  })
  return { scope: [...new Set(scope)], barred: [...new Set(barred)], unclear }
}

/** A scope in words. */
export const inWords = ({ scope = [], barred = [] }: Settings) => `${scope.join(", ") || "nothing yet"}${barred.length ? `, off limits: ${barred.join(", ")}` : ""}`

// A list's addresses, and its names, which are its other items, single labels like dc01 included.
const listed = (items: string[]) => ({ ranges: targets(items.join(" ")).ranges, names: items.filter((item) => !targets(item).ranges.length) })
// Whether names hold a host, *.example.com those under example.com.
const covers = (names: string[], host: string) => names.some((name) => name === host || (name.startsWith("*.") && host.endsWith(name.slice(1))))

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
    // Python's f"...", whose letter would run into the address or program it starts with.
    if (/['"]/.test(c) && /^[fFrRbB]$/.test(word ?? "")) word = ""
    if (c === "'") {
      const close = line.indexOf("'", i + 1)
      word = (word ?? "") + line.slice(i + 1, close < 0 ? undefined : close)
      i = close < 0 ? line.length : close
    } else if (c === '"') {
      word ??= ""
      for (i++; i < line.length && line[i] !== '"'; i++) word += line[i] === "\\" && /["\\$`]/.test(line[i + 1] ?? "") ? line[++i] : line[i]
    } else if (c === "\\" && line[i + 1] === "\n") i++ // the line goes on in the next
    else if (c === "\\") word = (word ?? "") + (line[++i] ?? "")
    else if (c === "#" && word === undefined) i = line.indexOf("\n", i) < 0 ? line.length : line.indexOf("\n", i) - 1 // a comment
    else if (/[\s;&|()]/.test(c)) {
      end()
      if (!/[ \t]/.test(c)) all.push([])
    } else word = (word ?? "") + c
  }
  end()
  return all
}

// Each command of a line, with those in quotes, as bash -c and ssh take them, on their own.
const alone = (line: string): string[] => commands(line).flatMap((words) => [words.filter((word) => !/\s/.test(word)).join(" "), ...words.filter((word) => /\s/.test(word)).flatMap(alone)])

// Where a command's program is, perhaps after settings, a loop's do, and sshpass, timeout, sudo and the like with their
// options and values.
const program = (words: string[]) =>
  words.findIndex((word, i) => !/^(\w+=|-|\d)/.test(word) && !/^(sshpass|timeout|sudo|env|proxychains4?|nohup|time|if|elif|else|while|until|do|then|!|\{)$/.test(basename(word)) && !/^-[pfdPu]$/.test(words[i - 1] ?? ""))

// What a command line has the box itself reach: all of it but what ssh runs on the far side and forwards from there.
function local(line: string, depth = 0): string {
  return commands(line)
    .map((words) => {
      // In nxc ssh, rsync -e ssh or ls /etc/ssh, ssh is only a word.
      const at = program(words)
      // A word with spaces may be a command line of its own, as with bash -c.
      if (basename(words[at] ?? "") !== "ssh") return words.map((word) => (depth < 2 && /\s/.test(word) ? local(word, depth + 1) : word)).join(" ")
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

// What the box says for a check: r if the program in front in the terminal is a remote client, by one of its first
// words, and then no more, unless something is off limits, as that holds on the far side too; its addresses, and what
// names resolve to there, through its /etc/hosts and the tunnel's DNS, or s for a name whose lookup took over eight
// seconds, as the command's own may then get an answer. Eight is past the five a lookup waits on a DNS server that
// doesn't answer before it asks the next.
const CHECK = String.raw`
pane=$1 remote=$2 barred=$3; shift 3
[ -n "$pane" ] && pid=$(tmux display -p -t "=t$pane:" '#{pane_pid}' 2>/dev/null) &&
  ps -o args= -p "$(ps -o tpgid= -p "$pid" | tr -d ' ')" | tr ' ' '\n' | head -3 | sed 's#.*/##' | grep -qE "$remote" && echo r && [ -z "$barred" ] && exit
ip -o addr show | awk '{ sub(/@.*/, "", $2); print "a", $2, $4 }'
for name; do (timeout 8 getent ahosts "$name"; (($? == 124)) && echo slow) | awk -v n="$name" '{ print $1 == "slow" ? "s" : "n", n, $1 }' & done
wait`

// Programs whose input runs on another machine, a shell's or a database's, so what send types into them is left to the
// far side. Clients that read it themselves, like ftp, smbclient or mongosh, may reach elsewhere from the box.
const REMOTE =
  /^(ssh|sshpass|nc|ncat|netcat|socat|telnet|evil-winrm|pwncat-cs|penelope|(impacket-)?((ps|smb|wmi|at|dcom)exec|mssqlclient)(\.py)?|mysql|mariadb|psql|sqlplus|redis-cli)$/

// Programs that scan or attack what they're aimed at. The internet is open for installs, downloads and reading, not for
// these.
const PROBES =
  /^(nmap|nping|masscan|zmap|rustscan|naabu|hping3|ffuf|gobuster|feroxbuster|dirb|dirsearch|wfuzz|nikto|nuclei|whatweb|wpscan|joomscan|droopescan|arjun|sqlmap|commix|dalfox|sslscan|sslyze|testssl|hydra|medusa|ncrack|patator|netexec|nxc|crackmapexec|cme|kerbrute|enum4linux(-ng)?|smbmap|snmpwalk|snmp-check|onesixtyone|autorecon|wapiti|wafw00f|httpx(-toolkit)?|katana|dnsrecon|dnsenum|fierce|crowbar|brutespray|ghauri|xsstrike|evil-winrm|impacket-[\w-]+|msfconsole)(\.(py|pl|rb|sh))?$/
// Programs for which such a name is a package, a file or a word. Any other may run it, as nice, xargs or bash -c do.
const MENTIONS =
  /^(git|apt(-get|-cache)?|dpkg|pip3?|pipx|npm|go|gem|cargo|curl|wget|cp|mv|ln|ls|cat|cd|mkdir|rm|chmod|find|grep|rg|sed|awk|man|which|whereis|type|file|echo|printf|tee|head|tail|less|tar|unzip|searchsploit)$/

// Those whose addresses are downloads'.
const FETCHES = /^(git|apt(-get|-cache)?|dpkg|pip3?|pipx|npm|go|gem|cargo|curl|wget)$/

/** The commands in a line that scan or attack, each whole, those in quotes included, but not what ssh runs on the far side. */
function probes(line: string): string[] {
  return commands(line).flatMap((words) => {
    const name = basename(words[program(words)] ?? "")
    if (name === "ssh") return []
    const mentions = MENTIONS.test(name)
    if (!mentions && words.some((word) => !/\s|:\/\//.test(word) && word.split(/[^\w.\/-]+/).some((part) => PROBES.test(basename(part))))) return [words.join(" ")]
    return words.filter((word) => /\s/.test(word) && (!mentions || /\$\(|`/.test(word))).flatMap(probes)
  })
}

/**
 * What a command line, or keys typed into a terminal, has the box reach outside the scope and the box's own addresses, by
 * address and by what names resolve to in the box. What isn't the internet counts, and all that programs which scan or
 * attack are aimed at, but not what ssh, or a remote client the keys are typed into, runs on the far side; when strict,
 * all of it counts, as do the remote clients typed into the terminal before command `before`. It refuses what is off
 * limits, wherever it would run, and in host mode interfaces other than the lab's, tun0.
 */
export async function outside(ctx: any, id: string, name: string, line: string, strict: boolean, terminal?: string | number, before = Infinity) {
  line = spelt(line)
  // What the keys' terminal was given before them: the command it began with, and the keys typed since.
  const given = terminal === undefined ? [] : [...(await seenAll(ctx, id))].filter(([n, seen]) => n === Number(terminal) || (seen.terminal === Number(terminal) && n < before))
  // A secret goes where the terminal's command reaches, and where remote clients typed into it connect.
  if (strict)
    for (const [n, { command = "" }] of given)
      if (n === Number(terminal) || commands(command).some(([word = ""]) => REMOTE.test(basename(word)))) line += `\n${command}`
  // What ssh is fed runs on the far side too, as in ssh root@10.0.0.5 <<EOF.
  const here = line.replace(/^([^\n]*\bssh\s[^\n]*<<-?\s*(['"]?)(\w+)\2[^\n]*\n)[^]*?^\s*\3$/gm, "$1")
  const near = local(here)
  const whole = targets(`${line}\n${near}`)
  // Keys typed into a running msfconsole attack. A scan that names no target takes it from the rest of the line, as from
  // a loop, a pipe or a file.
  const rest = commands(line).filter((words) => !FETCHES.test(basename(words[program(words)] ?? ""))).map((words) => words.join(" ")).join("\n")
  const aimed = given.some(([, { command = "" }]) => /\bmsfconsole\b/.test(command))
    ? [line]
    : probes(here).map((text) => (/[$`]|\{\}/.test(text) || !(targets(text).ranges.length || targets(text).names.length) ? `${text}\n${rest}` : text))
  // The internet is open, but not to what scans or attacks, nor to a secret, wherever its command runs.
  const reach: [string, Range[]][] = strict ? [[`${line}\n${near}`, EVERYWHERE]] : [[near, PRIVATE], [aimed.join("\n"), EVERYWHERE]]

  const { scope = [], barred = [], network } = await settings(ctx, id)
  // In VPN mode the box's loopback and interfaces are its own. In host mode they are this computer's, but for the lab's,
  // tun0, and so are they for a box whose mode isn't known.
  const vpn = network === "vpn"
  const { ranges, names: known } = listed(scope)
  // A range with gaps allows none of its addresses, as its span would allow the gaps too.
  const allowed = [...ranges.filter((range) => range.exact), ...(vpn ? targets("127.0.0.0/8 ::1").ranges : [])]
  const off = listed(barred)
  const interfaces = vpn
    ? []
    : [...near.matchAll(/(?:^|\s)(?:(?:--interface|--iface|-iface|dev)[\s=]+|-[a-zA-Z]*?[eiI][\s=]*)([\w.:-]+)/g)].map((match) => match[1]!).filter((device) => device !== "tun0")

  let said: string[][] = []
  const resolved = (host: string) => said.filter(([kind, of]) => kind === "n" && of === host).map(([, , address]) => one(address!))
  const slow = (host: string) => said.some(([kind, of]) => kind === "s" && of === host)
  // What a text names that leads into `parts`, but for what is allowed, by its address or where the box says a name leads.
  const leads = (text: string, parts: Range[], allowed: Range[]) => {
    const { ranges, names } = targets(text)
    return [...ranges.filter((range) => blocked(range, allowed, parts)).map((range) => range.text), ...names.filter((host) => resolved(host).some((range) => blocked(range, allowed, parts)))]
  }
  const away = () => reach.flatMap(([text, parts]) => leads(text, parts, allowed))
  // A name off limits may be one label, as dc02, which only a list tells from a word.
  const named = (text: string) => [...targets(text).names, ...text.toLowerCase().split(/[\s,:\/]+/).filter((word) => covers(off.names, word))]
  // Off limits holds wherever a command runs, but for what it is told to leave out, as with nmap's --exclude or grep -v.
  const refuse = () => {
    const hit = [...alone(line), ...near.split("\n")].flatMap((text) => {
      const left = [...text.matchAll(/(?:--exclude[\s=]+|\bgrep -\w*v\w* )(\S+)/g)].map(([, left]) => left).join(" ")
      const spared = named(left)
      return [
        ...named(text.replace(left, "")).filter((host) => covers(off.names, host) && !spared.includes(host)),
        ...leads(text, off.ranges, [...targets(left).ranges, ...spared.flatMap(resolved)]),
      ]
    })
    const where = barred.map((item) => `${item}${resolved(item).length ? ` (${resolved(item).map((range) => range.text).join(", ")})` : ""}`)
    if (hit.length) throw new Error(`Refused: the user put ${where.join(", ")} off limits, and this command reaches it through ${[...new Set(hit)].join(", ")}. Leave it out, as with nmap's --exclude.`)
  }
  refuse()

  const unknown = reach.flatMap(([text]) => targets(text).names).filter((host) => !covers(known, host) && !(vpn && host === "localhost"))
  const far = away().length || unknown.length
  // Where every name leads matters to what is off limits, those in the scope included, once a command names anything.
  const led = barred.length && (whole.ranges.length || whole.names.length) ? [...whole.names, ...off.names] : []
  // The internet and the scope pass without asking the box, and only what doesn't may be an address of the scope's names.
  if (!far && !led.length && !interfaces.length) return []
  const asked = new Set([...unknown, ...(far ? known : []), ...led].filter((host) => !host.startsWith("*.")))
  said = (await inside(name, CHECK, [strict ? "" : String(terminal ?? ""), REMOTE.source, barred.length ? "barred" : "", ...asked])).stdout.toString().split("\n").map((said) => said.split(" "))
  // A range may hold what is off limits by a name the box can't look up, unless you gave as many addresses.
  const lost = off.names.filter((host) => !host.startsWith("*.") && !off.names.includes(`*.${host}`) && !resolved(host).length)
  const wide = [...new Set(whole.ranges.filter((range) => range.lo !== range.hi).map((range) => range.text))]
  if (wide.length && lost.length > off.ranges.length)
    throw new Error(`Refused: ${wide.join(", ")} may hold ${lost.join(", ")}, which the user put off limits, and the box can't look up where that is. Ask the user to put its address off limits too, as in /scope !10.0.0.5.`)
  off.ranges.push(...off.names.flatMap(resolved))
  refuse()
  // Keys typed into a remote client run on the far side.
  if (said.some(([kind]) => kind === "r")) return []
  const addresses = said.filter(([kind]) => kind === "a")
  allowed.push(
    // The box's own: the tunnel's address, and in VPN mode every address of its own.
    ...addresses.filter(([, device]) => vpn || device === "tun0").map(([, , address]) => one(address!.split("/")[0]!)),
    ...[...known, ...whole.names.filter((host) => covers(known, host))].flatMap(resolved),
  )
  const devices = new Set(addresses.map(([, device]) => device))
  const others = interfaces.filter((device) => device === "any" || devices.has(device))
  if (others.length) throw new Error(`The box shares the user's network, so it works only on the lab's interface, tun0: ${others.join(", ")} is the user's own.`)
  // A name whose lookup is slow may lead anywhere.
  return [...new Set([...away(), ...(barred.length ? whole.names : unknown).filter((host) => slow(host) && !covers(known, host))])]
}

/**
 * Asks you before a command, or keys typed into a terminal's local program, reaches what isn't the internet outside the
 * scope and the box's own addresses, or scans or attacks anything outside them, and approving adds it to the scope. One
 * that carries a recorded credential or flag anywhere else, the internet and ssh's far side included, is refused.
 */
export async function wall(ctx: any, id: string, name: string, line: string, context: any, terminal?: string) {
  if (probes(line).some((text) => /\s-iR\b/.test(text))) throw new Error("Refused: -iR scans machines on the internet at random.")
  const leaked = await carried(ctx, id, line)
  const away = await outside(ctx, id, name, line, leaked.length > 0, terminal)
  if (!away.length) return
  if (leaked.length) throw new Error(refusal(leaked, away.join(", ")))
  await ask(ctx, context, `${terminal ? "send" : "bash"}, adding ${away.join(", ")} to the scope`, away)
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

/** Permission hook: a web search, which goes from your computer to a search engine, carries no recorded credential or flag. */
export async function searching(ctx: any, event: any) {
  const id = event.action === "websearch" && (await engaged(ctx, event.sessionID))
  const leaked = id ? await carried(ctx, id, String(event.resources[0])) : []
  if (leaked.length) Object.assign(event, { effect: "deny", message: refusal(leaked, "a search engine") })
}

/**
 * Prompt hook: a root session on our agent becomes an engagement. Your first message naming targets is its goal, and
 * what it names its scope, unless /scope named it first, and the word ultrasploit in a message turns that on. The
 * prompts a lead writes its sub-agents set none of it.
 */
export async function scoped(ctx: any, event: { sessionID: string; prompt: { text?: string } }) {
  const id = await engage(ctx, event.sessionID)
  if (!id || (await ctx.session.get({ sessionID: event.sessionID })).parentID) return
  const text = event.prompt.text ?? ""
  if (/\bultrasploit\b/i.test(text)) await ultra(ctx, id, event.sessionID, true)
  const named = scopeOf(text)
  const kept = await settings(ctx, id)
  if (named.scope.length && kept.goal === undefined) await keep(ctx, id, { goal: cut(text, 1000) })
  if (named.unclear.length)
    notice(ctx, event.sessionID, `Not put off limits: ${named.unclear.join(" ")}. If that is a target, use /scope`, `${named.unclear.join(" ")} in the user's message isn't an address or a full name, so it wasn't put off limits. If they meant a target, ask them to use /scope, and keep off it until then.`)
  const first = named.scope.length > 0 && !kept.scope?.length
  const fresh = named.barred.filter((item) => !kept.barred?.includes(item))
  if (!first && !fresh.length) return
  const change = { scope: first ? named.scope : kept.scope, barred: [...(kept.barred ?? []), ...fresh] }
  await keep(ctx, id, change)
  // Shown, as the message may also name what to keep away from, which takes a ! to leave out.
  const list = inWords(change)
  notice(
    ctx, event.sessionID, `Scope: ${list}`,
    first
      ? `The scope, taken from every address and name in the user's message: ${list}. If the message says to leave any of them alone, tell the user before you start: they put it off limits with a !, as in /scope !10.0.0.5.`
      : `The user put ${fresh.join(", ")} off limits. The scope now: ${list}.`,
  )
}

/** /scope: shows the engagement's scope, or sets it. What is off limits adds up, until a lone ! clears it. */
export const scoper = (ctx: any) => ({
  name: "scope",
  description: "show or set this engagement's targets [addresses, ranges and names, ! before what is off limits]",
  async execute(input: any, id: string) {
    const typed = input.prompt.text.trim()
    const kept = await settings(ctx, id)
    if (!typed) return notice(ctx, input.sessionID, `Scope: ${inWords(kept)}. Set it with /scope 10.0.0.0/24 app.example.com !10.0.0.5`, `The user looked at the engagement's scope: ${inWords(kept)}.`, input.delivery)
    const { scope, barred, unclear } = scopeOf(typed.replace(/(?<![^\s,;(])!\s+(?=\S)/g, "!"), true)
    if (unclear.length && typed !== "!") throw new Error(`No address, range or name in: ${unclear.join(" ")}`)
    const change = { scope: scope.length ? scope : kept.scope, barred: typed === "!" ? [] : [...new Set([...(kept.barred ?? []), ...barred])] }
    await keep(ctx, id, change)
    notice(ctx, input.sessionID, `Scope: ${inWords(change)}`, `The user set this engagement's scope to ${inWords(change)}.`, input.delivery)
  },
})
