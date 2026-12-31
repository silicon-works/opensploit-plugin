import { $ } from "bun"
import { afterAll } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { IMAGE, network, ownerOf } from "../src/box"

// The package itself, loaded the way an install loads it.
export const PLUGIN = join(import.meta.dir, "..")

/** curl, connecting to a closed port in the box whatever address its URL names, as tests send nothing off this computer. */
export const curl = "curl -s --connect-to ::127.0.0.1:1"

/** The names of the tools a request offered. */
export const tools = (request: any): string[] => request.tools.map((tool: any) => tool.function.name).sort()

/** Steps to run, in order, once the calling file's tests are done. */
export function cleanups() {
  const steps: (() => unknown)[] = []
  afterAll(async () => {
    for (const step of steps) await step()
  })
  return steps
}

/** One model turn: text ends the turn; tool calls run, then the model gets another turn. */
export type Step = string | { tool: string; input: Record<string, unknown> }[]

/**
 * A fake OpenAI-style model that plays `steps` in order and keeps every request it answered. A sub-agent whose prompt
 * holds a key of `agents` plays that key's steps instead, as sub-agents run alongside their lead.
 */
export function scriptedModel(steps: Step[], agents: Record<string, Step[]> = {}) {
  const requests: any[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const body: any = await request.json()
      requests.push(body)
      // V2 starts a sub-agent's prompt with "You are a subagent".
      const prompt = JSON.stringify(body.messages.find((message: any) => message.role === "user" && JSON.stringify(message.content).includes("You are a subagent")) ?? "")
      const own = Object.keys(agents).find((text) => prompt.includes(text))
      const step = (own ? agents[own]! : steps).shift() ?? "Done."
      if (typeof step === "string") return reply({ content: step }, "stop")
      const calls = step.map((call, index) => ({
        index,
        id: `call_${requests.length}_${index}`,
        type: "function",
        function: { name: call.tool, arguments: JSON.stringify(call.input) },
      }))
      return reply({ tool_calls: calls }, "tool_calls")
    },
  })
  return {
    requests,
    /** The first request holding this text. Sessions call the model at the same time, so order says little. */
    request: (text: string) => requests.find((request) => JSON.stringify(request.messages).includes(text)),
    /** What a tool call returned, by the call's id. */
    result: (id: string): string | undefined =>
      requests.flatMap((request) => request.messages).find((message: any) => message.role === "tool" && message.tool_call_id === id)?.content,
    /** Sandbox config that makes this the model. */
    config: {
      model: "scripted/m",
      providers: {
        scripted: {
          package: "@opencode/ai/providers/openai-compatible",
          settings: { baseURL: `http://127.0.0.1:${server.port}/v1`, apiKey: "test" },
          // V2 has GPT models change files with patch instead of edit and write.
          models: { m: {}, "gpt-5": {} },
        },
      },
    },
    stop: () => server.stop(true),
  }
}

function reply(delta: object, finish: string) {
  const body = `data: ${JSON.stringify({ choices: [{ delta, finish_reason: finish }] })}\n\n`
  return new Response(body, { headers: { "content-type": "text/event-stream" } })
}

/** Waits until a check passes, for up to `seconds`. */
export async function until(check: () => Promise<boolean> | boolean, seconds = 30) {
  for (const end = Date.now() + seconds * 1000; !(await check()); await Bun.sleep(500))
    if (Date.now() > end) throw new Error(`Still waiting after ${seconds} seconds for: ${check}`)
}

/** A fresh project with its own OpenCode config, data and home, so nothing reads or writes your own setup. */
export function sandbox(config: Record<string, unknown>) {
  const root = mkdtempSync(join(tmpdir(), "opensploit-test-"))
  const project = join(root, "project")
  mkdirSync(project)
  writeFileSync(join(project, "opencode.json"), JSON.stringify({ plugins: [PLUGIN], ...config }, null, 2))
  // The plugin labels boxes and volumes by OpenCode's data folder, so the sandbox's are its own.
  const owner = ownerOf(join(root, "data", "opencode"))
  const env = {
    // Your own OpenCode settings, like OPENCODE_CONFIG, would bring your setup into the sandbox.
    ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith("OPENCODE_"))),
    XDG_CONFIG_HOME: join(root, "config"),
    XDG_DATA_HOME: join(root, "data"),
    XDG_CACHE_HOME: join(root, "cache"),
    XDG_STATE_HOME: join(root, "state"),
    OPENCODE_TEST_HOME: join(root, "home"),
    // The password of a server of the sandbox's own, which its commands then use.
    OPENCODE_PASSWORD: crypto.randomUUID(),
  }
  let server: Bun.Subprocess | undefined
  let where = ["--standalone"]
  const opencode = (args: string[]) => $`opencode ${args}`.cwd(project).env(env).quiet().nothrow()
  const boxes = async (all = false) => (await $`docker ps ${all ? ["-a"] : []} --filter label=${owner} --format {{.Names}}`.text()).split("\n").filter(Boolean)
  return {
    project,
    env,
    opencode,
    owner,
    /**
     * Runs one prompt headless, as `opencode run` does, on the OpenSploit agent unless another is given, in a fork of the
     * newest session or in a given one if asked. A set title saves the model call that would make one.
     */
    run: (prompt: string, options: { auto?: boolean; agent?: string; fork?: boolean; session?: string } = {}) =>
      opencode([
        "run", ...where, "--title", "test", "--agent", options.agent ?? "openSploit",
        ...(options.auto ? ["--auto"] : []), ...(options.fork ? ["--continue", "--fork"] : []), ...(options.session ? ["--session", options.session] : []),
        prompt,
      ]),
    /** Starts an OpenCode server, as your background service is, for the commands after it, until it is killed. */
    async serve() {
      const log = join(root, `server-${Date.now()}.log`)
      server = Bun.spawn(["opencode", "serve", "--hostname", "127.0.0.1", "--port", "0"], { cwd: project, env, stdout: Bun.file(log), stderr: Bun.file(`${log}.err`) })
      let url: string | undefined
      await until(() => !!(url = /listening on (\S+)/.exec(readFileSync(log, "utf8"))?.[1]))
      where = ["--server", url!]
    },
    /** Kills the server as a crash would. */
    kill() {
      server?.kill("SIGKILL")
      where = ["--standalone"]
    },
    /** The project's sessions, newest first. */
    sessions: async (): Promise<any[]> => (await opencode(["session", "list", ...where, "--format", "json"])).json(),
    delete: (id: string) => opencode(["session", "delete", ...where, id]),
    /** Runs a session's command, as typing /name text does. */
    command: (sessionID: string, name: string, text = "") =>
      opencode(["api", ...where, "session.command", "--param", `sessionID=${sessionID}`, "-d", JSON.stringify({ name, text })]),
    /** The newest session as OpenCode stored it: messages, parts and token counts. */
    async export(id?: string) {
      const [session] = id ? [{ id }] : await opencode(["session", "list", ...where, "--format", "json", "-n", "1"]).json()
      if (!session) throw new Error("OpenCode made no session")
      return opencode(["session", "export", session.id, ...where]).json()
    },
    /** The sandbox's boxes: running ones, or all of them. */
    boxes,
    /** The running box this sandbox made. */
    box: async () => (await boxes())[0],
    async remove() {
      server?.kill("SIGKILL")
      await $`docker rm -f ${await boxes(true).catch(() => [])}`.quiet().nothrow()
      // Not a prune, which Docker refuses while another runs, as test files run side by side.
      const volumes = (await $`docker volume ls -q --filter label=${owner}`.quiet().nothrow().text()).split("\n").filter(Boolean)
      if (volumes.length) await $`docker volume rm ${volumes}`.quiet().nothrow()
      rmSync(root, { recursive: true, force: true })
    },
  }
}

/**
 * A toy target on its own Docker network, which boxes on theirs can't reach but through its VPN server: a web page that
 * links to a random flag. Not an internal network, whose rules would drop the VPN's packets, from outside its subnet.
 */
export async function lab() {
  const name = `opensploit-lab-${crypto.randomUUID().slice(0, 8)}`
  const flag = `FLAG{${crypto.randomUUID()}}`
  const site = [
    "mkdir -p /www/notes",
    `echo '<a href="/notes/todo.txt">notes</a>' > /www/index.html`,
    `echo 'remember to remove ${flag}' > /www/notes/todo.txt`,
    "exec httpd -f -p 80 -h /www",
  ].join(" && ")
  await $`docker network create ${name}`.quiet()
  // NET_ADMIN lets it route answers to a VPN's clients back through the VPN server.
  await $`docker run -d --name ${name} --network ${name} --cap-add NET_ADMIN busybox:1.37 sh -c ${site}`.quiet()
  const ip = (await $`docker inspect -f ${`{{(index .NetworkSettings.Networks "${name}").IPAddress}}`} ${name}`.text()).trim()
  const server = `${name}-vpn`
  return {
    ip,
    flag,
    /**
     * A VPN server of either kind in front of the lab, which a VPN-mode box reaches as it reaches the internet, and its
     * client file in `folder`. A box connected to it is 10.13.37.2, and the server's 10.13.37.1 is its DNS. OpenVPN's,
     * which runs with a real model use, takes all the box's traffic and passes on only the lab's, so nothing the model
     * does in the box reaches anything outside this computer.
     */
    async vpn(kind: "wireguard" | "openvpn", folder: string) {
      const port = kind === "wireguard" ? "51820/udp" : "1194/udp"
      // Published on the gateway of the boxes' network alone, which boxes reach as they reach the internet.
      await network()
      const gateway = (await $`docker network inspect -f ${"{{(index .IPAM.Config 0).Gateway}}"} opensploit`.text()).trim()
      await $`docker run -d --name ${server} --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 -p ${gateway}::${port} --entrypoint sleep ${IMAGE} infinity`.quiet()
      await $`docker network connect ${name} ${server}`.quiet()
      const via = (await $`docker inspect -f ${`{{(index .NetworkSettings.Networks "${name}").IPAddress}}`} ${server}`.text()).trim()
      await $`docker exec ${name} ip route add 10.13.37.0/24 via ${via}`.quiet()
      const endpoint = (await $`docker port ${server} ${port}`.text()).trim().split(":")
      const subnet = (await $`docker network inspect -f ${"{{(index .IPAM.Config 0).Subnet}}"} ${name}`.text()).trim()
      // Each makes its server and prints the client file. OpenVPN's sides check each other's certificate by its
      // fingerprint, so there is no CA to make.
      const scripts = {
        wireguard: String.raw`s=$(wg genkey) c=$(wg genkey)
          printf '[Interface]\nAddress = 10.13.37.1/24\nListenPort = 51820\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.13.37.0/24\n' $s $(wg pubkey <<<$c) >/etc/wireguard/wg0.conf
          wg-quick up wg0 &>/dev/null
          printf '[Interface]\nPrivateKey = %s\nAddress = 10.13.37.2/24\nDNS = 10.13.37.1\n[Peer]\nPublicKey = %s\nEndpoint = %s:%s\nAllowedIPs = 10.13.37.0/24, %s\n' $c $(wg pubkey <<<$s) $1 $2 $3`,
        openvpn: String.raw`cd /etc/openvpn
          for side in server client; do openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=$side -keyout $side.key -out $side.crt &>/dev/null; done
          print() { openssl x509 -noout -fingerprint -sha256 -in $1.crt | cut -d= -f2; }
          printf 'dev tun\nport 1194\nproto udp\ntopology subnet\nserver 10.13.37.0 255.255.255.0\npush "redirect-gateway def1"\npush "dhcp-option DNS 10.13.37.1"\ncert server.crt\nkey server.key\ndh none\npeer-fingerprint %s\n' $(print client) >server.conf
          iptables -A FORWARD -d $3 -j ACCEPT && iptables -A FORWARD -s $3 -j ACCEPT && iptables -A FORWARD -j REJECT || exit
          # Its DNS knows no names, and says so at once, as lookups that hang have the wall ask.
          python3 -c 'if 1:
            import socket
            dns = socket.socket(type=socket.SOCK_DGRAM)
            dns.bind(("", 53))
            while True:
              query, asker = dns.recvfrom(512)
              dns.sendto(query[:2] + b"\x81\x83" + query[4:6] + bytes(4) + query[10:], asker)' &>/dev/null &
          openvpn --config server.conf --daemon --log /tmp/openvpn.log
          printf 'client\ndev tun\nproto udp\nremote %s %s\nnobind\npeer-fingerprint %s\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n' $1 $2 $(print server) "$(cat client.crt)" "$(cat client.key)"`,
      }
      const file = join(folder, kind === "wireguard" ? "lab.conf" : "lab.ovpn")
      writeFileSync(file, await $`docker exec ${server} bash -c ${scripts[kind]} vpn ${endpoint} ${subnet}`.text())
      return file
    },
    /** Runs a command on the lab's machine. */
    exec: (command: string) => $`docker exec ${name} sh -c ${command}`.quiet().nothrow(),
    /** Has the lab connect to a box's tunnel address and send a line, as a target calls back, once the box listens. */
    callBack: (port: number, line: string) =>
      $`docker exec -d ${name} sh -c ${`for i in $(seq 120); do echo ${line} | nc -w 2 10.13.37.2 ${port} && break; sleep 1; done`}`.quiet(),
    async remove() {
      await $`docker rm -f ${name} ${server}`.quiet().nothrow()
      await $`docker network rm ${name}`.quiet().nothrow()
    },
  }
}
