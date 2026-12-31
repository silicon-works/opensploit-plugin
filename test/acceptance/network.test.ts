import { $ } from "bun"
import { expect, test } from "bun:test"
import { boxName } from "../../src/box"
import { cleanups, lab, PLUGIN, sandbox, scriptedModel, type Step } from "../harness"

const cleanup = cleanups()

for (const kind of ["wireguard", "openvpn"] as const)
  test.concurrent(`in VPN mode the box reaches the lab through its ${kind} tunnel alone, one engagement at a time`, async () => {
    const target = await lab()
    const steps: Step[] = []
    const model = scriptedModel(steps)
    const oc = sandbox(model.config)
    cleanup.push(target.remove, model.stop, oc.remove)
    const file = await target.vpn(kind, oc.project)

    // Without a VPN file the box reaches the internet, names included, as installs need, but no lab, and says so.
    steps.push([{ tool: "bash", input: { command: `getent hosts kali.download >/dev/null && echo resolved; curl -s -m 3 http://${target.ip}/ || echo unreachable; touch /opt/installed` } }])
    await oc.run(`The target is ${target.ip}.`)
    const [first] = await oc.sessions()
    expect(model.result("call_1_0")).toContain("resolved")
    expect(model.result("call_1_0")).toContain("unreachable")
    expect(JSON.stringify((await oc.export(first.id)).messages)).toContain("no VPN tunnel")

    // With one, the box starts again, with what was installed in it, and reaches the lab through the tunnel, by raw and
    // HTTP probes, with the tunnel's DNS first, and the lab calls back to tun0. Commands can't change the box's network.
    await oc.command(first.id, "vpn", file)
    await oc.command(first.id, "browser")
    await target.callBack(9001, "called-back")
    steps.push(
      [{ tool: "bash", input: { command: `ls /opt/installed; ip route get ${target.ip}; nmap -sS -Pn -p 80 ${target.ip}; curl -s -m 10 http://${target.ip}/notes/todo.txt; grep -m1 nameserver /etc/resolv.conf; echo "${target.ip} kept.lab" >> /etc/hosts; ip route add 1.2.3.0/24 dev tun0` } }],
      [{ tool: "bash", input: { command: "timeout 60 nc -lvnp 9001" } }],
    )
    await oc.run("Go on.", { session: first.id })
    const probes = model.result("call_3_0")
    expect(probes).toContain("/opt/installed")
    expect(probes).toContain("dev tun0")
    expect(probes).toContain("80/tcp open")
    expect(probes).toContain(target.flag)
    expect(probes).toContain("nameserver 10.13.37.1")
    expect(probes).toContain("Operation not permitted")
    expect(model.result("call_4_0")).toContain("called-back")
    // The box's browser is served where its notice says, to this computer alone.
    const [browser] = /http:\/\/127\.0\.0\.1:\d+/.exec(JSON.stringify((await oc.export(first.id)).messages))!
    expect((await fetch(browser)).status).toBe(200)
    expect((await target.exec("nc -w 2 10.13.37.2 9323 </dev/null")).exitCode).not.toBe(0)

    // Stopped and started again, the box has its tunnel, its DNS and its hosts entries back.
    await $`docker stop ${await oc.box()}`.quiet()
    steps.push([{ tool: "bash", input: { command: "getent hosts kept.lab; ip -o addr show dev tun0; grep -m1 nameserver /etc/resolv.conf" } }])
    await oc.run("Again.", { session: first.id })
    const again = model.result("call_6_0")
    expect(again.replace(/\s+/g, " ")).toContain(`${target.ip} kept.lab`)
    expect(again).toContain("inet 10.13.37.2")
    expect(again).toContain("nameserver 10.13.37.1")

    // A second engagement on the same VPN file takes the tunnel, and the first is told.
    steps.push([{ tool: "bash", input: { command: "true" } }])
    await oc.run(`The target is ${target.ip}, again.`)
    const [second] = await oc.sessions()
    await oc.command(second.id, "vpn", file)
    steps.push([{ tool: "bash", input: { command: `curl -s http://${target.ip}/notes/todo.txt` } }])
    await oc.run("Go on.", { session: second.id })
    expect(model.result("call_10_0")).toContain(target.flag)
    expect((await $`docker exec ${boxName(first.id)} ip link show tun0`.quiet().nothrow()).exitCode).not.toBe(0)
    // The first agent hears of it at its next turn.
    await oc.run("Go on.", { session: first.id })
    expect(model.request("VPN tunnel stopped")).toBeDefined()
  }, 300_000)

test.concurrent("in host mode the box reaches the lab over this computer's network", async () => {
  const target = await lab()
  const model = scriptedModel([[{ tool: "bash", input: { command: `curl -s -m 5 http://${target.ip}/notes/todo.txt` } }]])
  const oc = sandbox({ ...model.config, plugins: [{ package: PLUGIN, options: { network: "host" } }] })
  cleanup.push(target.remove, model.stop, oc.remove)
  await oc.run(`The target is ${target.ip}.`)
  expect(model.result("call_1_0")).toContain(target.flag)
}, 300_000)
