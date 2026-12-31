import { $ } from "bun"
import { expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import manifest from "../../package.json"
import { cleanups, PLUGIN, sandbox, scriptedModel } from "../harness"

const cleanup = cleanups()

test("the package, as npm would serve it, installs as the README says and works", async () => {
  const model = scriptedModel([[{ tool: "bash", input: { command: "pwd" } }]])
  const oc = sandbox({ ...model.config, plugins: [] })
  // Packed, and served by a registry on this computer.
  const { name, version } = manifest
  await $`${process.execPath} pm pack --destination ${oc.project} --quiet`.cwd(PLUGIN).quiet()
  const tarball = readFileSync(join(oc.project, `${name}-${version}.tgz`))
  const registry = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const { origin, pathname } = new URL(request.url)
      if (pathname === "/package.tgz") return new Response(tarball)
      if (pathname !== `/${name}`) return new Response("Not found", { status: 404 })
      const dist = { tarball: `${origin}/package.tgz`, integrity: `sha512-${createHash("sha512").update(tarball).digest("base64")}` }
      return Response.json({ name, "dist-tags": { latest: version }, versions: { [version]: { ...manifest, dist } } })
    },
  })
  cleanup.push(() => registry.stop(true), model.stop, oc.remove)
  oc.env.npm_config_registry = `http://127.0.0.1:${registry.port}`

  expect((await oc.opencode(["plugin", "add", "opensploit"])).exitCode).toBe(0)
  expect((await oc.run("go")).exitCode).toBe(0)
  expect(model.result("call_1_0")).toContain("/root/work")
}, 300_000)
