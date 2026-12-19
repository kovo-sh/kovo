/**
 * `kovo doctor` on a host whose only Docker is Kovo's managed rootless engine (`~/.kovo/runtime/docker`): there is
 * no `docker` on PATH, so every doctor probe must go through the same runtime `kovo up` / `kovo setup` use. Hermetic:
 * temp home, injected runner; no real Docker, `/proc` or network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const linux = await load('src/runtime/linux.mjs')
const setupState = await load('src/setup-state.mjs')

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const enoent = (cmd: string): Res => ({ code: 127, stdout: '', stderr: `spawn ${cmd} ENOENT` })

function managedHost(t: { after: (fn: () => void) => void }, engineUp: boolean) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-doctor-managed-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const P = linux.linuxPaths(home)
  const xdg = join(home, 'xdg')
  const sock = `unix://${join(xdg, 'docker.sock')}`
  const stackDir = join(home, '.kovo')
  for (const file of [P.manifest, P.docker, P.compose]) {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, '{}\n')
  }
  // A setup that installed the native rootless engine (no Kovo VM selected).
  setupState.saveSetupState(stackDir, setupState.initialSetupState(0))
  const calls: { command: string; args: string[] }[] = []
  const runner = async (
    command: string,
    args: string[],
    options: { env?: Record<string, string> } = {},
  ) => {
    calls.push({ command, args })
    if (command === 'docker' || command === 'podman') return enoent(command)
    if (command === 'uname') return ok('x86_64\n')
    if (command === 'id') return ok(args[0] === '-u' ? '1000\n' : 'alice\n')
    if (command === 'sh') return { code: 1, stdout: '', stderr: '' }
    // Kovo's compose for its own engine runs as `env DOCKER_CONFIG=<runtime root> <compose>` (buildx discovery).
    if (
      command === 'env' &&
      args[0] === `DOCKER_CONFIG=${P.root}` &&
      args[1] === P.compose &&
      args[2] === 'version'
    )
      return ok('5.8.1\n')
    if (command === P.docker) {
      if (!engineUp || options.env?.DOCKER_HOST !== sock)
        return { code: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' }
      if (args[0] === 'info') return ok('29.10.2\n')
      if (args[0] === 'version')
        return ok(JSON.stringify({ Server: { Version: '29.10.2', ApiVersion: '1.52' } }))
      if (args[0] === 'compose')
        return { code: 1, stdout: '', stderr: "'compose' is not a docker command" }
      if (args[0] === 'image') return { code: 1, stdout: '', stderr: 'No such image' }
      if (args[0] === 'context') return ok(`${sock}\n`)
    }
    return { code: 1, stdout: '', stderr: `not mocked: ${command} ${args.join(' ')}` }
  }
  return { home, stackDir, runner, calls, P }
}

async function doctor(h: ReturnType<typeof managedHost>) {
  let stdout = ''
  const code = await runCli(['doctor', '--dir', h.stackDir, '--json'], {
    env: { XDG_RUNTIME_DIR: join(h.home, 'xdg'), PATH: '/usr/bin:/bin' },
    homedir: h.home,
    platform: 'linux',
    sleep: async () => {},
    runner: h.runner,
    readTextFile: () => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    },
    request: async () => ({ status: 503, headers: {}, text: '' }),
    stdout: (s: string) => {
      stdout += s
    },
    stderr: () => {},
  })
  const report = JSON.parse(stdout)
  return { code, byId: Object.fromEntries(report.checks.map((c: { id: string }) => [c.id, c])) }
}

test("doctor passes Docker + compose on a healthy install that only has Kovo's managed rootless engine", async t => {
  const h = managedHost(t, true)
  const { byId } = await doctor(h)
  assert.equal(byId.docker.status, 'PASS', JSON.stringify(byId.docker))
  assert.equal(byId.docker.detail, 'server 29.10.2')
  assert.equal(byId['docker-api'].status, 'PASS', JSON.stringify(byId['docker-api']))
  assert.equal(byId.compose.status, 'PASS', JSON.stringify(byId.compose))
  assert.equal(byId.compose.detail, 'v5.8.1')
  assert.ok(
    h.calls.some(
      c =>
        c.command === 'env' &&
        c.args.join(' ') === `DOCKER_CONFIG=${h.P.root} ${h.P.compose} version --short`,
    ),
  )
  assert.ok(!JSON.stringify(byId).includes('ENOENT'), 'no spawn docker ENOENT row')
})

test("doctor reports the managed runtime's own reason when its engine cannot be brought up", async t => {
  const h = managedHost(t, false)
  const { byId } = await doctor(h)
  assert.equal(byId.docker.status, 'FAIL')
  assert.doesNotMatch(byId.docker.detail, /ENOENT/)
  assert.equal(byId.compose.status, 'FAIL')
})
