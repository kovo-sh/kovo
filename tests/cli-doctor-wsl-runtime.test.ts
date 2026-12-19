/**
 * `kovo doctor` on Windows where the only engine is Kovo's hidden `kovo` WSL distro: there is no `docker` on PATH,
 * so docker / compose / image probes must run inside the distro through the runtime adapter. Hermetic: temp home,
 * injected runner; no real WSL, Docker or network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const { runCli } = await import(pathToFileURL(join(PKG_DIR, 'src', 'cli.mjs')).href)

type Res = { code: number; stdout: string; stderr: string }
const ok = (stdout = ''): Res => ({ code: 0, stdout, stderr: '' })
const utf16 = (s: string) => [...s].map(ch => `${ch}\0`).join('')

function wslHost(t: { after: (fn: () => void) => void }, imagePulled: boolean) {
  const user = mkdtempSync(join(tmpdir(), 'kovo-doctor-wsl-'))
  t.after(() => rmSync(user, { recursive: true, force: true }))
  const stackDir = join(user, '.kovo')
  mkdirSync(stackDir, { recursive: true })
  writeFileSync(join(stackDir, 'setup-state.json'), '{}\n')
  const calls: string[] = []
  const runner = async (command: string, args: string[]) => {
    calls.push([command, ...args].join(' '))
    if (command === 'docker') return { code: 127, stdout: '', stderr: 'spawn docker ENOENT' }
    if (command === 'reg') return ok()
    if (command === 'wsl' && args[0] === '--list') return ok(utf16('kovo\r\n'))
    if (command !== 'wsl' || args[0] !== '-d' || args[1] !== 'kovo')
      return { code: 1, stdout: '', stderr: 'not mocked' }
    const inner = args.slice(args.indexOf('--') + 1)
    // kovo-dockerd-up is rewritten from its asset (stdin) and run in one `sh -c`.
    if (inner[0] === 'sh' && inner[2]?.endsWith('exec /usr/local/bin/kovo-dockerd-up')) return ok()
    if (inner[0] !== 'docker') return { code: 1, stdout: '', stderr: 'not mocked' }
    const sub = inner.slice(1)
    const server = {
      Version: '28.3.3',
      ApiVersion: '1.51',
      Components: [{ Name: 'Engine' }],
      KernelVersion: '6.6.87-microsoft',
    }
    if (sub[0] === 'info' && sub[2] === '{{json .}}')
      return ok(JSON.stringify({ OperatingSystem: 'Alpine Linux', SecurityOptions: [] }))
    if (sub[0] === 'info') return ok('28.3.3\n')
    if (sub[0] === 'version' && sub[2] === '{{json .Server}}') return ok(JSON.stringify(server))
    if (sub[0] === 'version') return ok(JSON.stringify({ Server: server }))
    if (sub[0] === 'compose' && sub[1] === 'version') return ok('v2.39.1\n')
    if (sub[0] === 'context') return ok('unix:///var/run/docker.sock\n')
    if (sub[0] === 'image')
      return imagePulled ? ok('sha256:abc\n') : { code: 1, stdout: '', stderr: 'No such image' }
    return { code: 1, stdout: '', stderr: 'not mocked' }
  }
  return { user, stackDir, runner, calls }
}

async function doctor(h: ReturnType<typeof wslHost>) {
  let stdout = ''
  await runCli(['doctor', '--dir', h.stackDir, '--json'], {
    env: {},
    homedir: h.user,
    platform: 'win32',
    sleep: async () => {},
    runner: h.runner,
    request: async () => ({ status: 503, headers: {}, text: '' }),
    stdout: (s: string) => {
      stdout += s
    },
    stderr: () => {},
  })
  const report = JSON.parse(stdout)
  return { report, byId: Object.fromEntries(report.checks.map((c: { id: string }) => [c.id, c])) }
}

test('doctor on a healthy kovo WSL distro passes docker, compose and the worker image inside the distro', async t => {
  const h = wslHost(t, true)
  const { byId, report } = await doctor(h)
  assert.equal(byId.docker.status, 'PASS', JSON.stringify(byId.docker))
  assert.equal(byId['docker-api'].status, 'PASS', JSON.stringify(byId['docker-api']))
  assert.equal(byId.compose.status, 'PASS', JSON.stringify(byId.compose))
  assert.equal(byId['worker-image'].status, 'PASS', JSON.stringify(byId['worker-image']))
  assert.ok(
    h.calls.some(c => /^wsl -d kovo -- docker image inspect /.test(c)),
    'image check runs inside the distro',
  )
  assert.ok(
    !JSON.stringify(report).includes('ENOENT'),
    'no spawn docker ENOENT anywhere in the report',
  )
  // The distro's engine socket is not reachable from Windows: the profile comes from the docker CLI inside it.
  assert.equal(report.runtimeProfile.status, 'profiled', JSON.stringify(report.runtimeProfile))
  assert.equal(report.runtimeProfile.profile.serverVersion, '28.3.3')
  assert.equal(report.runtimeProfile.profile.vm.operatingSystem, 'Alpine Linux')
  assert.equal(report.runtimeProfile.profile.vm.backed, true)
  assert.deepEqual(report.runtimeProfile.profile.builder, { kind: 'unreported' })
})

test('doctor on the kovo WSL distro reports a missing worker image as a WARN found inside the distro', async t => {
  const h = wslHost(t, false)
  const { byId } = await doctor(h)
  assert.equal(byId['worker-image'].status, 'WARN')
  assert.equal(byId.docker.status, 'PASS')
})
