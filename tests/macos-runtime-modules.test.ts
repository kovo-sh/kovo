/**
 * The modules behind the macOS runtime's `macos.mjs`, imported directly: `macos-programs.mjs` places nothing that misses its
 * pin, `macos-engine.mjs` only asks, `macos-client-repair.mjs` fetches only the client's programs, and `macos-vm.mjs` stops a VM
 * only when its Docker is dead and no scan can go on. Commands and downloads are fakes over a temp home: no Docker, Colima,
 * network or real home.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

const macos: any = await import('../packages/cli/src/runtime/macos.mjs' as string)
const host: any = await import('../packages/cli/src/runtime/macos-host.mjs' as string)
const programs: any = await import('../packages/cli/src/runtime/macos-programs.mjs' as string)
const engine: any = await import('../packages/cli/src/runtime/macos-engine.mjs' as string)
const repair: any = await import('../packages/cli/src/runtime/macos-client-repair.mjs' as string)
const vm: any = await import('../packages/cli/src/runtime/macos-vm.mjs' as string)
const { NEVER_RAN }: any = await import('../packages/cli/src/runtime/last-docker.mjs' as string)
const RUNTIME = resolve(import.meta.dirname, '../packages/cli/src/runtime')

interface ExecResult {
  code: number
  stdout: string
  stderr: string
}
const ok = (stdout = ''): ExecResult => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = ''): ExecResult => ({ code: 1, stdout: '', stderr })
const MINUTE = 60_000

/** A Mac over a temp home; `exec` answers every command, and a download is the text `bytes of <url>`. */
function mac(t: TestContext, exec: (line: string) => ExecResult) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-macos-modules-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const calls: string[] = []
  const timeouts: number[] = []
  const urls: string[] = []
  const lines: string[] = []
  const slept: number[] = []
  const ctx = {
    fs,
    homedir: () => home,
    env: { PATH: '/usr/bin' },
    interactive: false,
    log: (line: string) => void lines.push(line),
    sleep: async (ms: number) => void slept.push(ms),
    interruptedScans: async (): Promise<object> => ({ kind: 'none' }),
    serverReachesDocker: async () => false,
    beforeRestart: async () => () => {},
    fetch: async (url: string) => {
      urls.push(url)
      return new Response(`bytes of ${url}`)
    },
    exec: async (cmd: string, args: string[], opts: { timeoutMs: number }) => {
      const line = [cmd, ...args].join(' ')
      calls.push(line)
      timeouts.push(opts.timeoutMs)
      return exec(line)
    },
  }
  return { ctx, p: host.macPaths(ctx), calls, timeouts, urls, lines, slept }
}

/** A pinned plugin whose bytes the fake download serves. */
function plugin(id: 'compose' | 'buildx') {
  const url = `https://example.test/${id}`
  const sha256 = createHash('sha256').update(`bytes of ${url}`).digest('hex')
  const layout = { kind: 'raw', name: `docker-${id}` }
  return { id, version: '1', url, sha256, layout, dest: (p: { plugins: string }) => p.plugins }
}
const COMPOSE = plugin('compose')
const BUILDX = plugin('buildx')

test('the entry module hands out the very members of its siblings, and none imports it back', () => {
  for (const [file, module] of Object.entries({
    'macos-host.mjs': host,
    'macos-programs.mjs': programs,
    'macos-engine.mjs': engine,
    'macos-client-repair.mjs': repair,
    'macos-vm.mjs': vm,
  })) {
    for (const [name, value] of Object.entries(module))
      if (name in macos) assert.equal(macos[name], value, name)
    assert.doesNotMatch(readFileSync(join(RUNTIME, file), 'utf8'), /['"]\.\/macos\.mjs['"]/, file)
  }
  const { COLIMA_PROFILE, KOVO_ENGINE_SOURCE, macPaths, RESUME_COMMAND } = host
  const moved = {
    ...{ COLIMA_PROFILE, KOVO_ENGINE_SOURCE, macPaths, RESUME_COMMAND },
    ...{ PINNED_ASSETS: programs.PINNED_ASSETS, macDockerSockets: engine.macDockerSockets },
  }
  for (const [name, value] of Object.entries(moved)) assert.equal(macos[name], value, name)
})

test('macos-host: a command that cannot start is exit 127, and a blocked answer names the log', async t => {
  const m = mac(t, () => {
    throw new Error('spawn ENOENT')
  })
  const res = await host.run(m.ctx, 'docker', ['info'])
  assert.deepEqual(res, { code: 127, stdout: '', stderr: 'spawn ENOENT' })
  assert.deepEqual(m.timeouts, [15_000])
  assert.equal(m.lines[0], '[runtime/macos] exec: docker info')
  const { reason, remediation } = host.blocked(m.p, 'It broke')
  assert.equal(reason, `It broke\nFull step log: ${m.p.logFile}`)
  assert.equal(remediation[0].command, 'kovo setup --json')
})

describe('macos-programs', () => {
  test('places a program once, and fetches it again only when it is not the pinned one', async t => {
    const m = mac(t, () => ok())
    const first = await programs.installAssets(m.ctx, m.p, [BUILDX])
    assert.deepEqual(first, { kind: 'in_place', installed: [BUILDX] })
    const again = await programs.replaceBroken(m.ctx, m.p, [BUILDX], [BUILDX])
    assert.deepEqual(again, { kind: 'in_place', installed: [] })
    assert.deepEqual(m.urls, [BUILDX.url])
    writeFileSync(m.p.buildx, 'half a file')
    await programs.replaceBroken(m.ctx, m.p, [BUILDX], [BUILDX])
    assert.deepEqual(m.urls, [BUILDX.url, BUILDX.url])
    assert.equal(readFileSync(m.p.buildx, 'utf8'), `bytes of ${BUILDX.url}`)
  })

  test('bytes that miss their pin are never placed', async t => {
    const m = mac(t, () => ok())
    const wrong = { ...BUILDX, sha256: '0'.repeat(64) }
    const placed = await programs.installAssets(m.ctx, m.p, [wrong])
    assert.equal(placed.kind, 'failed')
    assert.match(placed.reason, /failed its SHA-256 check .*nothing was installed from it/)
    assert.ok(!existsSync(m.p.buildx))
  })

  test('a program that macOS kills on launch is told as such', async t => {
    const m = mac(t, line => (line.includes('limactl') ? { ...failed(), code: 137 } : ok('v1\n')))
    const reason = await programs.verifyBinaries(m.ctx, m.p, m.ctx.env)
    assert.ok(reason.startsWith(`macOS refused to run ${m.p.limactl} `), reason)
    assert.equal(m.calls.length, 2)
  })
})

describe('macos-engine', () => {
  const HOST = 'unix:///mine.sock'

  test("the user's engine is ready through the user's own client", async t => {
    const m = mac(t, () => ok('29.0.0\n'))
    const ctx = { ...m.ctx, env: { ...m.ctx.env, DOCKER_HOST: HOST } }
    const found = await engine.probeEngine(
      ctx,
      m.p,
      await engine.availableClis(ctx, m.p),
      NEVER_RAN,
    )
    assert.equal(found.kind, 'ready')
    assert.deepEqual([found.engine, found.reuse], ['DOCKER_HOST', { kind: 'fresh' }])
    assert.deepEqual(found.composeArgv(['ps']), ['docker', '--host', HOST, 'compose', 'ps'])
    assert.ok(m.calls.every(line => /^docker (context|--host)/.test(line)))
  })

  test("a client without buildx is what is missing, not the user's engine", async t => {
    const m = mac(t, line => (line.includes('buildx') ? failed('unknown command') : ok('29\n')))
    const ctx = { ...m.ctx, env: { ...m.ctx.env, DOCKER_HOST: HOST } }
    const { kind, program, why } = await engine.probeEngine(
      ctx,
      m.p,
      [{ kind: 'system' }],
      NEVER_RAN,
    )
    assert.deepEqual([kind, program, why], ['needs_program', 'buildx', 'unknown command'])
  })
})

describe('macos-client-repair', () => {
  const found = {
    kind: 'needs_program',
    program: 'buildx',
    endpoint: { host: 'unix:///mine.sock', source: 'docker context' },
    why: 'unknown command',
  }

  test("fetches the client's plugins and runs the user's client with them", async t => {
    const m = mac(t, line => {
      if (line.startsWith('sysctl')) return ok('1\n')
      if (line.startsWith('docker context')) return ok('unix:///mine.sock\n')
      const own = line.startsWith(`env DOCKER_CONFIG=${m.p.dockerConfig} docker `)
      return line.includes('buildx') && !own ? failed('unknown command') : ok('29\n')
    })
    const colima = { ...BUILDX, id: 'colima', url: 'https://example.test/colima' }
    const assets = { arm64: [colima, COMPOSE, BUILDX], x86_64: [] }
    const ready = await repair.repairClient(m.ctx, m.p, assets, found, NEVER_RAN)
    assert.equal(ready.kind, 'ready', ready.reason)
    assert.deepEqual(m.urls, [COMPOSE.url, BUILDX.url])
    assert.deepEqual(ready.dockerArgv([]).slice(0, 2), ['env', `DOCKER_CONFIG=${m.p.dockerConfig}`])
  })

  test('a failed download blocks with its reason', async t => {
    const m = mac(t, () => ok('1\n'))
    const wrong = { ...BUILDX, sha256: '0'.repeat(64) }
    const told = await repair.repairClient(m.ctx, m.p, { arm64: [wrong] }, found, NEVER_RAN)
    assert.equal(told.kind, 'blocked')
    assert.match(
      told.reason,
      /^Installing docker buildx for docker context failed: buildx download/,
    )
  })
})

describe('macos-vm', () => {
  const START = ['start', '--profile', 'kovo']
  const silent = { kind: 'silent', reason: 'no answer.' }
  const own = (m: ReturnType<typeof mac>) => m.calls.map(line => line.replace(`${m.p.colima} `, ''))

  test('a VM whose Docker answers is started once and never stopped', async t => {
    const m = mac(t, () => ok())
    const answers = { kind: 'answers' }
    const up = await vm.startVm(m.ctx, m.p, START, async () => answers)
    assert.deepEqual(up, { kind: 'up', engine: answers, restart: { kind: 'none' } })
    assert.deepEqual(own(m), ['start --profile kovo'])
    assert.deepEqual(m.timeouts, [20 * MINUTE])
  })

  test('a silent Docker is waited for, then the VM is restarted once; force only when it does not stop', async t => {
    const m = mac(t, line => (line.endsWith('stop --profile kovo') ? failed('busy') : ok()))
    const told = await vm.startVm(m.ctx, m.p, START, async () => silent)
    assert.equal(told.kind, 'blocked')
    assert.match(told.reason, /^Kovo restarted its VM.*The VM still does not work: Colima reported/)
    const stop = 'stop --profile kovo'
    const start = 'start --profile kovo'
    assert.deepEqual(own(m), [start, stop, `${stop} --force`, start])
    assert.deepEqual(
      m.timeouts,
      [20, 5, 5, 20].map(minutes => minutes * MINUTE),
    )
    assert.deepEqual(m.slept, Array(28).fill(2_000))
  })

  test('a VM in which a scan can go on is left alone', async t => {
    const m = mac(t, () => ok())
    const ctx = {
      ...m.ctx,
      interruptedScans: async () => ({ kind: 'unfinished', ids: ['run-7'] }),
      serverReachesDocker: async () => true,
    }
    const told = await vm.startVm(ctx, m.p, START, async () => silent)
    assert.equal(told.kind, 'blocked')
    assert.match(told.reason, /run-7/)
    assert.deepEqual(own(m), ['start --profile kovo'])
  })

  test('a VM that does not start is not stopped, and the start lock is given back', async t => {
    const m = mac(t, () => failed('no space'))
    for (let start = 1; start <= 2; start++) {
      const told = await vm.startVm(m.ctx, m.p, START, async () => silent)
      assert.match(told.reason, /exit 1\):\nno space\nVM logs: /)
      assert.equal(m.calls.length, start)
    }
    assert.deepEqual(m.slept, [])
  })
})
