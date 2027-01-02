// A Kovo VM that runs, but in which Docker or ssh is dead: Kovo shuts it down cleanly, starts it again, says so with the scans
// that this interrupted, and Kovo and the lab come back. Killed only when it does not shut down. Linux (QEMU) and macOS (Colima).
// A scan that still can go on is not interrupted, and a program that is missing on this computer is no reason to restart the VM.
// Hermetic: the real start code over temp homes, with a fake QEMU, guest, Colima and Kovo server.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { macPaths, makeInstall, PINNED_ASSETS } from '../packages/cli/src/runtime/macos.mjs'
import { holdRestart } from '../packages/cli/src/runtime/sick-vm.mjs'
import * as sandboxUse from '../packages/cli/src/sandbox-use.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { resolveStackConfig, stackRuntime } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { entry, tgz } from './helpers/tar-fixture.mjs'
import { harness, sessionToken } from './helpers/cli-setup-harness.ts'
import { computer, started } from './helpers/kovo-vm-computer.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const SCAN = { kind: 'unfinished', ids: ['run-7'] }

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

// ---- Linux ----

/** The Kovo VM runs and is provisioned. */
async function runningVm(t) {
  const pc = computer(t)
  await started(pc)
  pc.world.events.length = 0
  return pc
}

for (const [sick, why] of [
  ['docker', /Cannot connect to the Docker daemon/],
  ['ssh', /Connection timed out/],
]) {
  test(`Linux: ${sick} is dead in a VM that runs: it shuts down cleanly, starts again, and the answer says so`, async t => {
    const pc = await runningVm(t)
    const disk = pc.disk()
    Object.assign(pc.world, { sick, scans: SCAN })
    const result = await pc.start()
    assert.equal(result.kind, 'running', result.reason)
    assert.deepEqual(pc.world.events, ['powerdown', 'start'])
    assert.equal(result.restart.kind, 'restarted')
    assert.match(result.restart.notice, /Kovo restarted its VM/)
    assert.match(result.restart.notice, why)
    assert.match(result.restart.notice, /run-7/)
    assert.doesNotMatch(result.restart.notice, /may be lost/)
    assert.ok(pc.world.progress.some(line => /^Restarting the Kovo VM/.test(line)))
    assert.match(readFileSync(join(pc.ctx.homedir, '.kovo/logs/setup.log'), 'utf8'), /vm=restarted/)
    assert.equal(pc.disk(), disk)
  })
}

test('Linux: a VM that does not shut down is ended, and the answer says what that can cost', async t => {
  const pc = await runningVm(t)
  Object.assign(pc.world, { sick: 'docker', obeys: false })
  const result = await pc.start()
  assert.equal(result.kind, 'running', result.reason)
  assert.deepEqual(pc.world.events, ['powerdown', 'kill', 'start'])
  assert.match(result.restart.notice, /did not shut down.*may be lost/)
})

test("Linux: QEMU's own socket is dead: the guest is asked to shut down over ssh before anything is killed", async t => {
  const pc = await runningVm(t)
  pc.world.qmp = false
  const result = await pc.start()
  assert.equal(result.kind, 'running', result.reason)
  assert.deepEqual(pc.world.events, ['poweroff', 'start'])
  assert.equal(result.restart.kind, 'restarted')
})

test('Linux: a new start that does not help is reported with both reasons, once, and the next one can work', async t => {
  const pc = await runningVm(t)
  Object.assign(pc.world, { sick: 'docker', heals: false, scans: SCAN })
  const result = await pc.start()
  assert.equal(result.kind, 'failed')
  assert.match(
    result.reason,
    /Kovo restarted its VM.*run-7.*still does not work: .*did not come up/s,
  )
  assert.equal(result.remediation[0].command, 'kovo setup --json')
  // One new start, and no sick VM is left that would block the next command.
  assert.deepEqual(pc.world.events, ['powerdown', 'start', 'powerdown'])
  pc.world.heals = true
  const again = await pc.start()
  assert.equal(again.kind, 'running', again.reason)
  assert.deepEqual(again.restart, { kind: 'none' })
})

for (const [what, spoil] of [
  ['missing', file => rmSync(file)],
  ['cut off', file => writeFileSync(file, '{"sshPort":')],
]) {
  test(`Linux: vm.json is ${what} next to a VM that runs: the VM starts again`, async t => {
    const pc = await runningVm(t)
    spoil(pc.p.runState)
    const result = await pc.start()
    assert.equal(result.kind, 'running', result.reason)
    assert.deepEqual(pc.world.events, ['powerdown', 'start'])
    assert.match(result.restart.notice, /vm\.json/)
    assert.equal(JSON.parse(readFileSync(pc.p.runState, 'utf8')).sshPort, 2222)
  })
}

test('Linux: a VM that answers, also after a few checks, is not restarted', async t => {
  const pc = await runningVm(t)
  for (const sickChecks of [0, 3]) {
    Object.assign(pc.world, { sick: 'docker', sickChecks })
    const result = await pc.start()
    assert.equal(result.kind, 'running', result.reason)
    assert.deepEqual(result.restart, { kind: 'none' })
  }
  assert.deepEqual(pc.world.events, [])
})

const UNKNOWN = { kind: 'unknown', reason: 'not signed in' }

for (const [what, spoil] of [
  ['ssh is dead', pc => (pc.world.sick = 'ssh')],
  ["QEMU's own socket is dead", pc => (pc.world.qmp = false)],
  ['vm.json is missing', pc => rmSync(pc.p.runState)],
  ['the record of the first start is missing', pc => rmSync(pc.p.provisioned)],
]) {
  for (const who of ['server', 'socket']) {
    test(`Linux: ${what}, but Docker answers the ${who}: a scan that runs is not interrupted`, async t => {
      const pc = await runningVm(t)
      Object.assign(pc.world, { scans: SCAN, answers: { [who]: true } })
      spoil(pc)
      for (let command = 0; command < 2; command++) {
        const held = await pc.start()
        assert.equal(held.kind, 'failed')
        assert.deepEqual(pc.world.events, [])
        assert.match(held.reason, /does not work: .+\. Docker in the VM still answers/)
        assert.match(held.reason, /a scan has not finished \(run-7\).*did not restart the VM/)
        assert.match(held.reason, /When it has finished.*run `kovo setup --json`/)
        assert.equal(held.remediation[0].command, 'kovo setup --json')
      }
      // The command it names helps once the scan is done.
      pc.world.scans = { kind: 'none' }
      const result = await pc.start()
      assert.equal(result.kind, 'running', result.reason)
      assert.equal(pc.world.events.at(-1), 'start')
    })
  }
}

test('Linux: ssh is dead, Docker answers, and nobody can say whether a scan runs: no restart', async t => {
  const pc = await runningVm(t)
  Object.assign(pc.world, { sick: 'ssh', scans: UNKNOWN, answers: { socket: true } })
  const held = await pc.start()
  assert.equal(held.kind, 'failed')
  assert.deepEqual(pc.world.events, [])
  assert.match(held.reason, /Connection timed out/)
  assert.match(held.reason, /could not check whether a scan is running \(not signed in\)/)
  assert.match(held.reason, /When no scan is running, restart this computer/)
  assert.equal(held.remediation[0].command, 'kovo setup --json')
})

test('a server that is slow to say whether Docker answers, but names a scan, is at work: no restart', () => {
  const hold = (dockerAnswers, scans) => holdRestart({ why: 'it is silent', dockerAnswers, scans })
  assert.match(
    hold(null, SCAN).reason,
    /Kovo's server in the VM still answers, and a scan has not finished \(run-7\)/,
  )
  // A VM that hangs answers nobody, and a Docker that the server calls dead runs no scan.
  assert.deepEqual(
    [hold(null, UNKNOWN), hold(null, { kind: 'none' }), hold(false, SCAN)],
    [null, null, null],
  )
})

for (const scans of [SCAN, UNKNOWN]) {
  test(`Linux: Docker is dead: the VM is restarted (scans: ${scans.kind})`, async t => {
    const pc = await runningVm(t)
    Object.assign(pc.world, { sick: 'docker', scans, answers: { server: true, socket: true } })
    const result = await pc.start()
    assert.equal(result.kind, 'running', result.reason)
    assert.deepEqual(pc.world.events, ['powerdown', 'start'])
    assert.match(result.restart.notice, scans === SCAN ? /interrupted a scan.*run-7/ : /if one was/)
  })
}

test('Linux: a guest without compose, which Kovo does not use there, is not restarted', async t => {
  const pc = await runningVm(t)
  pc.world.guestCompose = false
  const result = await pc.start()
  assert.equal(result.kind, 'running', result.reason)
  assert.deepEqual(pc.world.events, [])
})

// ---- macOS ----

/**
 * A Mac on which Kovo's Colima VM runs. Like the real one, `colima start` leaves a VM that runs alone and exits 0.
 * `world.docker`: does Docker in the VM answer? `heals`: it does after a new start; `stops`: a clean stop works.
 * The docker, compose and buildx programs run while their files are there and hold `world.program`; `world.refuses`: a
 * plugin that is right and still does not run; `world.damaged` is how a docker
 * that holds something else ends. Nothing is fetched unless a test serves it. `world.server`: what the Kovo server
 * answers; `null` for one that says that its Docker is dead.
 */
function mac(t) {
  const homedir = mkdtempSync(join(tmpdir(), 'kovo-sick-mac-'))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  offline(t)
  const home = join(homedir, '.kovo')
  const p = macPaths({ homedir: () => homedir, env: {} })
  for (const file of [p.colima, p.limactl, p.docker, p.compose, p.buildx, p.kovoSocket]) put(file)
  for (const { id, version, sha256 } of PINNED_ASSETS.arm64)
    put(join(p.downloads, `${id}-${version}-${sha256.slice(0, 12)}.ok`))
  put(join(p.colimaProfileDir, 'colima.yaml'))
  saveSetupState(home, initialSetupState(0))
  const world = {
    running: true,
    docker: false,
    heals: true,
    stops: true,
    checks: 0,
    from: Infinity,
    events: [],
    program: '',
    refuses: null,
    damaged: { ...failed('Exec format error'), code: 126 },
    server: null,
  }
  const runs = file => existsSync(file) && readFileSync(file, 'utf8') === world.program
  const colima = args => {
    switch (args[0]) {
      case 'start':
        if (world.running) return ok()
        world.events.push('start')
        Object.assign(world, { running: true, docker: world.heals })
        return ok()
      case 'stop': {
        const force = args.includes('--force')
        world.events.push(force ? 'kill' : 'stop')
        if (!force && !world.stops) return failed('level=fatal msg="VM is busy"')
        Object.assign(world, { running: false, docker: false })
        return ok()
      }
      default:
        return ok('kovo-chromium-userns: unrestricted\n')
    }
  }
  const stderr = []
  const ctx = createContext({
    env: {},
    homedir,
    platform: 'darwin',
    sleep: async () => {},
    stderr: text => stderr.push(text),
    request: async url => {
      if (world.server) return world.server(url)
      if (url.endsWith('/health'))
        return { status: 503, text: JSON.stringify({ status: 'degraded' }) }
      return assert.fail(`unexpected request: ${url}`)
    },
    runner: async (cmd, args) => {
      if (cmd === 'sw_vers') return ok('15.1\n')
      if (cmd === 'sysctl') return ok('1\n')
      if (cmd === p.colima) return colima(args)
      if (cmd === p.limactl) return ok('1.0\n')
      const kovoDocker = cmd === p.docker || (cmd === 'env' && args.includes(p.docker))
      if (!kovoDocker || !existsSync(p.docker)) return { ...failed('not found'), code: 127 }
      if (!runs(p.docker)) return world.damaged
      for (const plugin of ['compose', 'buildx'])
        if (args.includes(plugin) && (world.refuses === plugin || !runs(p[plugin])))
          return failed(`docker: unknown command: docker ${plugin}`)
      if (cmd === p.docker || args.includes('--version')) return ok('Docker version 29.0.0\n')
      if (args.includes('info') && world.running && ++world.checks >= world.from)
        world.docker = true
      return world.docker ? ok('29.0.0\n') : failed('Cannot connect to the Docker daemon')
    },
  })
  return { ctx, home, world, stderr, p }
}

const offline = t =>
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('no network')
  })

for (const [what, program, spoil] of [
  ['compose is missing', 'docker compose', p => rmSync(p.compose)],
  ['compose is damaged', 'docker compose', p => writeFileSync(p.compose, 'half a file')],
  ['docker itself is missing', 'docker', p => rmSync(p.docker)],
  ['docker itself is damaged', 'docker', p => writeFileSync(p.docker, 'half a file')],
]) {
  test(`macOS: ${what} on this Mac and the VM is fine: it is not stopped, and the answer names the program`, async t => {
    const { ctx, world, p } = mac(t)
    world.docker = true
    spoil(p)
    const fetched = offline(t)
    for (let command = 1; command <= 2; command++) {
      const result = await runtimeFor(ctx, false).ensureRunning()
      assert.equal(result.kind, 'blocked')
      assert.deepEqual(world.events, [])
      assert.ok(result.reason.includes(`the program \`${program}\` on this Mac`), result.reason)
      assert.match(result.reason, /Docker in Kovo's VM works/)
      assert.match(result.reason, /no network/)
      assert.equal(result.remediation[0].command, 'kovo setup --json')
      // Each command tries to put it back, and that is the whole repair.
      assert.equal(fetched.mock.callCount(), command)
    }
  })
}

test('macOS: Docker is dead and compose is missing: one restart, for Docker only', async t => {
  const { ctx, world, p } = mac(t)
  rmSync(p.compose)
  offline(t)
  for (let command = 0; command < 2; command++) {
    const result = await runtimeFor(ctx, false).ensureRunning()
    assert.equal(result.kind, 'blocked')
    assert.match(result.reason, /`docker compose` on this Mac/)
    // The restart is told once, by the command that did it.
    assert.equal(/Kovo restarted its VM/.test(result.reason), command === 0)
    assert.deepEqual(world.events, ['stop', 'start'])
  }
})

/**
 * Kovo's three client programs on a Mac whose Docker works, as an earlier setup placed them, and `run`: setup over pins of these
 * small files, which it can fetch. `fetched` names what it did.
 */
function placedClients(t) {
  const pc = mac(t)
  const { ctx, world, p } = pc
  Object.assign(world, { docker: true, program: 'the pinned program' })
  const bytes = Buffer.from(world.program)
  const sha = data => createHash('sha256').update(data).digest('hex')
  const tarball = tgz([entry({ name: 'docker/docker', mode: 0o755, data: world.program })])
  const assets = PINNED_ASSETS.arm64.flatMap(asset => {
    if (asset.id === 'docker')
      return {
        ...asset,
        sha256: sha(tarball),
        layout: { ...asset.layout, program: { path: 'docker', sha256: sha(bytes) } },
      }
    return asset.layout.kind === 'raw' && asset.id !== 'colima'
      ? { ...asset, sha256: sha(bytes) }
      : []
  })
  for (const { id, version, sha256 } of assets)
    put(join(p.downloads, `${id}-${version}-${sha256.slice(0, 12)}.ok`))
  for (const file of [p.docker, p.compose, p.buildx]) writeFileSync(file, world.program)
  const fetched = []
  const host = {
    ...{ fs: fsp, homedir: () => ctx.homedir, env: {}, log: () => {}, interactive: false },
    exec: ctx.runner,
    sleep: ctx.sleep,
    fetch: async url => {
      const { id } = assets.find(asset => asset.url === url)
      fetched.push(id)
      return { ok: true, status: 200, arrayBuffer: async () => (id === 'docker' ? tarball : bytes) }
    },
    interruptedScans: async () => assert.fail('nothing is stopped'),
    serverReachesDocker: async () => assert.fail('nothing is stopped'),
    beforeRestart: async () => assert.fail('nothing is stopped'),
  }
  return { ...pc, fetched, run: () => makeInstall({ arm64: assets, x86_64: [] })(host) }
}

const KILLED = failed()
const SILENT = ok()
for (const [what, spoil, replaced] of [
  ['a damaged compose', ({ p }) => writeFileSync(p.compose, 'half'), ['compose']],
  ['a damaged buildx', ({ p }) => writeFileSync(p.buildx, 'half'), ['buildx']],
  ['a missing docker', ({ p }) => rmSync(p.docker), ['docker']],
  ['a docker that is no program', ({ p }) => writeFileSync(p.docker, 'half'), ['docker']],
  [
    'a docker that macOS kills',
    ({ p, world }) => {
      world.damaged = KILLED
      writeFileSync(p.docker, 'half')
    },
    ['docker'],
  ],
  [
    'an empty docker, which the shell runs without an error',
    ({ p, world }) => {
      world.damaged = SILENT
      writeFileSync(p.docker, '')
    },
    ['docker'],
  ],
  [
    'all three damaged',
    ({ p }) => [p.docker, p.compose, p.buildx].forEach(file => writeFileSync(file, 'half')),
    ['docker', 'compose', 'buildx'],
  ],
  ['nothing, when all three run', () => {}, []],
]) {
  test(`macOS: setup replaces ${what}, only that, and leaves the VM alone`, async t => {
    const pc = placedClients(t)
    spoil(pc)
    for (let setup = 0; setup < 2; setup++) {
      const result = await pc.run()
      assert.equal(result.kind, 'ready', result.reason)
      assert.deepEqual(pc.fetched, replaced)
    }
    for (const file of [pc.p.docker, pc.p.compose, pc.p.buildx])
      assert.equal(readFileSync(file, 'utf8'), pc.world.program)
    assert.deepEqual(pc.world.events, [])
  })
}

test('macOS: setup replaces a damaged docker also while the VM is off', async t => {
  const pc = placedClients(t)
  rmSync(pc.p.kovoSocket)
  pc.world.running = false
  writeFileSync(pc.p.docker, 'half')
  const result = await pc.run()
  assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(pc.fetched, ['docker'])
  assert.deepEqual(pc.world.events, ['start'])
})

test('macOS: the pinned docker that macOS does not run is not fetched again, and Kovo does not say that it installed it', async t => {
  const pc = placedClients(t)
  // The file is the right one, and still nothing on this Mac runs it.
  pc.world.program = 'what this Mac would run'
  const { reason, kind } = await pc.run()
  assert.equal(kind, 'blocked')
  assert.deepEqual(pc.fetched, [])
  assert.match(reason, /docker.*Exec format error/s)
  assert.doesNotMatch(reason, /Kovo installed (?!nothing)/)
})

test('macOS: a right buildx that does not run is not fetched again, and Kovo does not say that it installed it', async t => {
  const pc = placedClients(t)
  pc.world.refuses = 'buildx'
  const { reason, kind } = await pc.run()
  assert.equal(kind, 'blocked')
  assert.deepEqual(pc.fetched, [])
  assert.match(reason, /Kovo installed nothing.*`docker buildx version` still fails/)
  writeFileSync(pc.p.buildx, 'half')
  assert.match((await pc.run()).reason, /Kovo installed docker buildx v[\d.]+ into .* still fails/)
  assert.deepEqual(pc.fetched, ['buildx'])
})

test("macOS: only Kovo's way to Docker is dead and a scan runs: the VM is not stopped", async t => {
  const { ctx, home, world } = mac(t)
  const url = 'http://127.0.0.1:8000'
  writeSession(home, { url, origin: url, token: sessionToken })
  let recentRuns = [{ id: 'run-7', status: 'running' }]
  world.server = address =>
    address.endsWith('/health')
      ? { status: 200, text: JSON.stringify({ status: 'ok' }) }
      : workspaceOf(recentRuns)
  const held = await runtimeFor(ctx, false).ensureRunning()
  assert.equal(held.kind, 'blocked')
  assert.deepEqual(world.events, [])
  assert.match(held.reason, /Docker in the VM still answers, and a scan has not finished \(run-7\)/)
  recentRuns = []
  const result = await runtimeFor(ctx, false).ensureRunning()
  assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(world.events, ['stop', 'start'])
})

for (const way of ['ensureRunning', 'install']) {
  test(`macOS, ${way}: Docker is dead in a VM that runs: it stops cleanly, starts again, and the answer says so`, async t => {
    const { ctx, world } = mac(t)
    const result = await runtimeFor(ctx, false)[way]()
    assert.equal(result.kind, 'ready', result.reason)
    assert.deepEqual(world.events, ['stop', 'start'])
    assert.equal(result.restart.kind, 'restarted')
    assert.match(result.restart.notice, /Kovo restarted its VM/)
    // The server answers, but nobody is signed in to it.
    assert.match(result.restart.notice, /could not check whether a scan was running/)
    const again = await runtimeFor(ctx, false)[way]()
    assert.deepEqual(again.restart, { kind: 'none' })
    assert.equal(world.events.length, 2)
  })
}

test('macOS: two commands at once restart the sick VM once, and both can use it', async t => {
  const { ctx, world } = mac(t)
  const other = createContext({ ...ctx, stderr: () => {} })
  const results = await Promise.all([ctx, other].map(one => runtimeFor(one, false).ensureRunning()))
  for (const result of results) assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(world.events, ['stop', 'start'])
  assert.deepEqual(results.map(({ restart }) => restart.kind).sort(), ['none', 'restarted'])
})

test('macOS: a VM that does not stop is forced to, and a new start that does not help is reported', async t => {
  const { ctx, world } = mac(t)
  Object.assign(world, { stops: false, heals: false })
  const result = await runtimeFor(ctx, false).ensureRunning()
  assert.equal(result.kind, 'blocked')
  assert.deepEqual(world.events, ['stop', 'kill', 'start'])
  assert.match(
    result.reason,
    /Kovo restarted its VM.*may be lost.*still does not work: .*does not answer/s,
  )
  assert.equal(result.remediation[0].command, 'kovo setup --json')
})

test('macOS: a Docker that answers after a few checks is left alone', async t => {
  const { ctx, world } = mac(t)
  world.from = 5
  const result = await runtimeFor(ctx, false).ensureRunning()
  assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(world.events, [])
})

test('any stack command that restarted the VM says so on stderr', async t => {
  const { ctx, home, stderr } = mac(t)
  await stackRuntime(ctx, resolveStackConfig(ctx, home))
  assert.match(stderr.join(''), /^\[kovo\] .*Kovo restarted its VM.*kovo setup --json/m)
})

// ---- The scans, and what comes back ----

/** What the Kovo server at 127.0.0.1 answers; the sandbox itself must not be asked: it is what does not work. */
function scansOf(t, { health, workspace, signedIn = true, ask = sandboxUse.interruptedScans }) {
  const home = join(mkdtempSync(join(tmpdir(), 'kovo-sick-scans-')), '.kovo')
  t.after(() => rmSync(dirname(home), { recursive: true, force: true }))
  const url = 'http://127.0.0.1:8000'
  if (signedIn) writeSession(home, { url, origin: url, token: sessionToken })
  const ctx = createContext({
    env: {},
    homedir: dirname(home),
    platform: 'linux',
    runner: async cmd => assert.fail(`the engine was asked: ${cmd}`),
    request: async address => (address.endsWith('/health') ? health() : workspace()),
  })
  return ask(ctx, home)
}
/** The server's list of runs, as it goes over the wire. */
const workspaceOf = recentRuns => ({
  status: 200,
  headers: {},
  text: JSON.stringify(encodePayload({ result: { projects: [], recentRuns } }).t),
})
const degraded = () => ({ status: 503, text: JSON.stringify({ status: 'degraded' }) })

test('the server names its unfinished scans also when it says that Docker is down', async t => {
  const recentRuns = [
    { id: 'run-7', status: 'running' },
    { id: 'run-6', status: 'complete' },
  ]
  const ask = runs => scansOf(t, { health: degraded, workspace: () => workspaceOf(runs) })
  assert.deepEqual(await ask(recentRuns), SCAN)
  assert.deepEqual(await ask([]), { kind: 'none' })
})

test('a server that does not answer, or not to this user, is no proof that no scan runs', async t => {
  const workspace = () => assert.fail('nobody is signed in')
  const refused = () => Promise.reject(new Error('refused'))
  assert.equal((await scansOf(t, { health: refused, workspace })).kind, 'unknown')
  assert.equal((await scansOf(t, { health: degraded, workspace, signedIn: false })).kind, 'unknown')
})

test('only a server that says so proves that Docker answers, or that it is dead', async t => {
  const workspace = () => assert.fail('only its health is asked')
  const ask = health =>
    scansOf(t, { health, workspace, signedIn: false, ask: sandboxUse.serverReachesDocker })
  const healthy = () => ({ status: 200, text: JSON.stringify({ status: 'ok' }) })
  assert.equal(await ask(healthy), true)
  assert.equal(await ask(degraded), false)
  // One that is slow does not say it, and one that is not ready does not either.
  assert.equal(await ask(() => Promise.reject(new Error('timed out'))), null)
  assert.equal(await ask(() => ({ status: 503, text: 'starting' })), null)
})

for (const healthy of [true, false]) {
  test(`setup brings Kovo and the lab back after the restart and says it once (server before it: ${healthy ? 'up' : 'down'})`, async t => {
    const h = harness(t)
    const args = ['setup', '--json', '--skip-model-key', '--app-current']
    let up = true
    let labUp = true
    let sick = false
    const notice = 'Kovo restarted its VM, which interrupted run-7.'
    const runtime = h.setup.runtime()
    h.setup.runtime = () => ({
      ...runtime,
      ensureRunning: async () => {
        const restart = sick ? { kind: 'restarted', notice } : { kind: 'none' }
        if (sick) up = labUp = sick = false
        return { ...h.readyRuntime, restart }
      },
    })
    h.setup.checkHealth = async () => ({ ok: up, status: up ? 200 : 0 })
    const { startStack } = h.setup
    h.setup.startStack = async (...rest) => {
      up = true
      return startStack(...rest)
    }
    h.setup.labLive = async () => (labUp ? { kind: 'live' } : { kind: 'down' })
    let restores = 0
    h.setup.labRestore = async () => {
      restores++
      labUp = true
      return { ...(await h.setup.labBoot({}, { ...restoreInput(h) })), warnings: [] }
    }
    assert.equal((await h.cli(args)).data.complete, true)

    sick = true
    up = healthy
    h.calls.length = 0
    const { data, stdout } = await h.cli(['setup', '--json'])
    assert.equal(data.complete, true, stdout)
    assert.equal(data.message.split(notice).length, 2, data.message)
    assert.ok(h.calls.includes('start'), 'the server was started again')
    assert.deepEqual([up, labUp, restores], [true, true, 1])
  })
}

/** What the harness's lab boot checks: the fake restore answers like a boot. */
const restoreInput = h => ({
  repo: h.repo,
  home: h.home,
  engine: { docker: async () => ok() },
  labSource: async () => ({ path: h.repo }),
})
