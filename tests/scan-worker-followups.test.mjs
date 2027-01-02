// @linux-only: one case reads the boot id of a real Linux
// What `kovo setup` and `kovo status` say when scan workers cannot start:
// - status is complete only while the scan worker check that setup remembers still holds, and starts no worker itself;
// - a computer restart is asked for once: when it did not help, setup says what is wrong and names the file;
// - setup restarts Kovo's own Docker by itself when only Kovo's containers run in it, and brings Kovo and the lab back;
// - an engine without CPU limits is Kovo's problem, not the lab file's.
// Hermetic: a fake host, engine and Kovo server, temp dirs, and background jobs that run inline.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness, sessionToken } from './helpers/cli-setup-harness.ts'

const ROOT = resolve(import.meta.dirname, '..')
const load = file => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', file)).href)
const linux = await load('runtime/linux.mjs')
const { probeKvm } = await load('runtime/linux-kvm.mjs')
const { diagnoseFailedUp } = await load('lab-up-failure.mjs')
const { failedUpAnswer } = await import('./helpers/compose-answer.mjs')
const { labBootFixes } = await load('setup-jobs.mjs')
const { scanWorkerReady, scanWorkerRemembered } = await load('scan-worker.mjs')
const { createContext } = await load('util.mjs')
const { sandboxUse } = await load('sandbox-use.mjs')
const { recoverSandbox } = await load('setup-sandbox-gone.mjs')
const { initialSetupState } = await load('setup-state.mjs')
const wire = await load('wire.mjs')

/** The install the update advice is for. */
const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }

const SETUP = ['setup', '--json', '--runtime', 'native', '--skip-model-key', '--app-current']
const AGAIN = ['setup', '--json']
const STATUS = ['status', '--json']
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

// --- status -------------------------------------------------------------------------------------------------------

/** The real check over a fake system Docker and Kovo server; `checks` counts the workers that were started. */
function realCheck() {
  const state = {
    startedAt: 't0',
    image: 'sha256:one',
    engine: 'engine-1 29 systemd {}',
    checks: 0,
  }
  state.answer = { kind: 'started' }
  const answers = {
    ps: () => 'kovo1\n',
    inspect: () => `${state.startedAt}\n`,
    image: () => `${state.image}\n`,
    info: args => (args.at(-1).startsWith('{{.ID}}') ? `${state.engine}\n` : '29\n'),
    '--version': () => 'Docker version 29\n',
    compose: () => '5\n',
  }
  const runner = async (cmd, args) => {
    if (cmd === 'uname') return ok('x86_64\n')
    if (cmd === 'id') return ok('1000\n')
    if (cmd !== 'docker') return failed()
    assert.ok(Object.hasOwn(answers, args[0]), `docker ${args.join(' ')}`)
    return ok(answers[args[0]](args))
  }
  const request = async url => {
    assert.ok(url.includes(wire.serverFnId('checkScanWorker')), url)
    state.checks += 1
    // A server without this function.
    if (state.answer === null) return { status: 404, headers: {}, text: 'no such function' }
    const text = JSON.stringify(wire.encodePayload({ result: state.answer }).t)
    return { status: 200, headers: {}, text }
  }
  const setup = { scanWorkerReady: undefined, scanWorkerRemembered: undefined }
  return { state, overrides: { runner, request, setup } }
}

function assertSentToSetup({ data, envelope }) {
  assert.equal(envelope.status, 'ok')
  assert.equal(data.complete, false, JSON.stringify(data))
  assert.equal(data.next.command, 'kovo setup --json')
  assert.equal(envelope.remediation[0].command, 'kovo setup --json')
  assert.doesNotMatch(data.message, /setup is complete/)
}

test('status is complete with the check setup passed, and starts no scan worker', async t => {
  const h = harness(t)
  const { state, overrides } = realCheck()
  assert.equal((await h.cli(SETUP, overrides)).data.complete, true)
  assert.equal((await h.cli(STATUS, overrides)).data.complete, true)
  assert.equal(state.checks, 1)
})

test('status sends the agent to setup when there is no check, or it was made with something else', async t => {
  const h = harness(t)
  const { state, overrides } = realCheck()
  assert.equal((await h.cli(SETUP, overrides)).data.complete, true)
  const changes = {
    server: () => (state.startedAt = 't1'),
    'worker image': () => (state.image = 'sha256:two'),
    engine: () => (state.engine = 'engine-1 29 none {}'),
    'no check at all': () => rmSync(join(h.home, 'run', 'scan-worker.json')),
  }
  for (const [what, change] of Object.entries(changes)) {
    change()
    const before = state.checks
    assertSentToSetup(await h.cli(STATUS, overrides))
    assert.equal(state.checks, before, `${what}: status started a worker`)
    assert.equal((await h.cli(AGAIN, overrides)).data.complete, true, what)
    assert.equal((await h.cli(STATUS, overrides)).data.complete, true, what)
  }
})

test('status is not complete after a check that failed', async t => {
  const h = harness(t)
  const { state, overrides } = realCheck()
  assert.equal((await h.cli(SETUP, overrides)).data.complete, true)
  state.startedAt = 't1'
  state.answer = { kind: 'failed', detail: 'the container engine did not start it in time' }
  assert.equal((await h.cli(AGAIN, overrides)).data.complete, false)
  const { data } = await h.cli(STATUS, overrides)
  assert.equal(data.complete, false)
  assert.match(data.message, /did not start it in time/)
})

test('a server that is too old for the check: status is complete with the same warning as setup', async t => {
  const h = harness(t)
  assert.equal((await h.cli(SETUP)).data.complete, true)
  const { state, overrides } = realCheck()
  state.answer = null
  const server = { kind: 'nearest_image', imageTag: 'sha-0123abc', imageCommit: '0'.repeat(40) }
  const source = { kind: 'git', ref: 'some-branch', commit: 'f'.repeat(40), server, behind: null }
  const { runner, request } = overrides
  const homedir = resolve(h.home, '..')
  const ctx = {
    ...createContext({ env: {}, homedir, platform: 'linux', runner, request }),
    installSource: () => source,
  }
  const checked = await scanWorkerReady(ctx, h.home, null)
  assert.equal(checked.kind, 'unchecked', JSON.stringify(checked))
  assert.deepEqual(await scanWorkerRemembered(ctx, h.home), checked)
  assert.equal(state.checks, 1)
  await scanWorkerReady(ctx, h.home, null)
  assert.equal(state.checks, 2, 'setup asks again: the server may have been updated')

  const setup = { scanWorkerRemembered: () => scanWorkerRemembered(ctx, h.home) }
  const { data, envelope } = await h.cli(STATUS, { setup })
  assert.equal(data.complete, true)
  assert.deepEqual(
    envelope.warnings.map(({ code }) => code),
    ['scan_worker_unchecked'],
  )
})

// --- a restart that did not help ------------------------------------------------------------------------------------

const RUN_DIR = '/run/user/1000'
const SLICE = '/sys/fs/cgroup/user.slice/user-1000.slice'
const SESSION = `${SLICE}/user@1000.service/cgroup.controllers`
const DROP_INS = '/etc/systemd/system/user@.service.d'
const DROP_IN = `${DROP_INS}/kovo-delegate.conf`
const BOOT_ID = '/proc/sys/kernel/random/boot_id'
const ALL = 'cpuset cpu io memory pids\n'
/** When every file of the fake host last changed, in seconds. */
const CHANGED = 1_000

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-followups-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * A computer without KVM where Kovo's own engine runs as a user service. Like Docker, the engine reads the controllers of the
 * user session once, when it starts. `host.containers` are lines of `docker ps`; stopping the engine ends them.
 */
function fakeHost(t, { session = 'memory pids\n' } = {}) {
  const homedir = tempDir(t)
  const p = linux.linuxPaths(homedir, {})
  const files = new Map([
    ['/run/systemd/system', ''],
    ['/dev/net/tun', ''],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
    ['/sys/fs/cgroup/cgroup.controllers', ALL],
    [SESSION, session],
    [RUN_DIR, ''],
    [`${RUN_DIR}/bus`, ''],
    [SLICE, ''],
    [p.manifest, '{}\n'],
    ...[p.docker, p.compose, p.buildx, p.dockerd, p.dockerdRootless, p.rootlesskit].map(program => [
      program,
      '',
    ]),
    [p.unit, linux.systemdUnit(p, [], {}, [])],
  ])
  const host = {
    limits: null,
    containers: '',
    stops: 0,
    dropIns: [DROP_IN],
    release: '6.1.0',
    stuck: false,
  }
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const start = () => {
    const on = name => !host.stuck && files.get(SESSION).split(/\s+/).includes(name)
    host.limits = { cpu: on('cpu'), memory: on('memory'), pids: on('pids') }
  }
  const systemctl = args => {
    if (args[0] === 'show')
      return ok(
        `FragmentPath=/usr/lib/systemd/system/user@.service\nDropInPaths=${host.dropIns.join(' ')}\n`,
      )
    if (args.includes('is-active')) return host.limits === null ? failed() : ok('active\n')
    if (args.includes('stop')) {
      Object.assign(host, { limits: null, containers: '', stops: host.stops + 1 })
    } else if (args.includes('enable') || args.includes('start')) start()
    return ok()
  }
  const docker = args => {
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (host.limits === null) return failed('Cannot connect to the Docker daemon')
    if (args.includes('ps')) return ok(host.containers)
    if (!args.some(arg => arg.includes('.CgroupDriver'))) return ok('29.0.0\n')
    return ok(
      JSON.stringify({ driver: 'systemd', security: ['name=rootless'], limits: host.limits }),
    )
  }
  const ctx = {
    homedir,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR },
    interactive: false,
    log: () => {},
    notice: event => assert.fail(`unexpected notice ${JSON.stringify(event)}`),
    beforeRestart: async () => () => {},
    sandboxUse: async () => assert.fail('nothing to ask the Kovo server'),
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      readdir: async dir =>
        [...files.keys()].filter(f => f.startsWith(`${dir}/`)).map(f => f.split('/')[3]),
      access: async path => void (await read(path)),
      stat: async path => {
        await read(path)
        return { ctimeMs: CHANGED * 1000 }
      },
      open: read,
      mkdir: async () => {},
      chmod: async () => {},
      writeFile: async (path, text) => void files.set(path, text),
      rename: async (from, to) => {
        files.set(to, files.get(from))
        files.delete(from)
      },
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok(args[0] === '-r' ? `${host.release}\n` : 'x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args)
      if (cmd === 'busctl') return ok('s "0123abcd"\n')
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return ['newuidmap', 'newgidmap', 'nft', 'sudo'].includes(args.at(-1)) ? ok() : failed()
      return [cmd, ...args].includes(p.docker) ? docker(args) : failed()
    },
  }
  /** The computer started `seconds` after the files changed (before them when negative). */
  const boot = seconds => {
    files.set('/proc/stat', `cpu 1 2 3\nbtime ${CHANGED + seconds}\n`)
    files.set(BOOT_ID, `boot-${seconds}\n`)
  }
  boot(-100)
  start()
  return { ctx, files, host, p, boot }
}

test('an overridden systemd setting: one restart, then the file that wins and no restart again', async t => {
  const { ctx, files, host, boot } = fakeHost(t)
  const winner = `${DROP_INS}/zz-site.conf`
  const adds = `${DROP_INS}/zzz-more.conf`
  files
    .set(DROP_IN, '[Service]\nDelegate=cpu cpuset io memory pids\n')
    .set(winner, '[Service]\nDelegate=\nDelegate=memory pids\n')
    .set(adds, '[Service]\nDelegate=memory\n')
  host.dropIns = [`${DROP_INS}/10-early.conf`, DROP_IN, winner, adds]
  files.set(host.dropIns[0], '[Service]\nDelegate=no\n')

  const before = await linux.install(ctx)
  assert.equal(before.kind, 'blocked')
  assert.match(before.remediation[0].title, /^Restart this computer/)

  boot(100)
  for (let call = 0; call < 2; call++) {
    const after = await linux.install(ctx)
    assert.equal(after.kind, 'blocked')
    assert.match(after.reason, /^Scans cannot run on this computer as it is: /)
    assert.ok(after.reason.includes(`the systemd setting in ${winner} overrides it`), after.reason)
    assert.ok(after.remediation[0].title.includes(winner), after.remediation[0].title)
    assert.ok(!after.remediation.some(({ title }) => /restart/i.test(title)), JSON.stringify(after))
  }
})

test("a file of the same name for this one user replaces Kovo's, and an unknown winner lists the files", async t => {
  const { ctx, files, host, boot } = fakeHost(t)
  files.set(DROP_IN, '')
  boot(100)
  const own = '/etc/systemd/system/user@1000.service.d/kovo-delegate.conf'
  host.dropIns = [own]
  assert.ok((await linux.install(ctx)).reason.includes(`setting in ${own} overrides`))

  const other = `${DROP_INS}/50-memory.conf`
  host.dropIns = [other, DROP_IN]
  files.set(other, '[Service]\nMemoryMax=4G\n')
  const unknown = await linux.install(ctx)
  assert.ok(unknown.reason.includes(other), unknown.reason)
  assert.match(
    unknown.remediation[0].title,
    /systemctl cat user@1000\.service .*DisableControllers=/,
  )
})

test('an engine that still has no limits after a new start: one restart request, new again once it worked', async t => {
  const { ctx, files, host, boot } = fakeHost(t, { session: ALL })
  const install = async () => {
    host.limits = { cpu: false, memory: true, pids: true }
    return linux.install(ctx)
  }
  host.stuck = true
  for (let call = 0; call < 2; call++)
    assert.equal((await install()).remediation[0].title, 'Restart this computer')
  boot(100)
  for (let call = 0; call < 2; call++) {
    const after = await install()
    assert.match(after.reason, /^Scans cannot run on this computer as it is: .*did not help/)
    assert.doesNotMatch(after.remediation[0].title, /restart/i)
  }
  host.stuck = false
  assert.equal((await install()).kind, 'ready')
  assert.ok(![...files.keys()].some(file => file.includes('restart-asked')))
  host.stuck = true
  assert.equal((await install()).remediation[0].title, 'Restart this computer')
})

test('the old kernel starts again after an update: no second restart request', async t => {
  const { ctx, files, host, boot } = fakeHost(t, { session: ALL })
  host.limits = null
  files.delete('/dev/net/tun')
  files.set('/lib/modules', '').set('/lib/modules/6.2.0/modules.dep', '')
  assert.match((await linux.install(ctx)).remediation[0].title, /^Restart the computer/)
  boot(100)
  const after = await linux.install(ctx)
  assert.equal(after.kind, 'blocked')
  assert.match(after.reason, /still starts the kernel 6\.1\.0/)
  assert.doesNotMatch(after.remediation[0].title, /^Restart/)
})

test('the optional KVM advice does not ask for a restart that already happened', async t => {
  const { ctx, files, boot } = fakeHost(t)
  files.set('/proc/cpuinfo', 'flags\t\t: fpu vmx\n').set('/lib/modules', '')
  assert.match((await probeKvm(ctx)).reason, /restart the computer, then run/)
  boot(100)
  assert.match((await probeKvm(ctx)).reason, /also after a restart\.$/)
})

test('something that still answers after the restart is named, not restarted away again', async t => {
  if (process.platform !== 'linux') return t.skip('reads the boot id of a real Linux')
  const homedir = tempDir(t)
  const home = join(homedir, '.kovo')
  const run = join(home, 'run')
  mkdirSync(run, { recursive: true })
  const done = {
    status: 'done',
    at: '2026-01-01T00:00:00Z',
    details: { engine: 'kovo-rootless-docker' },
  }
  const state = initialSetupState(0)
  state.runtime = { setting: 'native', engine: 'native' }
  for (const step of ['preflight', 'runtime', 'start']) state.steps[step] = done
  const ctx = { homedir, platform: 'linux', env: {}, now: () => 0 }
  const recover = async () => {
    const deps = { checkHealth: async () => ({ ok: true }) }
    const install = async () => assert.fail('nothing to install')
    return (await recoverSandbox(ctx, home, state, deps, install, () => {})).result.reason
  }
  assert.match(await recover(), /Restart this computer/)
  assert.match(await recover(), /Restart this computer/)
  writeFileSync(join(run, 'restart-asked-sandbox-files'), 'an earlier boot\n')
  const after = await recover()
  assert.match(after, /still answers at http:\/\/127\.0\.0\.1:8000, also after a restart/)
  assert.doesNotMatch(after, /Restart this computer/)
})

// --- the engine has to start again ------------------------------------------------------------------------------------

const KOVO = 'c1|kovo|\nc2|kovo|\nc3|kovo-lab-repo-0123abcd|\n'
const NO_SCAN = { kind: 'none' }

/** An engine that started before the computer allowed CPU limits, with `containers` in it. */
function outdatedEngine(t, containers, scans) {
  const fake = fakeHost(t)
  fake.files.set(DROP_IN, '').set(SESSION, ALL)
  fake.host.containers = containers
  const notices = []
  fake.ctx.notice = event => notices.push(event)
  fake.ctx.sandboxUse = async () => ({ project: 'kovo', scans })
  return { ...fake, notices }
}

test("only Kovo's containers run and no scan: the engine starts again by itself and says so first", async t => {
  const { ctx, host, notices } = outdatedEngine(t, KOVO, NO_SCAN)
  assert.equal((await linux.install(ctx)).kind, 'ready')
  assert.deepEqual([host.stops, host.limits.cpu], [1, true])
  assert.deepEqual(notices, [{ kind: 'engine_restarting', names: 'CPU' }])
})

test('a scan, an unknown answer or a foreign container: the engine is not stopped, and setup asks', async t => {
  const unfinished = { kind: 'unfinished', ids: ['run-1'] }
  const cases = [
    [
      `${KOVO}c4||run-1\n`,
      unfinished,
      /A scan has not finished \(run-1\)/,
      /wait until the scan has finished/,
    ],
    [KOVO, unfinished, /A scan has not finished/, /kovo runs stop/],
    [
      KOVO,
      { kind: 'unknown', reason: 'not signed in' },
      /not signed in/,
      /When no scan is running, run `systemctl/,
    ],
    [`${KOVO}c4||\n`, NO_SCAN, /not Kovo's/, /When no scan is running, run `systemctl/],
    [`${KOVO}c4|shop|\n`, NO_SCAN, /not Kovo's/, /When no scan is running, run `systemctl/],
  ]
  for (const [containers, scans, reason, title] of cases) {
    const { ctx, host, notices } = outdatedEngine(t, containers, scans)
    const asked = await linux.install(ctx)
    assert.equal(asked.kind, 'blocked')
    assert.match(asked.reason, reason)
    assert.match(asked.remediation[0].title, title)
    assert.equal(asked.remediation.at(-1).command, 'kovo setup --json')
    assert.deepEqual([host.stops, notices], [0, []])
  }
})

/** A finished setup on native Docker whose engine lost its CPU limit; its restart stops Kovo and the lab. */
async function outdatedSetup(t, { runs = [] } = {}) {
  const h = harness(t)
  assert.equal((await h.cli(SETUP)).data.complete, true)
  h.calls.length = 0
  const engine = outdatedEngine(t, KOVO, NO_SCAN)
  const world = { kovo: true, lab: true, labels: [] }
  const { exec } = engine.ctx
  engine.ctx.exec = async (cmd, args) => {
    if (cmd === 'systemctl' && args.includes('stop')) world.kovo = world.lab = false
    return exec(cmd, args)
  }
  const limited = () => engine.host.limits?.cpu === true
  Object.assign(h.setup, {
    runtime: ctx => ({
      install: () => {
        const notice = event => {
          world.labels.push(event.kind)
          ctx.onRuntimeNotice(event)
        }
        return linux.install({ ...engine.ctx, notice, sandboxUse: ctx.sandboxUse })
      },
      detect: async () => h.readyRuntime,
      ensureRunning: async () => h.readyRuntime,
    }),
    checkHealth: async () => (world.kovo ? { ok: true, status: 200 } : { ok: false, status: 0 }),
    startStack: async () => {
      h.calls.push('start')
      world.kovo = true
      return { config: { url: h.localUrl, origin: h.localUrl } }
    },
    labLive: async () =>
      world.lab ? { kind: 'live' } : { kind: 'down', reason: 'its containers exited' },
    labRestore: async () => {
      h.calls.push('lab_restore')
      world.lab = true
      const lists = { blockedHosts: [], baseImageRegistries: [], vendors: [], warnings: [] }
      const services = [{ name: 'web', healthy: true }]
      const buildHosts = { kind: 'not_built' }
      return {
        kind: 'ready',
        origin: 'http://web:3000',
        projectId: 'project-1',
        services,
        buildHosts,
        ...lists,
      }
    },
    scanWorkerReady: async () =>
      limited()
        ? { kind: 'started' }
        : { kind: 'limits_off', reason: 'the engine cannot limit: CPU' },
  })
  // The server's answer about scans.
  h.setup.sandboxUse = sandboxUse
  const text = JSON.stringify(wire.encodePayload({ result: { projects: [], recentRuns: runs } }).t)
  const request = async url => ({
    status: 200,
    headers: {},
    text: url.endsWith('/health') ? 'ok' : text,
  })
  const setup = () => h.cli(AGAIN, { request, env: { KOVO_TOKEN: sessionToken } })
  return { ...h, engine, world, limited, runSetup: setup }
}

for (const [found, engineLimits] of [
  ['by the scan worker check', async () => ({ kind: 'unreported' })],
  ['before the lab is looked at', null],
]) {
  test(`one setup call restarts the engine and brings Kovo and the lab back (found ${found})`, async t => {
    const h = await outdatedSetup(t)
    h.setup.engineLimits =
      engineLimits ?? (async () => (h.limited() ? { kind: 'on' } : { kind: 'off', off: ['cpu'] }))
    const { data, stdout, stderr } = await h.runSetup()
    assert.equal(data.complete, true, stdout)
    assert.match(
      data.message,
      /^Kovo restarted its Docker engine so that it can limit containers\./,
    )
    assert.match(stderr, /Kovo restarted its Docker engine/)
    assert.deepEqual(h.world.labels, ['engine_restarting'])
    assert.equal(h.engine.host.stops, 1)
    assert.deepEqual([h.world.kovo, h.world.lab], [true, true])
    assert.deepEqual(h.calls, ['start', 'lab_restore'], 'the normal recovery job, once')
    assert.equal((await h.runSetup()).data.complete, true)
    assert.equal(h.engine.host.stops, 1)
  })
}

test('the same with a running scan: setup asks and stops nothing', async t => {
  const h = await outdatedSetup(t, { runs: [{ id: 'run-1', status: 'running' }] })
  const { data, envelope } = await h.runSetup()
  assert.equal(data.complete, false)
  assert.equal(envelope.status, 'env_missing')
  assert.match(data.message, /A scan has not finished \(run-1\)/)
  assert.equal(envelope.remediation[0].command, null)
  assert.equal(h.engine.host.stops, 0)
  assert.deepEqual([h.world.kovo, h.world.lab, h.calls], [true, true, []])
})

// --- the lab file ---------------------------------------------------------------------------------------------------

/** The diagnosis of a failed `compose up` of `web` with `service`, on an engine that reports `limits`. */
async function failedUp(t, service, limits, stderr) {
  const reported = JSON.stringify({ cpu: true, memory: true, pids: true, ...limits })
  const engine = {
    kovoProject: 'kovo',
    docker: async args => (args[0] === 'info' ? ok(reported) : ok()),
  }
  const model = { services: { web: { image: 'app-a', ...service }, db: { image: 'app-a' } } }
  return diagnoseFailedUp(INSTALL, engine, {
    attempt: 'boot',
    home: tempDir(t),
    repo: tempDir(t),
    shown: '.kovo/lab.compose.yml',
    model,
    override: '',
    lab: async () => ok(),
    up: await failedUpAnswer(stderr, 'p', model),
    saved: null,
    boot: { project: 'p', before: { kind: 'known', rows: [] } },
    secrets: { lab: [], clerk: [], clerkFrom: '' },
    signIn: { kind: 'off' },
    supabase: { kind: 'off' },
  })
}

const REFUSED = ' Container p-web-1 Creating\nError response from daemon: '

test('a lab file with cpus on an engine without CPU limits is fixed by Kovo, whatever Docker says', async t => {
  const deployed = { deploy: { resources: { limits: { cpus: '0.5' } } } }
  for (const service of [{ cpus: 0.5 }, deployed])
    for (const text of ['NanoCPUs can not be set', 'words of another Docker version']) {
      const why = await failedUp(t, service, { cpu: false }, `${REFUSED}${text}`)
      assert.equal(why.fixBy, 'kovo')
      assert.deepEqual(
        why.services.map(({ name }) => name),
        ['web'],
      )
      assert.match(why.hint, /not a mistake in the lab file/)
      assert.doesNotMatch(why.hint, /Fix web/)
      const [first] = labBootFixes({ kind: 'failed', ...why })
      assert.equal(first.command, 'kovo setup --json')
    }
})

test('the lab file keeps the blame when the engine has CPU limits, or the lab asks for none', async t => {
  const text = `${REFUSED}NanoCPUs can not be set`
  assert.equal((await failedUp(t, { cpus: 64 }, {}, text)).fixBy, 'compose_file')
  assert.equal((await failedUp(t, {}, { cpu: false }, text)).fixBy, 'compose_file')
})

// --- the installer ----------------------------------------------------------------------------------------------------

test('the installer says how large each slow download is before it starts', () => {
  const script = readFileSync(join(ROOT, 'install', 'install.sh'), 'utf8')
  const sizes = [...script.matchAll(/^NODE_MB_(\w+)='(\d+)'$/gm)].map(([, name]) => name)
  assert.deepEqual(
    sizes,
    [...script.matchAll(/^NODE_SHA256_(\w+)='/gm)].map(([, name]) => name),
  )
  assert.match(script, /^say "downloading Node\.js [^\n]*\$\{NODE_MB\} MB[^\n]*\nfetch /m)
  assert.match(script, /^ *say "downloading Kovo CLI [^\n]*\$\{CLI_SOURCE_MB\} MB[^\n]*\n *fetch /m)
})
