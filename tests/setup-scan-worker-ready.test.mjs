// `kovo setup` says "ready" only when a scan worker can really start. Every scan worker runs with CPU, memory and pids limits:
// - on Linux, systemd often gives a normal user no `cpu` controller: Kovo's one root script allows it, and the engine starts
//   again to use it;
// - where limits cannot work, setup says that scans cannot run and why;
// - before "ready", the server starts one real scan worker; a pass is remembered until the engine or the image changes.
// Hermetic: a fake host, engine and Kovo server. The root script's own step runs in a real shell on a temp dir.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const linux = await load('runtime/linux.mjs')
const { hostFixes } = await load('runtime/linux-root-fixes.mjs')
const { runCli } = await load('cli.mjs')
const wire = await load('wire.mjs')
const { writeSession } = await load('rpc.mjs')

const IDENT = { user: 'ana', uid: '1000' }
const RUN_DIR = '/run/user/1000'
const SLICE = '/sys/fs/cgroup/user.slice/user-1000.slice'
const COMPUTER = '/sys/fs/cgroup/cgroup.controllers'
const SESSION = `${SLICE}/user@1000.service/cgroup.controllers`
const DROP_IN = '/etc/systemd/system/user@.service.d/kovo-delegate.conf'
const ALL = 'cpuset cpu io memory hugetlb pids rdma misc\n'
const CGROUPFS = 'native.cgroupdriver=cgroupfs'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-scan-worker-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * A host with KVM ruled out and Kovo's engine downloaded. Like Docker, the engine reads the controllers of the user session
 * once, when it starts, and reports every limit as off when it runs without the systemd session.
 */
function fakeHost(t, { computer = ALL, session = 'memory pids\n', bus = true, tools = [] } = {}) {
  const homedir = tempDir(t)
  const p = linux.linuxPaths(homedir, {})
  const files = new Map([
    ['/run/systemd/system', ''],
    ['/dev/net/tun', ''],
    ['/etc/subuid', 'ana:100000:65536\n'],
    ['/etc/subgid', 'ana:100000:65536\n'],
    ['/etc/os-release', 'ID=rocky\nID_LIKE="rhel centos fedora"\n'],
    [RUN_DIR, ''],
    [SLICE, ''],
    [p.manifest, '{}\n'],
    ...[p.docker, p.compose, p.buildx, p.dockerd, p.dockerdRootless, p.rootlesskit].map(program => [
      program,
      '',
    ]),
  ])
  if (computer !== null) files.set(COMPUTER, computer)
  if (session !== null) files.set(SESSION, session)
  if (bus) files.set(`${RUN_DIR}/bus`, '')
  const commands = ['newuidmap', 'newgidmap', 'nft', 'dnf', 'sudo', ...tools]
  const host = { engine: null, containers: '', starts: 0, stops: 0 }
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const startEngine = () => {
    const driver = files.get(p.unit)?.includes(CGROUPFS) ? 'none' : 'systemd'
    const given = (files.get(SESSION) ?? '').split(/\s+/)
    const on = name => driver === 'systemd' && given.includes(name)
    host.engine = { driver, limits: { cpu: on('cpu'), memory: on('memory'), pids: on('pids') } }
    host.starts += 1
  }
  const systemctl = args => {
    if (args.includes('dbus.socket')) return args.includes('show') ? ok('loaded\n') : failed()
    if (args.includes('is-active')) return host.engine === null ? failed() : ok('active\n')
    if (args.includes('stop')) {
      host.engine = null
      host.stops += 1
    } else if (args.includes('enable') || args.includes('start')) startEngine()
    return ok()
  }
  const docker = args => {
    if (args.includes('--version')) return ok('Docker version 29.0.0\n')
    if (host.engine === null) return failed('Cannot connect to the Docker daemon')
    if (args.includes('ps')) return ok(host.containers)
    if (args.some(arg => arg.includes('.CgroupDriver')))
      return ok(JSON.stringify({ ...host.engine, security: ['name=rootless'] }))
    return ok('29.0.0\n')
  }
  const ctx = {
    homedir,
    beforeRestart: async () => () => {},
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR },
    interactive: false,
    log: () => {},
    sleep: async () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      readFile: read,
      readdir: read,
      access: async path => void (await read(path)),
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
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'systemctl') return systemctl(args)
      if (cmd === 'busctl') return bus ? ok('s "0123abcd"\n') : failed('Connection refused')
      if (cmd === 'sh' && args[1] === 'command -v "$1"')
        return commands.includes(args.at(-1)) ? ok() : failed()
      return [cmd, ...args].includes(p.docker) ? docker(args) : failed()
    },
  }
  return { ctx, files, host, p, commands }
}

test('no cpu controller for the user session: one root script allows it, together with the other changes', async t => {
  const { ctx, files, p, commands } = fakeHost(t)
  commands.splice(commands.indexOf('nft'), 1)
  const asked = await linux.install(ctx)
  assert.equal(asked.kind, 'needs_human', JSON.stringify(asked))
  const changes = asked.script.changes.map(({ change }) => change)
  assert.equal(changes.length, 2, changes.join('; '))
  assert.match(changes[0], /installs nftables/)
  assert.match(changes[1], /lets user sessions limit their containers \(CPU; a systemd setting\)/)
  assert.equal(asked.script.changes[1].undo, `delete ${DROP_IN}`)
  assert.match(asked.reason, /systemd does not let your user session limit containers \(CPU\)/)

  // The step itself, in a real shell, on a temp dir instead of /etc.
  const dir = tempDir(t)
  const script = files.get(p.enableScript)
  assert.equal(spawnSync('sh', ['-n'], { input: script }).status, 0)
  const step = script.slice(script.indexOf('mkdir -p')).replaceAll('/etc/systemd/system', dir)
  const shell = spawnSync('sh', ['-eu'], {
    input: `systemctl() { echo "$@"; }\n${step}`,
    encoding: 'utf8',
  })
  assert.equal(shell.status, 0, shell.stderr)
  assert.equal(
    shell.stdout,
    'daemon-reload\nKovo: done. Go back to your coding agent. (No agent? Run kovo setup again.)\n',
  )
  assert.equal(
    readFileSync(join(dir, 'user@.service.d', 'kovo-delegate.conf'), 'utf8'),
    '[Service]\nDelegate=cpu cpuset io memory pids\n',
  )
})

test('no step when the session has the controllers, or when the cgroup files say nothing', async t => {
  const none = { kind: 'fixes', reasons: [], steps: [] }
  for (const given of [{ session: ALL }, { computer: null }, { session: null }])
    assert.deepEqual(await hostFixes(fakeHost(t, given).ctx, IDENT), none, JSON.stringify(given))
  const { ctx } = fakeHost(t, { session: ALL })
  assert.equal((await linux.install(ctx)).kind, 'ready')
})

test('a computer without the cpu controller: setup says scans cannot run, and asks for no root script', async t => {
  const { ctx, host } = fakeHost(t, { computer: 'memory pids\n' })
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.match(result.reason, /^Scans cannot run on this computer as it is: .*CPU/)
  assert.equal('script' in result, false)
  assert.equal(host.starts, 0)
})

test('an engine that started before the fix starts again by itself, but never under running containers', async t => {
  const idle = fakeHost(t)
  idle.ctx.exec('systemctl', ['--user', 'start'])
  idle.files.set(idle.p.unit, linux.systemdUnit(idle.p, [], {}, []))
  assert.equal((await linux.install(idle.ctx)).kind, 'needs_human')
  idle.files.set(DROP_IN, '').set(SESSION, ALL) // the user ran the script
  assert.equal((await linux.install(idle.ctx)).kind, 'ready')
  assert.deepEqual([idle.host.stops, idle.host.starts], [1, 2])
  assert.equal(idle.host.engine.limits.cpu, true)

  const busy = fakeHost(t)
  busy.ctx.exec('systemctl', ['--user', 'start'])
  busy.files.set(DROP_IN, '').set(SESSION, ALL)
  busy.host.containers = '0123abcd\n'
  const blocked = await linux.install(busy.ctx)
  assert.equal(blocked.kind, 'blocked')
  assert.match(
    blocked.reason,
    /Scans cannot run until it starts again\. Containers are running in it/,
  )
  assert.match(blocked.remediation[0].title, /systemctl --user stop kovo-docker\.service/)
  assert.equal(busy.host.stops, 0)
})

test('the setting is there but this computer did not apply it: restart, not the same script again', async t => {
  const { ctx, files } = fakeHost(t)
  files.set(DROP_IN, '')
  const result = await linux.install(ctx)
  assert.equal(result.kind, 'blocked')
  assert.match(result.remediation[0].title, /^Restart this computer/)
})

test('an engine without the systemd user session runs, but setup never calls it ready', async t => {
  const { ctx, host } = fakeHost(t, { session: ALL, bus: false })
  const result = await linux.install(ctx)
  assert.equal(host.engine.driver, 'none', 'the fallback without container limits')
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.match(
    result.reason,
    /^Scans cannot run on this computer as it is: .*systemd user session.*CPU, memory/,
  )
})

test('kovo uninstall --purge takes the systemd setting back', async t => {
  const { ctx, files, p } = fakeHost(t)
  files.set(DROP_IN, '')
  const { rootFollowUp } = await linux.cleanup(ctx, { purge: true })
  assert.deepEqual(rootFollowUp.leftovers, [DROP_IN])
  assert.match(
    files.get(p.uninstallRootScript),
    new RegExp(`^rm -f ${DROP_IN}\nsystemctl daemon-reload`, 'm'),
  )
})

const SETUP = ['setup', '--json', '--runtime', 'native', '--skip-model-key', '--app-current']

for (const [worker, status, message] of [
  [
    { kind: 'failed', reason: 'the container engine did not start it in time' },
    'env_missing',
    /not complete: a scan worker did not start.*in time/,
  ],
  [
    { kind: 'refused', reason: 'worker image is not on the engine' },
    'env_missing',
    /Scans cannot run on this computer as it is: .*image/,
  ],
  [
    { kind: 'limits_off', reason: 'the engine cannot limit: CPU' },
    'env_missing',
    /Scans cannot run on this computer as it is: .*CPU/,
  ],
]) {
  test(`setup is not complete when the scan worker check says ${worker.kind}, also after it was complete`, async t => {
    const h = harness(t)
    const setup = { scanWorkerReady: async () => worker }
    const first = await h.cli(SETUP, { setup })
    assert.equal(first.data.complete, false, JSON.stringify(first.data))
    assert.equal(first.envelope.status, status)
    assert.match(first.data.message, message)
    assert.deepEqual(first.data.pending, ['ready'])

    assert.equal((await h.cli(['setup', '--json'])).data.complete, true)
    const later = await h.cli(['setup', '--json'], { setup })
    assert.equal(later.data.complete, false)
    assert.match(later.data.message, message)
    assert.equal((await h.cli(['status', '--json'])).data.complete, false)
  })
}

test('limits off on this Linux machine: setup answers with the root script, not only with the fact', async t => {
  const h = harness(t)
  const changes = [{ change: 'lets user sessions limit their containers', undo: 'delete the file' }]
  const asked = {
    kind: 'needs_human',
    reason: 'The sandbox needs a one-time system change: CPU limits.',
    action: 'Run `sudo sh enable-sandbox.sh`, then run `kovo setup --json`.',
    resumeCommand: 'kovo setup --json',
    later: [],
    script: { changes },
  }
  assert.equal((await h.cli(SETUP)).data.complete, true)
  const runtime = () => ({ ...h.setup.runtime(), install: async () => asked })
  const setup = { runtime, scanWorkerReady: async () => ({ kind: 'limits_off', reason: 'no CPU' }) }
  const result = await h.cli(['setup', '--json'], { setup })
  assert.equal(result.envelope.status, 'needs_human')
  assert.equal(result.data.complete, false)
  assert.match(result.data.message, /one-time system change/)
  assert.deepEqual(result.data.sandboxScript, { changes })
})

/** The real check over a fake system Docker and Kovo server; `state` is what they report, `checks` counts started workers. */
function realCheck(answer = { kind: 'started' }) {
  const engine = 'engine-1 29 systemd {}'
  const state = { startedAt: 't0', image: 'sha256:one', engine, checks: 0, commands: [], answer }
  const docker = args => {
    switch (args[0]) {
      case 'ps':
        return ok('kovo1\n')
      case 'inspect':
        return ok(`${state.startedAt}\n`)
      case 'image':
        return ok(`${state.image}\n`)
      case 'info':
        return ok(args.at(-1).startsWith('{{.ID}}') ? `${state.engine}\n` : '29\n')
      case '--version':
      case 'compose':
        return ok('Docker version 29\n')
      default:
        return assert.fail(`docker ${args.join(' ')}`)
    }
  }
  const runner = async (cmd, args) => {
    if (cmd === 'git') return failed('not a git repository')
    state.commands.push(cmd)
    if (cmd === 'uname') return ok('x86_64\n')
    if (cmd === 'id') return ok('1000\n')
    return cmd === 'docker' ? docker(args) : failed()
  }
  const request = async url => {
    assert.ok(url.includes(wire.serverFnId('checkScanWorker')), url)
    state.checks += 1
    return {
      status: 200,
      headers: {},
      text: JSON.stringify(wire.encodePayload({ result: state.answer }).t),
    }
  }
  return { state, overrides: { runner, request, setup: { scanWorkerReady: undefined } } }
}

test('a passed check is remembered, and repeated after an engine restart or with another worker image', async t => {
  const h = harness(t)
  const { state, overrides } = realCheck()
  const call = async (more = {}) => {
    const { data } = await h.cli(['setup', '--json'], { ...overrides, ...more })
    assert.equal(data.complete, true, JSON.stringify(data))
    return state.checks
  }
  assert.equal((await h.cli(SETUP, overrides)).data.complete, true)
  assert.equal(state.checks, 1)
  state.commands = []
  assert.equal(await call(), 1, 'remembered')
  assert.ok(!state.commands.includes('uname'), 'without looking for the engine again')
  state.startedAt = 't1' // an engine restart starts the server's container again
  assert.equal(await call(), 2)
  assert.equal(await call(), 2)
  state.engine = 'engine-1 29 none {}' // an engine that kept its containers over its own restart
  assert.equal(await call(), 3)
  state.image = 'sha256:two'
  assert.equal(await call(), 4)
  assert.equal(await call({ env: { KOVO_WORKER_IMAGE: 'example.test/worker:other' } }), 5)
})

test('a finished setup that a live proof confirms asks the engine nothing about scan workers', async t => {
  const h = harness(t)
  const { state, overrides } = realCheck()
  assert.equal((await h.cli(SETUP, overrides)).data.complete, true)
  state.commands = []
  const proven = server => ({ ...h.setup.liveProof, holds: async () => true, server: () => server })
  const setup = { ...overrides.setup, liveProof: proven('kovo1 t0') }
  assert.equal((await h.cli(['setup', '--json'], { ...overrides, setup })).data.complete, true)
  assert.deepEqual([state.commands, state.checks], [[], 1])
})

test('a failed check is never remembered', async t => {
  const h = harness(t)
  const detail = 'CONTAINER_LIMITS_UNSUPPORTED: the engine cannot limit: CPU (--cpus)'
  const { state, overrides } = realCheck({
    kind: 'refused',
    code: 'CONTAINER_LIMITS_UNSUPPORTED',
    detail,
  })
  for (const checks of [1, 2]) {
    const { data } = await h.cli(checks === 1 ? SETUP : ['setup', '--json'], overrides)
    assert.equal(data.complete, false)
    assert.match(
      data.message,
      /Scans cannot run on this computer as it is: the engine cannot limit: CPU/,
    )
    assert.doesNotMatch(data.message, /CONTAINER_LIMITS_UNSUPPORTED/)
    assert.equal(state.checks, checks)
  }
  state.answer = { kind: 'started' }
  assert.equal((await h.cli(['setup', '--json'], overrides)).data.complete, true)
})

/** `kovo doctor` over an engine with these limits and a server that answers the check with `worker`. */
async function doctor(t, { limits, worker, platform = 'linux' }) {
  const home = tempDir(t)
  mkdirSync(join(home, 'run'))
  writeSession(home, { url: 'http://127.0.0.1:8000', token: 'b'.repeat(64) })
  writeFileSync(join(home, 'docker.sock'), '')
  let stdout = ''
  await runCli(['doctor', '--dir', home, '--json'], {
    env: { DOCKER_HOST: `unix://${home}/docker.sock`, XDG_RUNTIME_DIR: home },
    homedir: home,
    nodeVersion: '24.1.0',
    platform,
    runner: async (cmd, args) => {
      if (args.some(arg => arg.includes('.CgroupDriver')))
        return ok(JSON.stringify({ driver: 'systemd', security: ['name=seccomp'], limits }))
      return cmd === 'id' ? ok('1000\n') : ok('29.0.0\n')
    },
    request: async url => ({
      status: 200,
      headers: {},
      text: url.endsWith('/health')
        ? 'ok'
        : JSON.stringify(wire.encodePayload({ result: worker }).t),
    }),
    stdout: line => (stdout += line),
    stderr: () => {},
  })
  const { data } = JSON.parse(stdout)
  return id => data.checks.find(check => check.id === id)
}

test('doctor reads the limits the engine reports and starts a scan worker, on every OS', async t => {
  const on = { cpu: true, memory: true, pids: true }
  for (const platform of ['linux', 'darwin']) {
    const good = await doctor(t, { limits: on, worker: { kind: 'started' }, platform })
    assert.equal(good('container-limits').status, 'PASS')
    assert.equal(good('scan-worker').status, 'PASS')

    const detail = 'CONTAINER_LIMITS_UNSUPPORTED: no CPU limit'
    const worker = { kind: 'refused', code: 'CONTAINER_LIMITS_UNSUPPORTED', detail }
    const bad = await doctor(t, { limits: { ...on, cpu: false }, worker, platform })
    for (const id of ['container-limits', 'scan-worker']) {
      assert.equal(bad(id).status, 'FAIL', id)
      assert.equal(bad(id).required, true, id)
      assert.match(bad(id).hint, /kovo setup --json/)
    }
    assert.match(bad('container-limits').detail, /cannot limit: CPU\./)
  }
})
