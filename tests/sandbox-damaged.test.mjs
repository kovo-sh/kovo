// Kovo gets out of a damaged sandbox by itself. Proven damage is set aside under a name that every surface says, and the next
// setup makes a new sandbox; a start that fails for any other reason touches nothing. Programs that are gone are installed
// again on the data that is there. Hermetic: real files in a temp home, a real `sh` for the launcher, and fake commands.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import { dockerDownCheck, hostNeeds, refusalOf } from '../packages/cli/src/doctor-engine-down.mjs'
import { reinstallCommand } from '../packages/cli/src/install-behind.mjs'
import * as linux from '../packages/cli/src/runtime/linux.mjs'
import { createVmRuntime, VM_PORTS } from '../packages/cli/src/runtime/linux-vm-runtime.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { managedEngineError } from '../packages/cli/src/stack-engine.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { parseAgentEnvelope } from '../src/shared/agent-contract/envelope.ts'
import { harness } from './helpers/cli-setup-harness.ts'
import {
  computer,
  fail,
  ok,
  sleep,
  started,
  tempHome,
  withData,
} from './helpers/kovo-vm-computer.mjs'
import { entry, tgz } from './helpers/tar-fixture.mjs'

const SETUP = ['setup', '--json', '--skip-model-key', '--app-current']
const DAMAGED = 'not a disk any more'

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/** Kovo's VM as `kovo setup` drives it, on the fake computer. `programs`: Kovo's docker, compose and buildx run. */
function vmRuntime(pc, { programs = true } = {}) {
  const runtime = createVmRuntime({
    ...VM_PORTS,
    ensureVmArtifacts: async () => pc.artifacts,
    clientsInstalled: async () => programs,
    installClients: async () => {},
    net: () => pc.ctx.net,
    size: () => ({ cpus: 2, memoryMb: 2048, diskGb: 64 }),
  })
  const host = { ...pc.ctx, notice: () => {} }
  return {
    install: () => runtime.install(host),
    ensureRunning: () => runtime.ensureRunning(host),
    detect: () => runtime.detect(host),
  }
}

// ---- A damaged VM disk

for (const [what, lost] of Object.entries({
  'its record': [],
  'no record': ['provisioned'],
  'no small file at all': ['provisioned', 'instance', 'sshKey', 'sshPub'],
})) {
  test(`a disk that cannot be read, with ${what}: kept and named, and the next run makes a new one`, async t => {
    const pc = await withData(t)
    for (const file of lost) rmSync(pc.p[file])
    writeFileSync(pc.p.disk, DAMAGED)
    const told = await pc.start()
    assert.equal(told.kind, 'failed')
    const [kept] = pc.kept()
    assert.ok(told.reason.includes(join(pc.p.vm, kept)), told.reason)
    assert.match(told.reason, /Run setup again to make a new, empty one/)
    assert.equal(readFileSync(join(pc.p.vm, kept), 'utf8'), DAMAGED)
    assert.equal(pc.world.creates, 1, 'the user is told before a new disk is made')

    await started(pc)
    assert.equal(pc.world.creates, 2)
    assert.deepEqual(pc.kept(), [kept])
  })
}

test('a disk that QEMU marked as corrupt is set aside too', async t => {
  const pc = await withData(t)
  pc.world.qemu = fail('qcow2: Image is corrupt; cannot be opened read/write')
  pc.world.info = ok('file format: qcow2\nFormat specific information:\n    corrupt: true\n')
  assert.match((await pc.start()).reason, /marked as corrupt/)
  assert.equal(pc.kept().length, 1)
})

const NO_PROOF = {
  'the disk reads well': () => {},
  'qemu-img was ended before it answered': pc => (pc.world.info = fail('')),
  'qemu-img does not run': pc => (pc.world.qemuImg = false),
  'the disk cannot be opened': pc => {
    const { open } = pc.ctx.fs
    pc.ctx.fs.open = async (path, flags) => {
      if (path === pc.p.disk) throw Object.assign(new Error('denied'), { code: 'EACCES' })
      return open(path, flags)
    }
  },
}
for (const [what, arrange] of Object.entries(NO_PROOF)) {
  test(`QEMU does not start and ${what}: the disk stays, and starts later`, async t => {
    const pc = await withData(t)
    pc.world.qemu = fail('qemu-system-x86_64: cannot set up guest memory: Cannot allocate memory')
    arrange(pc)
    for (let i = 0; i < 2; i++) {
      const told = await pc.start()
      assert.match(told.reason, /QEMU did not start: .*Cannot allocate memory/)
      assert.equal(pc.disk(), 'qcow2 with the database')
      assert.deepEqual(pc.kept(), [])
    }
    Object.assign(pc.world, { qemu: null, info: null, qemuImg: true })
    await started(pc)
    assert.equal(pc.disk(), 'qcow2 with the database')
    assert.equal(pc.world.creates, 1)
  })
}

test('two commands meet a damaged disk: neither makes a new one before the user is told', async t => {
  const pc = await withData(t)
  writeFileSync(pc.p.disk, DAMAGED)
  const runtime = vmRuntime(pc)
  const both = await Promise.all([runtime.ensureRunning(), runtime.ensureRunning()])
  assert.deepEqual(
    both.map(({ kind }) => kind),
    ['blocked', 'blocked'],
  )
  assert.equal(pc.world.creates, 1)
  assert.equal(pc.kept().length, 1)
  assert.equal((await runtime.ensureRunning()).kind, 'missing', 'the next setup installs')
})

/** A finished `kovo setup` on the VM of the fake computer. */
async function vmSetup(t) {
  const h = harness(t)
  const homedir = dirname(h.home)
  const pc = computer(t, homedir)
  h.setup.runtime = () => vmRuntime(pc)
  h.setup.checkHealth = async () =>
    existsSync(pc.p.pidfile) ? { ok: true, status: 200 } : { ok: false, status: 0 }
  const host = { runner: async () => fail(''), sleep }
  const run = (...args) => h.cli(args, host)
  const done = await run(...SETUP)
  assert.equal(done.data.complete, true, done.stdout)
  /** The computer was switched off, and the disk got damaged. */
  const damage = () => {
    pc.powerOff()
    rmSync(pc.p.pidfile, { force: true })
    writeFileSync(pc.p.disk, DAMAGED)
  }
  return { h, pc, homedir, host, run, damage }
}

test('kovo setup gets out of a damaged disk in two calls, and status and uninstall name the kept disk', async t => {
  const { pc, run, damage } = await vmSetup(t)
  damage()
  const told = await run('setup', '--json')
  assert.equal(told.envelope.status, 'env_missing', told.stdout)
  const kept = join(pc.p.vm, pc.kept()[0])
  assert.ok(told.data.message.includes(kept), told.data.message)
  const command = `rm ${kept}`
  /** The one warning that names the kept disk, its size and how to delete it. */
  const named = ({ envelope, stdout }) => {
    const [warning] = envelope.warnings.filter(({ code }) => code === 'kept_data')
    assert.ok(warning?.message.includes(kept), stdout)
    assert.match(warning.message, /damaged disk of Kovo's VM, 1 MB/)
    assert.ok(warning.message.includes(command))
  }
  named(await run('status', '--json'))

  const again = await run('setup', '--json')
  assert.equal(again.data.complete, true, again.stdout)
  assert.match(again.data.message, /setup installs a new, empty sandbox\. The damaged one is kept/)
  assert.equal(pc.world.creates, 2)
  named(await run('status', '--json'))

  const gone = await run('uninstall', '--json')
  assert.ok(gone.data.message.includes(`${kept} (a damaged disk of Kovo's VM, 1 MB`), gone.stdout)
  assert.equal(readFileSync(kept, 'utf8'), DAMAGED)

  // The command it names works, and then nothing mentions the disk any more.
  assert.equal(spawnSync('/bin/sh', ['-c', command]).status, 0)
  assert.deepEqual((await run('status', '--json')).envelope.warnings, [])
})

// ---- kovo doctor

const doctorRow = (out, id) => JSON.parse(out).data.checks.find(row => row.id === id)

test('kovo doctor names the VM and why it does not start, never Docker Desktop, and the kept disk', async t => {
  const { h, pc, homedir } = await vmSetup(t)
  const kept = join(pc.p.vm, 'disk.kept-2026-01-02T03-04-05-006Z.qcow2')
  renameSync(pc.p.disk, kept)
  put(pc.p.disk, 'qcow2')
  t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('this computer is offline')
  })
  const p = linux.linuxPaths(homedir, {})
  for (const file of [p.docker, p.compose, p.buildx]) put(file)
  const out = await h.cli(['doctor', '--json'], {
    // Kovo's own client tools run without an engine.
    runner: async (_cmd, args) =>
      args.includes(p.docker) && /version$/.test(args.at(-1)) ? ok('v1\n') : fail(''),
    request: async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
    },
    sleep,
  })
  const docker = doctorRow(out.stdout, 'docker')
  assert.equal(docker.status, 'FAIL')
  assert.match(docker.detail, /^Kovo's VM does not work\. .*offline/s)
  assert.match(docker.hint, /kovo setup --json/)
  assert.doesNotMatch(out.stdout, /Docker Desktop|[Ss]tart the Docker daemon/)
  const row = doctorRow(out.stdout, 'kept-data')
  assert.deepEqual([row.status, row.required], ['WARN', false])
  assert.ok(row.detail.startsWith(`${kept} (a damaged disk of Kovo's VM, `), row.detail)
  assert.ok(row.hint.includes(`rm ${kept}`))
})

test('the doctor row carries the whole cause, and tells a VM that is gone from one without programs', async t => {
  const homedir = tempHome(t)
  const home = join(homedir, '.kovo')
  saveSetupState(home, { ...initialSetupState(0), runtime: { setting: 'vm', engine: 'vm' } })
  const ctx = createContext({ homedir, env: {}, platform: 'linux', runner: async () => fail('') })
  const row = async info => {
    const answer = { code: 1, stdout: '', stderr: '', ...info }
    return dockerDownCheck(answer, await hostNeeds(ctx, home, answer))
  }
  const cause = `QEMU did not start: ${'a long line of QEMU. '.repeat(20)}\nCannot allocate memory`
  const refused = refusalOf(managedEngineError({ kind: 'blocked', reason: cause }))
  assert.equal((await row({ refused })).detail, `Kovo's VM does not work. ${cause}`)
  const inside = await row({ stderr: 'Cannot connect to the Docker daemon' })
  assert.match(
    inside.detail,
    /^Kovo's VM does not work\. Docker in it does not answer: Cannot conn/,
  )

  const pc = computer(t, homedir)
  const stopped = async programs => {
    const result = await vmRuntime(pc, { programs }).ensureRunning()
    return (await row({ refused: refusalOf(managedEngineError(result)) })).detail
  }
  assert.match(await stopped(true), /VM is no longer on this computer/)
  put(join(home, 'vm', 'disk.qcow2'), 'qcow2')
  assert.match(await stopped(false), /Programs .* missing or damaged, but its data is still/)
})

// ---- Kovo's rootless Docker

const SYSTEM_FILES = {
  '/run/systemd/system': '',
  '/dev/net/tun': '',
  '/etc/subuid': 'ana:100000:65536\n',
  '/etc/subgid': 'ana:100000:65536\n',
}
const BINARIES = ['docker', 'dockerd', 'containerd', 'runc']
const EXTRAS = ['rootlesskit', 'dockerd-rootless.sh']

/**
 * A computer without KVM or a user's systemd, where the pinned downloads are served. `world.starts`: does the engine stay up
 * on this data folder; `world.slow`: it runs, but never answers; `world.hidesOthers`: /proc leaves out other users' processes.
 */
function rootless(t) {
  const homedir = tempHome(t)
  const p = linux.linuxPaths(homedir, {})
  const world = { starts: () => true, slow: false, tried: [], fetched: [], engine: null }
  // Kovo resolves its own paths, and the temp folder can be behind a symlink (on a Mac it is).
  const homes = [homedir, realpathSync(homedir)]
  const archive = names =>
    tgz(names.map(name => entry({ name: `docker/${name}`, mode: 0o755, data: name })))
  const files = {
    docker: archive(BINARIES),
    extras: archive(EXTRAS),
    compose: Buffer.from('compose'),
    buildx: Buffer.from('buildx'),
  }
  const sha = bytes => createHash('sha256').update(bytes).digest('hex')
  const pins = Object.fromEntries(Object.entries(files).map(([name, data]) => [name, sha(data)]))
  const served = url => {
    if (url.includes('rootless-extras')) return files.extras
    if (url.includes('/static/')) return files.docker
    return url.includes('/compose/') ? files.compose : files.buildx
  }
  let pid = 100
  const start = args => {
    const dataRoot = args[args.indexOf('--data-root') + 1]
    world.tried.push(dataRoot)
    world.engine = world.starts(dataRoot) ? { pid: ++pid, dataRoot } : null
    return ok(`${world.engine?.pid ?? 99}\n`)
  }
  const exec = async (cmd, args, options) => {
    if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
    if (cmd === 'uname') return ok(args[0] === '-r' ? '6.12.0\n' : 'x86_64\n')
    if (cmd === 'tar') return defaultRunner(cmd, args, options)
    if (cmd === 'sh' && args[1].startsWith('nohup ')) return start(args)
    if (cmd === 'sh' && args[1] === 'command -v "$1"')
      return args.at(-1) === 'pkexec' ? fail('') : ok('/usr/bin/x\n')
    if (cmd === 'kill') {
      world.engine = null
      return ok()
    }
    if (cmd === p.rootlesskit) {
      rmSync(args.at(-1), { recursive: true, force: true })
      return ok()
    }
    if (args.includes(p.docker) && existsSync(p.docker)) {
      const program = readFileSync(p.docker, 'utf8')
      // As `env` runs them: an empty file is a shell script that succeeds.
      if (program !== 'docker') return program === '' ? ok() : fail('cannot execute binary file')
      if (args.includes('--version')) return ok('Docker version 29.0.0\n')
      if (args.includes('buildx') || args.includes('compose')) return ok('v1\n')
      if (!world.engine || world.slow) return fail('Cannot connect')
      return ok(args.at(-1) === '{{.DockerRootDir}}' ? `${world.engine.dataRoot}\n` : '29.0.0\n')
    }
    return fail('')
  }
  const system = path => {
    if (path in SYSTEM_FILES) return SYSTEM_FILES[path]
    if (path === '/proc') return world.hidesOthers ? [] : ['1']
    if (world.engine && path === `/proc/${world.engine.pid}/cmdline`) return p.dockerdRootless
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const over =
    name =>
    async (path, ...rest) =>
      homes.some(home => path.startsWith(home)) ? fsp[name](path, ...rest) : system(path)
  const ctx = {
    ...{
      homedir,
      exec,
      interactive: false,
      log: () => {},
      notice: () => {},
      sleep: async () => {},
    },
    env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: join(homedir, 'xdg') },
    fetch: async url => {
      world.fetched.push(url)
      return new Response(served(url))
    },
    fs: {
      ...fsp,
      ...Object.fromEntries(
        ['readFile', 'readdir', 'readlink', 'access', 'open'].map(n => [n, over(n)]),
      ),
    },
  }
  const runtime = linux.createLinuxRuntime({ x86_64: pins, aarch64: pins })
  const database = join(p.dataRoot, 'volumes', 'kovo_data', 'kovo.sqlite')
  return {
    ...{ homedir, p, world, ctx, database },
    install: () => runtime.install(ctx),
    ensureRunning: () => runtime.ensureRunning(ctx),
    cleanup: () => runtime.cleanup(ctx, { purge: true }),
    kept: () => readdirSync(p.root).filter(name => name.startsWith('data.kept-')),
  }
}

/** Kovo's Docker was installed and has data; the computer was switched off since. */
async function withDockerData(t) {
  const pc = rootless(t)
  const first = await pc.install()
  assert.equal(first.kind, 'ready', JSON.stringify(first))
  put(pc.database, 'the database')
  Object.assign(pc.world, { engine: null, fetched: [], tried: [] })
  return pc
}

for (const [what, gone] of Object.entries({
  'its programs and its record': p => [p.bin, p.pluginDir, p.manifest],
  'only its programs': p => [p.bin, p.pluginDir],
  'one program': p => [p.rootlesskit],
})) {
  test(`Kovo's Docker lost ${what}: installed again at the pinned version, on the same data`, async t => {
    const pc = await withDockerData(t)
    for (const path of gone(pc.p)) rmSync(path, { recursive: true })
    const before = await fsp.stat(pc.database)
    assert.equal((await pc.ensureRunning()).kind, 'missing')
    const result = await pc.install()
    assert.equal(result.kind, 'ready', JSON.stringify(result))
    assert.equal(result.engine, 'kovo-rootless-docker')
    assert.ok(pc.world.fetched.some(url => url.endsWith(`/docker-${linux.DOCKER_VERSION}.tgz`)))
    assert.deepEqual(pc.world.tried, [pc.p.dataRoot])
    const after = await fsp.stat(pc.database)
    assert.deepEqual([after.ino, after.mtimeMs], [before.ino, before.mtimeMs])
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
    assert.deepEqual(pc.kept(), [])
  })
}

for (const [what, bytes] of [
  ['cut off', 'half a file'],
  ['empty', ''],
]) {
  for (const runs of [false, true]) {
    test(`Kovo's docker program is ${what}, and its engine ${runs ? 'runs' : 'is off'}: put back, on the same data`, async t => {
      const pc = await withDockerData(t)
      if (runs) pc.world.engine = { pid: 77, dataRoot: pc.p.dataRoot }
      writeFileSync(pc.p.docker, bytes)
      assert.equal((await pc.ensureRunning()).kind, 'missing')
      const result = await pc.install()
      assert.equal(result.kind, 'ready', JSON.stringify(result))
      assert.equal(readFileSync(pc.p.docker, 'utf8'), 'docker')
      assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
      assert.deepEqual(pc.world.tried, runs ? [] : [pc.p.dataRoot])
      assert.deepEqual(pc.kept(), [])
      pc.world.fetched = []
      assert.equal((await pc.install()).kind, 'ready')
      assert.deepEqual(pc.world.fetched, [])
    })
  }
}

test('an engine that outlived its deleted programs is used, not started a second time on its data', async t => {
  const pc = await withDockerData(t)
  pc.world.engine = { pid: 77, dataRoot: pc.p.dataRoot }
  for (const path of [pc.p.bin, pc.p.manifest]) rmSync(path, { recursive: true })
  assert.equal((await pc.install()).kind, 'ready')
  assert.deepEqual(pc.world.tried, [])
})

test('data the engine cannot start with is kept, with a command that deletes it, and the next run starts empty', async t => {
  const pc = await withDockerData(t)
  for (const path of [pc.p.bin, pc.p.manifest]) rmSync(path, { recursive: true })
  pc.world.starts = dataRoot => !existsSync(join(dataRoot, 'volumes'))
  const told = await pc.install()
  assert.equal(told.kind, 'blocked', JSON.stringify(told))
  const [name] = pc.kept()
  const kept = join(pc.p.root, name)
  assert.ok(told.reason.includes(kept), told.reason)
  assert.ok(told.reason.includes(`\`${pc.p.rootlesskit} rm -rf ${kept}\``), told.reason)
  assert.equal(
    readFileSync(join(kept, 'volumes', 'kovo_data', 'kovo.sqlite'), 'utf8'),
    'the database',
  )
  assert.ok(!existsSync(pc.p.trialData), 'nothing of the check is left')
  assert.equal(pc.world.engine, null)
  assert.equal((await pc.ensureRunning()).kind, 'missing')
  assert.equal((await pc.install()).kind, 'ready')
  assert.deepEqual(pc.kept(), [name])

  // A full uninstall deletes it the same way as the data in use.
  assert.equal((await pc.cleanup()).kind, 'cleaned')
  assert.ok(!existsSync(pc.p.root))
})

test('damaged data that a hidden process may use stays, and install and start say why, where and what to do', async t => {
  const pc = await withDockerData(t)
  pc.world.starts = dataRoot => !existsSync(join(dataRoot, 'volumes'))
  pc.world.hidesOthers = true
  for (const start of [pc.install, pc.ensureRunning]) {
    const told = await start()
    assert.equal(told.kind, 'blocked', JSON.stringify(told))
    assert.ok(told.reason.includes(`its data in ${pc.p.dataRoot},`), told.reason)
    assert.match(told.reason, /whether a process still uses it: \/proc does not list every process/)
    assert.ok(told.reason.includes(`\`mv ${pc.p.dataRoot} ${pc.p.root}/data.kept-`), told.reason)
    assert.deepEqual(pc.kept(), [])
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
  }
  // The command it names works, and the next setup starts empty.
  const [, command] = /`(mv [^`]+)`/.exec((await pc.install()).reason)
  assert.equal(spawnSync('/bin/sh', ['-c', command]).status, 0)
  assert.equal((await pc.install()).kind, 'ready')
  assert.equal(pc.kept().length, 1)
})

test('an engine that does not start for another reason, or is only slow, leaves its data in place', async t => {
  for (const world of [{ starts: () => false }, { slow: true }]) {
    const pc = await withDockerData(t)
    Object.assign(pc.world, world)
    const told = await pc.install()
    assert.equal(told.kind, 'blocked', JSON.stringify(told))
    assert.match(told.reason, /rootless Docker did not start/)
    // One that still runs is not stopped for a check: it may only need more time.
    if (world.slow) assert.deepEqual(pc.world.tried, [pc.p.dataRoot])
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
    assert.deepEqual(pc.kept(), [])
    Object.assign(pc.world, { starts: () => true, slow: false, engine: null })
    assert.equal((await pc.install()).kind, 'ready')
    assert.equal(readFileSync(pc.database, 'utf8'), 'the database')
  }
})

test('a plain uninstall keeps data without its programs, and data that was set aside', async t => {
  for (const folder of ['data', 'data.kept-2026-01-02T03-04-05-006Z']) {
    const h = harness(t)
    const runtime = { setting: 'native', engine: 'native' }
    saveSetupState(h.home, { ...initialSetupState(0), runtime })
    const { root } = linux.linuxPaths(dirname(h.home), {})
    const file = join(root, folder, 'volumes', 'kovo.sqlite')
    put(file, 'the database')
    const out = await h.cli(['uninstall', '--json'], { runner: async () => fail(''), sleep })
    assert.equal(out.envelope.status, 'ok', out.stdout)
    assert.ok(out.data.message.includes(join(root, folder)), out.data.message)
    assert.equal(readFileSync(file, 'utf8'), 'the database')
  }
})

// ---- The launcher without Node.js

const installer = readFileSync(new URL('../install/install.sh', import.meta.url), 'utf8')
const between = (text, from, to) => text.slice(text.indexOf(from), text.indexOf(to))
const which = tool =>
  spawnSync('/bin/sh', ['-c', 'command -v "$1"', 'sh', tool], { encoding: 'utf8' }).stdout.trim()

test('without Node.js the sh launcher answers --json with one valid envelope, and people as before', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-launcher-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tools = join(dir, 'tools')
  mkdirSync(tools)
  for (const tool of ['cat', 'chmod', 'curl', 'dirname', 'mv', 'sed'])
    symlinkSync(which(tool), join(tools, tool))
  const env = { PATH: tools, HOME: dir }
  for (const ref of ['main', '']) {
    // A folder name that would need escaping in JSON.
    const bin = join(dir, `it's "${ref}"`, '.kovo', 'bin')
    mkdirSync(bin, { recursive: true })
    const script = [
      'set -eu',
      `NODE_MIN_VERSION=24.1.0 SYSTEM_NODE= REF=${ref} GITHUB_REPO=kovo-sh/kovo REINSTALL_REF=main`,
      'BIN_DIR=$1',
      between(installer, 'sh_quote() {', "MARK_BEGIN='"),
    ].join('\n')
    const made = spawnSync('/bin/sh', ['-c', script, 'sh', bin], { env, encoding: 'utf8' })
    assert.equal(made.status, 0, made.stderr)
    const kovo = (...args) => spawnSync(join(bin, 'kovo'), args, { env, encoding: 'utf8' })

    for (const args of [['setup', '--json'], ['--json'], ['scan', 'a "b" \\', '--json']]) {
      const out = kovo(...args)
      assert.equal(out.status, 4, out.stderr)
      assert.equal(out.stderr, '')
      assert.match(out.stdout, /^[^\n]+\n$/)
      const envelope = parseAgentEnvelope(JSON.parse(out.stdout))
      assert.equal(envelope.status, 'env_missing')
      assert.match(envelope.data.message, /Node\.js .* missing or older than 24\.1\.0/)
      const command = reinstallCommand({ platform: 'linux', env }, ref || null)
      assert.equal(envelope.remediation[0].command, command)
    }
    const plain = kovo('setup')
    assert.equal(plain.status, 1)
    assert.equal(plain.stdout, '')
    assert.match(plain.stderr, /^kovo: Node\.js .* re-run the Kovo installer: curl .*sh\n$/)
  }
})

test('the batch launcher prints the same envelope: valid JSON that cmd.exe echoes as it is', () => {
  const ps1 = readFileSync(new URL('../install/install.ps1', import.meta.url), 'utf8')
  const fix = /^ +\$fix = "(.+)"\r?$/m.exec(ps1)[1]
  const line = between(ps1, "$noNode = '", '$shim = @(')
  for (const ref of ['main', null]) {
    // What PowerShell makes of the two strings.
    const setRef = ref === null ? '' : `$env:KOVO_INSTALL_REF='${ref}'; `
    const values = { NodeMinVersion: '24.1.0', GithubRepo: 'kovo-sh/kovo', fixRef: ref ?? 'main' }
    values.fix = fix
      .replaceAll('${setRef}', () => setRef)
      .replace(/(?<!`)\$(GithubRepo|fixRef)/g, (_, name) => values[name])
      .replaceAll('`$', () => '$')
    const parts = line.slice('$noNode = '.length).matchAll(/'([^']*)'|\$(\w+)/g)
    const printed = [...parts].map(([, text, name]) => text ?? values[name]).join('')
    const envelope = parseAgentEnvelope(JSON.parse(printed))
    assert.deepEqual([envelope.status, envelope.exitCode], ['env_missing', 4])
    assert.match(envelope.data.message, /Node\.js .* missing or older than 24\.1\.0/)
    const command = reinstallCommand({ platform: 'win32', env: {} }, ref)
    assert.equal(envelope.remediation[0].command, command)
    // cmd.exe leaves everything in double quotes alone, except `%`.
    assert.doesNotMatch(printed.replace(/"[^"]*"/g, ''), /[|&<>^()]/)
    assert.ok(!printed.includes('%'))
  }
  assert.match(ps1, /':json',\s+"echo \$noNode",\s+'exit \/b 4'/)
})

// ---- Jobs that were killed, and jobs that failed

const deadPid = () => spawnSync(process.execPath, ['-e', '']).pid
const killed = (home, name, task, label) =>
  publishJob(home, name, {
    ...{ schema: JOB_SCHEMA, kind: 'running', pid: deadPid(), identity: null, task },
    ...{ startedAt: Date.now(), progress: { label, step: 1, total: 3 } },
  })

for (const [name, call] of [
  ['runtime', 'runtime'],
  ['start', 'start'],
]) {
  test(`a killed ${name} job is started again by the same call, which says so in one sentence`, async t => {
    const h = harness(t)
    killed(h.home, name, { kind: name }, 'downloading a file')
    const out = await h.cli(SETUP)
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(h.calls.filter(c => c === call).length, 1)
    const said =
      /The background job stopped before it finished \(it was downloading a file\), so setup started it again\./g
    assert.equal(out.data.message.match(said)?.length, 1, out.data.message)
    assert.equal(out.stderr.match(said)?.length, 1)
    assert.doesNotMatch((await h.cli(['setup', '--json'])).data.message, /started it again/)
  })
}

test('a job that is killed every time is reported, not started for ever', async t => {
  const h = harness(t)
  let spawned = 0
  h.setup.spawnJob = () => async (home, name, task) => {
    spawned++
    killed(home, name, task, 'downloading a file')
    return deadPid()
  }
  const out = await h.cli(SETUP)
  assert.equal(out.data.complete, false, out.stdout)
  assert.match(out.data.message, /The background job stopped before it finished/)
  assert.equal(spawned, 2)
})

test('a job that setup already started again, and that was killed later, is reported once', async t => {
  const h = harness(t)
  killed(h.home, 'start', { kind: 'start', again: true }, 'starting Kovo')
  const told = await h.cli(SETUP)
  assert.equal(told.data.complete, false, told.stdout)
  assert.match(told.data.message, /stopped before it finished \(it was starting Kovo\)\./)
  assert.ok(!h.calls.includes('start'))
  assert.equal((await h.cli(SETUP)).data.complete, true)
})

test('a job that failed is reported once, and only the next call runs it again', async t => {
  const h = harness(t)
  const usual = h.setup.runtime
  let installs = 0
  const blocked = { kind: 'blocked', reason: 'The disk of this computer is full.', remediation: [] }
  h.setup.runtime = () => ({
    ...usual(),
    install: async () => (++installs === 1 ? blocked : h.readyRuntime),
  })
  const failed = await h.cli(SETUP)
  assert.match(failed.data.message, /The disk of this computer is full/)
  assert.doesNotMatch(failed.data.message, /started it again/)
  assert.equal(installs, 1)
  const next = await h.cli(SETUP)
  assert.equal(next.data.complete, true, next.stdout)
  assert.doesNotMatch(next.data.message, /computer is full/)
  assert.equal(installs, 2)
})
