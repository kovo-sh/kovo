// After a finished setup, Kovo's sandbox disappears (a removed WSL distro, a deleted folder, an uninstalled Docker, a home
// folder restored on a new computer): `kovo setup --json` installs it again in the normal way and keeps the answers that
// are still true. A sandbox that is only stopped, that does not answer, or that still has data is never replaced.
// Hermetic: the real CLI, the real runtime checks and the real look at what is left run over temp dirs and fake processes;
// only the install itself is a stub.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { readSignInState, runDir, signInStatePath } from '../packages/cli/src/openrouter-signin.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'
import './helpers/linux-system-files.mjs'

const SETUP = 'kovo setup --json'
const VM_FILES = ['vm/disk.qcow2', 'vm/instance.json', 'vm/provisioned.json']
const VM_CLIENTS = ['docker', '../cli-plugins/docker-compose', '../cli-plugins/docker-buildx'].map(
  f => join('runtime/docker/bin', f),
)
const ROOTLESS_FILES = [
  'runtime/docker/install.json',
  'runtime/docker/data/volumes/kovo_data/kovo.sqlite',
]

/** Each engine kind: what setup records, which files are its sandbox, and what it takes for it to be gone. */
const KINDS = {
  'the Kovo VM': {
    platform: 'linux',
    engine: 'kovo-vm',
    flags: [],
    files: [...VM_FILES, ...VM_CLIENTS],
    gone: h => rmSync(join(h.home, 'vm'), { recursive: true }),
  },
  "Kovo's rootless Docker": {
    platform: 'linux',
    engine: 'kovo-rootless-docker',
    flags: ['--runtime', 'native'],
    files: ROOTLESS_FILES,
    gone: h => rmSync(join(h.home, 'runtime'), { recursive: true }),
  },
  'the WSL distro': {
    platform: 'win32',
    engine: 'wsl-kovo',
    flags: [],
    files: ['wsl/ext4.vhdx'],
    gone: h => {
      rmSync(join(h.home, 'wsl'), { recursive: true })
      h.world.distro = 'none'
    },
  },
  'a reused Docker on Linux': {
    platform: 'linux',
    engine: 'docker',
    flags: ['--runtime', 'native'],
    files: [],
    gone: h => (h.world.docker = 'none'),
  },
  'a reused Docker Desktop on Windows': {
    platform: 'win32',
    engine: 'docker-desktop',
    flags: [],
    files: [],
    gone: h => (h.world.docker = 'none'),
  },
  "Kovo's Colima VM on macOS": {
    platform: 'darwin',
    engine: 'Kovo Colima profile',
    flags: [],
    files: ['../.colima/kovo/colima.yaml'],
    gone: h => rmSync(join(h.home, '../.colima'), { recursive: true }),
  },
  'a reused Docker on macOS': {
    platform: 'darwin',
    engine: 'Docker Desktop',
    flags: [],
    files: [],
    gone: h => (h.world.docker = 'none'),
  },
}

const READY_LAB = {
  kind: 'ready',
  origin: 'http://web:3000',
  projectId: 'project-1',
  services: [{ name: 'web', healthy: true }],
  blockedHosts: [],
  baseImageRegistries: [],
  vendors: [],
  buildHosts: { kind: 'not_built' },
}

const OK = { code: 0, stdout: '', stderr: '' }
const NO = { code: 1, stdout: '', stderr: '' }
const NOT_FOUND = { code: 127, stdout: '', stderr: 'spawn ENOENT' }
const out = stdout => ({ ...OK, stdout })

/** The computer's processes: Docker, WSL and the PowerShell and shell questions Kovo asks about them. */
function processes(world) {
  return async (cmd, args) => {
    const line = args.join(' ')
    if (cmd === 'sh' && world.shell) return world.shell(cmd, args)
    if (cmd === 'docker' || cmd.endsWith('/docker') || cmd === 'env') {
      const own = cmd !== 'docker' && !(cmd === 'env' && args.includes('docker'))
      // Kovo's own client tools run without an engine.
      if (own && line.endsWith('buildx version')) return OK
      if (world.docker === 'none' || own) return NOT_FOUND
      return line === '--version' ? out('Docker version 29.10.2') : NO
    }
    if (cmd === 'sh' && line.includes('KOVO_DOCKER=')) {
      if (world.probe === 'broken') return NO
      return out(`KOVO_DOCKER=${world.docker === 'none' ? 'none' : '/usr/bin/docker'}\n`)
    }
    if (cmd === 'powershell' && line.includes('KOVO_DISTRO=')) {
      if (world.probe === 'broken') return NO
      const docker = world.docker === 'none' ? 'none' : 'C:\\docker.exe'
      return out(`KOVO_DISTRO=${world.distro}\r\nKOVO_DOCKER=${docker}\r\n`)
    }
    // A WSL that is gone or does not answer lists nothing; only the registry tells the two apart.
    if (cmd === 'wsl') return NO
    if (cmd === 'uname') return out('x86_64\n')
    if (cmd === 'id') return out(args[0] === '-u' ? '1000\n' : 'user\n')
    if (cmd === 'sw_vers') return out('15.5\n')
    if (cmd === 'podman') return NOT_FOUND
    return OK
  }
}

/**
 * A finished setup on `kind`. `world.engine`: `up`, `silent` (the real runtime check runs over the fake processes and what
 * is left on disk) or `startable` (stopped, and starting it works).
 */
async function finished(t, kind, { flags = ['--skip-model-key'], lab = false } = {}) {
  const spec = KINDS[kind]
  const h = Object.assign(harness(t, spec.platform), { host: {} })
  const world = {
    engine: 'up',
    docker: 'none',
    distro: 'none',
    probe: 'works',
    installs: 0,
    starts: 0,
    during: () => {},
  }
  if (
    spec.engine === 'docker' ||
    spec.engine === 'docker-desktop' ||
    spec.engine === 'Docker Desktop'
  )
    world.docker = 'there'
  if (spec.engine === 'wsl-kovo') world.distro = 'registered'
  const ready = { ...h.readyRuntime, engine: spec.engine }
  if (spec.engine !== 'wsl-kovo') {
    h.setup.labBoot = async () => {
      h.calls.push('lab_boot')
      return READY_LAB
    }
  }
  // Like the real installs, this never writes over a file that is there (`vm-disk-never-overwritten.test.mjs`).
  const put = () => {
    for (const file of spec.files.filter(name => !existsSync(join(h.home, name)))) {
      mkdirSync(dirname(join(h.home, file)), { recursive: true })
      writeFileSync(join(h.home, file), 'sandbox')
    }
  }
  const installed = { result: null }
  const runner = processes(world)
  Object.assign(h.setup, {
    runtime: ctx => ({
      install: async () => {
        world.installs++
        await world.during()
        if (installed.result !== null) return installed.result
        put()
        world.engine = 'up'
        return ready
      },
      ensureRunning: async () => {
        if (world.engine === 'silent') return runtimeFor(ctx, false).ensureRunning()
        if (world.engine === 'startable') world.starts++
        world.engine = 'up'
        return { ...ready, engine: world.movedTo ?? spec.engine }
      },
    }),
    checkHealth: async () =>
      world.engine === 'up' || world.serves ? { ok: true, status: 200 } : { ok: false, status: 0 },
  })
  const run = (...args) => h.cli(['setup', '--json', ...args], { runner, ...h.host })
  if (lab) {
    // Written while setup waits for the app, then booted by hand: only that boot makes setup trust the file.
    await run(...spec.flags, ...flags)
    mkdirSync(join(h.repo, '.kovo'), { recursive: true })
    writeFileSync(join(h.repo, LAB_COMPOSE_FILE), 'services: {}\n')
    const asked = await run('--app-current')
    assert.match(asked.data.message, /did not boot the lab on its own/, asked.stdout)
    await h.cli(['lab', 'boot', '--json'], { runner })
  }
  const done = await run(...(lab ? [] : [...spec.flags, ...flags, '--app-current']))
  assert.equal(done.data.complete, true, done.stdout)
  const state = () => JSON.parse(readFileSync(h.stateFile, 'utf8'))
  Object.assign(h, { world, installed, run, runner, state })
  h.calls.length = 0
  world.installs = 0
  return h
}

/** The sandbox disappears together with everything in it. */
async function lost(t, kind, options) {
  const h = await finished(t, kind, options)
  h.world.engine = 'silent'
  KINDS[kind].gone(h)
  return h
}

const setupLog = h => readFileSync(join(h.home, 'logs', 'setup.log'), 'utf8')
const booted = h => h.calls.filter(call => call === 'lab_boot').length

for (const kind of Object.keys(KINDS)) {
  test(`${kind} is gone: one setup call installs it again, keeps the answers and boots the lab`, async t => {
    const h = await lost(t, kind)
    const before = h.state()
    const out = await h.run()
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(h.world.installs, 1)
    assert.equal(booted(h), 1)
    assert.ok(!h.calls.includes('app'), 'the app is not asked again')
    assert.ok(!h.calls.includes('model_key'), '"later" for the key still holds')
    const after = h.state()
    assert.deepEqual(after.app, before.app)
    assert.deepEqual(after.runtime, before.runtime, 'the same choice of sandbox')
    assert.equal(after.steps.model_key.status, 'skipped')
    assert.match(out.data.message, /earlier runs and saved test accounts were in it/)
    assert.match(setupLog(h), /sandbox=gone/)

    const again = await h.run()
    assert.equal(again.data.complete, true)
    assert.doesNotMatch(again.data.message, /earlier runs/, 'said once')
    assert.equal(h.world.installs, 1)
  })
}

for (const kind of Object.keys(KINDS)) {
  test(`${kind} is only stopped: it is started, never installed again`, async t => {
    const h = await finished(t, kind)
    h.world.engine = 'startable'
    const out = await h.run()
    assert.equal(out.data.complete, true, out.stdout)
    assert.ok(h.world.starts > 0)
    assert.equal(h.world.installs, 0)
    assert.equal(h.calls.includes('start'), false, 'the same stack: nothing is brought up anew')
    assert.doesNotMatch(out.data.message, /earlier runs/)
  })
}

test('the sentence about lost data comes before the install starts', async t => {
  const h = await lost(t, 'the Kovo VM')
  let told = ''
  h.host.stderr = chunk => (told += chunk)
  let before = null
  h.world.during = () => (before = told)
  await h.run()
  assert.match(
    before,
    /^\[kovo\] Kovo's sandbox is no longer on this computer, and Kovo's earlier runs and saved test accounts were in it, so setup installs a new, empty sandbox\.\n$/,
  )
})

test('a key that was saved in the lost sandbox is asked for again, and the app is not', async t => {
  const h = await lost(t, 'the Kovo VM', { flags: [] })
  // A later sign-in has saved its key there too, and no setup has read that.
  const signIn = { kind: 'saved', pid: 1, sink: 'save', way: 'callback', profile: h.model }
  mkdirSync(runDir(h.home), { recursive: true })
  writeFileSync(signInStatePath(h.home), JSON.stringify(signIn), { mode: 0o600 })
  h.setup.browserSignIn = async () =>
    readSignInState(h.home)?.kind === 'saved' ? h.model : waitingSignIn()
  const out = await h.run()
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.equal(out.data.next.step, 'model_key')
  assert.match(out.data.message, /saved test accounts and OpenRouter key were in it/)
  assert.deepEqual(out.data.app, { kind: 'repo', path: h.repo })
  h.setup.browserSignIn = async () => h.model
  assert.equal((await h.run()).data.complete, true)
  assert.equal(h.world.installs, 1)
})

test('a second install asks for the same admin step as the first', async t => {
  const linux = await lost(t, "Kovo's rootless Docker")
  const action = 'Run the script once'
  linux.installed.result = {
    ...{ kind: 'needs_human', reason: 'One root step is needed.', action, resumeCommand: SETUP },
    ...{ later: [], script: { changes: [] } },
  }
  const asked = await linux.run()
  assert.equal(asked.envelope.status, 'needs_human', asked.stdout)
  assert.deepEqual([asked.data.next.step, asked.data.next.kind], ['runtime', 'needs_human'])
  linux.installed.result = null
  assert.equal((await linux.run()).data.complete, true)

  const win = await lost(t, 'the WSL distro')
  win.setup.browserSignIn = waitingSignIn
  win.installed.result = { kind: 'restart_required', resumeCommand: 'kovo setup --resume' }
  const restart = await win.run()
  assert.equal(restart.envelope.status, 'needs_human', restart.stdout)
  assert.equal(restart.data.restartPending, true)
  win.installed.result = null
  win.setup.bootId = async () => 'after'
  assert.equal((await win.run()).data.complete, true)
})

// ---- The lab

test('a lab the user booted is booted again without asking, unless its files changed since', async t => {
  const same = await lost(t, 'the Kovo VM', { lab: true })
  const out = await same.run()
  assert.equal(out.data.complete, true, out.stdout)
  assert.equal(booted(same), 1)
  assert.equal(same.state().labBootedAt, undefined, 'the new boot is the record from now on')

  const edited = await lost(t, 'the Kovo VM', { lab: true })
  await new Promise(resolve => setTimeout(resolve, 20))
  writeFileSync(join(edited.repo, LAB_COMPOSE_FILE), 'services: { web: {} }\n')
  const asked = await edited.run()
  assert.match(asked.data.message, /did not boot the lab on its own/)
  assert.equal(asked.data.next.step, 'lab_boot')
  assert.equal(booted(edited), 0)
})

// ---- Programs gone, data kept

for (const [kind, folder] of [
  ['the Kovo VM', 'runtime'],
  ["Kovo's Colima VM on macOS", 'runtime'],
  // Its data is below the same folder: only the record and the programs go.
  ["Kovo's rootless Docker", 'runtime/docker/install.json'],
]) {
  test(`${kind} lost only its programs: they are installed again, and nothing else is redone`, async t => {
    const h = await finished(t, kind)
    h.world.engine = 'silent'
    rmSync(join(h.home, folder), { recursive: true, force: true })
    const before = h.state()
    const out = await h.run()
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(h.world.installs, 1)
    assert.match(out.data.message, /its data is still there/)
    assert.doesNotMatch(out.data.message, /earlier runs/)
    assert.deepEqual(h.state().steps.runtime, before.steps.runtime)
    assert.equal(booted(h), 0)
  })
}

for (const [what, files] of Object.entries({
  'its record': ['vm/provisioned.json'],
  'its instance file': ['vm/instance.json'],
  'both small files': ['vm/provisioned.json', 'vm/instance.json'],
})) {
  test(`the Kovo VM lost its programs and ${what}: the programs are installed again beside the same disk`, async t => {
    const h = await finished(t, 'the Kovo VM')
    h.world.engine = 'silent'
    const disk = join(h.home, 'vm/disk.qcow2')
    writeFileSync(disk, 'the database')
    const { ino, mtimeMs } = statSync(disk)
    const same = () => {
      assert.equal(readFileSync(disk, 'utf8'), 'the database')
      assert.deepEqual([statSync(disk).ino, statSync(disk).mtimeMs], [ino, mtimeMs])
    }
    rmSync(join(h.home, 'runtime'), { recursive: true })
    for (const file of files) rmSync(join(h.home, file))
    h.world.during = same
    const before = h.state()
    const out = await h.run()
    assert.equal(out.data.complete, true, out.stdout)
    assert.equal(h.world.installs, 1)
    assert.match(out.data.message, /its data is still there/)
    assert.doesNotMatch(out.data.message, /earlier runs/)
    assert.deepEqual(h.state().steps.runtime, before.steps.runtime)
    for (const file of VM_CLIENTS) assert.ok(existsSync(join(h.home, file)), file)
    same()
  })
}

test('an install of the programs that outlives the call is reported as running, by setup and by status', async t => {
  const h = await finished(t, 'the Kovo VM')
  h.world.engine = 'silent'
  rmSync(join(h.home, 'runtime'), { recursive: true })
  let open
  h.world.during = () => new Promise(resolve => (open = resolve))
  const jobs = []
  h.setup.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    const job = runJobTask(ctx, home, name, task, deps, startedAt)
    jobs.push(job)
    if (task.kind !== 'runtime') await job
    return process.pid
  }
  let now = Date.now()
  const sleep = async ms => {
    now += ms
    await new Promise(resolve => setImmediate(resolve))
  }
  h.host = { now: () => now, sleep }
  for (const out of [await h.run(), await h.run()]) {
    assert.equal(out.envelope.status, 'ok', out.stdout)
    assert.deepEqual(out.data.next, {
      kind: 'running',
      step: 'runtime',
      command: 'kovo wait --json',
    })
  }
  const status = await h.cli(['status', '--json'], { runner: h.runner, ...h.host })
  assert.equal(status.data.next.kind, 'running', status.stdout)
  assert.equal(status.data.next.step, 'runtime')
  open()
  await Promise.all(jobs)
  assert.equal((await h.run()).data.complete, true)
  assert.equal(h.world.installs, 1)
})

// ---- Never replaced

const KEPT = {
  'a WSL that does not answer': {
    kind: 'the WSL distro',
    says: /distro is still there, but WSL does not answer/,
  },
  'a Windows that cannot be asked': {
    kind: 'the WSL distro',
    change: h => (h.world.probe = 'broken'),
    says: /could not check whether its WSL distro/,
  },
  'an old WSL disk beside a Docker Desktop that ran Kovo last': {
    kind: 'a reused Docker Desktop on Windows',
    change: h => {
      h.world.docker = 'none'
      mkdirSync(join(h.home, 'wsl'), { recursive: true })
      writeFileSync(join(h.home, 'wsl/ext4.vhdx'), 'older data')
    },
    says: /wsl --import-in-place kovo/,
  },
  'a WSL disk on a drive that is not connected': {
    kind: 'the WSL distro',
    change: h => {
      h.world.distro = 'none'
      rmSync(join(h.home, 'wsl'), { recursive: true })
      symlinkSync(join(h.home, 'not-connected'), join(h.home, 'wsl'))
    },
    says: /drive that is not connected/,
  },
  'a stopped Docker on Linux': { kind: 'a reused Docker on Linux', says: /Start Docker, then run/ },
  'a Docker that cannot be looked for': {
    kind: 'a reused Docker on Linux',
    change: h => Object.assign(h.world, { probe: 'broken', docker: 'none' }),
    says: /already on this computer, and it does not answer/,
  },
  'a Docker on another computer': {
    kind: 'a reused Docker on Linux',
    change: h => {
      h.world.docker = 'none'
      h.host.env = { DOCKER_HOST: 'tcp://10.0.0.2:2376' }
    },
    says: /the Docker that DOCKER_HOST names/,
  },
  'a closed Docker Desktop on Windows': {
    kind: 'a reused Docker Desktop on Windows',
    says: /Start Docker, then run/,
  },
  'a closed Docker Desktop on macOS': {
    kind: 'a reused Docker on macOS',
    says: /Start Docker, then run/,
  },
  "older data of Kovo's own Docker beside a removed Docker that ran Kovo last": {
    kind: 'a reused Docker on Linux',
    change: h => {
      h.world.docker = 'none'
      mkdirSync(join(h.home, 'runtime/docker/data'), { recursive: true })
    },
    says: /still in .*runtime\/docker\/data\. .*older data, run `kovo setup --reset --json`/,
  },
  'a VM disk whose record cannot be looked at': {
    kind: 'the Kovo VM',
    change: h => {
      rmSync(join(h.home, 'runtime'), { recursive: true })
      rmSync(join(h.home, 'vm/provisioned.json'))
      symlinkSync(join(h.home, 'not-connected'), join(h.home, 'vm/provisioned.json'))
    },
    says: /drive that is not connected/,
  },
  'a VM on a drive that is not connected': {
    kind: 'the Kovo VM',
    change: h => {
      rmSync(join(h.home, 'vm'), { recursive: true })
      symlinkSync(join(h.home, 'not-connected'), join(h.home, 'vm'))
    },
    says: /drive that is not connected/,
  },
  'a deleted VM folder under a server that still answers': {
    kind: 'the Kovo VM',
    change: h => {
      rmSync(join(h.home, 'vm'), { recursive: true })
      h.world.serves = true
    },
    says: /it still runs, so setup installed nothing/,
  },
  'a deleted VM folder while the damaged kovo-cli.json does not say where its server would answer':
    {
      kind: 'the Kovo VM',
      change: h => {
        rmSync(join(h.home, 'vm'), { recursive: true })
        writeFileSync(join(h.home, 'kovo-cli.json'), '{')
      },
      says: /kovo-cli\.json is damaged .*cannot tell whether its server still runs.*delete that file, then run setup again/,
    },
}

for (const [what, { kind, change = () => {}, says }] of Object.entries(KEPT)) {
  test(`${what} is never installed over`, async t => {
    const h = await finished(t, kind)
    h.world.engine = 'silent'
    change(h)
    const before = h.state()
    // Repeated calls do not wear the check down.
    for (const out of [await h.run(), await h.run()]) {
      assert.equal(out.envelope.status, 'env_missing', out.stdout)
      assert.match(out.data.message, says)
      assert.equal(out.data.complete, false)
    }
    assert.equal(h.world.installs, 0)
    assert.deepEqual(h.state(), before)
  })
}

test('Kovo that moved to another Docker is looked for there, not where setup first installed it', async t => {
  const h = await finished(t, 'the WSL distro')
  h.world.docker = 'there'
  h.world.movedTo = 'docker-desktop'
  h.world.engine = 'startable'
  h.setup.checkHealth = async () => ({ ok: false, status: 0 })
  assert.equal((await h.run()).data.complete, true)
  // The distro nobody uses any more is removed, and Docker Desktop is closed.
  KINDS['the WSL distro'].gone(h)
  h.world.engine = 'silent'
  const out = await h.run()
  assert.match(out.data.message, /Start Docker, then run/)
  assert.equal(h.world.installs, 0)
})

test('a sandbox that disappears before Kovo first started is installed again, without a word about lost data', async t => {
  const h = harness(t)
  const usual = h.setup.runtime
  let starts = 0
  h.setup.runtime = () => ({
    ...usual(),
    ensureRunning: async () =>
      ++starts === 1 ? { kind: 'missing', plan: 'Kovo will install it.' } : h.readyRuntime,
  })
  const out = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(out.data.complete, true, out.stdout)
  assert.match(out.data.message, /no longer on this computer, so setup installs a new one/)
  assert.equal(h.calls.filter(call => call === 'runtime').length, 2)
})

test('the look for a Docker finds one on PATH and does not take podman for it', async t => {
  const h = await finished(t, 'a reused Docker on Linux')
  h.world.engine = 'silent'
  h.world.docker = 'none'
  const bin = join(h.home, 'path-dir')
  mkdirSync(bin)
  const says = version =>
    writeFileSync(join(bin, 'docker'), `#!/bin/sh\necho "${version}"\n`, { mode: 0o755 })
  const PATH = `${bin}:/usr/bin:/bin`
  let printed = ''
  h.world.shell = async (cmd, args) => {
    const result = await defaultRunner(cmd, args, { env: { PATH } })
    if (args.join(' ').includes('KOVO_DOCKER=')) printed = result.stdout.trim()
    return result
  }
  says('Docker version 29.10.2')
  await h.run()
  assert.equal(printed, `KOVO_DOCKER=${join(bin, 'docker')}`)
  assert.equal(h.world.installs, 0)

  // What it finds after that depends on this computer; the podman shim is not it.
  says('podman version 5.6.0')
  await h.run()
  assert.match(printed, /^KOVO_DOCKER=./)
  assert.notEqual(printed, `KOVO_DOCKER=${join(bin, 'docker')}`)
})
