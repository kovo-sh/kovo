// Small things a Windows user met in setup: a lock file another process has open never stops setup, the download of Kovo's
// images is a step of its own, the job that brings Kovo back also checks that scans can run, a lab failure setup has shown is
// not shown again, and an uninstall leaves nothing of Kovo's behind and says once that Kovo turned WSL on.
// Hermetic: the real CLI, job records and Windows runtime over a temp home; Docker, WSL, PowerShell, the Windows registry and
// the image registry are fakes.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs, {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { readJob } from '../packages/cli/src/background-job.mjs'
import { writePrivateFile } from '../packages/cli/src/private-file.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { progressText } from '../packages/cli/src/setup-job-report.mjs'
import { runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { setupLogFile } from '../packages/cli/src/setup-log.mjs'
import { pullStackImages, resolveStackConfig } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { runScheduledRemoval } from './helpers/windows-scheduled-removal.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = '') => ({ code: 1, stdout: '', stderr })
const FIRST_SETUP = ['setup', '--json', '--skip-model-key', '--app-current']
const SRC = join(import.meta.dirname, '..', 'packages', 'cli', 'src')

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-windows-small-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function finished(t, platform = 'win32') {
  const h = harness(t, platform)
  const done = await h.cli(FIRST_SETUP)
  assert.equal(done.data.complete, true, done.stdout)
  return h
}

// ---- Files another process has open

/** From now on Windows refuses every replacement of the setup lock. */
function lockIsOpenElsewhere(t) {
  const { renameSync } = fs
  const refused = []
  fs.renameSync = (from, to) => {
    if (!String(to).endsWith('setup.lock')) return renameSync(from, to)
    refused.push(to)
    throw Object.assign(new Error(`EPERM: operation not permitted, rename '${from}' -> '${to}'`), {
      code: 'EPERM',
    })
  }
  syncBuiltinESMExports()
  t.after(() => {
    fs.renameSync = renameSync
    syncBuiltinESMExports()
  })
  return refused
}

test('a setup whose lock can never be updated runs to its end, and holds the lock until then', async t => {
  const refused = lockIsOpenElsewhere(t)
  const h = harness(t, 'win32')
  const { labBoot } = h.setup
  let other = null
  h.setup.labBoot = async (...args) => {
    other = acquireSetupLock(h.home, Date.now(), process.ppid)
    return labBoot(...args)
  }
  const out = await h.cli(FIRST_SETUP)
  assert.equal(out.data.complete, true, out.stdout)
  assert.ok(refused.length > 0)
  assert.equal(other.kind, 'busy', 'a second setup is kept out')
  assert.equal(other.owner.pid, process.pid)
  assert.match(readFileSync(setupLogFile(h.home), 'utf8'), /setup\.lock step=\w+ failed: "EPERM/)
  const left = readdirSync(join(h.home, 'run')).filter(name => name.startsWith('setup.lock'))
  assert.deepEqual(left, [], 'the lock and its temporary files are gone')
})

test('a setup that runs while another one holds the lock says so and changes nothing', async t => {
  lockIsOpenElsewhere(t)
  const h = harness(t, 'win32')
  const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
  assert.equal(lock.kind, 'acquired')
  lock.setStep('start')
  const out = await h.cli(FIRST_SETUP)
  assert.equal(out.data.setupRun.kind, 'already_running', out.stdout)
  const { data } = await h.cli(['status', '--json'])
  for (const { message } of [out.data, data])
    assert.match(
      message,
      /already running \(step: \w+\) in process \d+ since .*end that process with `taskkill/,
    )
  assert.deepEqual(h.calls, [])
  lock.release()
  assert.equal((await h.cli(FIRST_SETUP)).data.complete, true)
})

test('on Windows a file that stays open for some seconds costs no setup progress, session or job result', t => {
  const home = tempDir(t)
  // A Windows process whose first 40 replacements of each file are refused, about 3.5 s of (skipped) waiting.
  const script = `
    import assert from 'node:assert/strict'
    import fs from 'node:fs'
    import { syncBuiltinESMExports } from 'node:module'
    Object.defineProperty(process, 'platform', { value: 'win32' })
    Atomics.wait = () => 'timed-out'
    const { renameSync } = fs
    const tries = new Map()
    fs.renameSync = (from, to) => {
      tries.set(to, (tries.get(to) ?? 0) + 1)
      if (tries.get(to) <= 40) throw Object.assign(new Error('EPERM'), { code: 'EPERM' })
      renameSync(from, to)
    }
    syncBuiltinESMExports()
    const load = file => import(${JSON.stringify(pathToFileURL(`${SRC}/`).href)} + file)
    const [state, jobs, rpc] = await Promise.all(['setup-state.mjs', 'background-job.mjs', 'rpc.mjs'].map(load))
    const home = process.argv[1]
    state.saveSetupState(home, state.initialSetupState(0))
    assert.equal(state.loadSetupState(home, 1).startedAt, new Date(0).toISOString())
    rpc.writeSession(home, { url: 'http://127.0.0.1:8000' })
    assert.ok(fs.existsSync(rpc.sessionPath(home)))
    const job = { schema: jobs.JOB_SCHEMA, pid: 1, identity: null, task: { kind: 'start' }, startedAt: 0 }
    jobs.publishJob(home, 'busy', { ...job, kind: 'running', progress: jobs.JOB_STARTING })
    assert.equal(jobs.readJob(home, 'busy'), null, 'progress is only shown: it does not wait that long')
    jobs.publishJob(home, 'start', { ...job, kind: 'finished', result: { kind: 'ready', origin: '', note: null } })
    assert.equal(jobs.readJob(home, 'start').kind, 'finished')
  `
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', script, home], {
    encoding: 'utf8',
  })
  assert.equal(run.status, 0, run.stderr)
})

test('a file that never becomes free is an error in the end, and on Linux at once', t => {
  const file = join(tempDir(t), 'state.json')
  for (const [platform, waits] of [
    ['win32', true],
    ['linux', false],
  ]) {
    let waited = 0
    const port = {
      platform,
      rename: () => {
        throw Object.assign(new Error('EPERM'), { code: 'EPERM' })
      },
      read: () => '',
      sleep: ms => (waited += ms),
    }
    assert.throws(() => writePrivateFile(file, 'x', port), { code: 'EPERM' })
    assert.equal(waited > 0, waits)
  }
})

// ---- Downloading Kovo's images

const MB = 1024 * 1024
const digestOf = text => `sha256:${createHash('sha256').update(text).digest('hex')}`

/** ghcr.io with the server image (505 MB for every CPU) and without the worker image. */
function fakeRegistry(t) {
  const manifest = JSON.stringify({
    config: { digest: digestOf('config'), size: 5 * MB },
    layers: [{ size: 300 * MB }, { size: 200 * MB }],
  })
  const digest = digestOf(manifest)
  const platforms = ['amd64', 'arm64'].map(architecture => ({ os: 'linux', architecture }))
  const index = JSON.stringify({ manifests: platforms.map(platform => ({ platform, digest })) })
  t.mock.method(globalThis, 'fetch', async url => {
    if (!String(url).startsWith('https://ghcr.io/v2/kovo-sh/kovo/manifests/'))
      return new Response('', { status: 404 })
    return new Response(String(url).endsWith(digest) ? manifest : index)
  })
}

/** The first `kovo setup --json` with an engine that has the images `has` names; what the start job said on the way. */
async function firstStart(t, has) {
  fakeRegistry(t)
  const h = harness(t, 'win32')
  const seen = { pulls: [], after: null }
  const start = () => readJob(h.home, 'start')
  const runner = async (cmd, args) => {
    const image = args.at(-1)
    if (args.includes('inspect')) return has(image) ? ok('sha256:1') : fail('No such image')
    if (args.includes('ls')) return ok('')
    assert.equal(args.at(-2), 'pull', [cmd, ...args].join(' '))
    const status = await h.cli(['status', '--json'])
    seen.pulls.push(status.data.message)
    return ok()
  }
  const { startStack } = h.setup
  Object.assign(h.setup, {
    imageDownloads: undefined,
    startStack: async ctx => {
      await pullStackImages(ctx, resolveStackConfig(ctx, h.home), { json: true })
      seen.after = progressText(start().progress)
      return startStack()
    },
  })
  const out = await h.cli(FIRST_SETUP, { runner })
  assert.equal(out.data.complete, true, out.stdout)
  return seen
}

const STARTING_SERVER = 'starting the Kovo server (step 3 of 3)'

test("downloading Kovo's images is a step of its own, with the size the registry tells", async t => {
  const seen = await firstStart(t, () => false)
  assert.equal(seen.pulls.length, 2)
  assert.match(
    seen.pulls[0],
    /: downloading Kovo's images \(1 of 2, 505 MB\) \(step 2 of 3\)\. Run `kovo wait --json`, in the background if /,
  )
  assert.match(
    seen.pulls[1],
    /: downloading Kovo's images \(2 of 2\) \(step 2 of 3\)\. Run /,
    'no size is made up',
  )
  assert.equal(seen.after, STARTING_SERVER)
})

test('only images that are missing are counted, and none is mentioned when all are there', async t => {
  const one = await firstStart(t, image => image.includes('kovo-worker'))
  assert.equal(one.pulls.length, 1)
  assert.match(one.pulls[0], /\(1 of 1, 505 MB\)/)
  assert.equal(one.after, STARTING_SERVER)
  const none = await firstStart(t, () => true)
  assert.deepEqual(none, { pulls: [], after: STARTING_SERVER })
})

// ---- The scan worker check after a restart

/**
 * A finished setup after a restart: Kovo is down, the lab is `lab`, and the engine's restart asks for a new scan worker check.
 * One setup call starts the job, which the test then runs to its end.
 */
async function restarted(t, { lab, worker = { kind: 'started' } }) {
  const h = await finished(t)
  const world = { kovo: false, lab, checked: false, checks: [], job: null }
  Object.assign(h.setup, {
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      world.job = () => runJobTask(ctx, home, name, task, deps, startedAt)
      return process.pid
    },
    checkHealth: async () => (world.kovo ? { ok: true, status: 200 } : { ok: false, status: 0 }),
    startStack: async () => {
      world.kovo = true
      return { config: { url: h.localUrl, origin: h.localUrl } }
    },
    labLive: async () => ({ kind: world.lab, reason: 'the lab containers exited' }),
    labRestore: async () => {
      world.lab = 'live'
      return { kind: 'ready', origin: 'http://web:3000', services: [], vendors: [], warnings: [] }
    },
    scanWorkerRemembered: async () => (world.checked ? { kind: 'started' } : null),
    scanWorkerReady: async () => {
      const running = ['start', labJobName(h.repo)].filter(
        name => readJob(h.home, name)?.kind === 'running',
      )
      world.checks.push({ running, said: (await h.cli(['status', '--json'])).data.message })
      world.checked = worker.kind === 'started'
      return worker
    },
  })
  let now = Date.now()
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const setup = await h.cli(['setup', '--json'], clock)
  assert.equal(setup.data.next.kind, 'running', setup.stdout)
  await world.job()
  return { ...h, world }
}

test('after a restart the last job checks that a scan worker starts, so status ends in complete', async t => {
  for (const lab of ['down', 'live']) {
    const h = await restarted(t, { lab })
    const [check, ...more] = h.world.checks
    assert.deepEqual(more, [], 'one check')
    assert.deepEqual(check.running, [lab === 'down' ? labJobName(h.repo) : 'start'])
    assert.match(check.said, /checking that scans can run/)
    const status = await h.cli(['status', '--json'])
    assert.equal(status.data.complete, true, status.stdout)
  }
})

test('a scan worker that does not start spoils no restart: Kovo and the lab are back, and setup says what is wrong', async t => {
  const worker = { kind: 'failed', reason: 'the container engine did not start it in time' }
  const h = await restarted(t, { lab: 'down', worker })
  assert.equal(readJob(h.home, 'start').result.kind, 'ready')
  assert.equal(readJob(h.home, labJobName(h.repo)).result.kind, 'ready')
  assert.match(readFileSync(setupLogFile(h.home), 'utf8'), /scan_worker=failed reason=.*in time/)
  const status = await h.cli(['status', '--json'])
  assert.equal(status.data.next.step, 'ready', status.stdout)
  const setup = await h.cli(['setup', '--json'])
  assert.match(setup.data.message, /a scan worker did not start\. .*in time/)
})

test('the jobs of a first setup leave the scan worker check to its last step', async t => {
  const h = harness(t, 'win32')
  let checks = 0
  h.setup.scanWorkerReady = async () => {
    checks++
    return { kind: 'started' }
  }
  assert.equal((await h.cli(FIRST_SETUP)).data.complete, true)
  assert.equal(checks, 1)
})

// ---- A failed lab restore

const EXITED = /the web container exited/

/** A finished setup whose lab is down and cannot be restored; `boots` counts what `kovo lab boot` starts. */
async function brokenLab(t) {
  const h = await finished(t)
  const world = { boots: 0, restores: 0 }
  const { labBoot } = h.setup
  Object.assign(h.setup, {
    labLive: async () => ({ kind: 'down', reason: 'the lab containers exited' }),
    labRestore: async () => {
      world.restores++
      return { kind: 'error', reason: 'the web container exited', fixes: [] }
    },
    labBoot: async (...args) => {
      world.boots++
      return labBoot(...args)
    },
  })
  return { ...h, world }
}

test('a failed restore `kovo setup` has shown, to the agent or in its window, is not the answer of the next lab boot', async t => {
  for (const [args, env] of [
    [['setup', '--json'], {}],
    [['setup', '--resume'], { KOVO_SETUP_WINDOW: '1' }],
  ]) {
    const h = await brokenLab(t)
    const shown = await h.cli(args, { env })
    assert.match(shown.stdout + shown.stderr, EXITED)
    assert.equal(h.world.restores, 1)
    const boot = await h.cli(['lab', 'boot', '--json'])
    assert.equal(boot.envelope.status, 'ok', boot.stdout)
    assert.equal(h.world.boots, 1)
  }
})

test('a failed restore nobody has seen does not answer a lab boot, which boots', async t => {
  const h = await brokenLab(t)
  const task = { kind: 'lab_restore', repo: h.repo }
  const failure = { ...h.setup, labEngine: () => ({}) }
  const ctx = { now: Date.now, platform: 'win32', env: {}, homedir: h.home }
  await runJobTask(ctx, h.home, labJobName(h.repo), task, failure, Date.now())
  assert.match(readJob(h.home, labJobName(h.repo)).result.reason, EXITED)
  const boot = await h.cli(['lab', 'boot', '--json'])
  assert.equal(boot.envelope.status, 'ok', boot.stdout)
  assert.doesNotMatch(boot.stdout, EXITED)
  assert.equal(h.world.boots, 1)
})

// ---- Uninstall

/** A Windows computer: its registry values, whether WSL is installed, and what PowerShell found in the Start menu. */
function computer() {
  const pc = { values: new Set(), wsl: true, startMenu: '', scripts: [] }
  const reg = ([verb, , , name]) => {
    if (verb === 'query')
      return pc.values.has(name) ? ok(`    ${name}    REG_DWORD    0x1\r\n`) : fail()
    if (verb === 'delete') return pc.values.delete(name) ? ok() : fail()
    pc.values.add(name)
    return ok()
  }
  pc.runner = async (cmd, args, options) => {
    if (cmd === 'reg') return reg(args)
    if (cmd === 'wsl') return args[0] === '--version' && pc.wsl ? ok('WSL: 3.0.5.0\r\n') : fail()
    if (cmd !== 'powershell') return fail()
    runScheduledRemoval(options)
    const script = args.join(' ')
    pc.scripts.push(script)
    return ok(script.includes('KOVO_SHORTCUT_REMOVED') ? pc.startMenu : '')
  }
  return pc
}

const TURNED_ON = /Windows Subsystem for Linux \(WSL\), which Kovo turned on/

const OLD_NOTE = 'KovoTurnedOnWsl'

/** Uninstall Kovo on `pc`; the message. */
async function uninstalled(h, pc, ...flags) {
  const out = await h.cli(['uninstall', ...flags, '--json'], { runner: pc.runner })
  assert.equal(out.envelope.status, 'ok', out.stdout)
  assert.equal(existsSync(h.home), !flags.includes('--purge'))
  return out.data.message
}

const reinstall = async h => assert.equal((await h.cli(FIRST_SETUP)).data.complete, true)

test('the first purge says that Kovo turned WSL on and how to turn it off; one after a reinstall does not', async t => {
  const pc = computer()
  const h = await finished(t)
  writeFileSync(join(h.home, 'wsl-turned-on'), '')
  const first = await uninstalled(h, pc, '--purge')
  assert.match(first, TURNED_ON)
  assert.match(first, /to turn it off later.*`wsl --uninstall`.*"Turn Windows features on or off"/)
  assert.doesNotMatch(first, /registry/)
  assert.equal(pc.values.size, 0, 'nothing of Kovo is in the registry')

  await reinstall(h)
  assert.equal(await uninstalled(h, pc, '--purge'), 'Kovo was uninstalled.')
  assert.equal(pc.values.size, 0)
})

test('a purge deletes the registry value an older build left, and does not go by it', async t => {
  const pc = computer()
  const h = await finished(t)
  pc.values.add(OLD_NOTE).add('OOBEComplete')
  assert.equal(await uninstalled(h, pc, '--purge'), 'Kovo was uninstalled.')
  assert.deepEqual([...pc.values], ['OOBEComplete'], "WSL's own settings stay")
})

test('a plain uninstall keeps the note in the data folder, so a later purge still names WSL', async t => {
  const pc = computer()
  const h = await finished(t)
  const marker = join(h.home, 'wsl-turned-on')
  writeFileSync(marker, '')
  await uninstalled(h, pc)
  assert.ok(existsSync(marker))
  assert.equal(pc.values.size, 0)
  await reinstall(h)
  assert.match(await uninstalled(h, pc, '--purge'), TURNED_ON)
  assert.equal(pc.values.size, 0)
})

test('a purge says nothing about a WSL that is gone', async t => {
  const pc = computer()
  pc.wsl = false
  const h = await finished(t)
  writeFileSync(join(h.home, 'wsl-turned-on'), '')
  assert.doesNotMatch(await uninstalled(h, pc, '--purge'), TURNED_ON)
})

test('where the user had WSL, no purge claims it or leaves a note', async t => {
  const pc = computer()
  const h = await finished(t)
  assert.equal(await uninstalled(h, pc, '--purge'), 'Kovo was uninstalled.')
  assert.equal(pc.values.size, 0)
})

test("uninstall removes the empty Start-menu folder and Kovo's notification settings, and names only what was there", async t => {
  const removed = async startMenu => {
    const pc = { ...computer(), startMenu }
    const home = tempDir(t)
    const scripts = []
    const exec = async (cmd, args) => {
      if (cmd !== 'powershell') return fail()
      scripts.push(args.join(' '))
      return ok(pc.startMenu)
    }
    const ctx = { exec, fs: fsp, homedir: () => home, log: () => {} }
    const result = await windows.cleanup(ctx, { purge: true })
    assert.equal(result.kind, 'cleaned')
    return { names: result.removed.filter(name => !name.startsWith(home)), scripts }
  }
  const all = await removed(
    'KOVO_SHORTCUT_REMOVED\r\nKOVO_FOLDER_REMOVED\r\nKOVO_NOTIFICATIONS_REMOVED\r\n',
  )
  assert.deepEqual(all.names, [
    'Start-menu shortcut Kovo',
    'empty Start-menu folder kovo',
    'notification settings of Kovo',
  ])
  const script = all.scripts.find(text => text.includes('KOVO_FOLDER_REMOVED'))
  assert.ok(script.includes(String.raw`CurrentVersion\Notifications\Settings\Kovo'`), script)
  assert.match(script, /Get-ChildItem -LiteralPath \$d -Force\)\.Count -eq 0/, 'only when empty')
  assert.doesNotMatch(script, /Remove-Item -LiteralPath \$d [^;]*-Recurse/)
  assert.deepEqual((await removed('')).names, [])
})

test('a locked sandbox disk is explained without the advice to report it to the WSL project', async t => {
  const home = tempDir(t)
  mkdirSync(join(home, '.kovo', 'wsl'), { recursive: true })
  writeFileSync(join(home, '.kovo', 'wsl', 'ext4.vhdx'), 'the database')
  const said = [
    'The process cannot access the file because it is being used by another process.',
    'Error code: Wsl/Service/RegisterDistro/MountDisk/HCS/ERROR_SHARING_VIOLATION',
    'If this keeps happening, please file an issue at https://github.com/microsoft/WSL/issues.',
  ].join('\r\n')
  const exec = async (cmd, args) => {
    if (cmd === 'powershell')
      return ok('KOVO_BUILD=22631\r\nKOVO_FEATURE=VirtualMachinePlatform\r\n')
    if (cmd !== 'wsl') return cmd === 'reg' ? ok() : fail()
    if (args[0] === '--version') return ok('WSL: 3.0.5.0\r\n')
    // wsl.exe prints UTF-16; read as UTF-8 that leaves a NUL after each character.
    if (args[0] === '--import-in-place')
      return { ...fail(), stdout: [...said].map(c => `${c}\0`).join('') }
    return ok()
  }
  const result = await windows.install({
    ...{ exec, fs: fsp, homedir: () => home, log: () => {}, arch: 'x64', interactive: false },
    ...{ fetch: assert.fail, notice: () => {}, sleep: async () => {} },
  })
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.match(result.reason, /being used by another process/)
  assert.match(result.reason, /ERROR_SHARING_VIOLATION\. Setup left it as it is/)
  // The random name of the home can spell the word.
  assert.doesNotMatch(result.reason.replaceAll(home, '~'), /issue|github/)
  assert.match(result.reason, /restart Windows first/)
})
