// Kovo on a Windows computer that already has WSL: it asks for administrator rights only for what WSL 2 lacks, refuses an
// app inside another WSL distro before it does anything, and never talks the user into removing a WSL other distros use.
// Also here: a failure `kovo status` has shown is not shown again, and the signed-out dashboard names `kovo login`.
// Hermetic: the real CLI and Windows runtime over a temp home; WSL, PowerShell and the downloads are fakes.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { listCandidates, resolveChoice } from '../packages/cli/src/app-pick.mjs'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { httpRequest } from '../packages/cli/src/http.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { labJobName } from '../packages/cli/src/setup-job-poll.mjs'
import { renderPinFile } from '../packages/cli/src/stack-files.mjs'
import { encodePayload, serverFnId } from '../packages/cli/src/wire.mjs'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { newRun } from '../src/domain.ts'
import { harness, waitingSignIn } from './helpers/cli-setup-harness.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = '') => ({ code: 1, stdout: '', stderr })
/** wsl.exe prints UTF-16; read as UTF-8 that leaves a NUL after each character. */
const utf16 = text => [...text].map(c => `${c}\0`).join('')

const VM_PLATFORM = 'VirtualMachinePlatform'
const WSL_COMPONENT = 'Microsoft-Windows-Subsystem-Linux'
const WINDOWS_10 = 19045
const WINDOWS_11 = 22631

/** Stand-ins for the pinned downloads, for the length of one test. */
function fakeDownloads(t) {
  const pins = [windows.PINS.wslMsi.x64, windows.PINS.alpineRootfs.x64]
  for (const pin of pins) {
    const { sha256 } = pin
    t.after(() => (pin.sha256 = sha256))
    pin.sha256 = createHash('sha256').update('bytes').digest('hex')
  }
}

function tempHome(t) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-with-wsl-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/**
 * Install the sandbox on a computer with this Windows build, these features and this answer to `wsl --version` (null: only
 * the `wsl.exe` built into Windows, or none).
 */
async function install(t, { build, features, version, exit = 0, home = tempHome(t) }) {
  fakeDownloads(t)
  mkdirSync(join(home, '.kovo'), { recursive: true })
  const elevated = []
  const wsl = []
  const exec = async (cmd, args) => {
    if (cmd === 'docker') return fail('no Docker Desktop')
    if (cmd === 'reg') return ok()
    if (cmd === 'wsl') {
      wsl.push(args[0])
      if (args[0] === '--list') return ok('Ubuntu\r\n')
      if (args[0] === '--version') return version === null ? fail() : ok(utf16(version))
      return ok('KOVO_PROVISIONED\n')
    }
    assert.equal(cmd, 'powershell')
    const line = args.join(' ')
    if (line.includes('Win32_OptionalFeature')) {
      if (features === null) return fail('Access is denied.')
      return ok(
        [`KOVO_BUILD=${build}`, ...features.map(name => `KOVO_FEATURE=${name}`), ''].join('\r\n'),
      )
    }
    if (line.includes('register-resume.ps1')) return ok()
    assert.ok(line.includes('elevate.ps1'), line)
    elevated.push({
      features: args.includes('-Features') ? args[args.indexOf('-Features') + 1] : null,
      msi: args.includes('-MsiPath'),
    })
    return ok(`KOVO_UAC_APPROVED\nKOVO_ELEVATED_EXIT=${exit}\n`)
  }
  const result = await windows.install({
    exec,
    fetch: async () => new Response('bytes'),
    fs: fsp,
    homedir: () => home,
    log: () => {},
    interactive: false,
    arch: 'x64',
    notice: () => {},
    sleep: () => new Promise(resolve => setImmediate(resolve)),
  })
  const marker = existsSync(join(home, '.kovo', 'wsl-turned-on'))
  return { result, elevated, imported: wsl.includes('--import'), marker }
}

const CURRENT = 'WSL-Version: 2.6.1.0\r\nKernelversion: 6.6.87.2-1\r\n'

test('WSL 2 on Windows 11 with only the VM platform: Kovo imports its distro without an admin prompt', async t => {
  const pc = await install(t, { build: WINDOWS_11, features: [VM_PLATFORM], version: CURRENT })
  assert.equal(pc.result.kind, 'ready')
  assert.deepEqual(pc.elevated, [])
  assert.ok(pc.imported)
  assert.equal(pc.marker, false)
})

test('WSL 2 on Windows 10 works with both features and lacks one with only the VM platform', async t => {
  const both = [WSL_COMPONENT, VM_PLATFORM]
  const works = await install(t, { build: WINDOWS_10, features: both, version: CURRENT })
  assert.equal(works.result.kind, 'ready')
  assert.deepEqual(works.elevated, [])
  const lacks = await install(t, { build: WINDOWS_10, features: [VM_PLATFORM], version: CURRENT })
  assert.deepEqual(lacks.elevated, [{ features: WSL_COMPONENT, msi: false }])
  assert.equal(lacks.marker, false, 'the user had WSL')
})

test('no WSL: one admin prompt turns on what this Windows needs and installs WSL, then a restart', async t => {
  for (const [build, features] of [
    [WINDOWS_11, VM_PLATFORM],
    [WINDOWS_10, `${WSL_COMPONENT},${VM_PLATFORM}`],
  ]) {
    const pc = await install(t, { build, features: [], version: null, exit: 3010 })
    assert.equal(pc.result.kind, 'restart_required')
    assert.deepEqual(pc.elevated, [{ features, msi: true }])
    assert.equal(pc.imported, false)
    assert.equal(pc.marker, true, 'Kovo turned WSL on')
  }
})

test('a WSL that is too old is updated and no Windows feature is touched', async t => {
  const pc = await install(t, {
    ...{ build: WINDOWS_11, features: [VM_PLATFORM] },
    version: 'WSL version: 0.70.4.0\r\nKernel version: 5.15.68.1\r\n',
  })
  assert.equal(pc.result.kind, 'ready')
  assert.deepEqual(pc.elevated, [{ features: null, msi: true }])
  assert.equal(pc.marker, false)
})

test("the WSL built into Windows gets the WSL package, and stays the user's", async t => {
  const pc = await install(t, {
    build: WINDOWS_10,
    features: [WSL_COMPONENT, VM_PLATFORM],
    version: null,
  })
  assert.deepEqual(pc.elevated, [{ features: null, msi: true }])
  assert.equal(pc.marker, false)
})

test('features Windows does not tell are turned on, and Kovo does not claim that it turned WSL on', async t => {
  const pc = await install(t, { build: WINDOWS_11, features: null, version: CURRENT })
  assert.deepEqual(pc.elevated, [{ features: `${WSL_COMPONENT},${VM_PLATFORM}`, msi: false }])
  assert.equal(pc.marker, false)
})

test('the elevated script turns on the features it is given and names none itself', () => {
  const assets = join(import.meta.dirname, '..', 'packages', 'cli', 'assets', 'windows')
  const script = readFileSync(join(assets, 'enable-wsl.ps1'), 'utf8')
  assert.match(script, /foreach \(\$feature in \$Features\.Split\(','\)\)/)
  assert.doesNotMatch(script, /VirtualMachinePlatform|Microsoft-Windows-Subsystem-Linux/)
  assert.match(readFileSync(join(assets, 'elevate.ps1'), 'utf8'), /@\('-Features', \$Features\)/)
})

// ---- An app inside WSL or on the network

/** `setup --json` on a Windows computer where nothing may happen: no step, no state, no process. */
async function refused(t, args, { cwd, env, gitTopLevel = async () => null } = {}) {
  const h = harness(t, 'win32')
  h.setup.gitTopLevel = gitTopLevel
  const out = await h.cli(['setup', '--json', ...args], {
    ...(cwd === undefined ? {} : { cwd }),
    ...(env === undefined ? {} : { env }),
  })
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.equal(out.data.next.step, 'app')
  assert.deepEqual(h.calls, [], 'no step ran')
  assert.equal(existsSync(h.stateFile), false)
  return out.data.message
}

const IN_UBUNTU = [
  String.raw`\\wsl.localhost\Ubuntu\home\u\app`,
  String.raw`\\wsl$\Ubuntu\home\u\app`,
  String.raw`\\WSL.LOCALHOST\Ubuntu\home\u\app` + '\\',
  '//wsl.localhost/Ubuntu/home/u/app',
  // As Git Bash passes on a path in double quotes.
  String.raw`\wsl.localhost\Ubuntu\home\u\app`,
  String.raw`\\?\UNC\wsl.localhost\Ubuntu\home\u\app`,
]

function saysUbuntu(message) {
  assert.match(
    message,
    /inside Ubuntu \(WSL\), at \/home\/u\/app, so Kovo has to be installed in Ubuntu/,
  )
  assert.match(message, /`wsl -d Ubuntu`/)
  assert.match(message, /Linux part of https:\S+\/docs\/llms-install\.md/)
}

test('an app folder inside Ubuntu is refused before setup does anything, in each form of its path', async t => {
  for (const path of IN_UBUNTU) saysUbuntu(await refused(t, ['--app-folder', path]))
})

test('the current folder inside Ubuntu is refused too, named or not', async t => {
  const [cwd] = IN_UBUNTU
  const inRepo = { cwd, gitTopLevel: async () => cwd }
  saysUbuntu(await refused(t, ['--app-current'], inRepo))
  saysUbuntu(await refused(t, [], inRepo))
  const parent = String.raw`\\wsl$\Ubuntu\home\u`
  saysUbuntu(await refused(t, ['--app-folder', 'app'], { cwd: parent }))
})

test('cmd.exe hides a current folder inside WSL: setup asks for the full path instead of testing C:\\Windows', async t => {
  const lost = { cwd: 'C:\\WINDOWS', env: { SYSTEMROOT: 'C:\\Windows' } }
  for (const args of [['--app-current'], []])
    assert.match(await refused(t, args, lost), /cannot see your current folder.*--app-folder/s)
})

test('another network path has its own short answer', async t => {
  const message = await refused(t, ['--app-folder', String.raw`\\nas\code\app`])
  assert.match(message, /\\\\nas\\code\\app is on the network/)
  assert.doesNotMatch(message, /WSL|wsl/)
})

test('a current folder inside WSL does not stop setup for an app that is named or already chosen', async t => {
  const h = harness(t, 'win32')
  const [cwd] = IN_UBUNTU
  h.setup.gitTopLevel = async () => cwd
  h.setup.probeRunningApp = async () => ({ kind: 'reachable', status: 200 })
  h.setup.registerRunningApp = async () => ({ kind: 'registered', projectId: 'project-1' })
  const named = ['setup', '--json', '--skip-model-key', '--app-url', 'https://app.example.com']
  assert.equal((await h.cli(named, { cwd })).data.complete, true)
  assert.equal((await h.cli(['setup', '--json'], { cwd })).data.complete, true)
})

test('an app inside WSL is refused wherever it is chosen, never offered, and never copied', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-with-wsl-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const ctx = { env: {}, homedir: home, cwd: IN_UBUNTU[0], platform: 'win32', runner: assert.fail }
  const chosen = await resolveChoice(ctx, { kind: 'folder', path: IN_UBUNTU[1] })
  assert.equal(chosen.kind, 'invalid')
  saysUbuntu(`${chosen.reason} ${chosen.hint}`)
  const offered = await listCandidates(ctx)
  assert.ok(offered.every(({ kind }) => kind !== 'cwd_repo'))
  const copy = await windows.importRepo({ exec: assert.fail, log: () => {} }, IN_UBUNTU[0])
  assert.equal(copy.kind, 'blocked')
  saysUbuntu(copy.reason)
})

test('on Linux a folder may have any name', async t => {
  const h = harness(t)
  const folder = join(h.repo, 'wsl$')
  mkdirSync(folder)
  const ctx = { env: {}, homedir: h.home, cwd: h.repo, platform: 'linux', runner: assert.fail }
  assert.equal((await resolveChoice(ctx, { kind: 'folder', path: folder })).kind, 'resolved')
})

// ---- Uninstall

/** Uninstall Kovo with its marker there; `distros`: what Windows lists once Kovo's is gone, null when it does not tell. */
async function uninstall(t, distros) {
  const h = harness(t, 'win32')
  const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
  assert.equal(done.data.complete, true, done.stdout)
  writeFileSync(join(h.home, 'wsl-turned-on'), '')
  const runner = async (cmd, args) => {
    if (cmd === 'wsl')
      return args[0] === '--version'
        ? ok(CURRENT)
        : args.join(' ') === '--list --quiet'
          ? ok()
          : fail()
    if (cmd !== 'powershell') return fail()
    if (!args.join(' ').includes('KOVO_LISTED=')) return ok()
    return distros === null ? fail() : ok(distros.map(name => `KOVO_LISTED=${name}\r\n`).join(''))
  }
  const out = await h.cli(['uninstall', '--purge', '--json'], { runner })
  assert.equal(out.envelope.status, 'ok', out.stdout)
  return out.data
}

/**
 * A computer with the disk of Kovo's distro in Kovo's folder. `list`: the answer of `wsl --list`; `registered`: the distros in the
 * registry, null when it cannot be read; `wsl`: is WSL on this computer?
 */
function withDisk(t, { list, registered, wsl = true }) {
  const home = tempHome(t)
  const disk = join(home, '.kovo', 'wsl', 'ext4.vhdx')
  mkdirSync(join(home, '.kovo', 'wsl'), { recursive: true })
  writeFileSync(disk, 'data')
  const did = []
  const exec = async (cmd, args) => {
    const line = args.join(' ')
    if (cmd === 'wsl' && args[0] === '--list') return list
    if (cmd === 'wsl') did.push(line)
    if (line.includes('KOVO_LISTED='))
      return registered
        ? ok(registered.map(name => `KOVO_LISTED=${name}\r\n`).join(''))
        : fail('Access is denied.')
    if (line.includes('KOVO_WSL='))
      return ok(`${wsl ? 'KOVO_WSL=service WSLService\r\n' : ''}KOVO_WSL=looked\r\n`)
    return cmd === 'docker' ? fail() : ok()
  }
  return { ctx: { exec, fs: fsp, homedir: () => home, log: () => {}, notice: () => {} }, disk, did }
}

const WSL_FAILS = fail('Error code: Wsl/Service/E_UNEXPECTED')

test('an uninstall deletes the disk only when the distro is removed, or Windows says that it is not registered', async t => {
  for (const [name, computer, unregisters] of [
    ['there', { list: ok(utf16('Ubuntu\r\nkovo\r\n')), registered: ['Ubuntu', 'kovo'] }, true],
    ['there, and the list fails', { list: WSL_FAILS, registered: ['kovo'] }, true],
    ['not there', { list: ok(utf16('Ubuntu\r\n')), registered: ['Ubuntu'] }, false],
    [
      'not there, and no other distro',
      { list: fail(utf16('Es sind keine Distributionen installiert.')), registered: [] },
      false,
    ],
    ['no WSL', { list: fail(), registered: [], wsl: false }, false],
    [
      'no WSL, and Windows still lists the distro',
      { list: fail(), registered: ['kovo'], wsl: false },
      false,
    ],
  ]) {
    const { ctx, disk, did } = withDisk(t, computer)
    assert.equal((await windows.cleanup(ctx, { purge: true })).kind, 'cleaned', name)
    assert.equal(existsSync(disk), false, name)
    assert.equal(did.includes('--unregister kovo'), unregisters, name)
  }
})

test('while neither WSL nor Windows says whether the distro is there, nothing is deleted and nothing is installed', async t => {
  const { ctx, disk, did } = withDisk(t, { list: WSL_FAILS, registered: null })
  const kept = await windows.cleanup(ctx, { purge: true })
  assert.equal(kept.kind, 'blocked')
  assert.match(kept.reason, /could not find out .*Wsl\/Service\/E_UNEXPECTED/)
  assert.deepEqual(
    kept.remediation.map(({ command }) => command),
    ['kovo uninstall --purge'],
  )
  const plain = await windows.cleanup(ctx, { purge: false })
  assert.deepEqual(
    plain.remediation.map(({ command }) => command),
    ['kovo uninstall'],
  )
  // Setup does not take it for a computer without the distro either: it would import a new, empty one.
  const found = await windows.detect(ctx)
  assert.equal(found.kind, 'blocked')
  assert.match(found.reason, /could not find out .*Wsl\/Service\/E_UNEXPECTED/)
  assert.equal(readFileSync(disk, 'utf8'), 'data')
  assert.deepEqual(did, [])
})

test('uninstall offers to remove the WSL Kovo turned on only while no other distro is registered', async t => {
  const alone = await uninstall(t, [])
  assert.equal(alone.wsl, 'kept')
  assert.match(alone.message, /which Kovo turned on .*`wsl --uninstall` removes it/)
  // A marker of an older version, which also wrote it where the user had WSL; and a list Windows does not give.
  for (const distros of [['Ubuntu'], ['docker-desktop', 'kovo'], null]) {
    const shared = await uninstall(t, distros)
    assert.equal(shared.wsl, 'none')
    assert.doesNotMatch(shared.message, /WSL|wsl --uninstall/)
  }
})

test('install, purge, install, purge: only the first purge finds that Kovo turned WSL on', async t => {
  const home = tempHome(t)
  const exec = async (cmd, args) => (cmd === 'wsl' && args[0] === '--version' ? ok(CURRENT) : ok())
  const purge = () =>
    windows.cleanup({ exec, fs: fsp, homedir: () => home, log: () => {} }, { purge: true })

  const first = await install(t, { home, build: WINDOWS_11, features: [], version: null })
  assert.equal(first.marker, true)
  assert.equal((await purge()).wsl, 'kept')
  // WSL stayed, so the second install finds it there.
  const again = { home, build: WINDOWS_11, features: [VM_PLATFORM], version: CURRENT }
  assert.equal((await install(t, again)).marker, false)
  assert.equal((await purge()).wsl, 'none')
})

// ---- A failure that was already shown

const GIT_MISSING = 'git is missing on this computer'

/** A Windows setup whose resume window showed that the first lab boot failed; Git is there from then on. */
async function windowSawFailure(t) {
  const h = harness(t, 'win32')
  const boots = []
  const { labBoot } = h.setup
  h.setup.labBoot = async (...args) => {
    boots.push('boot')
    return boots.length === 1 ? { kind: 'error', reason: GIT_MISSING, fixes: [] } : labBoot(...args)
  }
  // An agent has driven this setup.
  await h.cli(['setup', '--json'], { setup: { browserSignIn: waitingSignIn } })
  const window = await h.cli(['setup', '--skip-model-key', '--app-current'], {
    env: { KOVO_SETUP_WINDOW: '1' },
  })
  assert.match(window.stderr, /git is missing/)
  const job = () => readJob(h.home, labJobName(h.repo))
  return { ...h, boots, job }
}

test('a lab failure `kovo status` has shown is not shown again: the next `kovo lab boot` or `kovo setup` boots', async t => {
  for (const next of [
    ['lab', 'boot', '--json'],
    ['setup', '--json'],
  ]) {
    const h = await windowSawFailure(t)
    assert.match((await h.cli(['status', '--json'])).data.message, /git is missing/)
    const out = await h.cli(next)
    assert.equal(out.envelope.status, 'ok', out.stdout)
    assert.equal(h.boots.length, 2)
  }
})

test('a failure `kovo status` did not show is still shown once', async t => {
  const h = await windowSawFailure(t)
  const { result, ...record } = h.job()
  // A later boot, which nobody polled to its end, failed for another reason than the one status knows.
  publishJob(h.home, labJobName(h.repo), {
    ...record,
    result: { ...result, reason: 'the disk is full' },
  })
  assert.match((await h.cli(['status', '--json'])).data.message, /git is missing/)
  const read = await h.cli(['lab', 'boot', '--json'])
  assert.equal(read.envelope.status, 'lab_boot_failed')
  assert.match(read.data.message, /the disk is full/)
  assert.equal(h.boots.length, 1)
  assert.equal((await h.cli(['lab', 'boot', '--json'])).envelope.status, 'ok')
})

test('a crashed boot is reported once, by status or by the next lab boot, and a crashed restore answers no boot', async t => {
  for (const [kind, shown] of [
    ['lab_boot', true],
    ['lab_boot', false],
    ['lab_restore', true],
    ['lab_restore', false],
  ]) {
    const h = harness(t)
    const done = await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    assert.equal(done.data.complete, true, done.stdout)
    h.setup.labLive = async () => ({ kind: 'down', reason: 'the lab containers exited' })
    publishJob(h.home, labJobName(h.repo), {
      ...{ schema: JOB_SCHEMA, kind: 'running', pid: spawnSync(process.execPath, ['-e', '']).pid },
      ...{ identity: null, startedAt: Date.now(), task: { kind, repo: h.repo } },
      progress: { label: 'starting the containers', step: 2, total: 3 },
    })
    const crash = /stopped before it finished/
    if (shown) assert.match((await h.cli(['status', '--json'])).data.message, crash)
    const boot = await h.cli(['lab', 'boot', '--json'])
    const isTold = kind === 'lab_boot' && !shown
    assert.equal(boot.envelope.status, isTold ? 'lab_boot_failed' : 'ok', boot.stdout)
    if (isTold) assert.match(boot.data.message, crash)
    else assert.doesNotMatch(boot.stdout, crash)
  }
})

// ---- The signed-out dashboard

test('the signed-out dashboard names `kovo login`, and the Docker command only without the CLI', async t => {
  const pin = renderPinFile({ kovoImage: 'server:1', workerImage: 'worker:1' })
  const [, startedBy] = /KOVO_STARTED_BY: "(.+)"/.exec(pin)
  const before = process.env.KOVO_STARTED_BY
  const setStarter = value => {
    if (value === undefined) delete process.env.KOVO_STARTED_BY
    else process.env.KOVO_STARTED_BY = value
  }
  t.after(() => setStarter(before))
  const signedOut = async starter => {
    setStarter(starter)
    const directory = mkdtempSync(join(tmpdir(), 'kovo-signed-out-'))
    t.after(() => rmSync(directory, { recursive: true, force: true }))
    const { local, origin } = await listenOnFreePort(port =>
      createKovoLocalServer({ app: { fetch: () => new Response('app') }, directory, port }),
    )
    t.after(() => local.server.close())
    const page = async () => {
      const res = await fetch(origin)
      assert.equal(res.status, 401)
      return res.text()
    }
    const fresh = await page()
    await fetch(local.bootstrapUrl(origin), { redirect: 'manual' })
    return [fresh, await page()]
  }
  for (const html of await signedOut(startedBy)) {
    assert.match(html, /<pre>kovo login<\/pre>/)
    assert.match(html, /ask your coding agent for a Kovo sign-in link/)
    assert.doesNotMatch(html, /docker/)
  }
  const [fresh, used] = await signedOut(undefined)
  assert.match(fresh, /<pre>docker compose exec kovo cat \/data\/bootstrap<\/pre>/)
  assert.match(used, /<pre>docker compose restart kovo<\/pre>/)
})

test('`kovo login --run` against a real server: the link opens the run once, and used it still leads there', async t => {
  const before = process.env.KOVO_STARTED_BY
  t.after(() =>
    before === undefined
      ? delete process.env.KOVO_STARTED_BY
      : (process.env.KOVO_STARTED_BY = before),
  )
  process.env.KOVO_STARTED_BY = 'kovo-cli'
  const directory = mkdtempSync(join(tmpdir(), 'kovo-run-link-'))
  t.after(() => rmSync(directory, { recursive: true, force: true }))
  const store = openPrimedStore(directory)
  t.after(() => store.close())
  const seeds = ['https://app-a.example.com']
  const scope = { environment: 'public', includeSubdomains: false }
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    seeds,
    ...scope,
  })
  const newRunId = () =>
    store.createRun(
      newRun.parse({ requestId: randomUUID(), projectId, goal: 'QA', capabilityTier: 1 }),
    ).id
  const [run, old, unknown] = [newRunId(), newRunId(), randomUUID()]
  const recent = { id: run, status: 'complete', projectName: 'app-a' }
  const answers = new Map([
    [serverFnId('workspaceData'), { recentRuns: [recent] }],
    [serverFnId('runShellData'), { runs: [recent, { id: old }] }],
  ])
  const app = {
    fetch: request => {
      const { pathname } = new URL(request.url)
      const result = answers.get(pathname.split('/').at(-1))
      if (result === undefined) return new Response(`page ${pathname}`)
      return Response.json(encodePayload({ result }).t)
    },
  }
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({ app, directory, port, store }),
  )
  t.after(() => {
    local.server.closeAllConnections()
    local.server.close()
  })
  const h = harness(t)
  const at = ['--url', origin, '--token', local.token, '--no-save', '--json']
  const login = id => h.cli(['login', '--run', id, ...at], { request: httpRequest })

  const told = await login(run)
  assert.equal(told.code, 0, told.stdout)
  const { url, expiresAt } = told.data.dashboardLink
  assert.ok(Date.parse(expiresAt) > Date.now() + 23 * 60 * 60 * 1000)
  assert.ok(told.data.message.includes(url))
  assert.match(told.data.message, /it works once, for 24 hours, until /)
  assert.deepEqual(
    (await login(run)).data.dashboardLink,
    { url, expiresAt },
    'unused: the same link',
  )
  assert.deepEqual(
    [...new Set(told.stdout.match(new RegExp(`${origin}[^\\s"]*`, 'g')))],
    [url],
    'no second address',
  )
  assert.equal((await login(old)).code, 0, 'an older run than the newest ones')

  const missing = await login(unknown)
  assert.equal(missing.envelope.status, 'error')
  assert.ok(missing.data.message.includes(`${run} (complete, app-a)`), missing.data.message)
  assert.equal(missing.envelope.remediation[0].command, 'kovo runs list --json')
  assert.doesNotMatch(missing.stdout, /bootstrap=/)

  const open = (address, headers = {}) => fetch(address, { headers, redirect: 'manual' })
  const page = `/runs/${run}`
  const first = await open(url)
  assert.deepEqual([first.status, first.headers.get('location')], [303, page])
  const cookie = first.headers.get('set-cookie').split(';')[0]
  assert.equal(await (await open(origin + page, { cookie })).text(), `page ${page}`)

  // More often than wrong tokens may be tried: a browser that is signed in tries none.
  for (let time = 0; time < 25; time++) {
    const again = await open(url, { cookie })
    assert.deepEqual([again.status, again.headers.get('location')], [303, page])
    assert.equal(again.headers.get('set-cookie'), null)
  }

  for (const address of [url, origin + page]) {
    const signedOut = await open(address)
    assert.equal(signedOut.status, 401)
    const html = await signedOut.text()
    assert.ok(html.includes(`<pre>kovo login --run ${run}</pre>`))
    assert.match(html, /works once, for 24 hours/)
  }

  // Opened from a chat in the browser, which sends no cookie along: Kovo's own page asks again, for a run or the start page only.
  const elsewhere = { 'sec-fetch-site': 'cross-site' }
  const hop = async path =>
    (await open(`${origin}${path}bootstrap=${'0'.repeat(64)}`, elsewhere)).text()
  assert.ok((await hop(`${page}?x=1&`)).includes(`content="0;url=${origin}${page}"`))
  assert.ok((await hop('/?')).includes(`content="0;url=${origin}/"`))
  assert.doesNotMatch(await hop('/settings?'), /http-equiv="refresh"/)
})
