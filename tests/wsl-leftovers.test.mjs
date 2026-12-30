// What a second run inside WSL left open: the pkexec dialog is offered only where a desktop shows it; `kovo down` stops the
// labs too and the next start brings them back; the same option changes the app at any time; a plain uninstall on Windows
// leaves `kovo.cmd` until Kovo has ended; an uninstall names every app folder that keeps lab files; and Kovo's WSL distro is in
// neither the Start menu nor Windows Terminal.
// Hermetic: the real CLI and runtimes over temp homes; Docker, WSL, PowerShell, polkit and downloads are fakes.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { labProjectName, RELAY_LABEL } from '../packages/cli/src/lab-engine.mjs'
import { trackLabWrites } from '../packages/cli/src/lab-files.mjs'
import { PROJECT_LABEL } from '../packages/cli/src/lab-network.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { rootRunner } from '../packages/cli/src/runtime/linux-root-runner.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { stackPaths } from '../packages/cli/src/stack.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { runScheduledRemoval } from './helpers/windows-scheduled-removal.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = (stderr = '') => ({ code: 1, stdout: '', stderr })

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wsl-leftovers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---- pkexec

const TAKEN = 'Call failed: An authentication agent already exists for the given subject'
const ELSEWHERE = 'Call failed: Passed session and the session the caller is in differs'
const LOGIN = id => `0::/user.slice/user-1000.slice/session-${id}.scope\n`
/** What systemd started for the user, as GNOME and KDE start a terminal: it is in no login session of its own. */
const USER_UNIT = '0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-terminal.scope\n'

/**
 * A Linux process. `cgroup`: where it runs; `display`: the session logind calls the user's graphical one; `agents`: the
 * sessions with a password dialog registered; `programs`: what is installed.
 */
function linuxProcess({ env, cgroup, display = '', agents = [], programs = ['pkexec', 'sudo'] }) {
  const asked = []
  const ctx = {
    env,
    fs: {
      readFile: async path => {
        if (path === '/proc/self/cgroup') return cgroup
        throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
      },
    },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'sh') return programs.includes(args.at(-1)) ? ok() : fail()
      if (cmd === 'loginctl' && args[0] === 'show-session') {
        const remote = /^localhost:/.test(env.DISPLAY ?? '') ? 'yes' : 'no'
        return ok(`Remote=${remote}\nActive=yes\nLockedHint=no\nIdleHint=no\nSeat=seat0\n`)
      }
      if (cmd === 'loginctl') {
        assert.deepEqual(args, ['show-user', '1000', '--property=Display', '--value'])
        return ok(`${display}\n`)
      }
      assert.equal(cmd, 'busctl')
      assert.ok(args.includes('RegisterAuthenticationAgent'))
      const session = args[args.indexOf('session-id') + 2]
      asked.push(session)
      // polkit goes by the session of the caller, and takes one agent for it.
      const own = /session-([^/]+)\.scope/.exec(cgroup)?.[1] ?? display
      if (session !== own) return fail(ELSEWHERE)
      return agents.includes(session) ? fail(TAKEN) : ok()
    },
  }
  return { ctx, asked }
}

const WAYLAND = { WAYLAND_DISPLAY: 'wayland-0', DISPLAY: ':0' }

test('GNOME and KDE: a desktop whose password dialog is registered with polkit gets pkexec', async () => {
  const desktops = {
    'GNOME on Wayland, a terminal systemd started': { env: WAYLAND, cgroup: USER_UNIT },
    'KDE on X11, a terminal inside the login session': { env: { DISPLAY: ':0' }, cgroup: LOGIN(2) },
  }
  for (const [name, desktop] of Object.entries(desktops)) {
    const { ctx, asked } = linuxProcess({ ...desktop, display: '2', agents: ['2'] })
    const root = await rootRunner(ctx)
    assert.equal(root.command('sh x.sh'), 'pkexec sh x.sh', name)
    assert.match(root.how, /password dialog/, name)
    assert.deepEqual(asked, ['2'], name)
  }
})

test('WSL, ssh and a desktop without a password dialog get sudo, though DISPLAY is set and pkexec is installed', async () => {
  const places = {
    'WSL with WSLg and systemd': { env: WAYLAND, cgroup: LOGIN(1), display: '' },
    'WSL without a login session': { env: WAYLAND, cgroup: '0::/init.scope\n', display: '' },
    'ssh -X into a computer whose desktop is in use': {
      env: { DISPLAY: 'localhost:10.0' },
      cgroup: LOGIN(7),
      display: '2',
      agents: ['2'],
    },
    'a window manager that starts no agent': { env: WAYLAND, cgroup: LOGIN(2), display: '2' },
  }
  for (const [name, place] of Object.entries(places)) {
    const root = await rootRunner(linuxProcess(place).ctx)
    assert.match(root.command('sh x.sh'), /^sudo /, name)
  }
})

test('without a display, or without pkexec, polkit is not asked, and doas and su still follow sudo', async () => {
  const desktop = { cgroup: LOGIN(2), display: '2', agents: ['2'] }
  const ssh = linuxProcess({ ...desktop, env: {} })
  assert.match((await rootRunner(ssh.ctx)).command('sh x.sh'), /^sudo /)
  const doas = linuxProcess({ ...desktop, env: WAYLAND, programs: ['doas'] })
  assert.match((await rootRunner(doas.ctx)).command('sh x.sh'), /^doas /)
  const bare = linuxProcess({ ...desktop, env: WAYLAND, programs: [] })
  assert.match((await rootRunner(bare.ctx)).command('sh x.sh'), /^su /)
  assert.deepEqual([...ssh.asked, ...doas.asked, ...bare.asked], [])
})

// ---- Labs

const { version } = JSON.parse(
  readFileSync(new URL('../packages/cli/package.json', import.meta.url), 'utf8'),
)
/** The image labels of the server that belongs to this CLI. */
const RELEASE_LABELS = JSON.stringify({ 'org.opencontainers.image.version': `v${version}` })

/**
 * Setup with a Docker that runs labs. `world.running`: the containers that run, each with its lab; `world.stuck`: labs Docker
 * does not stop; `world.did`: what happened to the labs.
 */
function withLabs(t, platform = 'linux') {
  const h = harness(t, platform)
  mkdirSync(join(h.home, 'stack'), { recursive: true })
  const world = {
    running: new Map(),
    stuck: new Set(),
    did: [],
    scans: { kind: 'none' },
    kovo: true,
  }
  const docker = args => {
    if (args[0] === 'info') return ok('29.0.0\n')
    if (args.includes('{{json .Config.Labels}}')) return ok(RELEASE_LABELS)
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.47' } }))
    if (args[0] === 'compose') {
      if (args.includes('version')) return ok('2.30.0')
      if (args.includes('-q')) return ok('kovoid\n')
      if (args.includes('down')) {
        world.kovo = false
        world.did.push('stack down')
      }
      return ok()
    }
    if (args[0] === 'ps') {
      const filter = args[args.indexOf('--filter') + 1]
      const [, label, project] = filter?.split('=') ?? []
      if (label !== PROJECT_LABEL && label !== RELAY_LABEL) return ok()
      const found = [...world.running].filter(
        ([, lab]) => lab.label === label && (project === undefined || lab.project === project),
      )
      return ok(found.map(([id, lab]) => (project === undefined ? lab.project : id)).join('\n'))
    }
    if (args[0] === 'stop') {
      const labs = new Set(args.slice(1).map(id => world.running.get(id).project))
      for (const project of labs) {
        if (world.stuck.has(project)) return fail('cannot stop container: permission denied\n')
        world.did.push(`stop ${project}`)
      }
      for (const id of args.slice(1)) world.running.delete(id)
      return ok()
    }
    if (!world.uninstalling) assert.ok(!args.includes('rm'), `docker ${args.join(' ')}`)
    return ok()
  }
  const start = project => {
    world.running.set(`${project}-web`, { project, label: PROJECT_LABEL })
    world.running.set(`${project}-relay`, { project, label: RELAY_LABEL })
  }
  const ready = {
    kind: 'ready',
    origin: 'http://web:3000',
    projectId: 'project-1',
    services: [{ name: 'web', healthy: true }],
    blockedHosts: [],
    baseImageRegistries: [],
    vendors: [],
    buildHosts: { kind: 'not_built' },
  }
  /** A booted lab as the real boot leaves it: files in the app, a record, and containers that run. */
  const boot = repo => {
    const project = labProjectName(repo)
    trackLabWrites(h.home, project, repo)()
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    writeFileSync(join(repo, '.kovo', '.env'), 'A=b\n')
    const restore = {
      ...{ args: [], override: 'override.yml', service: 'web', network: 'lab', alias: 'web' },
      ...{ root: repo, composeFile: '.kovo/lab.compose.yml' },
    }
    const record = { projectId: 'project-1', origin: 'http://web:3000', restore, hostPorts: [] }
    writeLabRecord(h.home, project, record)
    recordStart(h.home, project, repo, restore.composeFile)
    start(project)
  }
  const runs = repo => [...world.running.values()].some(l => l.project === labProjectName(repo))
  const readyRuntime = { ...h.readyRuntime, engine: 'docker' }
  Object.assign(h.setup, {
    probeKvm: async () => ({ kind: 'no_kvm', reason: 'There is no /dev/kvm.' }),
    gitTopLevel: async () => h.repo,
    sandboxUse: async () => ({ project: 'kovo', scans: world.scans }),
    checkHealth: async () => ({ ok: world.kovo, status: world.kovo ? 200 : 0 }),
    startStack: async () => {
      world.kovo = true
      world.did.push('stack up')
      return { config: { url: h.localUrl, origin: h.localUrl } }
    },
    resolveChoice: async (_ctx, choice) => {
      if (choice.kind === 'folder' && !existsSync(choice.path))
        return { kind: 'invalid', reason: `${choice.path} does not exist.`, hint: 'Check it.' }
      return { kind: 'resolved', app: { kind: 'repo', path: choice.path ?? choice.pick.path } }
    },
    labBoot: async (_ctx, input) => {
      if (world.bootFails) return world.bootFails
      world.did.push(`boot ${labProjectName(input.repo)}`)
      boot(input.repo)
      return ready
    },
    labLive: async (_ctx, _engine, _home, repo) =>
      runs(repo) ? { kind: 'live' } : { kind: 'down', reason: 'the lab containers exited' },
    labRestore: async (_ctx, input) => {
      const project = labProjectName(input.repo)
      world.did.push(`restore ${project}`)
      start(project)
      return ready
    },
  })
  const overrides = {
    runner: async (cmd, args, options) => {
      if (cmd === 'docker') return docker(args)
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'sh') return args.at(-1) === 'docker' ? ok('/usr/bin/docker\n') : fail()
      if (cmd === 'powershell') runScheduledRemoval(options)
      return cmd === 'powershell' ? ok() : fail()
    },
  }
  const app = name => {
    const path = join(h.repo, '..', name)
    mkdirSync(path, { recursive: true })
    return path
  }
  const cli = (...args) => h.cli(args, overrides)
  const setup = (...flags) => cli('setup', '--json', ...flags)
  return { ...h, world, boot, runs, cli, app, runSetup: setup, readyRuntime, overrides }
}

/** Setup is done with the app of the current folder, whose lab runs. */
async function finished(t, platform) {
  const h = withLabs(t, platform)
  const done = await h.runSetup('--skip-model-key', '--app-current')
  assert.equal(done.data.complete, true, done.stdout)
  assert.ok(h.runs(h.repo))
  // The harness starts Kovo without writing its files; `kovo down` needs them.
  writeFileSync(stackPaths(h.home).compose, 'services: {}\n')
  h.world.did.length = 0
  return h
}

test('`kovo down` stops the labs that run and keeps them, and `kovo setup` brings back exactly those', async t => {
  const h = await finished(t)
  const [second, stopped] = [h.app('app-b'), h.app('app-c')]
  h.boot(second)
  h.boot(stopped)
  for (const [id, lab] of h.world.running)
    if (lab.project === labProjectName(stopped)) h.world.running.delete(id)

  const down = await h.cli('down')
  assert.equal(down.code, 0, down.stderr)
  assert.equal(h.world.running.size, 0)
  for (const repo of [h.repo, second])
    assert.ok(
      down.stderr.includes(`Stopped the lab of ${repo}. Its containers and data were kept.`),
      down.stderr,
    )
  assert.match(down.stderr, /The next `kovo up` or `kovo setup --json` starts it again\./)
  assert.ok(!down.stderr.includes(stopped), 'a lab that did not run is not mentioned')
  assert.equal(h.world.did[0], 'stack down')

  h.world.did.length = 0
  const again = await h.runSetup()
  assert.equal(again.data.complete, true, again.stdout)
  const restored = h.world.did.filter(line => line.startsWith('restore '))
  assert.deepEqual(
    restored.sort(),
    [h.repo, second].map(repo => `restore ${labProjectName(repo)}`).sort(),
  )
  assert.ok(!h.runs(stopped), 'a lab the user had stopped stays stopped')

  h.world.did.length = 0
  assert.equal((await h.runSetup()).data.complete, true)
  assert.deepEqual(h.world.did, [], 'and it happens once')
})

test('`kovo up` brings back the labs that `kovo down` stopped, and says so', async t => {
  for (const flags of [['--json'], []]) {
    const h = await finished(t)
    assert.equal((await h.cli('down')).code, 0)
    const up = await h.cli('up', '--no-wait', ...flags)
    assert.equal(up.code, 0, up.stdout + up.stderr)
    assert.ok(h.runs(h.repo), h.world.did.join())
    if (flags.length === 0) {
      assert.ok(up.stdout.includes(`${h.repo} (starting again in the background)`), up.stdout)
      continue
    }
    assert.deepEqual(up.data.labs, [h.repo])
    assert.match(up.data.message, /The lab of .* is starting again in the background\./)
  }
})

test('a `kovo down` that finds no running lab says nothing about labs', async t => {
  const h = await finished(t)
  h.world.running.clear()
  const down = await h.cli('down')
  assert.equal(down.code, 0, down.stderr)
  assert.doesNotMatch(down.stderr, /lab of/)
})

test('`kovo down` names a lab that cannot be stopped, stops the others, and fails', async t => {
  const h = await finished(t)
  const second = h.app('app-b')
  h.boot(second)
  h.world.stuck.add(labProjectName(second))
  const down = await h.cli('down')
  assert.equal(down.code, 1)
  assert.ok(
    down.stderr.includes(`The stack was stopped, but Kovo could not stop the lab of ${second} (`),
    down.stderr,
  )
  assert.match(down.stderr, /permission denied/)
  assert.ok(!h.runs(h.repo) && h.runs(second))
})

test("in the user's own Docker, `kovo down` leaves a lab this Kovo knows nothing about", async t => {
  const h = await finished(t)
  const other = labProjectName('/elsewhere/app-z')
  h.world.running.set('z', { project: other, label: PROJECT_LABEL })
  const down = await h.cli('down')
  assert.equal(down.code, 0, down.stderr)
  assert.deepEqual([...h.world.running.keys()], ['z'])
  assert.ok(!down.stderr.includes(other))
})

// ---- Another app

test('another app before the first lab boot: the same option changes it, and the sandbox and the key answer stay', async t => {
  const h = withLabs(t)
  h.world.bootFails = {
    kind: 'needs_human',
    reason: 'Which service is the app?',
    candidates: [],
    buildHosts: { kind: 'not_built' },
  }
  const first = await h.runSetup('--skip-model-key', '--app-current')
  assert.equal(first.data.complete, false, first.stdout)
  h.world.bootFails = undefined
  h.calls.length = 0
  h.world.did.length = 0

  const next = h.app('app-b')
  const out = await h.runSetup('--app-folder', next)
  assert.equal(out.data.complete, true, out.stdout)
  assert.ok(
    out.data.message.includes(`Kovo now tests ${next} instead of ${h.repo}`),
    out.data.message,
  )
  assert.doesNotMatch(out.data.message, /The lab of/, 'there was no lab to stop')
  assert.deepEqual(h.world.did, [`boot ${labProjectName(next)}`])
  assert.deepEqual(h.calls, [], 'no check, sandbox install or sign-in again')
  const state = JSON.parse(readFileSync(h.stateFile, 'utf8'))
  assert.equal(state.app.path, next)
  assert.equal(state.steps.model_key.status, 'skipped')
})

test('another app after the lab ran: the lab before is stopped, its data kept, and the answer says so', async t => {
  const h = await finished(t)
  const next = h.app('app-b')
  const out = await h.runSetup('--app-folder', next)
  assert.equal(out.data.complete, true, out.stdout)
  assert.ok(
    out.data.message.includes(`The lab of ${h.repo} is stopped, and its data was kept.`),
    out.data.message,
  )
  const [before, after] = [labProjectName(h.repo), labProjectName(next)]
  assert.deepEqual(h.world.did, [`stop ${before}`, `boot ${after}`])
  assert.ok(existsSync(join(h.home, 'labs', `${before}.json`)), 'its record stays for a return')

  // A stop and start of Kovo brings back the lab of the app now chosen only.
  h.world.did.length = 0
  assert.equal((await h.cli('down')).code, 0)
  assert.equal((await h.runSetup()).data.complete, true)
  assert.ok(h.runs(next) && !h.runs(h.repo), h.world.did.join())
})

test('another app while Kovo is stopped: the lab `kovo down` stopped does not come back', async t => {
  const h = await finished(t)
  assert.equal((await h.cli('down')).code, 0)
  h.world.did.length = 0
  const next = h.app('app-b')
  const out = await h.runSetup('--app-folder', next)
  assert.equal(out.data.complete, true, out.stdout)
  assert.ok(h.runs(next) && !h.runs(h.repo), h.world.did.join())
})

test('a lab that does not stop is named, and the next setup call stops it', async t => {
  const h = await finished(t)
  h.world.stuck.add(labProjectName(h.repo))
  const next = h.app('app-b')
  const out = await h.runSetup('--app-folder', next)
  assert.ok(
    out.data.message.includes(`Kovo could not stop the lab of ${h.repo} (`),
    out.data.message,
  )
  h.world.stuck.clear()
  assert.match((await h.runSetup()).data.message, /is stopped, and its data was kept/)
  assert.ok(!h.runs(h.repo) && h.runs(next))
})

test('while a scan runs, or when Kovo cannot tell, another app is refused and nothing changes', async t => {
  const h = await finished(t)
  const before = readFileSync(h.stateFile, 'utf8')
  const next = h.app('app-b')
  for (const [scans, says] of [
    [{ kind: 'unfinished', ids: ['run-7'] }, /A scan has not finished \(run-7\)/],
    [{ kind: 'unknown', reason: 'not signed in' }, /could not check whether a scan is running/],
  ]) {
    h.world.scans = scans
    const out = await h.runSetup('--app-folder', next)
    assert.equal(out.envelope.status, 'usage', out.stdout)
    assert.match(out.data.message, says)
    assert.ok(out.data.message.includes(`Kovo still tests ${h.repo}`), out.data.message)
    // The app that is chosen already is no change.
    assert.equal((await h.runSetup('--app-folder', h.repo)).data.complete, true)
  }
  assert.deepEqual(JSON.parse(readFileSync(h.stateFile, 'utf8')).app, JSON.parse(before).app)
  assert.deepEqual(h.world.did, [])
})

test('an app that cannot be used changes nothing', async t => {
  const h = await finished(t)
  const out = await h.runSetup('--app-folder', join(h.repo, '..', 'missing'))
  assert.equal(out.envelope.status, 'needs_human', out.stdout)
  assert.match(out.data.message, /does not exist\..* Nothing was changed\./)
  assert.equal(JSON.parse(readFileSync(h.stateFile, 'utf8')).app.path, h.repo)
  assert.ok(h.runs(h.repo))
})

// ---- Uninstall

test('an uninstall names the lab files in every app folder Kovo wrote to, until a purge has named them', async t => {
  for (const flags of [[], ['--purge']]) {
    const h = await finished(t)
    const [second, gone] = [h.app('app-b'), h.app('app-c')]
    await h.runSetup('--app-folder', gone)
    await h.runSetup('--app-folder', second)
    rmSync(gone, { recursive: true })
    // The records go with the labs; what Kovo remembers of the folders does not depend on them.
    for (const repo of [h.repo, second])
      rmSync(join(h.home, 'labs', `${labProjectName(repo)}.json`), { force: true })
    h.world.uninstalling = true
    const out = await h.cli('uninstall', '--json', ...flags)
    assert.equal(out.envelope.status, 'ok', out.stdout)
    for (const repo of [h.repo, second])
      assert.ok(out.data.message.includes(`${join(repo, '.kovo')} (the lab files`), out.stdout)
    assert.ok(!out.data.message.includes(gone), 'a folder that is gone is not named')
    assert.ok(existsSync(join(h.repo, '.kovo', '.env')), 'they are the user’s to delete')
    if (flags.length > 0) continue
    const later = await h.cli('uninstall', '--purge', '--json')
    for (const repo of [h.repo, second])
      assert.ok(later.data.message.includes(`${join(repo, '.kovo')} (the lab files`), later.stdout)
  }
})

test('a plain uninstall on Windows deletes the folder of `kovo.cmd` only after Kovo has ended', async t => {
  const h = harness(t, 'win32')
  const bin = join(h.home, 'bin')
  mkdirSync(bin, { recursive: true })
  writeFileSync(join(bin, 'kovo.cmd'), '@echo off\r\n')
  const later = []
  const runner = async (cmd, args, options) => {
    if (cmd !== 'powershell') return fail()
    if (options?.env?.KOVO_UNINSTALL_PATH !== undefined)
      later.push({ script: args.join(' '), env: options.env })
    return ok()
  }
  const out = await h.cli(['uninstall', '--json'], { runner })
  assert.equal(out.envelope.status, 'ok', out.stdout)
  assert.ok(existsSync(join(bin, 'kovo.cmd')), 'cmd.exe still reads it while Kovo runs')
  const removal = later.find(({ env }) => env.KOVO_UNINSTALL_PATH === bin)
  assert.ok(removal, JSON.stringify(later))
  assert.equal(removal.env.KOVO_UNINSTALL_PID, String(process.pid))
  const steps = ['Wait-Process -Id $env:KOVO_UNINSTALL_PID', 'Start-Sleep', 'Remove-Item']
  const at = steps.map(step => removal.script.indexOf(step))
  assert.ok(at[0] >= 0 && at[0] < at[1] && at[1] < at[2], removal.script)
})

// ---- The distro in the Start menu and Windows Terminal

const CONF = '/etc/wsl-distribution.conf'

/** A Windows computer; `listed`: Kovo's distro is registered. `did`: how Kovo hid it. */
function windowsHost(t, { listed, conf = ok(), entries = ok() }) {
  const rootfs = windows.PINS.alpineRootfs.x64
  const { sha256 } = rootfs
  t.after(() => (rootfs.sha256 = sha256))
  rootfs.sha256 = createHash('sha256').update('rootfs').digest('hex')
  const world = { listed, did: [], logs: [] }
  const home = tempDir(t)
  mkdirSync(join(home, '.kovo'))
  const wsl = (args, options) => {
    if (args[0] === '--list') return ok(world.listed ? 'Ubuntu\r\nkovo\r\n' : 'Ubuntu\r\n')
    if (args[0] === '--import') {
      world.listed = true
      world.did.push('import')
      return ok()
    }
    if (args.at(-1).includes(CONF)) {
      assert.deepEqual(args.slice(0, 5), ['-d', 'kovo', '-u', 'root', '--exec'])
      world.did.push('conf')
      world.conf = options.input
      return conf
    }
    return ok('KOVO_PROVISIONED\nWSL version: 3.0.5.0\n')
  }
  const ctx = {
    exec: async (cmd, args, options) => {
      if (cmd === 'docker') return fail('no Docker Desktop')
      if (cmd === 'wsl') return wsl(args, options)
      const line = args.join(' ')
      if (cmd !== 'powershell') return ok()
      if (line.includes('KOVO_DISTRO='))
        return ok(`KOVO_DISTRO=${world.listed ? 'registered' : 'none'}\r\nKOVO_DOCKER=none\r\n`)
      if (line.includes('Win32_OptionalFeature'))
        return ok('KOVO_BUILD=22631\r\nKOVO_FEATURE=VirtualMachinePlatform\r\n')
      if (!line.includes('TerminalProfilePath')) return ok()
      world.did.push('entries')
      world.script = line
      return entries
    },
    fetch: async () => new Response('rootfs'),
    fs: fsp,
    homedir: () => home,
    log: text => world.logs.push(text),
    interactive: false,
    arch: 'x64',
    notice: () => {},
    sleep: async () => {},
  }
  return { ctx, world }
}

test("Kovo's distro is hidden from the Start menu and Windows Terminal: a new one, and once an older one", async t => {
  const fresh = windowsHost(t, { listed: false })
  const installed = await windows.install(fresh.ctx)
  assert.equal(installed.kind, 'ready', JSON.stringify(installed))
  assert.deepEqual(fresh.world.did, ['import', 'conf', 'entries'])
  assert.match(fresh.world.conf, /^\[shortcut\]\nenabled = false$/m)
  assert.match(fresh.world.conf, /^\[windowsterminal\]\nenabled = false$/m)
  assert.match(fresh.world.script, /DistributionName -ceq 'kovo'/, "nobody else's distro")
  assert.match(fresh.world.script, /\$_\.ShortcutPath, \$_\.TerminalProfilePath/)

  const older = windowsHost(t, { listed: true })
  for (const _call of [1, 2]) assert.equal((await windows.detect(older.ctx)).kind, 'ready')
  assert.deepEqual(older.world.did, ['conf', 'entries'])
})

test('a distro that cannot be hidden still works, and the log says why', async t => {
  const host = windowsHost(t, {
    listed: true,
    conf: fail('Read-only file system'),
    entries: fail('Access is denied.'),
  })
  assert.equal((await windows.detect(host.ctx)).kind, 'ready')
  const log = host.world.logs.join('\n')
  assert.match(log, /could not write \/etc\/wsl-distribution\.conf.*Read-only file system/)
  assert.match(log, /could not hide the kovo distro.*Access is denied/)
})
