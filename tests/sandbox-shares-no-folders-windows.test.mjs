// @linux-only: one case finds a real process by its folder in /proc
// The sandbox shares no folders with the computer, on Windows: its Linux sees no drive and starts no program of Windows. A new one is
// made that way, the one of an older Kovo is started anew once at the next start of Kovo, but never under something that runs in it,
// and `kovo doctor` says how it is. What Docker and Compose read there goes in through `wsl` itself. `kovo upgrade --back` gives an older
// Kovo the drives back, and the next start of this one turns them off again.
// Hermetic: the real CLI, jobs and runtime over temp homes. WSL, Docker and the Kovo server are fakes, but a script that Kovo gives the
// distro runs under a real `sh`, in a folder that stands for the disk of the distro.
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { dropLabModel, holdLabModel } from '../packages/cli/src/lab-app-mounts.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { filesInDistro } from '../packages/cli/src/lab-client-files.mjs'
import { labEngine } from '../packages/cli/src/lab-engine.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { dropEndedStarts, heldFolder } from '../packages/cli/src/lab-held-files.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { runtimeCommandContext } from '../packages/cli/src/runtime/index.mjs'
import { importRepo } from '../packages/cli/src/runtime/windows.mjs'
import { provisionDistro } from '../packages/cli/src/runtime/windows-distro.mjs'
import { wslComposeArgv } from '../packages/cli/src/runtime/windows-engine.mjs'
import { giveFolder, usersFiles } from '../packages/cli/src/runtime/windows-files.mjs'
import { sharedFolders } from '../packages/cli/src/runtime/windows-folders.mjs'
import { jobDeps, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { reviveStack } from '../packages/cli/src/setup-revival.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { recordStartedStack, stackFingerprint } from '../packages/cli/src/stack-fingerprint.mjs'
import { materializeStack } from '../packages/cli/src/stack.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { sessionToken } from './helpers/cli-setup-harness.ts'
import { fittingRunner } from './helpers/windows-command-line.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const PROJECT = 'com.docker.compose.project'
const ENGINE = 'wsl-kovo'
const URL = 'http://127.0.0.1:8000'
const MB = 1024 * 1024
const POSIX = { skip: process.platform === 'win32' }
const { version } = JSON.parse(
  readFileSync(new globalThis.URL('../packages/cli/package.json', import.meta.url), 'utf8'),
)
const LABELS = JSON.stringify({ 'org.opencontainers.image.version': `v${version}` })
/** What every distro has; the last two are WSL's own program and the drivers of the graphics card. */
const OWN_MOUNTS = [
  '/dev/sdc / ext4 rw,relatime 0 0',
  'none /mnt/wsl tmpfs rw,relatime 0 0',
  'none /mnt/wslg tmpfs rw,relatime 0 0',
  'tools /init 9p ro,relatime,aname=tools;fmask=022,trans=fd,rfd=6,wfd=6 0 0',
  'drivers /usr/lib/wsl/drivers 9p ro,nosuid,aname=drivers;fmask=222,trans=fd,rfd=8,wfd=8 0 0',
]
const DRIVES = [
  'C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\;uid=0,trans=fd,rfd=5,wfd=5 0 0',
  'drvfsaD /mnt/d\\040two virtiofs rw,noatime 0 0',
]
const OLDER_CONF =
  '[boot]\ncommand = my-own\n\n[Interop]\nappendWindowsPath = false\n[network]\ngenerateResolvConf = false\n'

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}
function tempDir(t, name = 'kovo pc ') {
  const dir = mkdtempSync(join(tmpdir(), name))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * The Linux in Kovo's distro, on the folder `disk`: a path of the distro is that path below it. `attached` says whether the drives are
 * there now, and `docker` is a program for its PATH. Everything else on this computer is as Kovo finds it.
 */
function distroShell(disk, attached, docker = 'exit 1') {
  const bin = join(disk, 'bin')
  put(join(bin, 'mountpoint'), `#!/bin/sh\n[ -e '${disk}/attached' ]\n`)
  put(join(bin, 'docker'), `#!/bin/sh\n${docker}\n`)
  for (const name of ['mountpoint', 'docker']) chmodSync(join(bin, name), 0o755)
  const inside = word =>
    word.startsWith(tmpdir()) || /^\/(var|mnt)\//.test(word) ? `${disk}${word}` : word
  return ([program, ...args], options = {}) => {
    if (attached()) put(join(disk, 'attached'))
    else rmSync(join(disk, 'attached'), { force: true })
    const input =
      typeof options.input === 'string'
        ? options.input.replaceAll('/etc/wsl.conf', join(disk, 'etc', 'wsl.conf'))
        : options.input
    const env = { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH}` }
    // The distro's own shell knows `pipefail`, not every `sh` does.
    const shell = program === 'sh' && args.join(' ').includes('pipefail') ? 'bash' : program
    return defaultRunner(shell, args.map(inside), { ...options, input, env })
  }
}

const updated = () => ({ form: 8, copy: { form: 7, madeAt: Date.UTC(2026, 11, 30) } })

/** A Windows computer. `distro`: made by an `older` Kovo, or by this one; it runs, with Kovo and a lab in it. */
function pc(t, { older = true } = {}) {
  t.mock.method(globalThis, 'fetch', async url => assert.fail(`no download expected: ${url}`))
  const homedir = tempDir(t)
  const disk = tempDir(t, 'kovo-distro-')
  const home = join(homedir, '.kovo')
  const repo = join(homedir, 'shop')
  mkdirSync(repo)
  const LAB = labProjectName(repo)
  const conf = join(disk, 'etc', 'wsl.conf')
  const closed =
    '[automount]\nenabled = false\n[interop]\nenabled = false\nappendWindowsPath = false\n'
  put(conf, older ? OLDER_CONF : closed)
  put(join(home, 'wsl', 'ext4.vhdx'), 'the database')
  materializeStack(home, { now: Date.now })
  const state = initialSetupState(0)
  const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: {} }
  const steps = { ...state.steps, preflight: done, runtime: done, start: done }
  saveSetupState(home, { ...state, steps })
  writeSession(home, { url: URL, origin: URL, token: sessionToken })
  const world = {
    ...{ on: true, engine: true, stops: true, sees: older, keeps: false, runs: null },
    ...{ did: [], commands: [], stack: null, ends: false, over: false },
    /** The database: its form, and the form of the copy beside it. `left`: how many commands of `wsl` this Kovo still gets to. */
    ...{ data: null, left: Infinity },
    containers: new Map([
      ['kovo-kovo-1', 'kovo'],
      [`${LAB}-web-1`, LAB],
    ]),
  }
  const sh = distroShell(disk, () => world.sees)
  const start = () => {
    if (world.on) return
    world.on = true
    world.sees = world.keeps || !/\[automount\]\nenabled = false/.test(readFileSync(conf, 'utf8'))
    world.did.push(world.sees ? 'machine on, with drives' : 'machine on')
  }
  const drop = (project, what) => {
    let some = false
    for (const [name, of] of world.containers)
      if (of === project) some = world.containers.delete(name)
    if (some) world.did.push(what)
  }
  /** What Compose reads for the stack, where it runs: the disk of the distro, or the real folder while the drives are there. */
  const seenFiles = args => {
    const at = path => (world.sees ? path : join(disk, path))
    const files = args.flatMap((arg, i) => (args[i - 1] === '-f' ? [arg] : []))
    const folder = args[args.indexOf('--project-directory') + 1]
    for (const file of [...files, join(folder, 'docker', 'chromium-seccomp.json')])
      if (!existsSync(at(file))) return failed(`open ${file}: no such file or directory`)
    const env = at(join(folder, '.env'))
    const pin = files.find(file => file.endsWith('compose.kovo-cli.yml'))
    world.stack = {
      ...{ files, env: existsSync(env) ? readFileSync(env, 'utf8') : null },
      pin: pin === undefined ? null : readFileSync(at(pin), 'utf8'),
    }
    return null
  }
  /** The server with its database, which an update changed from form 7 to 8. */
  const onStack = args => {
    if (args.at(-1) === 'look')
      return ok(`${JSON.stringify({ kind: 'database', refusal: null, ...world.data })}\n`)
    if (args.at(-1) === 'files') return ok('{"kind":"readable"}\n')
    if (args.at(-1) === 'back') {
      world.data = { form: 7, copy: null }
      return ok('{"kind":"back","form":7,"kept":"kovo.sqlite.newer"}\n')
    }
    if (args.at(-2) === 'stop') {
      world.containers.delete('kovo-kovo-1')
      world.runs = null
    }
    if (args.includes('up')) {
      world.containers.set('kovo-kovo-1', 'kovo')
      world.runs = []
      world.data = updated()
    }
    return ok()
  }
  const docker = args => {
    if (!world.engine) return failed('Cannot connect to the Docker daemon')
    if (args[0] === 'info') return ok('29.0.0\n')
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.47' } }))
    if (args.includes('{{json .Config.Labels}}')) return ok(LABELS)
    if (args[0] === 'buildx') return ok('github.com/docker/buildx v0.39.1\n')
    if (args[0] === 'compose') {
      if (args.includes('version')) return ok('2.40.0\n')
      const unread = args.includes('--project-directory') ? seenFiles(args) : null
      if (unread !== null) return unread
      if (args.includes('-q')) return ok('kovo-kovo-1\n')
      if (args.includes('stop')) drop(args[args.indexOf('-p') + 1], 'lab stopped')
      if (args.includes('up')) world.did.push('Kovo up')
      if (world.data !== null) return onStack(args)
      return ok()
    }
    if (args[0] !== 'ps' || args.includes('--no-trunc') || args.includes('-aq')) return ok()
    const filters = args.flatMap((arg, i) => (arg === '--filter' ? [args[i + 1]] : []))
    const shown = [...world.containers].filter(([, project]) =>
      filters.every(f => f === `label=${PROJECT}` || f === `label=${PROJECT}=${project}`),
    )
    const format = args[args.indexOf('--format') + 1]
    const row = ([name, project]) => {
      if (!args.includes('--format')) return name
      if (format.startsWith('{{.Label ')) return project ?? ''
      return `${name}\t${project === null ? '' : `${PROJECT}=${project}`}`
    }
    return ok(shown.map(one => `${row(one)}\n`).join(''))
  }
  const wsl = async (args, options) => {
    if (args[0] === '--list') return ok(args.includes('--running') && !world.on ? '' : 'kovo\r\n')
    if (args[0] === '--terminate') {
      assert.equal(args[1], 'kovo', "never the user's own distros")
      if (!world.stops) return failed('Error code: Wsl/Service/E_UNEXPECTED')
      world.did.push('machine off')
      Object.assign(world, { on: false, engine: false })
      if (world.ends) world.over = true
      return ok()
    }
    assert.deepEqual(args.slice(0, 2), ['-d', 'kovo'], 'never `wsl --shutdown`')
    start()
    const command = args.slice(args.indexOf('--exec') + 1)
    if (command[0] === 'docker') return docker(command.slice(1))
    if (command.at(-1).startsWith('cat /proc/mounts')) {
      const listed = [...OWN_MOUNTS, ...(world.sees ? DRIVES : [])].join('\n')
      const look = command.at(-1)
      const ofConf = look
        .slice(look.indexOf('echo KOVO_CLOSED'))
        .replace('/etc/wsl.conf', `'${conf}'`)
      const closed = await defaultRunner('sh', ['-c', ofConf])
      return ok(`${listed}\nKOVO_INTEROP=${world.sees ? 'on' : ''}\n${closed.stdout}`)
    }
    if (command.at(-1).includes('kovo-dockerd-up')) {
      if (!world.engine) world.did.push('Docker on')
      world.engine = true
      return ok()
    }
    if (String(options?.input).startsWith('exec 9>')) {
      world.did.push('Docker off')
      world.engine = false
      return ok()
    }
    if (/KOVO-LABS|apk add/.test(String(options?.input))) return ok('KOVO_PROVISIONED\n')
    if (command[0] === 'test') return ok()
    return sh(command, options)
  }
  const host = {
    env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    ...{ homedir, cwd: homedir, platform: 'win32', sleep: async () => {} },
    request: async url => {
      if (world.runs === null) throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      if (url.endsWith('/health'))
        return { status: 200, headers: {}, text: JSON.stringify({ status: 'ok' }) }
      const result = { projects: [], recentRuns: world.runs }
      return { status: 200, headers: {}, text: JSON.stringify(encodePayload({ result }).t) }
    },
    runner: fittingRunner(async (cmd, args, options) => {
      if (world.over) return failed('this Kovo has ended')
      if (cmd === 'wsl' && world.left-- <= 0) {
        world.over = true
        return failed('this Kovo has ended')
      }
      world.commands.push([cmd, ...args])
      if (cmd === 'wsl') return wsl(args, options)
      if (cmd === 'powershell') return ok('KOVO_LISTED=kovo\r\n')
      return cmd === 'reg' ? ok() : failed('not found')
    }),
  }
  const cli = async (...args) => {
    let [stdout, stderr] = ['', '']
    const code = await runCli(args, {
      ...host,
      stdout: text => (stdout += text),
      stderr: text => (stderr += text),
    })
    const envelope = args.includes('--json') ? JSON.parse(stdout) : null
    return { code, said: stdout + stderr, envelope }
  }
  const ctx = createContext({ ...host, stdout: () => {}, stderr: () => {} })
  /** The context the Windows runtime gets. */
  const runtimeCtx = {
    ...{ exec: ctx.runner, fs: fsp, homedir: () => homedir, log: () => {}, notice: () => {} },
    ...{ sleep: ctx.sleep, interactive: false, arch: 'x64' },
  }
  return { homedir, home, repo, LAB, disk, conf, world, host, ctx, runtimeCtx, cli }
}

const RESTARTED =
  /Kovo restarted its WSL distro once, so that it shares no folders with this computer any more; all data was kept\./
const foldersRow = ({ envelope }) => envelope.data.checks.find(row => row.id === 'sandbox-folders')
const ANEW = ['lab stopped', 'Docker off', 'machine off', 'machine on', 'Docker on']

// ---- A new install ----

test(
  'a new sandbox sees no drive and starts no program of Windows, before Docker runs in it',
  POSIX,
  async t => {
    const c = pc(t)
    Object.assign(c.world, { engine: false, containers: new Map() })
    put(c.conf, '')
    const made = await provisionDistro(c.runtimeCtx, { title: '', command: '' })
    assert.equal(made.kind, 'ready', made.reason)
    assert.deepEqual(c.world.did, ['machine off', 'machine on', 'Docker on'])
    assert.equal(
      readFileSync(c.conf, 'utf8'),
      '[automount]\nenabled = false\nmountFsTab = false\n[gpu]\nenabled = false\n' +
        '[interop]\nenabled = false\nappendWindowsPath = false\n',
    )
    assert.deepEqual(await sharedFolders(c.runtimeCtx), { kind: 'none' })

    const row = foldersRow(await c.cli('doctor', '--json'))
    assert.deepEqual([row.status, row.required], ['PASS', true])
    const up = await c.cli('up', '--no-wait')
    assert.equal(up.code, 0, up.said)
    assert.doesNotMatch(up.said, /folders/)
    assert.deepEqual(c.world.did.slice(3), ['Kovo up'], 'no restart')
  },
)

test(
  'Compose gets its files through `wsl`, and what is gone here is gone there',
  POSIX,
  async t => {
    const c = pc(t, { older: false })
    put(join(c.home, '.env'), 'SETTING=one\n')
    const up = await c.cli('up', '--no-wait')
    assert.equal(up.code, 0, up.said)
    assert.equal(c.world.stack.env, 'SETTING=one\n')
    // At the path the drive would have: the labels on the containers of an older install name it.
    assert.ok(c.world.stack.files.every(file => file.startsWith(c.home)))
    assert.deepEqual(readdirSync(join(c.disk, c.home)).sort(), [
      ...['.env', 'compose.kovo-cli.yml', 'docker', 'docker-compose.yml'],
    ])
    rmSync(join(c.home, '.env'))
    assert.equal((await c.cli('up', '--no-wait')).code, 0)
    assert.equal(c.world.stack.env, null)
    for (const command of c.world.commands) assert.ok(!command.join(' ').includes('SETTING=one'))
  },
)

// ---- The sandbox of an older Kovo ----

test(
  'kovo doctor names the drives that the sandbox of an older Kovo sees, and changes nothing',
  POSIX,
  async t => {
    const c = pc(t)
    const said = await c.cli('doctor', '--json')
    const row = foldersRow(said)
    assert.deepEqual([row.status, row.required, said.code], ['FAIL', true, 1])
    assert.match(
      row.detail,
      /^Kovo's WSL distro sees folders of this computer: \/mnt\/c, \/mnt\/d two, and can start programs of this computer$/,
    )
    assert.match(row.hint, /kovo up/)
    assert.deepEqual(c.world.did, [])
    assert.equal(readFileSync(c.conf, 'utf8'), OLDER_CONF)
  },
)

test(
  'kovo up starts the sandbox of an older Kovo anew once, says so in one sentence, and keeps its disk and settings',
  POSIX,
  async t => {
    const c = pc(t)
    const up = await c.cli('up', '--no-wait')
    assert.equal(up.code, 0, up.said)
    assert.deepEqual(c.world.did, [...ANEW, 'Kovo up'])
    assert.equal(up.said.match(new RegExp(RESTARTED, 'g')).length, 1, up.said)
    const conf = readFileSync(c.conf, 'utf8')
    assert.ok(conf.startsWith('[boot]\ncommand = my-own\n[network]\ngenerateResolvConf = false\n'))
    assert.equal(conf.match(/appendWindowsPath/g).length, 1)
    assert.equal(readFileSync(join(c.home, 'wsl', 'ext4.vhdx'), 'utf8'), 'the database')
    assert.ok(!c.world.commands.some(command => /--(import|unregister)/.test(command.join(' '))))
    assert.equal(foldersRow(await c.cli('doctor', '--json')).status, 'PASS')

    const again = await c.cli('up', '--no-wait', '--json')
    assert.equal(again.code, 0, again.said)
    assert.doesNotMatch(again.said, /folders/)
    assert.equal(c.world.did.filter(what => what === 'machine off').length, 1)
  },
)

/** The start job of setup over the real runtime; the server and its images are fakes. */
async function startJob(c, scans = { kind: 'none' }) {
  const spawned = []
  const deps = {
    ...jobDeps,
    sandboxUse: async () => ({ project: 'kovo', scans }),
    checkHealth: async () => ({ ok: false, status: 0 }),
    loadImages: async () => {},
    imageDownloads: async () => [],
    startStack: async () => {
      c.world.did.push('Kovo up')
      return { config: { url: URL, origin: URL }, note: null }
    },
    readContainerSessionToken: async () => sessionToken,
    scanWorkerReady: async () => ({ kind: 'started' }),
    spawnJob: () => async (_home, _name, task) => {
      spawned.push(task)
      return process.pid
    },
  }
  await runJobTask(c.ctx, c.home, 'start', { kind: 'start' }, deps, 0)
  return { result: readJob(c.home, 'start').result, spawned }
}

/** Kovo has written the lab down, so it can start it again. */
function recordLab(c) {
  const restore = {
    ...{ args: ['-p', c.LAB], override: '{}', service: 'web', network: 'n', alias: 'web' },
    ...{ root: c.repo, composeFile: '.kovo/compose.yml' },
  }
  const projectId = '7e3b6c1e-0f8e-4c57-9a57-111111111111'
  const record = { projectId, origin: 'http://web:3000', restore }
  put(join(c.home, 'labs', `${c.LAB}.json`), JSON.stringify(record))
  put(join(c.home, 'labs', `${c.LAB}.folder`), c.repo)
  recordStart(c.home, c.LAB, c.repo, restore.composeFile)
}

test("setup's start does the same and brings the lab back", POSIX, async t => {
  const c = pc(t)
  recordLab(c)
  const { result, spawned } = await startJob(c)
  assert.equal(result.kind, 'ready', result.reason)
  assert.match(result.note, RESTARTED)
  assert.deepEqual(c.world.did, [...ANEW, 'Kovo up'])
  assert.deepEqual(spawned, [{ kind: 'lab_restore', repo: c.repo, sameApp: null }])
})

test(
  'a Kovo that runs well is started again by setup only until its sandbox is known to share nothing',
  POSIX,
  async t => {
    const c = pc(t)
    const steps = async () => {
      const local = createContext({ ...c.host, env: { ...c.host.env, KOVO_HOME: c.home } })
      const fingerprint = stackFingerprint({ ...local, stackRuntime: { engine: ENGINE } }, c.home)
      recordStartedStack(c.home, { fingerprint, engine: ENGINE })
      const seen = []
      const deps = {
        ...jobDeps,
        checkHealth: async () => ({ ok: true, status: 200 }),
        spawnJob: () => async () => process.pid,
      }
      const state = JSON.parse(readFileSync(join(c.home, 'setup-state.json'), 'utf8'))
      const reader = { onRunning: 'report', keep: () => true }
      const asked = c.world.commands.length
      await reviveStack(
        local,
        c.home,
        state,
        deps,
        0,
        step => seen.push(step),
        reader,
        () => {},
      )
      rmSync(join(c.home, 'jobs'), { recursive: true, force: true })
      return { seen, asked: c.world.commands.slice(asked) }
    }
    assert.deepEqual((await steps()).seen, ['start'])
    assert.equal((await startJob(c)).result.kind, 'ready')
    rmSync(join(c.home, 'jobs'), { recursive: true, force: true })
    const after = await steps()
    assert.deepEqual(after.seen, [])
    assert.deepEqual(after.asked, [], 'and the answer costs no command')
  },
)

// ---- Something still runs in it ----

for (const [what, use, why] of [
  [
    'a scan',
    c => (c.world.runs = [{ id: 'run-7', status: 'running' }]),
    /a scan has not finished \(run-7\)/,
  ],
  [
    "a program of the user's",
    c => c.world.containers.set('my-db', null),
    /not Kovo's runs in it: my-db/,
  ],
  [
    'the start of a lab',
    c =>
      publishJob(c.home, 'lab-other', {
        ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: Date.now() },
        ...{ kind: 'running', task: { kind: 'lab_restore', repo: c.repo } },
        progress: { label: 'x', step: 1, total: null },
      }),
    /a lab is being started/,
  ],
]) {
  test(
    `${what} uses the sandbox of an older Kovo: nothing is stopped or written, and the user hears why`,
    POSIX,
    async t => {
      const c = pc(t)
      use(c)
      const up = await c.cli('up', '--no-wait')
      assert.equal(up.code, 0, up.said)
      assert.deepEqual(c.world.did, ['Kovo up'])
      assert.match(up.said, /Kovo's WSL distro still shares folders with this computer, because /)
      assert.match(up.said, why)
      assert.equal(readFileSync(c.conf, 'utf8'), OLDER_CONF)
      // Compose reads the real files there, and a copy would be written over them.
      assert.ok(!existsSync(join(c.disk, c.home)))
      assert.equal(foldersRow(await c.cli('doctor', '--json')).status, 'FAIL')
    },
  )
}

test(
  'nobody can say whether a scan runs, or what the distro sees: nothing is stopped',
  POSIX,
  async t => {
    const c = pc(t)
    const { result } = await startJob(c, { kind: 'unknown', reason: 'not signed in' })
    assert.equal(result.kind, 'ready', result.reason)
    assert.match(result.note, /could not check whether a scan is running \(not signed in\)/)
    assert.deepEqual(c.world.did, ['Kovo up'])

    const silent = { ...c.runtimeCtx, exec: async () => ok() }
    assert.equal((await sharedFolders(silent)).kind, 'unknown', 'an empty answer proves nothing')
  },
)

// ---- The change breaks off ----

test(
  'a distro that does not stop gets its Docker back, and the next start goes on',
  POSIX,
  async t => {
    const c = pc(t)
    recordLab(c)
    c.world.stops = false
    const { result } = await startJob(c)
    assert.equal(result.kind, 'error')
    assert.match(result.reason, /could not restart its WSL distro "kovo": .*E_UNEXPECTED/)
    assert.deepEqual(c.world.did, ['lab stopped', 'Docker off', 'Docker on'])
    assert.equal(foldersRow(await c.cli('doctor', '--json')).status, 'FAIL')

    Object.assign(c.world, { stops: true, did: [] })
    const next = await startJob(c)
    assert.equal(next.result.kind, 'ready', next.result.reason)
    assert.match(next.result.note, RESTARTED)
    assert.deepEqual(c.world.did, [...ANEW.slice(1), 'Kovo up'])
    assert.deepEqual(
      next.spawned,
      [{ kind: 'lab_restore', repo: c.repo, sameApp: null }],
      'the lab is not forgotten',
    )
  },
)

test(
  'Kovo ended right after the distro stopped: the next start has no drives, and brings Docker and the lab back',
  POSIX,
  async t => {
    const c = pc(t)
    recordLab(c)
    c.world.ends = true
    assert.deepEqual((await startJob(c)).spawned, [])
    Object.assign(c.world, { ends: false, over: false, did: [] })
    const { result, spawned } = await startJob(c)
    assert.equal(result.kind, 'ready', result.reason)
    assert.deepEqual(c.world.did, ['machine on', 'Docker on', 'Kovo up'])
    assert.deepEqual(spawned, [{ kind: 'lab_restore', repo: c.repo, sameApp: null }])
  },
)

test('a sandbox that still has drives after the restart is reported as it is', POSIX, async t => {
  const c = pc(t)
  c.world.keeps = true
  const { result } = await startJob(c)
  assert.equal(result.kind, 'ready', result.reason)
  assert.match(result.note, /still shares folders .* a restart without them did not help/)
})

// ---- Back to an older Kovo, which has only the drives to read its files by ----

const OLDER = { kind: 'release', tag: 'v0.0.5' }
const OLDER_PIN = 'services:\n  kovo:\n    image: "ghcr.io/kovo-sh/kovo:v0.0.5"\n'
const AS_BEFORE = '[interop]\nappendWindowsPath = false\n'
const marker = c => join(c.home, 'wsl', 'shares-nothing')

/** Kovo 0.0.5 was updated to this one, which has run: its files are in the distro, and the database has the new form. */
async function afterUpdate(t) {
  const c = pc(t, { older: false })
  c.world.data = updated()
  c.world.runs = []
  const up = await c.cli('up', '--no-wait')
  assert.equal(up.code, 0, up.said)
  assert.ok(existsSync(marker(c)))
  const file = join(c.home, 'kovo-cli.json')
  const state = JSON.parse(readFileSync(file, 'utf8'))
  writeFileSync(
    file,
    JSON.stringify({ ...state, formerServers: { from: null, byForm: { 7: OLDER } } }),
  )
  c.world.did.length = 0
  return c
}

/** Kovo 0.0.5 starts: it writes its files here, and its Compose reads them at the path of the drive. */
async function olderUp(c) {
  const files = ['docker-compose.yml', 'compose.kovo-cli.yml'].map(name => join(c.home, name))
  writeFileSync(files[1], OLDER_PIN)
  c.world.engine = true
  const stack = ['--project-directory', c.home, ...files.flatMap(file => ['-f', file])]
  return c.host.runner('wsl', ['-d', 'kovo', '--exec', 'docker', 'compose', ...stack, 'config'], {})
}

/** This Kovo starts, whatever was before, and is as it was after its install. */
async function thisUp(c) {
  const up = await c.cli('up', '--no-wait')
  assert.equal(up.code, 0, up.said)
  assert.equal(c.world.sees, false, 'the drives are off again')
  assert.match(readFileSync(c.conf, 'utf8'), /\[automount\]\nenabled = false/)
  assert.ok(existsSync(marker(c)))
  assert.match(c.world.stack.pin, new RegExp(`kovo:v${version}"`))
  assert.equal(
    c.world.stack.pin,
    readFileSync(join(c.disk, c.home, 'compose.kovo-cli.yml'), 'utf8'),
  )
  return up
}

test(
  'kovo upgrade --back leaves the distro as an older Kovo needs it, and this one closes it again',
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    put(join(c.disk, 'var/lib/docker/volumes/kovo_data'), 'the volume')
    const asked = await c.cli('upgrade', '--back', '--json')
    assert.equal(asked.envelope.status, 'needs_human', asked.said)
    assert.deepEqual(c.world.did, [])

    const back = await c.cli('upgrade', '--back', '--yes', '--json')
    assert.equal(back.envelope.status, 'ok', back.said)
    assert.match(back.envelope.data.message, /is off, and set as the version before needs it\./)
    assert.match(back.envelope.remediation[0].command, /@0\.0\.5 up$/)
    assert.deepEqual(c.world.did, ['lab stopped', 'Docker off', 'machine off'])
    assert.equal(readFileSync(c.conf, 'utf8'), AS_BEFORE)
    assert.deepEqual([existsSync(marker(c)), existsSync(join(c.disk, c.home))], [false, false])
    assert.ok(existsSync(join(c.disk, 'var/lib/docker/volumes/kovo_data')))
    assert.ok(existsSync(join(c.home, 'wsl', 'ext4.vhdx')), 'the real folder is not touched')

    const older = await olderUp(c)
    assert.equal(older.code, 0, older.stderr)
    assert.deepEqual([c.world.sees, c.world.stack.pin], [true, OLDER_PIN])
    // Once more, now with the drives there: the path of the copies is the real folder.
    assert.equal((await c.cli('upgrade', '--back', '--json')).envelope.status, 'ok')
    assert.ok(existsSync(join(c.home, 'wsl', 'ext4.vhdx')))

    assert.match((await thisUp(c)).said, RESTARTED)
  },
)

test(
  "kovo upgrade --back removes only Kovo's own copies: what a container wrote into a folder there stays",
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    const there = join(c.disk, c.home)
    const copies = [
      ...['.env', 'compose.override.yml', 'compose.kovo-local-lab.yml', '.given.4194305/.env'],
      ...['compose.kovo-lab-copies.yml', ...LIVE],
    ]
    for (const name of copies) put(join(there, name), 'a copy')
    assert.ok(filesIn(there).includes('docker-compose.yml'))
    // Docker made the folders of the mounts in the user's compose.override.yml, also inside those that Kovo uses.
    const users = ['data/app.db', 'docker/data/app.db', 'lab-images/mine/a.png', 'labs/notes.txt']
    for (const name of users) put(join(there, name), 'only here')

    const back = await c.cli('upgrade', '--back', '--yes', '--json')
    assert.equal(back.envelope.status, 'ok', back.said)
    assert.deepEqual(filesIn(there), users)
    assert.equal((await olderUp(c)).code, 0)
    await thisUp(c)
    for (const name of users) assert.equal(readFileSync(join(there, name), 'utf8'), 'only here')
  },
)

test(
  "kovo upgrade --back names the user's own files in the sandbox, in the question and in the answer, and only when there are some",
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    const there = join(c.disk, c.home)
    const none = await c.cli('upgrade', '--back', '--json')
    assert.equal(none.envelope.status, 'needs_human')
    // Docker makes an empty folder for each mount, and starts of labs leave files of Kovo's.
    mkdirSync(join(there, 'empty', 'inside'), { recursive: true })
    for (const name of LIVE) put(join(there, name), 'a copy')
    const { message } = (await c.cli('upgrade', '--back', '--json')).envelope.data
    assert.equal(message, none.envelope.data.message)

    // The container of a lab that an older Kovo started for an app in the Kovo home wrote the last one.
    const users = ['data/deep/app.db', 'docker/more/x', 'labs/notes.txt', 'apps/shop/.cache/a b']
    for (const name of users) put(join(there, name), 'only here')
    const names = ['data', 'docker/more', 'labs/notes.txt', 'apps']
    const question = (await c.cli('upgrade', '--back', '--json')).envelope.data.message
    const back = await c.cli('upgrade', '--back', '--yes', '--json')
    assert.equal(back.envelope.status, 'ok', back.said)
    for (const said of [question, back.envelope.data.message]) {
      const listed = /does not see them: (.*?)\. A container of yours starts there with/.exec(said)
      const shown = listed[1]
        .split(', ')
        .map(path => path.slice(path.indexOf(there) + there.length + 1))
      assert.deepEqual(shown.sort(), names.sort())
      assert.match(said, /They are back at their place after the next update\./)
    }
    const kept = () =>
      users.forEach(name => assert.equal(readFileSync(join(there, name), 'utf8'), 'only here'))
    kept()
    assert.equal((await c.cli('upgrade', '--back', '--json')).envelope.status, 'ok')
    kept()
    await thisUp(c)
    kept()
  },
)

test(
  "the user's files are named by their paths on Windows, also beside the Kovo home",
  POSIX,
  async t => {
    const disk = tempDir(t, 'kovo-distro-')
    const sh = distroShell(disk, () => false)
    const exec = async (_cmd, args) => {
      const words = args.slice(args.indexOf('--exec') + 1)
      const answer = await sh(words)
      return { ...answer, stdout: answer.stdout.replaceAll(disk, '') }
    }
    const user = join(disk, 'mnt/c/Users/tom')
    for (const name of ['.kovo/.env', '.kovo/docker-compose.yml', '.kovo/db/a', 'beside/b'])
      put(join(user, name))
    const { paths } = await usersFiles({ exec }, 'C:\\Users\\tom\\.kovo')
    assert.deepEqual(paths.sort(), ['C:\\Users\\tom\\.kovo\\db', 'C:\\Users\\tom\\beside'])
  },
)

test(
  'nothing that Kovo removes in the distro is reached through a link that a container put there',
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    const there = join(c.disk, c.home)
    const outside = join(c.disk, 'var', 'users')
    const files = [
      `${c.LAB}.checked-1/env-0`,
      `${c.LAB}/dockerfiles/Dockerfile`,
      'chromium-seccomp.json',
    ]
    for (const name of files) put(join(outside, name), 'not of Kovo')
    for (const name of ['docker', 'labs', 'lab-images']) {
      rmSync(join(there, name), { recursive: true, force: true })
      symlinkSync(outside, join(there, name))
    }
    await dropEndedStarts(c.ctx, c.home, null)
    const given = join(c.home, 'lab-images', c.LAB, 'dockerfiles')
    put(join(given, 'Dockerfile'), 'FROM a')
    const ofBoot = filesInDistro(c.ctx)
    assert.equal((await ofBoot.give(given)).kind, 'failed')
    await ofBoot.clear(given)
    assert.equal((await c.cli('upgrade', '--back', '--yes', '--json')).envelope.status, 'ok')
    for (const name of files)
      assert.equal(readFileSync(join(outside, name), 'utf8'), 'not of Kovo', name)
  },
)

test(
  'kovo upgrade --back is cut off before any of its commands: this version still starts, or --back goes on',
  POSIX,
  async t => {
    const counted = await afterUpdate(t)
    const ran = () => counted.world.commands.filter(([cmd]) => cmd === 'wsl')
    const before = ran().length
    assert.equal((await counted.cli('upgrade', '--back', '--yes', '--json')).envelope.status, 'ok')
    const steps = ran().slice(before)
    // Up to there it only looks.
    const first = steps.findIndex(command => command.at(-2) === 'stop')
    assert.ok(first > 0)
    const seen = new Set()
    for (let left = first; left < steps.length; left++) {
      const cut = async () => {
        const c = await afterUpdate(t)
        c.world.left = left
        await c.cli('upgrade', '--back', '--yes', '--json')
        const { form } = c.world.data
        const isSet = readFileSync(c.conf, 'utf8') === AS_BEFORE
        seen.add(`${form === 7 ? 'database back' : 'untouched'}${isSet ? ', distro set' : ''}`)
        Object.assign(c.world, { left: Infinity, over: false })
        return c
      }
      await thisUp(await cut())
      const c = await cut()
      const again = await c.cli('upgrade', '--back', '--yes', '--json')
      assert.equal(again.envelope.status, 'ok', `after ${left} commands: ${again.said}`)
      assert.equal((await olderUp(c)).code, 0)
      assert.equal(c.world.stack.pin, OLDER_PIN, `after ${left} commands`)
    }
    assert.deepEqual([...seen], ['untouched', 'database back', 'database back, distro set'])
  },
)

test(
  'a distro that was set for an older Kovo but has not ended is named by doctor, and closed by the next start',
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    c.world.stops = false
    const back = await c.cli('upgrade', '--back', '--yes', '--json')
    assert.equal(back.envelope.status, 'error')
    assert.match(
      back.envelope.data.message,
      /database is as it was .* not ready for the version before: .*E_UNEXPECTED/,
    )
    assert.match(back.envelope.remediation[0].command, /^kovo upgrade --back\b/)
    c.world.stops = true
    const row = foldersRow(await c.cli('doctor', '--json'))
    assert.equal(row.status, 'FAIL')
    assert.match(row.detail, /set to see the folders of this computer again from its next start/)
    await thisUp(c)
  },
)

test(
  'going back never ends a distro in which a program of the user runs, and changes nothing then',
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    c.world.containers.set('my-db', null)
    const back = await c.cli('upgrade', '--back', '--yes', '--json')
    assert.equal(back.envelope.status, 'error')
    assert.match(
      back.envelope.data.message,
      /^Kovo changed nothing: .*not Kovo's runs in it: my-db/,
    )
    assert.deepEqual([c.world.did, c.world.data.form], [[], 8])
  },
)

test(
  'an update that left the database alone is taken back too: the distro still needs it',
  POSIX,
  async t => {
    const c = await afterUpdate(t)
    c.world.data = { form: 7, copy: null }
    const back = await c.cli('upgrade', '--back', '--json')
    assert.equal(back.envelope.status, 'ok', back.said)
    assert.equal((await olderUp(c)).code, 0)
    assert.equal(c.world.stack.pin, OLDER_PIN)
  },
)

// ---- The way of an app into it ----

/** An app folder, with the programs of Windows and of the distro that carry it over. The path is one of Windows'. */
function appOf(t, fill) {
  const [home, disk] = [tempDir(t), tempDir(t, 'kovo-distro-')]
  // Node takes a path of Windows as a name in the current folder here.
  const cwd = process.cwd()
  process.chdir(home)
  t.after(() => process.chdir(cwd))
  const repo = 'C:\\shop'
  mkdirSync(join(home, repo))
  fill(join(home, repo))
  const programs = join(home, 'programs')
  put(join(programs, 'tar.exe'), '#!/bin/sh\nexec tar "$@"\n')
  chmodSync(join(programs, 'tar.exe'), 0o755)
  const sh = distroShell(disk, () => false)
  const ran = []
  const ctx = {
    exec: async (cmd, args, options) => {
      const command = args.slice(args.indexOf('--exec') + 1)
      ran.push({ cmd, command, options })
      if (cmd !== 'wsl') return failed('no git here')
      if (options?.feed !== undefined) {
        process.env.PATH = `${programs}${delimiter}${process.env.PATH}`
        return sh(command, options)
      }
      return ['rm', 'mkdir'].includes(command[0]) ? sh(command, options) : ok()
    },
    ...{ fs: fsp, homedir: () => home, log: () => {}, sleep: async () => {} },
  }
  const path = process.env.PATH
  t.after(() => (process.env.PATH = path))
  return { home, disk, repo, ctx, ran, folder: join(home, repo) }
}
const MERGE = { image: 'kovo:test', mode: 'merge' }

test(
  'a very large app goes in as one stream: nothing is written here, and the amount is that of its files',
  POSIX,
  async t => {
    const SIZE = 192 * MB
    const app = appOf(t, dir => {
      for (let i = 0; i < 300; i++) put(join(dir, 'src', `file ${i}.ts`), 'x')
      put(join(dir, 'node_modules', 'big', 'index.js'), 'not copied')
      writeFileSync(join(dir, 'video.mp4'), '')
      truncateSync(join(dir, 'video.mp4'), SIZE)
    })
    const amounts = []
    let unpacked = null
    const { exec } = app.ctx
    app.ctx.exec = async (cmd, args, options) => {
      if (args.includes('docker')) {
        const next = args.find(arg => arg.endsWith(':/kovo-next:ro')).split(':')[0]
        unpacked = readdirSync(join(app.disk, next), { recursive: true })
      }
      return exec(cmd, args, options)
    }
    const before = readdirSync(app.home).sort()
    const got = await importRepo(app.ctx, app.repo, { ...MERGE, onAmount: a => amounts.push(a) })
    assert.equal(got.kind, 'imported', got.reason)
    assert.ok(unpacked.includes('video.mp4') && unpacked.includes('src/file 299.ts'))
    assert.ok(!unpacked.some(path => path.includes('node_modules')))
    assert.deepEqual(readdirSync(app.home).sort(), before, 'no archive is left or was made')
    assert.ok(!app.ran.some(({ command }) => command.some(word => word.includes('.tar'))))

    assert.equal(amounts.at(-1), null)
    const known = amounts.filter(amount => amount !== null)
    assert.ok(known.length > 10, `${known.length} amounts`)
    for (const [i, { done, total, unit }] of known.entries()) {
      assert.deepEqual([total, unit], [SIZE + 300, 'bytes'])
      assert.ok(done >= (known[i - 1]?.done ?? 0) && done < total)
    }
    assert.ok(known.at(-1).done > SIZE * 0.9)
  },
)

test(
  'an app that cannot be packed to its end never gets to the copy of the lab, and the reason is said',
  POSIX,
  async t => {
    const app = appOf(t, dir => put(join(dir, 'a.ts'), 'x'))
    writeFileSync(
      join(app.home, 'programs', 'tar.exe'),
      '#!/bin/sh\ntar "$@"\necho "locked.db: Permission denied" >&2\nexit 1\n',
    )
    const got = await importRepo(app.ctx, app.repo, MERGE)
    assert.equal(got.kind, 'blocked')
    assert.match(got.reason, /tar\.exe failed \(exit 1\): locked\.db: Permission denied/)
    assert.ok(!app.ran.some(({ command }) => command[0] === 'docker'))
    assert.deepEqual(readdirSync(join(app.disk, 'var/lib/kovo/apps')), [])
  },
)

// ---- What a lab is built from ----

test(
  'base images, Dockerfiles and the settings of the builder are made in the distro or given to it, and go again',
  POSIX,
  async t => {
    const [disk, here] = [tempDir(t, 'kovo-distro-'), join(tempDir(t), 'lab-images', 'shop')]
    const saves = `[ "$1 $2 $3" = 'save --platform linux/arm64' ] && { echo 'no such platform' >&2; exit 5; }
[ "$1" = save ] && exec tar -cf - -C '${disk}/image' .`
    put(join(disk, 'image', 'index.json'), '{"manifests":[]}')
    const sh = distroShell(disk, () => false, saves)
    const runner = (_cmd, args, options) => sh(args.slice(args.indexOf('--exec') + 1), options)
    const files = filesInDistro({ env: {}, runner: fittingRunner(runner) })
    await files.clear(here)

    const layout = join(here, '0')
    const none = await files.save(null, layout, ['--platform', 'linux/arm64', 'node:24'])
    assert.notEqual(none.code, 0)
    assert.equal(none.stderr, 'no such platform\n')
    assert.equal((await files.save(null, layout, ['node:24'])).code, 0)
    assert.equal(await files.index(layout), '{"manifests":[]}')
    assert.ok(!existsSync(layout), 'the image is on the disk once, in the distro')

    // Many services, with names that would not fit on a command line of Windows.
    const dir = join(here, 'dockerfiles')
    const name = i => join(String(i), `Dockerfile.${'service-'.repeat(20)}`)
    for (let i = 0; i < 300; i++) put(join(dir, name(i)), `FROM image-${i}\n`)
    assert.deepEqual(await files.give(dir), { kind: 'given' })
    assert.equal(readFileSync(join(disk, files.seen(dir), name(299)), 'utf8'), 'FROM image-299\n')

    await files.clear(here)
    assert.deepEqual([existsSync(here), existsSync(join(disk, here))], [false, false])
  },
)

test(
  'the lab file that Kovo checked is there for Compose, as it is now, and leaves the distro with the end of the start',
  POSIX,
  async t => {
    const c = pc(t, { older: false })
    const read = []
    const { runner } = c.host
    const composeSees = async (cmd, args, options) => {
      const files = args.filter((_, i) => ['-f', '--env-file'].includes(args[i - 1]))
      if (args.includes('compose')) {
        assert.equal(args[args.indexOf('--cd') + 1], c.home)
        read.push(files.map(file => readFileSync(join(c.disk, file), 'utf8')))
      }
      return runner(cmd, args, options)
    }
    const dockerArgv = args => ['wsl', '-d', 'kovo', '--exec', 'docker', ...args]
    const stackRuntime = { kind: 'ready', engine: ENGINE, dockerArgv, composeArgv: wslComposeArgv }
    const ctx = { ...createContext({ ...c.host, runner: composeSees }), stackRuntime }
    const bound = { repo: c.repo, project: c.LAB, args: [], env: {} }
    const model = image => ({ services: { web: { image } } })
    const envTexts = [Buffer.from('SECRET=one\n')]
    mkdirSync(join(c.home, 'labs'))
    const labs = join(c.disk, c.home, 'labs')
    const heldFiles = () => readdirSync(labs, { recursive: true }).filter(at => /[\\/]/.test(at))
    for (const start of ['first', 'second']) {
      read.length = 0
      const lab = { folder: '/var/lib/kovo/apps/shop/.kovo', model: model(start), envTexts }
      const held = holdLabModel(labEngine(ctx, c.home), c.home, bound, lab)
      await held.lab(['ps'])
      await held.lab(['ps'])
      held.hold(model('changed'))
      await held.lab(['up', '-d'])
      const seen = read.map(([text, env]) => [JSON.parse(text).services.web.image, env])
      assert.deepEqual(
        seen,
        [start, start, 'changed'].map(image => [image, 'SECRET=one\n']),
      )
      assert.equal(heldFiles().length, 2)
      assert.equal(readdirSync(labs).length, 1, 'all of it is in one folder')
      await dropLabModel(ctx, c.home, c.LAB)
      assert.deepEqual([readdirSync(labs), readdirSync(join(c.home, 'labs'))], [[], []])
    }
    // The same file is not sent twice: two starts, each with a first and a changed one.
    const gave = c.world.commands.filter(command =>
      command.some(word => word.includes('mountpoint')),
    )
    assert.equal(gave.length, 4)
  },
)

test(
  'the copies of what the lab file names are there for Compose too, and leave the distro with the end of the start',
  POSIX,
  async t => {
    const c = pc(t, { older: false })
    const dockerArgv = args => ['wsl', '-d', 'kovo', '--exec', 'docker', ...args]
    const stackRuntime = { kind: 'ready', engine: ENGINE, dockerArgv, composeArgv: wslComposeArgv }
    const ctx = { ...createContext(c.host), stackRuntime }
    const folder = join(heldFolder(c.home, c.LAB), 'read-1')
    const files = ['conf/app.env', 'more/lab.yml'].map(name => join(folder, name))
    for (const file of files) put(file, 'A=1\n')
    await labEngine(ctx, c.home).compose(['-f', '-', 'config'], { gives: { folder, files } })
    for (const file of files) assert.equal(readFileSync(join(c.disk, file), 'utf8'), 'A=1\n')
    await dropLabModel(ctx, c.home, c.LAB)
    assert.deepEqual(
      [readdirSync(join(c.disk, c.home, 'labs')), readdirSync(join(c.home, 'labs'))],
      [[], []],
    )
  },
)

/** Every file below `dir`, by its path there. */
const filesIn = dir =>
  existsSync(dir)
    ? readdirSync(dir, { recursive: true, withFileTypes: true })
        .filter(entry => entry.isFile())
        .map(entry => join(entry.parentPath, entry.name).slice(dir.length + 1))
        .sort()
    : []

/** Files of starts, as Kovo puts them down here and in the distro. */
const OTHER = 'kovo-lab-other-12345678'
const LIVE = [
  `labs/${OTHER}.checked-${process.ppid}/env-0`,
  `labs/${OTHER}.checked-${process.ppid}/model`,
  `lab-images/${OTHER}/dockerfiles/web/Dockerfile`,
].sort()

/** A lab whose start was killed after Compose had read its files, beside the start of another one that is alive. */
async function killedStart(t) {
  const c = pc(t, { older: false })
  const dockerArgv = args => ['wsl', '-d', 'kovo', '--exec', 'docker', ...args]
  const stackRuntime = { kind: 'ready', engine: ENGINE, dockerArgv, composeArgv: wslComposeArgv }
  const ctx = { ...c.ctx, stackRuntime }
  const model = { services: { web: { image: 'app', environment: { KEY: 'one' } } } }
  const lab = { folder: '/var/lib/kovo/apps/shop/.kovo', model, envTexts: [Buffer.from('KEY=one')] }
  const bound = { repo: c.repo, project: c.LAB, args: [], env: {} }
  mkdirSync(join(c.home, 'labs'))
  await holdLabModel(labEngine(ctx, c.home), c.home, bound, lab).lab(['ps'])
  // An older Kovo named them for the lab alone, and an earlier start had one more env file.
  const ended = [`labs/${c.LAB}.checked-env-1`, `lab-images/${c.LAB}/dockerfiles/web/Dockerfile`]
  for (const at of [...ended, ...LIVE])
    for (const root of [c.home, join(c.disk, c.home)]) put(join(root, at), 'KEY=one')
  // The command that was to put a file there was killed itself.
  put(join(c.disk, c.home, '.given.4194305', '.env'), 'KEY=one')
  publishJob(c.home, `lab-${OTHER.slice('kovo-lab-'.length)}`, {
    ...{ schema: JOB_SCHEMA, pid: process.ppid, identity: null, startedAt: Date.now() },
    ...{ kind: 'running', task: { kind: 'lab_boot', repo: join(c.homedir, 'other') } },
    progress: { label: 'x', step: 1, total: null },
  })
  const left = () =>
    [join(c.disk, c.home), c.home].map(root =>
      filesIn(root)
        .filter(at => /^(labs|lab-images|\.given)/.test(at))
        .filter(at => /checked|images|given/.test(at)),
    )
  assert.ok(left().every(files => files.length > LIVE.length + ended.length))
  return { ...c, ctx, left }
}

for (const [what, run] of [
  [
    'the next start of the lab',
    ({ ctx, home, repo }) => labRestore(ctx, { home, repo, engine: labEngine(ctx, home) }),
  ],
  ['kovo lab down', ({ cli, repo }) => cli('lab', 'down', '--repo', repo, '--json')],
])
  test(
    `${what} removes what a killed start left in the distro and here, and nothing of a start that is alive`,
    POSIX,
    async t => {
      const c = await killedStart(t)
      await run(c)
      assert.deepEqual(c.left(), [LIVE, LIVE])
      assert.ok(!c.world.commands.some(command => command.join(' ').includes('KEY=one')))
    },
  )

for (const [what, args] of [
  ['kovo down', ['down']],
  ['kovo uninstall', ['uninstall', '--json']],
])
  test(`${what} removes what a killed start left in the distro and here`, POSIX, async t => {
    const c = await killedStart(t)
    // Nothing may end the process that stands for the other start: here it was killed too.
    rmSync(join(c.home, 'run'), { recursive: true })
    const { said } = await c.cli(...args)
    assert.deepEqual(c.left(), [[], []], said)
  })

test(
  'the start of another lab leaves the images of an ended one, whose own next start uses the same folder',
  POSIX,
  async t => {
    const c = await killedStart(t)
    await dropEndedStarts(c.ctx, c.home, 'kovo-lab-third-12345678')
    const images = `lab-images/${c.LAB}/dockerfiles/web/Dockerfile`
    assert.deepEqual(c.left(), [[...LIVE, images].sort(), [...LIVE, images].sort()])
  },
)

test(
  'what a killed start left goes also while a later start of the same lab is alive',
  POSIX,
  async t => {
    const c = await killedStart(t)
    const ended = `labs/${OTHER}.checked-4194305/env-0`
    put(join(c.disk, c.home, ended), 'KEY=one')
    await dropEndedStarts(c.ctx, c.home, c.LAB)
    assert.deepEqual(c.left(), [LIVE, LIVE])
  },
)

test(
  'a file that is on its way into the distro stays, also when another command looks for what is left',
  { skip: !existsSync('/proc/self/cwd') },
  async t => {
    const c = await killedStart(t)
    // This process stands where the script that puts a file there does.
    const cwd = process.cwd()
    t.after(() => process.chdir(cwd))
    process.chdir(join(c.disk, c.home))
    const onItsWay = `.given.${process.pid}/.env`
    put(join(c.disk, c.home, onItsWay), 'SETTING=one')
    await dropEndedStarts(c.ctx, c.home, c.LAB)
    assert.deepEqual(c.left()[0], [onItsWay, ...LIVE])
  },
)

test('without a distro the files of a killed start go from this computer', POSIX, async t => {
  const c = await killedStart(t)
  const ctx = { ...c.ctx, platform: 'linux', runner: () => assert.fail('no command is needed') }
  await dropEndedStarts(ctx, c.home, c.LAB)
  assert.deepEqual(c.left()[1], LIVE)
})

test('nothing is written into a folder that the distro sees itself', POSIX, async t => {
  const [disk, folder] = [tempDir(t), tempDir(t, 'kovo-distro-')]
  put(join(folder, 'Dockerfile'), 'FROM a\n')
  const sh = distroShell(disk, () => true)
  const exec = (_cmd, args, options) => sh(args.slice(args.indexOf('--exec') + 1), options)
  const gave = await giveFolder({ exec }, folder)
  assert.equal(gave.code, 0, gave.stderr)
  assert.ok(!existsSync(join(disk, folder)))
})

// ---- The commands ----

test('compose runs in the Kovo home of the distro, and no path of a drive is left for WSL to translate', async () => {
  const argv = wslComposeArgv(['-f', 'C:\\Users\\a b\\.kovo\\x.yml', 'up'], 'C:\\Users\\a b\\.kovo')
  assert.deepEqual(argv, [
    ...['wsl', '-d', 'kovo', '--cd', '/mnt/c/Users/a b/.kovo', '--exec'],
    ...['docker', 'compose', '-f', '/mnt/c/Users/a b/.kovo/x.yml', 'up'],
  ])
  let given = null
  const WSLENV = 'WT_SESSION:EDITOR_FOLDER/up:HTTP_PROXY/u:LIST/l'
  const runner = async (_cmd, _args, { env }) => ((given = env), ok())
  await runtimeCommandContext({ env: { WSLENV }, runner }).exec('wsl', [])
  assert.equal(given.WSLENV, 'WT_SESSION:HTTP_PROXY/u')
})
