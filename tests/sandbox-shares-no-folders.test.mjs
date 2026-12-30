// The sandbox shares no folders with the computer: a new one is made that way, the one of an older Kovo is restarted once without
// them at the next start of Kovo, but never under something that runs in it, and `kovo doctor` says how it is. An app gets in as a
// copy. Hermetic: the real CLI, jobs and runtime over temp homes, with a fake Colima that keeps its settings as the real one
// does (v0.10.3), a fake Docker in it and a fake Kovo server.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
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
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { writeSession } from '../packages/cli/src/rpc.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { macPaths, makeInstall } from '../packages/cli/src/runtime/macos.mjs'
import { jobDeps, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { reviveStack } from '../packages/cli/src/setup-revival.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { labSource } from '../packages/cli/src/setup-windows.mjs'
import { recordStartedStack, stackFingerprint } from '../packages/cli/src/stack-fingerprint.mjs'
import { materializeStack } from '../packages/cli/src/stack.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { sessionToken } from './helpers/cli-setup-harness.ts'
import { dockerOf } from './helpers/lab-docker.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const PROJECT = 'com.docker.compose.project'
const ENGINE = 'Kovo Colima profile'
const URL = 'http://127.0.0.1:8000'
const { version } = JSON.parse(
  readFileSync(new globalThis.URL('../packages/cli/package.json', import.meta.url), 'utf8'),
)
const LABELS = JSON.stringify({ 'org.opencontainers.image.version': `v${version}` })
/** What every VM has, the last one Apple's Rosetta, which is no folder of the user's. */
const OWN_MOUNTS = [
  '/dev/vda1 / ext4 rw,relatime 0 0',
  'proc /proc proc rw 0 0',
  '/dev/vdc /mnt/lima-cidata iso9660 ro 0 0',
  'vz-rosetta /mnt/lima-rosetta virtiofs ro 0 0',
]

function put(file, text = '') {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text)
}

/**
 * A Mac. `vm`: 'none', 'off' or 'on'; an `older` Kovo made it. Colima keeps `mounts: []`, its default (the home folder), or
 * `mounts: null` for `--mount none`, and a VM sees what the file said when it started.
 */
function mac(t, { vm = 'on', older = true } = {}) {
  t.mock.method(globalThis, 'fetch', async url => assert.fail(`no download expected: ${url}`))
  const homedir = mkdtempSync(join(tmpdir(), 'kovo mac '))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const home = join(homedir, '.kovo')
  const repo = join(homedir, 'shop')
  mkdirSync(repo)
  const LAB = labProjectName(repo)
  const p = macPaths({ homedir: () => homedir, env: {} })
  const config = join(p.colimaProfileDir, 'colima.yaml')
  for (const file of [p.colima, p.limactl, p.docker, p.compose, p.buildx]) put(file)
  if (vm !== 'none') put(config, `cpu: 2\nmounts: ${older ? '[]' : 'null'}\nmountType: virtiofs\n`)
  if (vm === 'on') put(p.kovoSocket)
  materializeStack(home, { now: Date.now })
  const state = initialSetupState(0)
  const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: {} }
  const steps = { ...state.steps, preflight: done, runtime: done, start: done }
  saveSetupState(home, { ...state, steps })
  writeSession(home, { url: URL, origin: URL, token: sessionToken })
  const world = {
    on: vm === 'on',
    sees: older,
    did: [],
    starts: [],
    root: [],
    runs: null,
    stops: true,
    keeps: false,
    containers: new Map([
      ['kovo-kovo-1', 'kovo'],
      [`${LAB}-web-1`, LAB],
    ]),
  }
  const colima = args => {
    assert.equal(args[args.indexOf('--profile') + 1], 'kovo', 'only its own profile')
    switch (args[0]) {
      case 'status':
        return world.on ? ok() : failed('not running')
      case 'stop':
        if (!world.stops) return failed('level=fatal msg="VM is busy"')
        world.did.push('machine off')
        world.on = false
        return ok()
      case 'start': {
        world.starts.push(args)
        if (world.on) return ok()
        const mounts = args.includes('--mount') ? args[args.indexOf('--mount') + 1] : null
        if (mounts === 'none') put(config, 'cpu: 2\nmounts: null\n')
        if (!existsSync(config)) put(config, 'cpu: 2\nmounts: []\n')
        world.sees = world.keeps || readFileSync(config, 'utf8').includes('mounts: []')
        world.did.push(world.sees ? 'machine on, with folders' : 'machine on')
        world.on = true
        put(p.kovoSocket)
        return ok()
      }
      case 'ssh': {
        if (args.includes('/proc/mounts')) {
          const home = `mount0 ${homedir.replaceAll(' ', '\\040')} virtiofs rw,relatime 0 0`
          return ok(`${[...OWN_MOUNTS, ...(world.sees ? [home] : [])].join('\n')}\n`)
        }
        const script = /^echo (\S+) \| base64/.exec(args.at(-1))?.[1]
        world.root.push(Buffer.from(script ?? '', 'base64').toString('utf8'))
        return ok('kovo-chromium-userns: unrestricted\n')
      }
      default:
        return assert.fail(`unexpected: colima ${args.join(' ')}`)
    }
  }
  const drop = (project, what) => {
    let some = false
    for (const [name, of] of world.containers)
      if (of === project) some = world.containers.delete(name)
    if (some) world.did.push(what)
  }
  const docker = args => {
    if (!world.on) return failed('Cannot connect to the Docker daemon')
    if (args[0] === 'info') return ok('29.0.0\n')
    if (args[0] === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.47' } }))
    if (args.includes('{{json .Config.Labels}}')) return ok(LABELS)
    if (args[0] === 'compose') {
      if (args.includes('-q')) return ok('kovo-kovo-1\n')
      if (args.includes('stop')) drop(args[args.indexOf('-p') + 1], 'lab stopped')
      if (args.includes('up')) world.did.push('Kovo up')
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
  const host = {
    env: { PATH: join(homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
    homedir,
    cwd: homedir,
    platform: 'darwin',
    sleep: async () => {},
    request: async url => {
      if (world.runs === null) throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      if (url.endsWith('/health'))
        return { status: 200, headers: {}, text: JSON.stringify({ status: 'ok' }) }
      const result = { projects: [], recentRuns: world.runs }
      return { status: 200, headers: {}, text: JSON.stringify(encodePayload({ result }).t) }
    },
    runner: async (cmd, args) => {
      if (cmd === 'sw_vers') return ok('15.1\n')
      if (cmd === 'sysctl') return ok('1\n')
      if (cmd === p.limactl) return ok('limactl version 2.3.1\n')
      if (cmd === p.colima) return args[0] === 'version' ? ok('v0.10.3\n') : colima(args)
      const at = cmd === p.docker ? -1 : args.indexOf(p.docker)
      if (at < 0 && cmd !== p.docker) return failed('not found')
      const words = args.slice(at + 1)
      while (['--host', '--config'].includes(words[0])) words.splice(0, 2)
      if (words[0] === '--version') return ok('Docker version 29.0.0\n')
      // The client and its plugins say their versions without an engine.
      if (words[0] === 'compose' && words.includes('version')) return ok('2.40.0\n')
      return words[0] === 'buildx' ? ok('github.com/docker/buildx v0.39.1\n') : docker(words)
    },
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
  return { homedir, home, repo, LAB, p, config, world, host, ctx, cli }
}

const RESTARTED =
  /Kovo restarted its virtual machine once, so that it shares no folders with this computer/
const foldersRow = ({ envelope }) => envelope.data.checks.find(row => row.id === 'sandbox-folders')

// ---- A new install ----

test('a new sandbox shares no folders, from its first start and at every later one', async t => {
  const pc = mac(t, { vm: 'none' })
  const install = () =>
    makeInstall({ arm64: [], x86_64: [] })({
      ...{ fs: fsp, homedir: () => pc.homedir, env: {}, log: () => {}, interactive: false },
      ...{
        exec: pc.ctx.runner,
        sleep: pc.ctx.sleep,
        fetch: async () => assert.fail('no download'),
      },
      interruptedScans: async () => assert.fail('nothing is stopped'),
      serverReachesDocker: async () => assert.fail('nothing is stopped'),
      beforeRestart: async () => assert.fail('nothing is stopped'),
    })
  const result = await install()
  assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(pc.world.did, ['machine on'])

  // The Mac restarted.
  pc.world.on = false
  rmSync(pc.p.kovoSocket)
  const later = await runtimeFor(pc.ctx, false).ensureRunning()
  assert.equal(later.kind, 'ready', later.reason)
  assert.deepEqual(pc.world.did, ['machine on', 'machine on'])

  const doctor = foldersRow(await pc.cli('doctor', '--json'))
  assert.equal(doctor.status, 'PASS')
  assert.equal(doctor.required, true)
  const up = await pc.cli('up', '--no-wait')
  assert.equal(up.code, 0, up.said)
  assert.doesNotMatch(up.said, /folders/)
  assert.deepEqual(pc.world.did, ['machine on', 'machine on', 'Kovo up'], 'no restart')
})

// ---- The sandbox of an older Kovo ----

test('kovo doctor names the folders that the sandbox of an older Kovo sees, and changes nothing', async t => {
  const pc = mac(t)
  const said = await pc.cli('doctor', '--json')
  const row = foldersRow(said)
  assert.equal(row.status, 'FAIL')
  assert.equal(row.required, true)
  assert.ok(row.detail.endsWith(`: ${pc.homedir}`), row.detail)
  assert.match(row.hint, /kovo up/)
  assert.equal(said.code, 1)
  assert.deepEqual(pc.world.did, [])
})

test('kovo up restarts the sandbox of an older Kovo once without folders, says so in one sentence, and keeps its disk', async t => {
  const pc = mac(t)
  const up = await pc.cli('up', '--no-wait')
  assert.equal(up.code, 0, up.said)
  assert.deepEqual(pc.world.did, ['lab stopped', 'machine off', 'machine on', 'Kovo up'])
  assert.equal(up.said.match(new RegExp(RESTARTED, 'g')).length, 1, up.said)
  assert.match(up.said, /all data was kept/)
  // Colima keeps the disk of a profile: no other profile, no delete, and none of the settings that make a new VM.
  assert.deepEqual(pc.world.starts, [['start', '--profile', 'kovo', '--mount', 'none']])
  assert.ok(pc.world.root.some(script => /sed .*virtiofs.*\/etc\/fstab/.test(script)))
  assert.equal(foldersRow(await pc.cli('doctor', '--json')).status, 'PASS')

  const again = await pc.cli('up', '--no-wait', '--json')
  assert.equal(again.code, 0, again.said)
  assert.doesNotMatch(again.said, /folders/)
  assert.equal(pc.world.did.filter(what => what === 'machine off').length, 1)
})

/** The start job of setup over the real runtime; the server and its images are fakes. */
async function startJob(pc, scans = { kind: 'none' }) {
  const spawned = []
  const deps = {
    ...jobDeps,
    sandboxUse: async () => ({ project: 'kovo', scans }),
    checkHealth: async () => ({ ok: false, status: 0 }),
    loadImages: async () => {},
    imageDownloads: async () => [],
    startStack: async () => {
      pc.world.did.push('Kovo up')
      return { config: { url: URL, origin: URL }, note: null }
    },
    readContainerSessionToken: async () => sessionToken,
    scanWorkerReady: async () => ({ kind: 'started' }),
    spawnJob: () => async (_home, _name, task) => {
      spawned.push(task)
      return process.pid
    },
  }
  await runJobTask(pc.ctx, pc.home, 'start', { kind: 'start' }, deps, 0)
  return { result: readJob(pc.home, 'start').result, spawned }
}

/** Kovo has written the lab down, so it can start it again. */
const recordLab = pc =>
  put(
    join(pc.home, 'labs', `${pc.LAB}.json`),
    JSON.stringify({
      projectId: '7e3b6c1e-0f8e-4c57-9a57-111111111111',
      origin: 'http://web:3000',
      restore: {
        ...{ args: ['-p', pc.LAB], override: '{}', service: 'web', network: 'n', alias: 'web' },
        ...{ root: pc.repo, composeFile: '.kovo/compose.yml' },
      },
    }),
  )
const rememberFolder = pc => {
  put(join(pc.home, 'labs', `${pc.LAB}.folder`), pc.repo)
  recordStart(pc.home, pc.LAB, pc.repo, '.kovo/compose.yml')
}

test("setup's start does the same and brings the lab back, which gets a copy of its app", async t => {
  const pc = mac(t)
  recordLab(pc)
  rememberFolder(pc)
  const { result, spawned } = await startJob(pc)
  assert.equal(result.kind, 'ready', result.reason)
  assert.match(result.note, RESTARTED)
  assert.deepEqual(pc.world.did, ['lab stopped', 'machine off', 'machine on', 'Kovo up'])
  assert.deepEqual(spawned, [{ kind: 'lab_restore', repo: pc.repo, sameApp: null }])

  const got = []
  const restored = { kind: 'failed', stage: 'start', services: [], hint: 'the end of this test' }
  const deps = {
    ...jobDeps,
    labRestore: async (_ctx, input) => {
      assert.ok(
        existsSync(join(pc.home, 'labs', `${pc.LAB}.copy-due`)),
        'the restore makes the copy',
      )
      got.push(await input.labSource())
      return restored
    },
    mirrorLabRepo: async (_ctx, repo) => {
      got.push(`copied ${repo}`)
      return { kind: 'mirrored', files: 1 }
    },
  }
  await runJobTask(pc.ctx, pc.home, 'lab-shop', spawned[0], deps, 0)
  assert.deepEqual(got, [`copied ${pc.repo}`, { kind: 'vm', path: pc.repo }])
})

/** The VM also has a lab of `desk`, at rest, of which an older Kovo recorded no folder. Docker takes no change of it until it restarts. */
function withOldLab(pc) {
  const top = realpathSync(pc.homedir)
  const [desk, other] = ['desk', 'other'].map(name => join(top, name))
  for (const repo of [desk, other]) put(join(repo, '.kovo/compose.yml'), 'services: {}\n')
  const project = labProjectName(desk)
  const labs = dockerOf(pc.homedir)
  labs.up(project)
  labs.shutdown()
  labs.world.update = 'refuses'
  put(join(pc.home, 'labs', `${project}.folder`), desk)
  put(
    join(pc.home, 'labs', `${project}.json`),
    JSON.stringify({ projectId: 'p', origin: 'http://web:3000', restore: null }),
  )
  const { runner } = pc.host
  pc.host.runner = async (cmd, args) => {
    const wasOn = pc.world.on
    const words = args.slice(args.indexOf(pc.p.docker) + 1)
    if (['--host', '--config'].includes(words[0])) words.splice(0, 2)
    const isLab = wasOn && words.some(word => word.includes(project))
    if (isLab)
      return words[0] === 'compose' ? labs.engine.compose(words) : labs.engine.docker(words)
    const answer = await runner(cmd, args)
    if (!wasOn && pc.world.on) {
      labs.world.update = null
      labs.boot()
      pc.world.did.push(`desk runs: ${labs.runs(project)}`)
    }
    if (words[0] !== 'ps' || answer.code !== 0) return answer
    return { ...answer, stdout: answer.stdout + (await labs.engine.docker(words)).stdout }
  }
  return { desk, other, isRunning: () => labs.runs(project) }
}

test('before that restart Kovo asks about a lab behind a link and stops nothing, and after it says what Docker started', async t => {
  const pc = mac(t)
  const { desk, other, isRunning } = withOldLab(pc)
  renameSync(desk, `${desk}-before`)
  symlinkSync(other, desk)
  const asked = await pc.cli('up', '--no-wait', '--json')
  assert.equal(asked.envelope.status, 'needs_human', asked.said)
  assert.ok(asked.envelope.data.message.includes(`${desk} is a link to ${other}`), asked.said)
  assert.deepEqual([pc.world.did, isRunning()], [[], false])

  rmSync(desk)
  renameSync(`${desk}-before`, desk)
  const up = await pc.cli('up', '--no-wait', '--json')
  assert.equal(up.envelope.status, 'ok', up.said)
  const did = ['lab stopped', 'machine off', 'machine on', 'desk runs: true', 'Kovo up']
  assert.deepEqual([pc.world.did, isRunning()], [did, false])
  assert.ok(
    up.envelope.warnings.some(
      ({ code, message }) =>
        code === 'lab_stopped' &&
        /^Docker started the lab of \S.*desk together with itself.*may have run on this lab's data/.test(
          message,
        ),
    ),
    up.said,
  )
})

test('a Kovo that runs well is started again by setup only while its sandbox is set up to share folders', async t => {
  for (const older of [true, false]) {
    const pc = mac(t, { older })
    const local = createContext({ ...pc.host, env: { ...pc.host.env, KOVO_HOME: pc.home } })
    const fingerprint = stackFingerprint({ ...local, stackRuntime: { engine: ENGINE } }, pc.home)
    recordStartedStack(pc.home, { fingerprint, engine: ENGINE })
    const steps = []
    const deps = {
      ...jobDeps,
      checkHealth: async () => ({ ok: true, status: 200 }),
      spawnJob: () => async () => process.pid,
    }
    const state = JSON.parse(readFileSync(join(pc.home, 'setup-state.json'), 'utf8'))
    await reviveStack(
      local,
      pc.home,
      state,
      deps,
      0,
      step => steps.push(step),
      {
        onRunning: 'report',
        keep: () => true,
      },
      () => {},
    )
    assert.deepEqual(steps, older ? ['start'] : [], `older: ${older}`)
  }
})

// ---- Something still runs in it ----

for (const [what, use, why] of [
  [
    'a scan',
    pc => (pc.world.runs = [{ id: 'run-7', status: 'running' }]),
    /a scan has not finished \(run-7\)/,
  ],
  [
    "a program of the user's",
    pc => pc.world.containers.set('my-db', null),
    /not Kovo's runs in it: my-db/,
  ],
  [
    'the start of a lab',
    pc =>
      publishJob(pc.home, 'lab-other', {
        ...{
          schema: JOB_SCHEMA,
          pid: process.pid,
          identity: null,
          startedAt: Date.now(),
          kind: 'running',
        },
        task: { kind: 'lab_restore', repo: pc.repo },
        progress: { label: 'x', step: 1, total: null },
      }),
    /a lab is being started/,
  ],
]) {
  test(`${what} uses the sandbox of an older Kovo: nothing is stopped, and the user hears why`, async t => {
    const pc = mac(t)
    use(pc)
    const up = await pc.cli('up', '--no-wait')
    assert.equal(up.code, 0, up.said)
    assert.deepEqual(pc.world.did, ['Kovo up'])
    assert.match(up.said, /still shares folders with this computer, because /)
    assert.match(up.said, why)
    assert.equal(foldersRow(await pc.cli('doctor', '--json')).status, 'FAIL')
  })
}

test('nobody can say whether a scan runs: nothing is stopped', async t => {
  const pc = mac(t)
  const { result } = await startJob(pc, { kind: 'unknown', reason: 'not signed in' })
  assert.equal(result.kind, 'ready', result.reason)
  assert.match(result.note, /could not check whether a scan is running \(not signed in\)/)
  assert.deepEqual(pc.world.did, ['Kovo up'])
})

test('a sandbox that does not stop, or still has folders after the restart, is reported as it is', async t => {
  const busy = mac(t)
  busy.world.stops = false
  const { result } = await startJob(busy)
  assert.equal(result.kind, 'error')
  assert.match(result.reason, /could not stop its VM: .*VM is busy/)
  assert.equal(busy.world.on, true)

  const keeps = mac(t)
  keeps.world.keeps = true
  const started = (await startJob(keeps)).result
  assert.equal(started.kind, 'ready', started.reason)
  assert.match(started.note, /still shares folders .* a restart without them did not help/)
})

test('a sandbox that did not stop for that restart: the lab that stopped for it comes back with the next start', async t => {
  const pc = mac(t)
  recordLab(pc)
  rememberFolder(pc)
  pc.world.stops = false
  assert.equal((await startJob(pc)).result.kind, 'error')
  assert.deepEqual(pc.world.did, ['lab stopped'])
  pc.world.stops = true
  const { result, spawned } = await startJob(pc)
  assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(spawned, [{ kind: 'lab_restore', repo: pc.repo, sameApp: null }])
})

// ---- The way of an app into it ----

/** What the engine reads of the app; `copied`: whether Kovo made a copy. */
async function sourceOf(pc) {
  let copied = false
  const deps = {
    mirrorLabRepo: async () => {
      copied = true
      return { kind: 'mirrored', files: 1 }
    },
  }
  const source = await labSource(pc.ctx, deps, runtimeFor(pc.ctx, false), pc.repo, () => {})
  return { source, copied }
}

test('an app gets into the sandbox as a copy, but never while the sandbox still writes into the real folder', async t => {
  const closed = await sourceOf(mac(t, { older: false }))
  assert.equal(closed.source.kind, 'vm')
  assert.equal(closed.copied, true)
  const open = await sourceOf(mac(t))
  assert.equal(open.source.kind, 'host')
  assert.equal(open.copied, false)
})
