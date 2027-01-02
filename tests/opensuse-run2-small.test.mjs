// What a second run on openSUSE left open. A lab that Kovo kept is restored and never booted again, however the user comes back to
// it, and every printed command says so; an uninstall says at a steady pace what it does; an update removes Kovo's own older
// images; a reinstall uses the kept key or the kept "later", and the app named in its first call; a purge removes the folders of
// Kovo's Docker outside ~/.kovo; Kovo's Docker starts where /proc hides other users; and a used trial folder is named and purged.
// Hermetic: temp homes, an in-memory Docker, and fake programs. Nothing reaches this computer's Docker, systemd or network.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import * as fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { keptData, keptDataChecks } from '../packages/cli/src/kept-data.mjs'
import { imageArchivePath } from '../packages/cli/src/image-prefetch.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { stopAndKeepLabs, stopRunningLabs } from '../packages/cli/src/lab-stop.mjs'
import { removeOlderImages } from '../packages/cli/src/older-images.mjs'
import { pulledImageIds } from '../packages/cli/src/pulled-image-ids.mjs'
import { cleanup, linuxPaths, retireEngine } from '../packages/cli/src/runtime/linux.mjs'
import { setDataAside } from '../packages/cli/src/runtime/linux-engine-data.mjs'
import { engineRunsOn } from '../packages/cli/src/runtime/linux-engine-folder.mjs'
import { stopSideEngines } from '../packages/cli/src/runtime/linux-engine-stop.mjs'
import { vmPaths } from '../packages/cli/src/runtime/linux-vm.mjs'
import { loadSetupState, resetKeepingAnswers } from '../packages/cli/src/setup-state.mjs'
import { loadImages } from '../packages/cli/src/setup-jobs.mjs'
import { materializeStack, resolveStackConfig, runStackDocker } from '../packages/cli/src/stack.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { uninstallLocal } from '../packages/cli/src/uninstall.mjs'
import { PROGRESS_MS } from '../packages/cli/src/uninstall-progress.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { DEFAULT_IMAGE_TAG } from '../packages/cli/src/version.mjs'
import { encodePayload, SERVER_FN_MODULES, serverFnId } from '../packages/cli/src/wire.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { idleSandbox } from './helpers/idle-sandbox.ts'
import { recordStartedLab } from './helpers/started-lab.mjs'

const SETUP = 'kovo setup --json'
const LAB_BOOT = 'kovo lab boot --json'
const LAB_FILE = join('.kovo', 'lab.compose.yml')
const PROJECT = 'com.docker.compose.project'
const MIN = 60_000
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = (stderr = '') => ({ code: 1, stdout: '', stderr })
const commands = ({ data, envelope }) =>
  [data.next, ...envelope.remediation].map(({ command }) => command)

function tempHome(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-opensuse-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

function put(file, text = '', mode = 0o644) {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, text, { mode })
}

// ---- A kept lab is restored, never booted ----

const readyLab = repo => ({
  ...{ kind: 'ready', origin: 'http://web:3000', projectId: `project-${basename(repo)}` },
  ...{ services: [{ name: 'web', healthy: true }], blockedHosts: [], baseImageRegistries: [] },
  ...{ warnings: [], vendors: [], buildHosts: { kind: 'not_built' } },
})

/** Setup with apps that have a lab each. `seeds`: the app of every run of a lab's seeds, `restores`: of every restore. */
function computer(t) {
  const h = harness(t)
  const start = Date.now()
  const world = { now: start, seeds: [], restores: [], running: new Set(), containers: new Set() }
  const docker = async args => {
    const label = args.find(arg => arg.startsWith(`label=${PROJECT}`))
    if (args[0] === 'ps' && label !== undefined) {
      const rows = [...(args.includes('-q') ? world.running : world.containers)]
      const project = label.slice(`label=${PROJECT}=`.length)
      return ok(rows.filter(row => project === '' || row === project).join('\n'))
    }
    if (args[0] === 'stop') for (const project of args.slice(1)) world.running.delete(project)
    return ok()
  }
  const engine = { docker, compose: async () => ok(), sandbox: idleSandbox(h.home) }
  const up = repo => {
    for (const set of [world.running, world.containers]) set.add(labProjectName(repo))
    return readyLab(repo)
  }
  Object.assign(h.setup, {
    gitTopLevel: async ({ cwd }) => cwd,
    sandboxUse: async () => ({ project: 'kovo', scans: { kind: 'none' } }),
    labEngine: () => engine,
    resolveChoice: async (_ctx, choice) => ({
      kind: 'resolved',
      app: { kind: 'repo', path: choice.path ?? choice.pick.path },
    }),
    labLive: async (_ctx, _engine, _home, repo) =>
      world.running.has(labProjectName(repo)) ? { kind: 'live' } : { kind: 'down', reason: 'off' },
    labBoot: async (_ctx, { repo }) => {
      world.seeds.push(basename(repo))
      const project = labProjectName(repo)
      const restore = {
        ...{ args: ['-p', project], override: '{}', service: 'web', network: `${project}_default` },
        ...{ alias: 'web', root: repo, composeFile: LAB_FILE },
      }
      const { origin, projectId } = readyLab(repo)
      recordStartedLab(h.home, project, repo, { projectId, origin, restore, hostPorts: [] })
      return up(repo)
    },
    labRestore: async (_ctx, { repo }) => {
      world.restores.push(basename(repo))
      return up(repo)
    },
  })
  /** The lab file of `repo` was last written `minutes` after the start of the test. */
  const written = (repo, minutes) => {
    const at = new Date(start + minutes * MIN)
    utimesSync(join(repo, LAB_FILE), at, at)
  }
  const app = name => {
    const path = join(h.repo, '..', name)
    put(join(path, LAB_FILE), 'services: {}\n')
    written(path, -5)
    return path
  }
  const cli = (minutes, args, cwd = h.repo) => {
    world.now = start + minutes * MIN
    const pause = async ms => void (world.now += ms)
    const full = args[0] === 'lab' ? [] : ['--full']
    return h.cli([...args, ...full], { cwd, now: () => world.now, sleep: pause })
  }
  const runSetup = (minutes, ...more) =>
    cli(minutes, ['setup', '--json', '--skip-model-key', ...more])
  const clock = { now: () => world.now, sleep: async () => {} }
  /** What a plain uninstall does to the labs and to setup's progress. */
  const reinstall = async () => {
    const kept = await stopAndKeepLabs(clock, engine, h.home, () => true)
    assert.equal(kept.kind, 'done')
    resetKeepingAnswers(h.home, world.now, false)
  }
  const down = () => stopRunningLabs(clock, engine, h.home, true)
  return { ...h, ports: h.setup, world, app, written, run: cli, runSetup, reinstall, down }
}

async function complete(call) {
  const out = await call
  assert.equal(out.data.complete, true, out.stdout)
  return out
}

/** Setup has tested app-a, then app-b. */
async function twoApps(t) {
  const pc = computer(t)
  const [a, b] = [pc.app('app-a'), pc.app('app-b')]
  await complete(pc.runSetup(1, '--app-folder', a))
  await complete(pc.runSetup(2, '--app-folder', b))
  assert.deepEqual(pc.world.seeds, ['app-a', 'app-b'])
  assert.ok(!pc.world.running.has(labProjectName(a)))
  return { ...pc, a, b }
}

test('after a restore in the background, status leads to setup, which finishes without another run of the seeds', async t => {
  const pc = computer(t)
  const a = pc.app('app-a')
  await complete(pc.runSetup(1, '--app-folder', a))
  await pc.reinstall()
  // The restore outlives the setup call that started it.
  const { spawnJob } = pc.ports
  let finish = null
  pc.ports.spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    if (task.kind !== 'lab_restore') return spawnJob(ctx, deps)(home, name, task, startedAt)
    publishJob(home, name, {
      ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, task, startedAt },
      ...{ kind: 'running', progress: { label: 'restarting the lab', step: 1, total: 3 } },
    })
    finish = () => spawnJob(ctx, deps)(home, name, task, startedAt)
    return process.pid
  }
  const first = await pc.runSetup(3, '--app-folder', a)
  assert.equal(first.data.next.kind, 'running', first.stdout)
  await finish()

  const status = await pc.run(4, ['status', '--json'])
  assert.equal(status.data.next.step, 'ready', status.stdout)
  assert.deepEqual(new Set(commands(status)), new Set([SETUP, `${SETUP} --model-key`]))
  assert.match(status.data.overview, /✓ Starting the app in the lab/)
  await complete(pc.runSetup(5))
  assert.deepEqual([pc.world.seeds, pc.world.restores], [['app-a'], ['app-a']])
})

test('a restored lab that goes down before setup has read it is restored again, not booted', async t => {
  const pc = computer(t)
  const a = pc.app('app-a')
  await complete(pc.runSetup(1, '--app-folder', a))
  await pc.reinstall()
  pc.ports.scanWorkerReady = async () => ({ kind: 'failed', reason: 'busy' })
  await pc.runSetup(3, '--app-folder', a)
  pc.world.running.clear()
  pc.ports.scanWorkerReady = async () => ({ kind: 'started' })
  await complete(pc.runSetup(4))
  assert.deepEqual([pc.world.seeds, pc.world.restores], [['app-a'], ['app-a', 'app-a']])
})

test('a restore that fails after setup was finished leads to another restore first', async t => {
  const pc = computer(t)
  await complete(pc.runSetup(1, '--app-folder', pc.app('app-a')))
  pc.world.running.clear()
  pc.ports.labRestore = async () => {
    throw new Error('the engine went away')
  }
  const told = await pc.runSetup(2)
  assert.equal(told.envelope.status, 'lab_boot_failed')
  // The boot is only the last way out, and says what it does.
  assert.deepEqual(commands(told), [SETUP, SETUP, LAB_BOOT])
  assert.match(told.envelope.remediation.at(-1).message, /runs its seeds again/)
  assert.deepEqual(new Set(commands(await pc.run(3, ['status', '--json']))), new Set([SETUP]))
})

test('back to an earlier app: its lab is restored when its files did not change, and asked about when they did', async t => {
  const pc = await twoApps(t)
  await complete(pc.runSetup(3, '--app-folder', pc.a))
  assert.deepEqual([pc.world.seeds, pc.world.restores], [['app-a', 'app-b'], ['app-a']])

  pc.written(pc.b, 4)
  const asked = await pc.runSetup(5, '--app-folder', pc.b)
  assert.match(asked.data.message, /its files changed/)
  assert.match(asked.data.next.command, /^kovo lab boot /)
  const status = await pc.run(6, ['status', '--json'])
  assert.equal(status.data.next.command, asked.data.next.command)
  assert.equal(pc.world.seeds.length, 2, 'nothing booted it')
  // The user says that the files are ready.
  assert.equal((await pc.run(7, ['lab', 'boot', '--json'], pc.b)).envelope.status, 'ok')
  await complete(pc.runSetup(8))
  assert.deepEqual([pc.world.seeds, pc.world.restores], [['app-a', 'app-b', 'app-b'], ['app-a']])
})

test('the same rule after `kovo down`', async t => {
  const pc = await twoApps(t)
  assert.equal((await pc.down()).kind, 'done')
  await complete(pc.runSetup(3, '--app-folder', pc.a))
  await complete(pc.runSetup(4, '--app-folder', pc.b))
  assert.deepEqual(
    [pc.world.seeds, pc.world.restores],
    [
      ['app-a', 'app-b'],
      ['app-a', 'app-b'],
    ],
  )
})

test('the same rule after a reinstall, also for an app the user had moved on from', async t => {
  const pc = await twoApps(t)
  pc.written(pc.b, 3)
  pc.world.now += 2 * MIN
  await pc.reinstall()
  await complete(pc.runSetup(6, '--app-folder', pc.a))
  assert.deepEqual([pc.world.seeds, pc.world.restores], [['app-a', 'app-b'], ['app-a']])
  // Changed after its last boot, although that was before the reinstall.
  const asked = await pc.runSetup(7, '--app-folder', pc.b)
  assert.match(asked.data.message, /its files changed/, asked.stdout)
  assert.equal(pc.world.seeds.length, 2)
})

test('clean twin: an earlier app whose lab is gone from Docker is booted', async t => {
  const pc = await twoApps(t)
  pc.world.containers.clear()
  await complete(pc.runSetup(3, '--app-folder', pc.a))
  assert.deepEqual([pc.world.seeds, pc.world.restores], [['app-a', 'app-b', 'app-a'], []])
})

// ---- The model key and the app of a reinstall ----

const PROFILE = { id: 'profile', name: 'OpenRouter', model: 'some/model', enabled: true }
const SAVED = { ...PROFILE, endpoint: 'https://openrouter.ai/api/v1' }

/** A finished setup with a key, reinstalled. `models`: what the server on the kept data has. */
async function reinstalledWithKey(t, models) {
  const pc = computer(t)
  await complete(pc.run(1, ['setup', '--json', '--app-folder', pc.app('app-a')]))
  await pc.reinstall()
  pc.calls.length = 0
  pc.ports.listSavedModels = async () => models
  return pc
}

test('a reinstall uses the key in the kept data and asks nothing', async t => {
  const pc = await reinstalledWithKey(t, [SAVED])
  const done = await complete(pc.run(3, ['setup', '--json', '--app-folder', pc.app('app-a')]))
  assert.ok(!pc.calls.includes('model_key'), pc.calls.join())
  assert.ok(done.data.done.includes('model_key'))
  assert.equal(loadSetupState(pc.home, 0).keptKey, undefined, 'it is recorded by the step now')
})

test('a key that is no longer in the data is asked for, and a new one given in the call wins', async t => {
  for (const models of [[], [{ ...SAVED, enabled: false }]]) {
    const pc = await reinstalledWithKey(t, models)
    await complete(pc.run(3, ['setup', '--json', '--app-folder', pc.app('app-a')]))
    assert.ok(pc.calls.includes('model_key'))
  }
  const pc = await reinstalledWithKey(t, [SAVED])
  const off = []
  pc.ports.enableModel = async (_ctx, _conn, id, enabled) => void off.push([id, enabled])
  pc.ports.saveOpenRouter = async () => ({
    ...{ kind: 'ready', source: 'stdin', profileId: 'new', profileName: 'OpenRouter (2)' },
    ...{ model: 'other/model', credit: { kind: 'ok', balanceUsd: null } },
  })
  const done = await complete(
    pc.run(3, ['setup', '--json', '--key-stdin', '--app-folder', pc.app('app-a')]),
  )
  assert.doesNotMatch(done.data.message, /that an earlier install saved/)
  // The model of the key before, also when the user has chosen another one for it.
  assert.deepEqual(off, [['profile', false]])
})

test('a reinstall keeps the answer "later" for the key', async t => {
  const pc = computer(t)
  const a = pc.app('app-a')
  await complete(pc.runSetup(1, '--app-folder', a))
  await pc.reinstall()
  pc.ports.browserSignIn = async () => assert.fail('the user said later')
  const done = await complete(pc.run(3, ['setup', '--json', '--app-folder', a]))
  assert.deepEqual(done.data.skipped, ['model_key'])
})

test('the app named in a call that ends before the app step is the app of the next call', async t => {
  const pc = computer(t)
  const a = pc.app('app-a')
  const { browserSignIn } = pc.ports
  pc.ports.browserSignIn = async () => ({
    ...{ kind: 'needs_human', reason: 'Waiting for the sign-in.', action: 'Sign in.', url: null },
  })
  const waits = await pc.run(1, ['setup', '--json', '--app-current'], a)
  assert.equal(waits.data.next.step, 'model_key', waits.stdout)
  pc.ports.browserSignIn = browserSignIn
  pc.ports.listCandidates = async ({ cwd }) => [
    { kind: 'cwd_repo', pick: { kind: 'repo', name: basename(cwd), path: cwd } },
  ]
  const done = await complete(pc.run(2, ['setup', '--json']))
  assert.equal(done.data.app.path, a, 'the folder of the call that named it')
  assert.equal(loadSetupState(pc.home, 0).namedApp, undefined)
})

// ---- An uninstall says what it does, at a steady pace ----

const argv =
  prefix =>
  (args = []) => [...prefix, ...args]
const RUNTIMES = {
  "Kovo's own Docker": { engine: 'kovo-rootless-docker', data: home => linuxPaths(home).manifest },
  'the Kovo VM': { engine: 'kovo-vm', data: home => vmPaths(home).disk },
}

for (const [name, { engine, data }] of Object.entries(RUNTIMES)) {
  test(`a purge with ${name} says what it does from its first step on, every 15 seconds`, async t => {
    const homedir = tempHome(t)
    const home = join(homedir, '.kovo')
    materializeStack(home)
    put(data(homedir))
    put(linuxPaths(homedir).rootlesskit)
    put(join(linuxPaths(homedir).dataRoot, 'layer'))
    t.mock.timers.enable({ apis: ['setInterval'] })
    /** The commands that hang until the test lets them go on. */
    const slow = { stop: Promise.withResolvers(), delete: Promise.withResolvers() }
    const at = { stop: Promise.withResolvers(), delete: Promise.withResolvers() }
    const hang = async what => {
      at[what].resolve()
      await slow[what].promise
    }
    const lines = []
    const ctx = createContext({
      ...{
        homedir,
        platform: 'linux',
        env: { PATH: '/nowhere', XDG_RUNTIME_DIR: join(homedir, 'x') },
      },
      runner: async (cmd, args) => {
        if (args.at(-1) === 'stop') await hang('stop')
        if (cmd === linuxPaths(homedir).rootlesskit) {
          await hang('delete')
          rmSync(args.at(-1), { recursive: true })
        }
        return ok()
      },
      ...{ sleep: async () => {}, stdout: () => {}, stderr: text => lines.push(text.trim()) },
    })
    const prefix = { dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) }
    ctx.stackRuntime = { ...prefix, kind: 'ready', engine, publish: async () => ({ kind: 'ok' }) }
    const uninstalled = uninstallLocal(ctx, home, true)

    await at.stop.promise
    assert.deepEqual(lines, ['[kovo] stopping Kovo ...'], 'before anything has happened')
    t.mock.timers.tick(PROGRESS_MS)
    t.mock.timers.tick(PROGRESS_MS)
    assert.deepEqual(
      lines.slice(1),
      [15, 30].map(s => `[kovo] stopping Kovo (${s} s so far)`),
    )
    slow.stop.resolve()

    await at.delete.promise
    assert.ok(lines.includes("[kovo] removing Kovo's sandbox ..."), lines.join('\n'))
    lines.length = 0
    t.mock.timers.tick(PROGRESS_MS)
    assert.equal(lines.length, 1)
    assert.match(lines[0], /deleting the data of Kovo's sandbox.* \(15 s so far\)$/)
    slow.delete.resolve()
    const { result } = await uninstalled
    assert.equal(result.kind, 'uninstalled', JSON.stringify(result))
    lines.length = 0
    t.mock.timers.tick(10 * PROGRESS_MS)
    assert.deepEqual(lines, [], 'it ends with the uninstall')
  })
}

// ---- Kovo's older images ----

const KOVO = 'ghcr.io/kovo-sh/kovo'
const WORKER = 'ghcr.io/kovo-sh/kovo-worker'
const PINNED = [`${KOVO}:${DEFAULT_IMAGE_TAG}`, `${WORKER}:${DEFAULT_IMAGE_TAG}`]
const idOf = ref => `sha256:${Buffer.from(ref).toString('hex')}`

/** A Kovo stack in a Docker with images. Like the real one, `image rm` of an id refuses an image in use or with two names. */
function dockerWithImages(t) {
  const homedir = tempHome(t)
  const home = join(homedir, '.kovo')
  materializeStack(home)
  const engine = { id: 'engine-1', images: new Map(), containers: [] }
  const add = (...refs) => engine.images.set(idOf(refs[0]), refs)
  const container = (name, image, labels = {}) =>
    engine.containers.push({ name, image: idOf(image), labels, ref: image })
  const refOf = ref => [...engine.images].find(([id, tags]) => id === ref || tags.includes(ref))
  const lines = rows => ok(rows.map(row => `${row}\n`).join(''))
  const image = (verb, args) => {
    if (verb === 'ls') return lines([...engine.images.keys()])
    if (verb === 'rm') {
      const [id, tags] = refOf(args[2]) ?? []
      if (id === undefined) return no('No such image')
      if (tags.length > 1 || engine.containers.some(c => c.image === id)) return no('conflict')
      engine.images.delete(id)
      return ok()
    }
    const found = args.slice(4).flatMap(ref => (refOf(ref) ? [refOf(ref)] : []))
    if (found.length === 0) return no('No such image')
    return lines(
      found.map(([Id, RepoTags]) =>
        args[3] === '{{.Id}}' ? Id : JSON.stringify({ Id, RepoTags }),
      ),
    )
  }
  const docker = args => {
    const [group, verb] = args
    if (group === 'image') return image(verb, args)
    if (group === 'pull') return void add(args.at(-1)) ?? ok()
    if (group === 'load') return void add(readFileSync(args.at(-1), 'utf8')) ?? ok()
    if (group === 'info') return ok(args.at(-1) === '{{.ID}}' ? `${engine.id}\n` : '[]\n')
    if (group === 'version')
      return ok(JSON.stringify({ Server: { Version: '29.0.0', ApiVersion: '1.51' } }))
    if (group === 'ps') return lines(engine.containers.map(({ name }) => name))
    if (group === 'container')
      return lines(
        engine.containers.map(c =>
          JSON.stringify({
            ...{ Id: c.name, Name: `/${c.name}`, Image: c.image, Ref: c.ref, Labels: c.labels },
            ...{ Created: '', Mounts: [], Networks: {} },
          }),
        ),
      )
    if (group === 'inspect')
      return ok(JSON.stringify({ 'org.opencontainers.image.version': DEFAULT_IMAGE_TAG }))
    if (group === 'compose' && args.includes('version')) return ok('2.40.0\n')
    if (group === 'compose' && args.includes('ps')) return ok('kovo-kovo-1\n')
    return ok()
  }
  const context = more => {
    const ctx = createContext({
      ...{ homedir, platform: 'linux', env: {}, runner: async (_cmd, args) => docker(args) },
      ...{ sleep: async () => {}, stdout: () => {}, stderr: () => {} },
      readTextFile: path => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
      ...more,
    })
    const prefix = { dockerArgv: argv(['docker']), composeArgv: argv(['docker', 'compose']) }
    ctx.stackRuntime = { ...prefix, kind: 'ready', engine: 'docker', dockerHost: null }
    return Object.assign(ctx, { installSource: () => ({ kind: 'package' }) })
  }
  const pull = async (...refs) => {
    const ctx = context()
    for (const ref of refs) {
      const res = await runStackDocker(ctx, resolveStackConfig(ctx, home), ['pull', ref])
      assert.equal(res.code, 0)
    }
  }
  const labels = {
    ...{ [PROJECT]: 'kovo', 'com.docker.compose.service': 'kovo' },
    'com.docker.compose.project.working_dir': home,
  }
  /** The server of this Kovo runs, as an update leaves it. */
  const runs = ref => {
    engine.containers = engine.containers.filter(({ name }) => name !== 'kovo-kovo-1')
    container('kovo-kovo-1', ref, labels)
  }
  const tags = () => [...engine.images.values()].flat().sort()
  return { homedir, home, engine, add, container, context, pull, runs, tags }
}

test("an update removes the images Kovo pulled before, but none that is in use or the user's", async t => {
  const pc = dockerWithImages(t)
  const theirs = `${KOVO}:v0.0.1`
  pc.add(theirs)
  // Kovo asks for it too, and Docker had it already.
  await pc.pull(theirs, `${KOVO}:v0.0.2`, `${WORKER}:v0.0.2`, `${WORKER}:v0.0.3`, `${KOVO}:v0.0.4`)
  pc.engine.images.get(idOf(`${KOVO}:v0.0.4`)).push('my/kovo:good')
  pc.container('scan-worker', `${WORKER}:v0.0.3`)
  await pc.pull(...PINNED)
  pc.runs(PINNED[0])

  const result = await removeOlderImages(pc.context(), pc.home)
  assert.equal(result.kind, 'done', JSON.stringify(result))
  assert.deepEqual(result.removed, [`${KOVO}:v0.0.2`, `${WORKER}:v0.0.2`])
  const kept = [theirs, `${WORKER}:v0.0.3`, `${KOVO}:v0.0.4`, 'my/kovo:good', ...PINNED]
  assert.deepEqual(pc.tags(), kept.sort())

  // Once the container is gone, the next look removes its image too.
  pc.engine.containers = pc.engine.containers.filter(({ name }) => name !== 'scan-worker')
  assert.deepEqual((await removeOlderImages(pc.context(), pc.home)).removed, [`${WORKER}:v0.0.3`])
})

test('nothing is removed when the new server does not run, another Kovo is there, or it is another Docker', async t => {
  const pc = dockerWithImages(t)
  await pc.pull(`${KOVO}:v0.0.2`, ...PINNED)
  const all = pc.tags()
  const look = () => removeOlderImages(pc.context(), pc.home)
  assert.equal((await look()).kind, 'unproven')
  pc.runs(`${KOVO}:v0.0.2`)
  assert.equal((await look()).kind, 'unproven')
  pc.runs(PINNED[0])
  const other = { 'com.docker.compose.project.working_dir': '/srv/kovo' }
  const labels = { [PROJECT]: 'kovo-2', 'com.docker.compose.service': 'kovo', ...other }
  pc.container('kovo-2-kovo-1', PINNED[0], labels)
  assert.match((await look()).reason, /another Kovo, from \/srv\/kovo/)
  pc.engine.containers.pop()
  pc.engine.id = 'engine-2'
  assert.deepEqual(await look(), { kind: 'done', removed: [], left: [] })
  assert.deepEqual(pc.tags(), all)
})

test('an image that Kovo downloaded ahead of a restart counts as pulled by Kovo', async t => {
  const pc = dockerWithImages(t)
  for (const ref of PINNED) put(imageArchivePath(pc.home, ref), ref)
  pc.add(PINNED[1])
  await loadImages(pc.context(), pc.home, () => {})
  assert.deepEqual(
    pulledImageIds(pc.home).map(({ ref }) => ref),
    [PINNED[0]],
    'Docker had the other one already',
  )
})

test('an install without anything older asks Docker nothing', async t => {
  const pc = dockerWithImages(t)
  await pc.pull(...PINNED)
  assert.equal(pulledImageIds(pc.home).length, 2)
  const ctx = pc.context({ runner: async () => assert.fail('Docker was asked') })
  assert.deepEqual(await removeOlderImages(ctx, pc.home), { kind: 'none' })
})

for (const worker of ['started', 'failed']) {
  test(`kovo upgrade ${worker === 'started' ? 'removes' : 'keeps'} the older images when the scan worker check has ${worker}`, async t => {
    const pc = dockerWithImages(t)
    await pc.pull(`${KOVO}:v0.0.2`, `${WORKER}:v0.0.2`)
    pc.runs(PINNED[0])
    const token = 'b'.repeat(64)
    const url = 'http://127.0.0.1:8000'
    put(join(pc.home, 'session.json'), JSON.stringify({ url, origin: url, token }), 0o600)
    const names = new Map(Object.keys(SERVER_FN_MODULES).map(name => [serverFnId(name), name]))
    const answers = {
      workspaceData: { projects: [], recentRuns: [] },
      checkScanWorker: { kind: worker, detail: 'busy' },
    }
    const request = async target => {
      const { pathname } = new URL(target)
      if (pathname === '/health') return { status: 200, headers: {}, text: 'ok' }
      const result = answers[names.get(pathname.split('/').at(-1))]
      const text = JSON.stringify(encodePayload({ result }).t)
      return { status: 200, headers: { 'content-type': 'application/json' }, text }
    }
    let stdout = ''
    const ctx = pc.context({ request, stdout: text => (stdout += text) })
    assert.equal(await cmdUpgrade(ctx, { json: true, dir: pc.home }), 0, stdout)
    const older = [`${KOVO}:v0.0.2`, `${WORKER}:v0.0.2`]
    assert.deepEqual(pc.tags(), [...PINNED, ...(worker === 'started' ? [] : older)].sort())
  })
}

test('setup cleans up only after a scan worker has started', async t => {
  const pc = computer(t)
  const a = pc.app('app-a')
  let looks = 0
  pc.ports.removeOlderImages = async () => void looks++
  pc.ports.scanWorkerReady = async () => ({ kind: 'failed', reason: 'busy' })
  await pc.runSetup(1, '--app-folder', a)
  assert.equal(looks, 0)
  pc.ports.scanWorkerReady = async () => ({ kind: 'started' })
  await complete(pc.runSetup(2))
  assert.equal(looks, 1)
})

// ---- What an uninstall leaves outside ~/.kovo ----

/** Kovo's Docker as a systemd service that runs in `xdg`. */
function serviceHost(t) {
  const homedir = tempHome(t)
  const p = linuxPaths(homedir)
  const xdg = join(homedir, 'run-user')
  const host = { active: true }
  put(p.manifest, '{}\n')
  const ctx = {
    ...{ homedir, fs: fsp, env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: xdg }, interactive: false },
    ...{ log: () => {}, notice: () => {}, sleep: async () => {} },
    exec: async (cmd, args) => {
      if (cmd === 'id') return ok('1000\n')
      if (cmd === p.rootlesskit) rmSync(args.at(-1), { recursive: true })
      if (cmd !== 'systemctl') return ok()
      if (args.includes('is-active')) return host.active ? ok() : no()
      if (args.includes('--now')) host.active = false
      return ok()
    },
  }
  /** What a rootless Docker with its data in `root` leaves in the runtime dir. */
  const engineLeft = root => {
    put(
      join(xdg, 'docker', 'containerd', 'containerd.toml'),
      `root = '${root}/containerd/daemon'\n`,
    )
    put(join(xdg, 'docker', 'metrics.sock'))
    mkdirSync(join(xdg, 'runc'), { recursive: true })
  }
  return { homedir, p, xdg, host, ctx, engineLeft }
}

test("an uninstall removes the folders Kovo's Docker left in the runtime dir, running or not", async t => {
  for (const active of [true, false]) {
    const { ctx, p, xdg, host, engineLeft } = serviceHost(t)
    host.active = active
    engineLeft(p.dataRoot)
    put(join(xdg, 'bus'))
    assert.equal((await cleanup(ctx, { purge: true })).kind, 'cleaned')
    assert.deepEqual(readdirSync(xdg), ['bus'])
  }
})

test("the folders of the user's own rootless Docker stay, and a runc folder in use too", async t => {
  const theirs = serviceHost(t)
  theirs.host.active = false
  theirs.engineLeft(join(theirs.homedir, '.local', 'share', 'docker'))
  assert.equal((await cleanup(theirs.ctx, { purge: true })).kind, 'cleaned')
  assert.deepEqual(readdirSync(theirs.xdg).sort(), ['docker', 'runc'])

  const shared = serviceHost(t)
  shared.engineLeft(shared.p.dataRoot)
  put(join(shared.xdg, 'runc', 'my-container', 'state.json'))
  assert.equal((await cleanup(shared.ctx, { purge: true })).kind, 'cleaned')
  assert.deepEqual(readdirSync(shared.xdg), ['runc'])
})

test('a systemd folder without the note that Kovo made it stays, whether it is newer or older than Kovo', async t => {
  const kovo = serviceHost(t)
  // Birth times come from the kernel's clock tick.
  await sleep(20)
  put(kovo.p.unit, '[Unit]\n')
  mkdirSync(dirname(kovo.p.unitLink))
  assert.deepEqual(await retireEngine(kovo.ctx), { kind: 'stopped' })
  assert.ok(existsSync(dirname(kovo.p.unit)))

  const homedir = tempHome(t)
  const user = join(homedir, '.config', 'systemd', 'user')
  mkdirSync(user, { recursive: true })
  await sleep(20)
  const p = linuxPaths(homedir)
  put(p.manifest, '{}\n')
  put(p.unit, '[Unit]\n')
  assert.deepEqual(await retireEngine({ ...kovo.ctx, homedir }), { kind: 'stopped' })
  assert.ok(existsSync(user))
})

// ---- /proc that hides other users ----

/** Processes as /proc shows them. `hidden`: `EPERM` for the others with `hidepid=1`, no entry with `hidepid=2`. */
function procHost(t, hidden) {
  const homedir = tempHome(t)
  const p = linuxPaths(homedir)
  put(join(p.dataRoot, 'kovo.sqlite'), 'the database')
  const others = { 1: 'init\0', 77: 'someone\0--data-root\0/srv\0' }
  const seen = hidden === 'ENOENT' ? {} : { ...others }
  const deny = code => Promise.reject(Object.assign(new Error(code), { code }))
  const inProc = path => path === '/proc' || path.startsWith('/proc/')
  const readFile = (path, ...rest) => {
    if (!inProc(path)) return fsp.readFile(path, ...rest)
    const [, , pid, file] = path.split('/')
    if (!(pid in seen)) return deny('ENOENT')
    if (pid in others)
      return file === 'cmdline' && hidden === null ? others[pid] : deny(hidden ?? 'EACCES')
    return file === 'cmdline' ? seen[pid] : file === 'stat' ? `${pid} (dockerd) S 1` : ''
  }
  const fs = {
    ...fsp,
    readFile: async (...args) => readFile(...args),
    readdir: async (path, ...rest) =>
      path === '/proc'
        ? Object.keys(seen)
        : inProc(path)
          ? deny('EACCES')
          : fsp.readdir(path, ...rest),
    readlink: async path => deny(inProc(path) ? 'EACCES' : 'ENOENT'),
  }
  const ctx = { homedir, fs, env: {}, exec: async () => ok(), sleep: async () => {}, log: () => {} }
  /** Kovo's engine, a process of this user, on `folder`. */
  const engineOn = folder => (seen[500] = `${p.dockerdRootless}\0--data-root\0${folder}\0`)
  return { p, ctx, engineOn }
}

for (const [mount, hidden] of Object.entries({ 'hidepid=1': 'EPERM', 'hidepid=2': 'ENOENT' })) {
  test(`with ${mount}, Kovo finds its own engine and passes over the processes it may not read`, async t => {
    const { p, ctx, engineOn } = procHost(t, hidden)
    assert.equal(await engineRunsOn(ctx, p.dataRoot), false)
    await stopSideEngines(ctx)
    engineOn(p.dataRoot)
    assert.equal(await engineRunsOn(ctx, p.dataRoot), true)
  })

  test(`with ${mount}, data is never moved: a hidden process may use it`, async t => {
    const { p, ctx } = procHost(t, hidden)
    const aside = await setDataAside(ctx)
    assert.equal(aside.kind, 'left', JSON.stringify(aside))
    assert.match(aside.reason, /could not find out/)
    assert.equal(readFileSync(join(p.dataRoot, 'kovo.sqlite'), 'utf8'), 'the database')
  })
}

test('clean twin: with every process in sight, and none on the data, it is moved', async t => {
  const { p, ctx } = procHost(t, null)
  const aside = await setDataAside(ctx)
  assert.equal(aside.kind, 'kept', JSON.stringify(aside))
  assert.ok(!existsSync(p.dataRoot))
})

// ---- A used trial folder ----

test('a trial folder that was used is named by status, doctor and uninstall, and a purge deletes it', async t => {
  const pc = computer(t)
  const { ctx, p } = serviceHost(t)
  const homedir = dirname(pc.home)
  const trial = linuxPaths(homedir).trialData
  put(linuxPaths(homedir).rootlesskit)
  const named = async () => (await pc.run(1, ['status', '--json'])).envelope.warnings
  assert.deepEqual(await named(), [])

  put(join(trial, 'volumes', 'mine', 'work'), 'recent work')
  const [warning, ...more] = await named()
  assert.deepEqual(more, [])
  assert.equal(warning.code, 'kept_data')
  assert.ok(warning.message.includes(`${trial} (a folder of Kovo's Docker`), warning.message)
  const host = createContext({ homedir, platform: 'linux', env: {}, runner: async () => no() })
  const [row] = keptDataChecks(await keptData(host))
  assert.ok(row.detail.includes(trial), JSON.stringify(row))

  // The same home, uninstalled: named without a purge, deleted the way the engine's data is with one.
  put(p.rootlesskit)
  put(join(p.trialData, 'volumes', 'mine', 'work'), 'recent work')
  const deleted = []
  const { exec } = ctx
  ctx.exec = async (cmd, args, options) => {
    if (cmd === p.rootlesskit) deleted.push(...readdirSync(args.at(-1), { recursive: true }))
    return exec(cmd, args, options)
  }
  assert.equal((await cleanup(ctx, { purge: true })).kind, 'cleaned')
  assert.ok(
    deleted.some(path => path.endsWith(join('mine', 'work'))),
    deleted.join(),
  )
  assert.ok(!existsSync(p.root))
})

test('a plain uninstall names a used trial folder and leaves it', async t => {
  const homedir = tempHome(t)
  const { trialData } = linuxPaths(homedir)
  const work = join(trialData, 'volumes', 'mine', 'work')
  put(work, 'recent work')
  let stdout = ''
  await runCli(['uninstall', '--json'], {
    ...{ homedir, platform: 'linux', env: { PATH: '/nowhere' }, runner: async () => no() },
    ...{ sleep: async () => {}, stdout: text => (stdout += text), stderr: () => {} },
  })
  const { status, data } = JSON.parse(stdout)
  assert.equal(status, 'ok', stdout)
  assert.ok(data.message.includes(trialData), data.message)
  assert.equal(readFileSync(work, 'utf8'), 'recent work')
})
