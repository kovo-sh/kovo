/**
 * A lab that runs is left alone when a boot names a lab file that is not there, and one that `kovo lab stop` stopped stays stopped until
 * somebody asks for it. The JSON files that people write for Kovo may start with a byte-order mark.
 * The real commands run; the engine keeps one container for the lab.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { startLayer } from '../packages/cli/assets/emulate-compat/layer.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { failed } from '../packages/cli/src/lab-boot-result.mjs'
import { readSeed } from '../packages/cli/src/lab-emulate.mjs'
import { emulatorService } from '../packages/cli/src/lab-firestore-emulator.mjs'
import { isStoppedByUser, markStoppedByDown } from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { readLabManifest, writeLabManifest } from '../packages/cli/src/lab-repo-config.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { readStorageState } from '../packages/cli/src/persona-add-input.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const LAB_BOOT = 'kovo lab boot --json'
const BOM = '\ufeff'

/** An engine with the one container of the lab `project`. */
function engineWith(project, homedir) {
  const lab = { running: true, there: true }
  const networks = { default: { NetworkID: 'n1' } }
  const docker = async args => {
    const cmd = args.join(' ')
    if (args[0] === 'stop') lab.running = false
    if (args[0] === 'rm') Object.assign(lab, { running: false, there: false })
    if (args[0] === 'ps' && cmd.includes(`com.docker.compose.project=${project}`))
      return ok(lab.there && (lab.running || args[1].includes('a')) ? 'web-1\n' : '')
    if (cmd.startsWith('inspect') && cmd.includes('.State.Status')) return ok('web-1 no running\n')
    if (args[0] === 'network' && args[1] === 'connect') networks[args[2]] = { NetworkID: '' }
    if (args[0] === 'network' && args[1] === 'disconnect') delete networks[args[3]]
    if (args[0] === 'container') {
      const State = { Status: lab.running ? 'running' : 'exited', ExitCode: 0, Error: '' }
      const state = { ...State, StartedAt: '2026-01-01T00:00:00Z' }
      const policy = { Name: 'no', MaximumRetryCount: 0 }
      return ok(`${JSON.stringify({ id: 'web-1', policy, state, mode: 'default', networks })}\n`)
    }
    return ok()
  }
  const sandbox = {
    ...{ homedir, env: {}, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: async () => ok(),
  }
  /** Whether Docker has every network of the container, without which it starts nothing. */
  const canStart = () => Object.values(networks).every(({ NetworkID }) => NetworkID !== '')
  return { lab, canStart, engine: { docker, compose: async () => ok(), sandbox } }
}

function writeLab(repo, name = LAB_COMPOSE_FILE) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, name), 'services:\n  web:\n    image: web:1\n')
  // From before setup began: setup leaves a lab alone whose files changed since.
  utimesSync(join(repo, name), 1, 1)
}

const record = (repo, composeFile) => ({
  ...{
    projectId: '00000000-0000-4000-8000-0000000000ca',
    origin: 'http://web:3000',
    hostPorts: [],
  },
  restore: {
    ...{ args: ['-p', 'x'], override: '{}', service: 'web', network: 'n', alias: 'a' },
    ...{ root: repo, composeFile },
  },
  database: { kind: 'none' },
})

/** A lab that runs from the file `from`. */
async function running(t, from = LAB_COMPOSE_FILE) {
  const top = mkdtempSync(join(tmpdir(), 'kovo-lab-left-'))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const [repo, home] = [join(top, 'shop'), join(top, 'kovo-home')]
  mkdirSync(home)
  writeLab(repo, from)
  const project = labProjectName(repo)
  const { lab, engine } = engineWith(project, top)
  assert.deepEqual(await beginStart(engine, home, project, repo, from), { kind: 'begun' })
  const boot = composeFile =>
    labBoot(
      {
        ...{ cwd: repo, now: () => 0, sleep: async () => {} },
        platform: 'linux',
        runner: async () => ok(),
      },
      {
        ...{ repo, home, engine, composeFile, service: null, port: null, knownProjectId: null },
        ...{ learnBuildHosts: false, force: false, onProgress: () => {} },
        labSource: async () => assert.fail('nothing to start'),
        rpc: async method => assert.fail(method),
        enableLocalLab: async () => assert.fail('nothing to start'),
      },
    )
  return { repo, home, project, lab, engine, boot }
}

test('a boot with a lab file that is not there leaves the lab that runs from another file alone', async t => {
  const pc = await running(t)
  writeLabRecord(pc.home, pc.project, record(pc.repo, LAB_COMPOSE_FILE))
  const missing = await pc.boot('.kovo/lab.compose.yaml')
  assert.deepEqual(missing, {
    ...{ kind: 'lab_file_missing', said: '' },
    path: join(pc.repo, '.kovo/lab.compose.yaml'),
  })
  // Also a slip that leads out of the app.
  const outside = await pc.boot('../.kovo/lab.compose.yml')
  assert.equal(outside.kind, 'failed')
  assert.doesNotMatch(outside.hint, /Kovo stopped the lab/)
  assert.equal(pc.lab.running, true)
})

test('a lab stops when the file it was started with is gone, whatever file the boot names', async t => {
  const pc = await running(t, '.kovo/other.yml')
  // The last boot that completed used another file, which is still there.
  writeLab(pc.repo)
  writeLabRecord(pc.home, pc.project, record(pc.repo, LAB_COMPOSE_FILE))
  renameSync(join(pc.repo, '.kovo/other.yml'), join(pc.repo, '.kovo/new.yml'))
  const result = await pc.boot('.kovo/typo.yml')
  assert.equal(result.kind, 'lab_file_missing')
  assert.match(result.said, /its lab file \S+other\.yml is not there any more/)
  assert.equal(pc.lab.running, false)
})

/** Setup is finished, and its lab runs until something stops it. */
async function finished(t) {
  const h = harness(t)
  writeLab(h.repo)
  const project = labProjectName(h.repo)
  const { lab, engine, canStart } = engineWith(project, h.home)
  // Its first boot makes the container.
  Object.assign(lab, { running: false, there: false })
  const world = { restores: 0, boots: 0 }
  const start = async kind => {
    world[kind]++
    Object.assign(lab, { running: true, there: true })
    await beginStart(engine, h.home, project, h.repo, LAB_COMPOSE_FILE)
    writeLabRecord(h.home, project, record(h.repo, LAB_COMPOSE_FILE))
    return {
      ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
      ...{ services: [{ name: 'web', healthy: true }], blockedHosts: [], baseImageRegistries: [] },
      ...{ buildHosts: { kind: 'not_built' }, warnings: [] },
    }
  }
  Object.assign(h.setup, {
    labEngine: () => engine,
    labLive: async () => (lab.running ? { kind: 'live' } : { kind: 'down', reason: 'it exited' }),
    labBoot: () => start('boots'),
    labRestore: () => start('restores'),
  })
  const quiet = { runner: async () => ok() }
  const cli = (...args) => h.cli([...args, '--json'], quiet)
  const done = await cli('setup', '--skip-model-key', '--app-current')
  assert.equal(done.data.complete, true, done.stdout)
  Object.assign(world, { restores: 0, boots: 0 })
  return { ...h, h, quiet, cli, lab, world, project, canStart }
}

/** The answer says that the lab was stopped on purpose, and how to start it. */
function saysStopped(answer, status) {
  assert.equal(answer.envelope.status, status, answer.stdout)
  assert.match(answer.data.message, /stopped on purpose.*no fault/)
  assert.ok(answer.data.message.includes(LAB_BOOT))
  assert.equal(answer.data.complete, false)
  assert.deepEqual(
    [answer.data.next.kind, answer.data.next.step, answer.data.next.command],
    ['needs_human', 'lab_boot', LAB_BOOT],
  )
  assert.equal(answer.envelope.remediation[0].command, LAB_BOOT)
}

test('setup and a new start of Kovo leave a lab alone that the user stopped, until a boot', async t => {
  const pc = await finished(t)
  assert.equal((await pc.cli('lab', 'stop')).data.lab.kind, 'stopped')
  assert.equal(pc.canStart(), false)
  const status = await pc.cli('status')
  saysStopped(status, 'ok')
  assert.deepEqual(status.data.live, { kind: 'lab_stopped' })
  saysStopped(await pc.cli('setup'), 'needs_human')

  // After an update or a restart of the computer the start job brings Kovo back.
  let healthy = false
  const { startStack } = pc.setup
  pc.setup.checkHealth = async () => ({ ok: healthy, status: healthy ? 200 : 0 })
  pc.setup.startStack = async () => {
    healthy = true
    return startStack()
  }
  saysStopped(await pc.cli('setup'), 'needs_human')
  assert.equal(healthy, true)
  assert.deepEqual([pc.lab.running, pc.world], [false, { restores: 0, boots: 0 }])

  assert.equal((await pc.cli('lab', 'boot')).envelope.status, 'ok')
  assert.deepEqual([pc.world.boots, pc.canStart()], [1, true])
  assert.equal((await pc.cli('status')).data.complete, true)
  // From here on it is a lab like any other: one that a restart took away comes back.
  pc.lab.running = false
  assert.equal((await pc.cli('setup')).data.complete, true)
  assert.equal(pc.world.restores, 1)
})

/** `kovo lab boot` with a lab file that Kovo refuses. `wished`: whether the lab is wanted again by the time the boot has begun. */
function refusing(pc) {
  const hint = 'web mounts /etc of this computer. Fix it in .kovo/lab.compose.yml, then retry.'
  const wished = []
  pc.setup.labBoot = async () => {
    wished.push(!isStoppedByUser(pc.home, pc.project))
    return failed('validate', 'compose_file', [], hint)
  }
  return { hint, wished }
}
const ON_PURPOSE = /stopped on purpose|lab_stopped/

test('a boot of a stopped lab that Kovo refuses is told as that failure by status, with its remedy', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'stop')
  // Setup's lab step is open again.
  await pc.cli('setup', '--reset', '--skip-model-key', '--app-current')
  const { hint, wished } = refusing(pc)
  // Nobody asks for a start with a plan.
  await pc.cli('lab', 'boot', '--plan', '--service', 'web', '--port', '3000')
  saysStopped(await pc.cli('status'), 'ok')

  assert.equal((await pc.cli('lab', 'boot')).envelope.status, 'lab_boot_failed')
  assert.deepEqual(wished, [true], 'also when the command is ended from here on')
  const status = await pc.cli('status')
  assert.doesNotMatch(status.stdout, ON_PURPOSE)
  assert.equal(status.data.next.kind, 'failed')
  assert.ok(status.data.message.includes(hint), status.stdout)
  assert.equal(status.envelope.remediation[0].command, LAB_BOOT)
  assert.doesNotMatch((await pc.cli('setup')).stdout, ON_PURPOSE)
})

test('after a refused boot of a stopped lab a finished setup brings the lab of the last good boot back', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'stop')
  refusing(pc)
  assert.equal((await pc.cli('lab', 'boot')).envelope.status, 'lab_boot_failed')
  const status = await pc.cli('status')
  assert.doesNotMatch(status.stdout, ON_PURPOSE)
  assert.deepEqual(status.data.live, { kind: 'lab_down' })
  assert.equal(status.envelope.remediation[0].command, 'kovo setup --json')
  assert.equal((await pc.cli('setup')).data.complete, true)
  assert.deepEqual([pc.lab.running, pc.world.restores], [true, 1])
})

test('in a terminal setup asks, and starts the lab only after a yes', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'stop')
  const inTerminal = async answer => {
    const asked = []
    const ask = async question => {
      asked.push(question)
      return answer
    }
    const { stdout, stderr } = await pc.h.cli(['setup'], { ...pc.quiet, setup: { ask } })
    assert.equal(asked.length, 1, stdout + stderr)
    assert.match(asked[0], /You stopped the lab of .* Start it again\?/)
    return stdout + stderr
  }
  assert.match(await inTerminal(''), /stopped on purpose/)
  assert.deepEqual([pc.lab.running, pc.world.restores], [false, 0])
  assert.doesNotMatch(await inTerminal('y'), /stopped on purpose/)
  assert.deepEqual([pc.lab.running, pc.world.restores], [true, 1])
  assert.equal((await pc.cli('status')).data.complete, true)
})

test('a stop says before and after it what it loses, and only then', async t => {
  const pc = await finished(t)
  const kept = record(pc.repo, LAB_COMPOSE_FILE)
  // Before Kovo saved the emulator's data, its service had the volume of the program alone.
  const unsaved = { volumes: [{ source: 'kovo-firestore-emulator' }] }
  const saved = emulatorService({}, 'demo-app')
  const cache = { service: 'cache', keeps: 'memory', refill: 'none' }
  const db = { service: 'db', keeps: 'unsure', refill: 'by_command' }
  const forgetful = { kind: 'forgetful', places: [], copies: 'unknown', stores: [cache, db] }
  const withFirestore = emulator => ({
    ...kept,
    restore: {
      ...kept.restore,
      override: JSON.stringify({ services: { 'kovo-firestore-emulator': emulator } }),
    },
  })
  for (const [lab, lost] of [
    [withFirestore(unsaved), /Firestore \(Google's emulator keeps nothing/],
    [{ ...kept, database: forgetful }, /the data of cache \(it is in memory only\)/],
    [withFirestore(saved), null],
    [kept, null],
  ]) {
    pc.lab.running = true
    writeLabRecord(pc.home, pc.project, lab)
    const { data, stderr } = await pc.cli('lab', 'stop')
    assert.equal(data.lab.kind, 'stopped')
    if (lost === null) {
      assert.match(data.message, /^Stopped the lab\. Its containers and data were kept\./)
      assert.doesNotMatch(stderr, /loses/)
      continue
    }
    assert.match(stderr, new RegExp(`^Stopping the lab of .* loses .*${lost.source}`, 'm'))
    assert.match(
      data.message,
      new RegExp(`other data were kept, but this is lost: .*${lost.source}`),
    )
    assert.doesNotMatch(data.message, /containers and data were kept|data of db/)
  }
})

test('a lab that was down when the user stopped it does not come back either', async t => {
  const pc = await finished(t)
  pc.lab.running = false
  markStoppedByDown(pc.home, pc.project, pc.repo)
  const stopped = await pc.cli('lab', 'stop')
  assert.equal(stopped.data.lab.kind, 'not_running')
  assert.match(stopped.data.message, /Nothing starts it by itself/)
  assert.ok(!existsSync(join(pc.home, 'labs', `${pc.project}.stopped-by-down`)))
  saysStopped(await pc.cli('setup'), 'needs_human')
  assert.equal(pc.world.restores, 0)
})

test('setup asks before it starts a stopped lab of an app that is chosen again', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'stop')
  await pc.cli('setup', '--reset', '--skip-model-key', '--app-current').then(answer => {
    saysStopped(answer, 'needs_human')
  })
  saysStopped(await pc.cli('status'), 'ok')
  assert.deepEqual(pc.world, { restores: 0, boots: 0 })
  assert.equal((await pc.cli('lab', 'boot')).envelope.status, 'ok')
  assert.equal((await pc.cli('setup')).data.complete, true)
})

test('stopping an app that has no lab yet does not keep setup from booting its first one', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'down')
  assert.match(
    (await pc.cli('lab', 'stop')).data.message,
    /^No lab was running for this app\. Lab folder/,
  )
  assert.equal(isStoppedByUser(pc.home, pc.project), false)
})

test('the JSON files that people write for Kovo may start with a byte-order mark', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-bom-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const manifest = join(repo, '.kovo/lab.json')
  const lab = JSON.stringify({ buildHosts: ['downloads.example.com'] })
  writeFileSync(manifest, BOM + lab)
  assert.deepEqual(readLabManifest(repo).buildHosts, {
    kind: 'recorded',
    hosts: ['downloads.example.com'],
  })
  assert.deepEqual(
    writeLabManifest(repo, current => ({ kind: 'next', manifest: { ...current, notCovered: [] } })),
    { kind: 'written' },
  )
  // `>` of Windows PowerShell.
  writeFileSync(manifest, Buffer.from(BOM + lab, 'utf16le'))
  assert.match(readLabManifest(repo).reason, /not saved as UTF-8.*Set-Content -Encoding utf8/)

  const seed = join(repo, '.kovo/emulate.config.json')
  writeFileSync(seed, `${BOM}{"github":{"port":4001}}`)
  assert.deepEqual(readSeed(repo), { kind: 'seed', seed: { github: { port: 4001 } } })
  // The stand-ins read the same file in their container. This one gets past the JSON to what is wrong in it.
  writeFileSync(seed, `${BOM}[]`)
  const argv = ['start', '--seed', seed, '--service', 'github']
  await assert.rejects(
    startLayer({ argv, emulateCommand: ['none'], tlsFile: null, log: () => {} }),
    /is not a JSON object/,
  )

  const session = '{"cookies":[],"origins":[]}'
  const ctx = { cwd: repo, readTextFile: () => BOM + session }
  assert.equal(readStorageState(ctx, 'state.json'), session)
})
