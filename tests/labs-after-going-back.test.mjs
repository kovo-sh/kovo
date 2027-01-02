/**
 * After `kovo upgrade --back` an older Kovo starts the labs. It does not know how this one holds a lab that rests, so Docker would refuse
 * each start. So the way back gives the containers of each lab the limits, networks and restart policies of its lab file again, when
 * Kovo knows that the folder is still the lab's own. The others stay held, and the answer names them.
 * Until the server of this version has worked once, a lab without a start record is still the older Kovo's: a start that fails, or
 * `--back` after one that was cut off, leaves it as it was before the update. After an update that worked, such a lab goes back as it
 * was while its folder is the same one; else the question before the way back names it, with the command that settles it.
 * The real command and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`; the last case runs on a real Docker.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labsLetGo, recordStart, rememberLabFolder } from '../packages/cli/src/lab-folders.mjs'
import {
  beginStart,
  giveLabsBack,
  letLabsGo,
  startOnlyThroughKovo,
} from '../packages/cli/src/lab-stop.mjs'
import { isUnproven } from '../packages/cli/src/server-worked.mjs'
import * as setup from '../packages/cli/src/setup-state.mjs'
import { writeState } from '../packages/cli/src/stack-files.mjs'
import { defaultRunner, readState } from '../packages/cli/src/util.mjs'
import { installSource, serverPin } from '../packages/cli/src/version.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { LOCK, NONE, POLICIES } from './helpers/lab-docker.mjs'
import { withJobs } from './helpers/lab-jobs.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { strangerOwned } from './helpers/owner-labels.ts'

const MB = 1024 * 1024
const OLDER = { kind: 'release', tag: 'v0.0.5' }
const ok = stdout => ({ code: 0, stdout, stderr: '' })
const LOOKS = / (ps|inspect|version|info|volume ls|--version|--list|status) ?/
const back = pc => pc.cli('upgrade', '--back', '--yes', '--json')

/**
 * Kovo 0.0.5 was updated to this one, which changed the database, unless `form` says otherwise. The labs: `shop` runs, `rest` rests,
 * `desk` has no start record, and at the path of `swapped` is another folder than at its last start.
 */
async function computer(t, system, form = 8) {
  const pc = await labComputer(t, SYSTEMS[system].make)
  const more = name => {
    const repo = join(pc.shop, '..', name)
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    const project = labProjectName(repo)
    pc.labs.up(project, 256 * MB)
    pc.lab(repo)
    recordStart(pc.home, project, repo, LAB_COMPOSE_FILE)
    return { repo, project }
  }
  const [rest, swapped] = [more('rest'), more('swapped')]
  for (const repo of [pc.desk, rest.repo, swapped.repo]) {
    const stopped = await pc.cli('lab', 'stop', '--app-folder', repo, '--json')
    assert.equal(stopped.code, 0, stopped.said)
  }
  renameSync(swapped.repo, `${swapped.repo}-before`)
  mkdirSync(join(swapped.repo, '.kovo'), { recursive: true })
  writeFileSync(join(swapped.repo, LAB_COMPOSE_FILE), 'services: {}\n')
  writeState(pc.home, { tag: 'v9', formerServers: { from: null, byForm: { 7: OLDER } } })
  return { ...pc, rest, swapped, data: withDatabase(pc, form) }
}

/** Kovo's server has its database in this form, and each command can be cut off. */
function withDatabase(pc, form) {
  const { world } = pc
  const data = { form, copy: form === 7 ? null : { form: 7, madeAt: Date.UTC(2026, 11, 30) } }
  /** `left`: how many more commands Kovo gets to before it is cut off; `ran`: those it got to. */
  Object.assign(world, { left: Infinity, ran: [] })
  const { runner } = world
  world.runner = async (cmd, args, options) => {
    world.ran.push([cmd, ...args].join(' '))
    if (world.left-- <= 0) return { code: 1, stdout: '', stderr: 'this Kovo has ended' }
    if (args.includes('run') && args.at(-1) === 'look')
      return ok(`${JSON.stringify({ kind: 'database', refusal: null, ...data })}\n`)
    if (args.includes('run') && args.at(-1) === 'back') {
      Object.assign(data, { form: 7, copy: data.older ?? null, older: null })
      return ok('{"kind":"back","form":7,"kept":"kovo.sqlite.newer-form-8.at"}\n')
    }
    // A server that ends again and again, without a word about its database.
    if (args.includes('{{json .State}}'))
      return ok('{"Running":true,"Restarting":true,"StartedAt":"2026-12-31T00:00:00Z"}\n')
    if (args.includes('stop') && args.at(-1) === 'kovo-kovo-1') return ok('')
    return runner(cmd, args, options)
  }
  // The restore of a lab is no process of its own here.
  withJobs(pc)
  return data
}

/** What Docker has of a lab: its restart policies, and whether anything of the hold is there. */
function stands(pc, project) {
  const containers = pc.labs.look(project)
  assert.equal(containers.length, 4)
  const isHeld = containers.map(one => LOCK in one.networks || one.swap === 1)
  for (const one of containers) assert.ok('lab' in one.networks)
  const limits = containers.map(one => one.swap)
  return { policies: pc.labs.policies(project), isHeld, limits }
}
const free = swap => ({
  policies: POLICIES,
  isHeld: Array(4).fill(false),
  limits: Array(4).fill(swap),
})
const HELD = { policies: NONE, isHeld: Array(4).fill(true), limits: Array(4).fill(1) }

/** The older Kovo can start the two labs of which Kovo knows the folder, and no other one. */
function readyForOlder(pc, said) {
  assert.deepEqual(stands(pc, pc.shopProject), free(-1), said)
  assert.deepEqual(stands(pc, pc.rest.project), free(512 * MB), said)
  assert.deepEqual(stands(pc, pc.deskProject), HELD, said)
  assert.deepEqual(stands(pc, pc.swapped.project), HELD, said)
}

/** The answer names the two that stay held, each with the command that starts it, and no command that deletes a lab. */
function namesHeld(pc, message) {
  for (const repo of [pc.desk, pc.swapped.repo]) {
    assert.match(message, new RegExp(`The lab of ${repo} stays off, because Kovo cannot tell`))
    // Kovo knows that the folder of the second is another one, so a boot of that asks nothing.
    const boot = repo === pc.desk ? sameApp(repo) : `kovo lab boot --repo ${repo} --json`
    assert.ok(message.includes(`\`${boot}\``), message)
  }
  for (const repo of [pc.shop, pc.rest.repo]) assert.ok(!message.includes(repo), message)
  assert.doesNotMatch(message, /lab down/)
}

for (const system of ['macOS', 'Windows']) {
  test(`${system}: after kovo upgrade --back an older Kovo can start the labs whose folder is still their own, and the others are named`, async t => {
    const pc = await computer(t, system)
    const { envelope, said } = await back(pc)
    assert.equal(envelope.status, 'ok', said)
    readyForOlder(pc, said)
    const { message } = envelope.data
    namesHeld(pc, message)
    // On Windows the machine has to end, elsewhere the lab that ran goes on.
    assert.equal(pc.labs.runs(pc.shopProject), system !== 'Windows')
    assert.match(
      message,
      /when you are sure .*, while Kovo runs: `\S.* exec kovo-kovo-1 rm \/data\/kovo\.sqlite\.newer-form-8\.at`/i,
    )

    const twice = (await back(pc)).envelope
    namesHeld(pc, twice.data.message)
    assert.equal(twice.status, system === 'Windows' ? 'ok' : 'error', 'elsewhere nothing is left')
    readyForOlder(pc)
  })

  test(`${system}: kovo upgrade --back is cut off before any of its commands: --back goes on, or this version holds its resting labs again`, async t => {
    const counted = await computer(t, system)
    counted.world.ran = []
    assert.equal((await back(counted)).envelope.status, 'ok')
    const { ran } = counted.world
    // Up to there nothing of the labs has changed, and the database is the one of this version. Before a command that only looks,
    // everything is as before the next one that changes something.
    const first = ran.findIndex(command => command.endsWith(' back')) + 1
    const steps = ran.flatMap((command, i) => (i < first || LOOKS.test(command) ? [] : [i]))
    assert.ok(steps.length >= 11, ran.slice(first).join('\n'))
    for (const left of steps) {
      const at = `before ${ran[left]}`
      const cut = async () => {
        const pc = await computer(t, system)
        pc.world.left = left
        await back(pc)
        assert.equal(pc.data.form, 7)
        pc.world.left = Infinity
        return pc
      }
      const startsThis = async pc => {
        const up = await pc.cli('up', '--no-wait', '--json')
        assert.equal(up.code, 0, `${at}: ${up.said}`)
        for (const project of [pc.rest.project, pc.deskProject, pc.swapped.project])
          assert.deepEqual(stands(pc, project), HELD, at)
        assert.deepEqual(labsLetGo(pc.home), [], at)
        assert.ok(pc.labs.runs(pc.shopProject), `${at}: the lab that ran comes back`)
      }
      await startsThis(await cut())
      const pc = await cut()
      const again = await back(pc)
      readyForOlder(pc, `${at}: ${again.said}`)
      namesHeld(pc, again.envelope.data.message)
      await startsThis(pc)
    }
  })
}

test('an update that left the database alone is taken back too, while it holds a lab that the version before could start', async t => {
  const pc = await computer(t, 'macOS', 7)
  const { envelope, said } = await back(pc)
  assert.equal(envelope.status, 'ok', said)
  readyForOlder(pc, said)
  assert.doesNotMatch(envelope.data.message, /newer database/)
})

/** This version starts after an update that left the database alone, and its server does not become healthy. */
async function sickUpdate(t) {
  const pc = await computer(t, 'macOS', 7)
  writeState(pc.home, { formerServers: { from: 7, byForm: { 7: OLDER } } })
  return { ...pc, up: () => pc.cli('up', '--timeout', '1', '--json') }
}

test('when Docker does not list the labs, neither --back nor a failed update says that the version before is enough', async t => {
  const pc = await sickUpdate(t)
  const { runner } = pc.world
  let isBroken = true
  pc.world.runner = async (cmd, args, options) =>
    isBroken && / volume ls .*label=/.test([cmd, ...args].join(' '))
      ? { code: 1, stdout: '', stderr: 'the volumes are locked' }
      : runner(cmd, args, options)
  for (const run of [pc.up, () => back(pc)]) {
    const { envelope, said } = await run()
    assert.equal(envelope.status, 'error', said)
    const { message } = envelope.data
    assert.match(
      message,
      /could not check whether the version before can start the labs: .*the volumes are locked/,
    )
    assert.doesNotMatch(message, /needs no more|as it is|To install/)
    assert.match(said, /kovo upgrade --back/)
  }
  assert.deepEqual(stands(pc, pc.rest.project), HELD)
  isBroken = false
  const { envelope, said } = await back(pc)
  assert.equal(envelope.status, 'ok', said)
  readyForOlder(pc, said)
})

test('--back that makes a lab ready also says that the log of the database does not fit on the disk', async t => {
  const pc = await sickUpdate(t)
  Object.assign(pc.data, { refusal: 'The disk is too full.', logFits: false })
  const { envelope, said } = await back(pc)
  assert.equal(envelope.status, 'ok', said)
  assert.match(
    envelope.data.message,
    /No version of Kovo opens the database as it is now before its disk has room/,
  )
})

test('when Docker does not show one lab, a failed update names --back first, which can still make that lab ready', async t => {
  const pc = await sickUpdate(t)
  const { runner } = pc.world
  const ids = pc.labs.look(pc.rest.project).map(({ id }) => id)
  let asked = 0
  pc.world.runner = async (cmd, args, options) => {
    if (!args.includes('inspect') || !args.some(word => ids.includes(word)))
      return runner(cmd, args, options)
    asked += 1
    return { code: 1, stdout: '', stderr: 'the layer is locked' }
  }
  for (const refusal of [null, 'The disk is too full for that update.']) {
    pc.data.refusal = refusal
    const { envelope, said } = await pc.up()
    assert.equal(envelope.status, 'error', said)
    const [first] = commandsOf(envelope)
    assert.match(first, /^kovo upgrade --back/, said)
  }
  assert.ok(asked > 0)
  assert.deepEqual(stands(pc, pc.rest.project), HELD)
})

test('a failed update names the labs that stay held, also when --back has nothing to do', async t => {
  const pc = await sickUpdate(t)
  for (const project of [pc.shopProject, pc.rest.project]) pc.labs.remove(project)
  const { envelope, said } = await pc.up()
  assert.equal(envelope.status, 'error', said)
  const { message } = envelope.data
  assert.match(
    message,
    /did not change Kovo's database, so the version before can open it as it is\. To install/,
  )
  assert.doesNotMatch(message, /needs no more/)
  namesHeld(pc, message)
  const [install] = commandsOf(envelope)
  assert.ok(install !== undefined && !install.includes('--back'), said)
  // A long message is cut at its end: the labs come after the advice.
  assert.match(message, /Inspect `kovo logs.* stays off, because/)

  // The same when the new server refused the update.
  pc.data.refusal = 'The disk is too full for that update.'
  const refused = (await pc.up()).envelope
  assert.match(
    refused.data.message,
    /too full for that update\. Until .* nothing lost, .* To install/,
  )
  namesHeld(pc, refused.data.message)
  const named = commandsOf(refused)
  assert.ok(named.length > 0 && !named.some(line => line.includes('--back')), named.join('\n'))
})

test('a lab that the version before started goes on when this one comes back, and one that Docker started by itself stops', async t => {
  for (const isOlderBack of [true, false]) {
    const pc = await computer(t, 'macOS')
    assert.equal((await back(pc)).envelope.status, 'ok')
    if (isOlderBack) {
      const file = join(pc.home, 'kovo-cli.json')
      const state = { ...JSON.parse(readFileSync(file, 'utf8')), cliVersion: '0.0.5' }
      writeFileSync(file, JSON.stringify(state))
    }
    pc.labs.restart()
    assert.ok(pc.labs.runs(pc.rest.project), 'by its policy `always`')
    const up = await pc.cli('up', '--no-wait', '--json')
    assert.equal(up.code, 0, up.said)
    assert.equal(pc.labs.runs(pc.rest.project), isOlderBack)
    const news = up.envelope.warnings.filter(({ message }) => message.includes(pc.rest.repo))
    assert.deepEqual(
      news.map(({ code }) => code),
      isOlderBack ? [] : ['lab_stopped'],
    )
    assert.deepEqual(labsLetGo(pc.home), [])
  }
})

test('a lab that Docker does not let go is named and stays held, and the others are ready', async t => {
  const pc = await computer(t, 'macOS')
  Object.assign(pc.labs.world, { update: 'refuses', only: pc.rest.project })
  const { envelope, said } = await back(pc)
  assert.equal(envelope.status, 'ok', said)
  assert.ok(envelope.data.message.includes(`The lab of ${pc.rest.repo} is not ready`), said)
  assert.match(envelope.data.message, /no space left/)
  assert.deepEqual(stands(pc, pc.shopProject), free(-1))
  assert.deepEqual(stands(pc, pc.rest.project), HELD)

  pc.labs.world.update = null
  assert.equal((await back(pc)).envelope.status, 'ok')
  readyForOlder(pc)
})

const AT = '2026-12-31T00:00:00.000Z'
/**
 * Setup is done, a sign-in at another provider failed since, and the file of the model's key is lost: that is nothing of an update that
 * leaves the database alone. Gives what reads the notes of setup.
 */
function withLostKey(pc) {
  Object.assign(pc.data, { modelKey: 'missing', modelsWithKey: [] })
  const fresh = setup.initialSetupState(0)
  const done = setup.SETUP_STEPS.map(step => [step, { status: 'done', at: AT, details: {} }])
  setup.saveSetupState(pc.home, {
    ...{ ...fresh, app: { kind: 'repo', path: pc.desk }, steps: Object.fromEntries(done) },
    signInFailure: { stage: 'key_check', reason: 'refused', at: AT, provider: 'deepinfra' },
  })
  return () => readFileSync(join(pc.home, 'setup-state.json'), 'utf8')
}

/** Docker gives no lab back what the hold took, as long as it `refuses`. */
function withRefusal(pc) {
  const { runner } = pc.world
  pc.world.refuses = true
  pc.world.runner = async (cmd, args, options) => {
    const isBack = args.includes('--memory-swap') && args[args.indexOf('--memory-swap') + 1] !== '1'
    if (isBack && pc.world.refuses) return { code: 1, stdout: '', stderr: 'no space left' }
    return runner(cmd, args, options)
  }
}

/** The server of the update became healthy, or not; or an older command line has left no record of its start. */
for (const update of ['healthy', 'sick', 'not on record'])
  test(`an update that left the database alone is taken back in two tries: neither speaks of a key or changes setup's notes (${update})`, async t => {
    const pc =
      update === 'not on record' ? await computer(t, 'macOS', 7) : await justInstalled(t, 'rests')
    withRefusal(pc)
    pc.world.healthy = update === 'healthy'
    if (update !== 'not on record') await pc.up()
    pc.world.healthy = false
    const notes = withLostKey(pc)
    const before = notes()
    for (const isReady of [false, false, true]) {
      pc.world.refuses = !isReady
      const { envelope, said } = await back(pc)
      assert.equal(envelope.status, 'ok', said)
      assert.equal(/ is not ready .* run `kovo upgrade --back/.test(said), !isReady, said)
      assert.match(said, /To install Kovo v0\.0\.5, run/)
      assert.doesNotMatch(said, /key of your AI|newer database|kovo setup/)
      assert.equal(notes(), before)
      assert.equal(isUnproven(readState(pc.home)), false, 'it is taken back')
    }
    const { halfBack, server, servers } = readState(pc.home)
    assert.deepEqual([halfBack, server], [null, null])
    assert.ok(!servers.some(({ pin }) => isDeepStrictEqual(pin, serverPin(installSource()))))
  })

test('an update that left the database alone is taken back, cut off before any of its commands: once more it says and leaves the same', async t => {
  const updated = async () => {
    const pc = await justInstalled(t, 'rests')
    pc.world.healthy = true
    assert.equal((await pc.up()).envelope.status, 'ok')
    pc.world.healthy = false
    return { ...pc, notes: withLostKey(pc) }
  }
  const left = ({ home, homedir, notes }) => {
    const { updatedAt: _, ...state } = readState(home)
    return JSON.stringify([state, notes()]).replaceAll(homedir, '~')
  }
  const whole = await updated()
  whole.world.ran = []
  const { message } = (await back(whole)).envelope.data
  assert.doesNotMatch(message, /key of your AI/)
  const { ran } = whole.world
  const steps = ran.flatMap((command, i) => (LOOKS.test(command) ? [] : [i]))
  assert.ok(steps.length > 3, ran.join('\n'))
  for (const step of steps) {
    const pc = await updated()
    pc.world.left = step
    await back(pc)
    pc.world.left = Infinity
    const again = await back(pc)
    assert.equal(again.envelope.data.message, message, `before ${ran[step]}`)
    assert.equal(left(pc), left(whole), `before ${ran[step]}`)
  }
})

/** 0.0.4 was updated to 0.0.5 and that to this one. Each changed the database, and nobody saw 0.0.5 or this one work. */
async function twoUpdates(t, system) {
  const pc = await computer(t, system)
  pc.data.older = { form: 6, madeAt: Date.UTC(2026, 11, 29), since: 'nothing' }
  const own = serverPin(installSource())
  const run = (pin, reads, form) => ({ pin, reads, form, at: null, known: 'opened' })
  writeState(pc.home, {
    ...{ tag: own.tag, worked: null, server: { pinned: own, running: {} } },
    formerServers: { from: null, byForm: {} },
    servers: [run({ kind: 'release', tag: 'v0.0.4' }, 6, null), run(OLDER, 7, 6), run(own, 8, 7)],
  })
  return pc
}

/** `--back` without a yes does what is left of this update. Only the one after it asks about the copy of the update before. */
async function finishesThenAsks(pc) {
  const ask = () => pc.cli('upgrade', '--back', '--json')
  const rest = await ask()
  assert.equal(rest.envelope.status, 'ok', rest.said)
  assert.match(rest.envelope.data.message, /To install Kovo v0\.0\.5, .* once more: it asks first/)
  readyForOlder(pc, rest.said)
  assert.equal(pc.data.form, 7)
  const next = await ask()
  assert.equal(next.envelope.status, 'needs_human', next.said)
  assert.match(next.envelope.data.message, /before the update from Kovo v0\.0\.4/)
}

for (const system of ['macOS', 'Windows'])
  test(`${system}: --back once more after the sandbox was not ready does only that, also with a copy from the update before`, async t => {
    const pc = await twoUpdates(t, system)
    const { runner } = pc.world
    let isBroken = true
    pc.world.runner = async (cmd, args, options) =>
      isBroken && pc.data.form === 7 && args.at(-1).startsWith('{{.Label ')
        ? { code: 1, stdout: '', stderr: 'the labs are locked' }
        : runner(cmd, args, options)
    for (let i = 0; i < 2; i += 1) {
      const { envelope, said } = await back(pc)
      assert.equal(envelope.status, 'error', said)
      assert.match(envelope.data.message, /the labs are locked.* Go back once more before/)
      assert.equal(pc.data.form, 7, 'a yes for this update is none for the one before')
    }
    isBroken = false
    await finishesThenAsks(pc)
  })

test('--back once more for a lab that was not ready does not take back the update before', async t => {
  const pc = await twoUpdates(t, 'macOS')
  Object.assign(pc.labs.world, { update: 'refuses', only: pc.rest.project })
  const { envelope, said } = await back(pc)
  assert.equal(envelope.status, 'ok', said)
  assert.match(envelope.data.message, /is not ready .* To make it ready, run/)
  assert.doesNotMatch(envelope.data.message, /once more: it asks first/)
  pc.labs.world.update = null
  await finishesThenAsks(pc)
})

test('--back once more finishes also when the labs need nothing any more, and a start of this version ends what was left', async t => {
  for (const isStarted of [false, true]) {
    const pc = await twoUpdates(t, 'macOS')
    assert.equal((await back(pc)).envelope.status, 'ok')
    // Cut off after the last lab was let go.
    writeState(pc.home, { halfBack: 7 })
    if (!isStarted) {
      await finishesThenAsks(pc)
      continue
    }
    const up = await pc.cli('up', '--no-wait', '--json')
    assert.equal(up.code, 0, up.said)
    assert.equal(readState(pc.home).halfBack, null)
  }
})

/**
 * Kovo 0.0.5 runs, with the lab of `desk`, which has no start record, and this version has just been installed. `state` is what 0.0.5
 * left of that lab: it runs, it is off, or it is off and that version had taken its policies and locked it.
 */
async function justInstalled(t, state, system = 'macOS') {
  const pc = await labComputer(t, SYSTEMS[system].make)
  pc.labs.remove(pc.deskProject)
  pc.labs.up(pc.deskProject, 256 * MB)
  if (state === 'locked') {
    await startOnlyThroughKovo(pc.labs.engine, pc.home, pc.deskProject)
    for (const { id } of pc.labs.look(pc.deskProject))
      await pc.labs.engine.docker(['update', '--memory-swap', String(512 * MB), id])
  }
  if (state !== 'runs') pc.labs.stop(pc.deskProject)
  writeState(pc.home, { tag: OLDER.tag, server: { pinned: OLDER, running: {} } })
  const data = withDatabase(pc, 7)
  /** What Docker has of the lab but for whether it runs. */
  const lab = () => pc.labs.look(pc.deskProject).map(({ state: _, ...settings }) => settings)
  return { ...pc, data, lab, lab2: pc.lab, up: () => pc.cli('up', '--timeout', '1', '--json') }
}

for (const system of ['macOS', 'Windows'])
  for (const state of ['runs', 'rests', 'locked'])
    test(`${system}: an update whose server never becomes healthy leaves a lab of the version before as it was (${state})`, async t => {
      const pc = await justInstalled(t, state, system)
      const before = pc.lab()
      for (const command of ['up', 'upgrade']) {
        pc.labs.changes.length = 0
        const { envelope, said } = await pc.cli(command, '--timeout', '1', '--json')
        assert.equal(envelope.status, 'error', said)
        assert.match(envelope.data.message, /did not become healthy/)
        assert.ok(pc.labs.changes.length > 0, 'it was held meanwhile')
        assert.deepEqual(pc.lab(), before, command)
        assert.equal(pc.labs.runs(pc.deskProject), state === 'runs')
        assert.ok(!said.includes(pc.desk), said)
        if (system === 'macOS')
          assert.match(envelope.data.message, /needs no more than .* To install Kovo v0\.0\.5, run/)
      }
      const again = await back(pc)
      assert.equal(again.envelope.status, system === 'Windows' ? 'ok' : 'error', again.said)
      assert.ok(!again.said.includes(pc.desk), again.said)
      assert.deepEqual(pc.lab(), before)
    })

test('an update that fails before its server starts leaves the labs as they were too', async t => {
  const pc = await justInstalled(t, 'rests')
  const before = pc.lab()
  const { runner } = pc.world
  pc.world.runner = async (cmd, args, options) =>
    args.includes('up') && args.includes('-d')
      ? { code: 1, stdout: '', stderr: 'no such image' }
      : runner(cmd, args, options)
  assert.equal((await pc.up()).envelope.status, 'error')
  assert.deepEqual(pc.lab(), before)
})

for (const state of ['runs', 'rests'])
  test(`an update is cut off before any of its commands: --back, or a second try that fails, leaves the lab as it was (${state})`, async t => {
    const counted = await justInstalled(t, state)
    await counted.up()
    const { ran } = counted.world
    const steps = ran.flatMap((command, i) => (LOOKS.test(command) ? [] : [i]))
    const first = steps.find(i => ran[i].includes(counted.deskProject))
    assert.ok(first !== undefined && steps.at(-1) > first, ran.join('\n'))
    const cuts = steps
      .filter(i => i >= first)
      .flatMap(left => [back, pc => pc.up()].map(then => ({ left, then })))
    await Promise.all(
      cuts.map(async ({ left, then }) => {
        const pc = await justInstalled(t, state)
        const before = pc.lab()
        pc.world.left = left
        await pc.up()
        pc.world.left = Infinity
        const { said } = await then(pc)
        assert.deepEqual(pc.lab(), before, `before ${ran[left]}: ${said}`)
        assert.ok(!said.includes(pc.desk), said)
        // Cut off at the look at the database, nobody wrote down which version it was.
        assert.match(said, /To install Kovo v0\.0\.5, run|Install the version you had before/)
      }),
    )
  })

test('once a later try works, the lab is held as after an update that worked at once, and asked about as often', async t => {
  const outcome = async fails => {
    const pc = await justInstalled(t, 'rests')
    if (fails) assert.equal((await pc.up()).envelope.status, 'error')
    pc.world.healthy = true
    const { envelope, said } = await pc.up()
    assert.equal(envelope.status, 'ok', said)
    assert.deepEqual(stands(pc, pc.deskProject), HELD)
    assert.deepEqual(readState(pc.home).worked, serverPin(installSource()))
    // From here on a start that fails is no failed update.
    pc.world.healthy = false
    const later = await pc.up()
    assert.equal(later.envelope.status, 'error', later.said)
    assert.deepEqual(stands(pc, pc.deskProject), HELD)
    return envelope.warnings.map(({ code, message }) => [code, message.replaceAll(pc.homedir, '~')])
  }
  const atOnce = await outcome(false)
  assert.equal(atOnce.filter(([code]) => code === 'lab_stays_off').length, 1)
  assert.deepEqual(await outcome(true), atOnce)
})

test('a lab that this version has started in an update that fails is its own: with another folder at its path it stays held, and is named', async t => {
  const pc = await justInstalled(t, 'rests')
  await pc.up()
  const { engine } = pc.labs
  await beginStart(engine, pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
  pc.labs.up(pc.deskProject)
  assert.equal((await pc.cli('lab', 'stop', '--app-folder', pc.desk, '--json')).code, 0)
  renameSync(pc.desk, `${pc.desk}-before`)
  mkdirSync(join(pc.desk, '.kovo'), { recursive: true })
  for (const run of [pc.up, () => back(pc)]) {
    const { envelope, said } = await run()
    assert.equal(envelope.status, 'error', said)
    assert.match(envelope.data.message, new RegExp(`The lab of ${pc.desk} stays off`))
    assert.match(envelope.data.message, /Start it only with this version/)
    assert.doesNotMatch(said, /the version before cannot start it/)
    assert.deepEqual(stands(pc, pc.deskProject), HELD)
  }
})

test('a lab that Docker does not give back after a failed update is not called ready, and --back gives it back', async t => {
  const pc = await justInstalled(t, 'rests')
  const before = pc.lab()
  withRefusal(pc)
  const { envelope, said } = await pc.up()
  assert.match(envelope.data.message, /cannot start the labs .* run `kovo upgrade --back`/, said)
  assert.notDeepEqual(pc.lab(), before)
  pc.world.refuses = false
  assert.equal((await back(pc)).envelope.status, 'ok')
  assert.deepEqual(pc.lab(), before)
})

/** An update that changed the database and worked. The version before had the lab of `desk`, and with `two` that of `other` too. */
async function goodUpdate(t, state, { system = 'macOS', two = false } = {}) {
  const pc = await justInstalled(t, state, system)
  if (two) pc.labs.stop(pc.lab2(pc.other))
  const before = pc.lab()
  pc.world.healthy = true
  const { envelope, said } = await pc.up()
  assert.equal(envelope.status, 'ok', said)
  Object.assign(pc.data, { form: 8, copy: { form: 7, madeAt: Date.UTC(2026, 11, 30) } })
  pc.world.healthy = false
  /** `--back` without a yes: it stops no server, lab or machine, and leaves the database and the labs as they are. */
  const asks = async (...flags) => {
    const [ran, changes] = [pc.world.ran.length, pc.labs.changes.length]
    const answer = await pc.cli('upgrade', '--back', ...flags)
    const did = pc.world.ran.slice(ran).filter(command => / stop | back$|--terminate/.test(command))
    assert.deepEqual([...did, ...pc.labs.changes.slice(changes)], [])
    assert.match(answer.said, /Kovo has changed nothing yet/)
    return answer
  }
  return { ...pc, before, asks }
}
const commandsOf = ({ remediation }) => remediation.map(({ command }) => command)
const sameApp = repo => `kovo lab boot --repo ${repo} --same-app --json`
const ALL_THE_SAME = 'kovo upgrade --back --yes --json'
/** Another folder is at the path of the lab from now on. */
function swap(repo) {
  renameSync(repo, `${repo}-before`)
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
}

for (const system of ['macOS', 'Windows'])
  for (const state of ['runs', 'rests'])
    test(`${system}: after an update that worked, a lab whose folder stayed the same goes back as it was, and nothing is asked about it (${state})`, async t => {
      const pc = await goodUpdate(t, state, { system })
      const { envelope, said } = await pc.asks('--json')
      assert.equal(envelope.status, 'needs_human', said)
      assert.deepEqual(commandsOf(envelope), [ALL_THE_SAME])
      assert.ok(!said.includes(pc.desk), said)
      const gone = await back(pc)
      assert.equal(gone.envelope.status, 'ok', gone.said)
      assert.ok(!gone.said.includes(pc.desk), gone.said)
      assert.deepEqual(pc.lab(), pc.before)
    })

for (const system of ['macOS', 'Windows'])
  test(`${system}: kovo upgrade --back names a lab that would stay off before the yes, with the command that settles it first`, async t => {
    const pc = await goodUpdate(t, 'rests', { system })
    swap(pc.desk)
    const { envelope, said } = await pc.asks('--json')
    assert.equal(envelope.status, 'needs_human', said)
    assert.deepEqual(commandsOf(envelope), [sameApp(pc.desk), ALL_THE_SAME])
    assert.match(envelope.data.message, /Before you go back, settle .* Then go back again/)
    assert.match(envelope.data.message, /This puts Kovo's database back/)
    const plain = await pc.asks()
    for (const words of [`The lab of ${pc.desk} would stay off`, sameApp(pc.desk)])
      assert.ok(plain.said.includes(words), plain.said)
    assert.doesNotMatch(said + plain.said, /the version before cannot start it/)

    // All the same: the lab stays held, and the answer names it.
    const gone = await back(pc)
    assert.equal(gone.envelope.status, 'ok', gone.said)
    assert.match(gone.envelope.data.message, new RegExp(`The lab of ${pc.desk} stays off`))
    assert.ok(gone.envelope.data.message.includes(`\`${sameApp(pc.desk)}\``), gone.said)
    assert.deepEqual(stands(pc, pc.deskProject), HELD)
  })

test('a lab that runs is named before the yes where going back stops it, when an earlier update did not write down its folder', async t => {
  for (const system of ['macOS', 'Windows']) {
    const pc = await goodUpdate(t, 'runs', { system })
    rmSync(join(pc.home, 'labs', `${pc.deskProject}.taken-since-update`))
    pc.labs.asOlderKovoLeftIt(pc.deskProject)
    pc.labs.up(pc.deskProject)
    const { envelope, said } = await pc.asks('--json')
    const settle = system === 'Windows' ? [sameApp(pc.desk)] : []
    assert.deepEqual(commandsOf(envelope), [...settle, ALL_THE_SAME], said)
  }
})

test('of two labs without a record only the one that was not started since the update is named, also when the database did not change', async t => {
  const pc = await goodUpdate(t, 'rests', { two: true })
  for (const repo of [pc.desk, pc.other]) swap(repo)
  const both = (await pc.asks('--json')).envelope
  assert.deepEqual(commandsOf(both), [sameApp(pc.desk), sameApp(pc.other), ALL_THE_SAME])

  await beginStart(pc.labs.engine, pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
  pc.labs.up(pc.deskProject)
  for (const change of [{}, { form: 7, copy: null }]) {
    Object.assign(pc.data, change)
    const { envelope, said } = await pc.asks('--json')
    assert.equal(envelope.status, 'needs_human', said)
    assert.deepEqual(commandsOf(envelope), [sameApp(pc.other), ALL_THE_SAME])
    assert.ok(!said.includes(pc.desk), said)
  }
  await beginStart(pc.labs.engine, pc.home, labProjectName(pc.other), pc.other, LAB_COMPOSE_FILE)
  Object.assign(pc.data, { form: 8, copy: { form: 7, madeAt: 0 } })
  assert.deepEqual(commandsOf((await pc.asks('--json')).envelope), [ALL_THE_SAME])
})

test('what a lab lost only after the update, and what Docker gives back in a second try, is as before too', async t => {
  const pc = await goodUpdate(t, 'runs')
  assert.equal((await pc.cli('lab', 'stop', '--app-folder', pc.desk, '--json')).code, 0)
  assert.deepEqual(stands(pc, pc.deskProject), HELD)
  Object.assign(pc.labs.world, { update: 'refuses', only: pc.deskProject })
  const refused = await back(pc)
  assert.match(
    refused.envelope.data.message,
    /is not ready for the version before: .*no space left/,
  )
  pc.labs.world.update = null
  assert.equal((await back(pc)).envelope.status, 'ok')
  assert.deepEqual(pc.lab(), pc.before)
})

test('a lab whose path leads through a link, or that something else holds too, is not given back unasked', async t => {
  const linked = await justInstalled(t, 'rests')
  linked.link()
  linked.world.healthy = true
  await linked.up()
  assert.ok(!existsSync(join(linked.home, 'labs', `${linked.deskProject}.taken-since-update`)))

  const pc = await goodUpdate(t, 'locked')
  assert.deepEqual(commandsOf((await pc.asks('--json')).envelope), [sameApp(pc.desk), ALL_THE_SAME])
})

test(
  'a real Docker starts the containers of a lab that was let go, and of one after a failed update, with the limits and policies they had',
  {
    skip: process.env.KOVO_REQUIRE_DOCKER_TESTS !== '1' && 'needs KOVO_REQUIRE_DOCKER_TESTS=1',
  },
  async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-let-go-'))
    const [home, repo] = [join(dir, 'home'), join(dir, 'shop')]
    for (const folder of [home, repo]) mkdirSync(folder)
    const project = labProjectName(repo)
    const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' }).trim()
    const ids = []
    t.after(() => {
      if (ids.length > 0) docker('rm', '-f', ...ids)
      rmSync(dir, { recursive: true, force: true })
    })
    const label = ['--label', `com.docker.compose.project=${project}`]
    const limits = [[], ['--memory', '64m'], ['--memory', '64m', '--memory-swap', '96m']]
    for (const [i, limit] of limits.entries()) {
      const policy = ['always', 'unless-stopped', 'no'][i]
      const image = 'node:24-bookworm-slim'
      const run = [
        'run',
        '-d',
        ...strangerOwned,
        ...label,
        '--restart',
        policy,
        ...limit,
        image,
        'sleep',
        '600',
      ]
      ids.push(docker(...run))
    }
    const format =
      '{{.HostConfig.RestartPolicy.Name}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{len .NetworkSettings.Networks}}'
    const look = () => docker('inspect', '--format', format, ...ids).split('\n')
    const before = look()
    docker('stop', '--time', '0', ...ids)
    rememberLabFolder(home, project, repo)
    writeState(home, { tag: OLDER.tag })
    const run = args => defaultRunner('docker', args, { env: process.env })
    const sandbox = { homedir: dir, env: { PATH: process.env.PATH }, runner: defaultRunner }
    const engine = { docker: run, compose: args => run(['compose', ...args]), sandbox }

    const clock = { now: Date.now, sleep: async () => {} }
    // Without a start record first: the lab of an older Kovo, after an update that failed.
    for (const isOlders of [true, false]) {
      if (!isOlders) recordStart(home, project, repo, LAB_COMPOSE_FILE)
      await startOnlyThroughKovo(engine, home, project)
      for (const id of ids) assert.throws(() => docker('start', id), /memoryswap limit/i)
      if (isOlders) await giveLabsBack(engine, home)
      else assert.deepEqual(await letLabsGo(clock, engine, home, false), { kind: 'done', left: [] })
      // No limit for memory and swap is 0 or -1 for Docker.
      const same = lines => lines.map(line => line.replace(/ 0 (0|-1) /, ' 0 none '))
      assert.deepEqual(same(look()), same(before))
      docker('start', ...ids)
      const states = docker('inspect', '--format', '{{.State.Running}}', ...ids)
      assert.deepEqual(states.split('\n'), ['true', 'true', 'true'])
      docker('stop', '--time', '0', ...ids)
    }
  },
)
