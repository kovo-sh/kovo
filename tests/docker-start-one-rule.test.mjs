/**
 * The one rule for a start of Kovo's own Docker, in a typed `kovo lab boot` and in its background job: while the path of a lab whose folder
 * Kovo does not know leads through a link, only the user's yes for that very lab lets Docker start. A yes that has to wait for the answer
 * about another lab counts once that one is answered. What Docker started of a lab with a yes runs on; a boot that Kovo refuses anyway
 * starts no Docker.
 * The real commands, jobs and runtimes run on the stand-in Mac of `helpers/lab-computer.mjs`; the containers' start is a stand-in.
 */
import assert from 'node:assert/strict'
import { existsSync, renameSync, rmSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  JOB_SCHEMA,
  JOB_STARTING,
  publishJob,
  readJob,
} from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { recordStart, yesTo } from '../packages/cli/src/lab-folders.mjs'
import { recordPath } from '../packages/cli/src/lab-record.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { runtimeFor } from '../packages/cli/src/runtime/index.mjs'
import { jobDeps, labBootTask, labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { leftByOlderKovo } from './helpers/older-kovo.mjs'

/** Of the first start of a lab only the prepared folder is on record. */
const isUnfinished = (pc, project) => {
  for (const ending of ['.started-in', '.json', '.stopped-by-down'])
    rmSync(join(pc.home, 'labs', `${project}${ending}`), { force: true })
  leftByOlderKovo(pc.home)
}

/** Kovo is off since `how`, and Docker starts the lab of `desk` with itself. `boots`: the folders that a boot started. */
async function computer(t, how = 'off') {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  const boots = []
  const ports = {
    imageDownloads: async () => [],
    enableLocalLab: async ctx => {
      assert.equal((await runtimeFor(ctx, false).ensureRunning()).kind, 'ready')
      pc.world.did.push('Kovo started')
      return { kind: 'enabled' }
    },
    checkHealth: async () => ({ ok: true, status: 200 }),
    labBoot: async (_ctx, { repo, engine }) => {
      const project = labProjectName(repo)
      // The first command of a boot starts a Docker that is off.
      await engine.docker(['ps', '-aq'])
      boots.push({ repo, runs: pc.labs.runs(project) })
      const begun = await beginStart(engine, pc.home, project, repo, LAB_COMPOSE_FILE)
      assert.equal(begun.kind, 'begun', begun.reason)
      return {
        ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
        ...{ services: [{ name: 'always', healthy: true }], warnings: [], blockedHosts: [] },
        ...{ baseImageRegistries: [], buildHosts: { kind: 'not_built' } },
      }
    },
    publishLabPorts: async () => ({ kind: 'not_applicable', reason: 'a stand-in' }),
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      publish(pc, task, process.pid)
      await runJobTask(ctx, home, name, task, deps, startedAt)
      return process.pid
    },
  }
  pc.world.setup = ports
  await pc[how]()
  const boot = (repo, ...more) => pc.cli('lab', 'boot', '--repo', repo, ...more, '--json')
  return { ...pc, ports, boots, boot }
}

const publish = (pc, task, pid) =>
  publishJob(pc.home, labJobName(task.repo), {
    ...{ schema: JOB_SCHEMA, pid, identity: null, startedAt: Date.now(), kind: 'running', task },
    progress: JOB_STARTING,
  })

const taskOf = (repo, sameApp) =>
  labBootTask(repo, {
    ...{ composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: null },
    ...{ learnBuildHosts: false, force: false, sameApp },
  })

/** The boot job of `repo` runs to its end. */
async function runJob(pc, repo, sameApp) {
  const task = taskOf(repo, sameApp)
  publish(pc, task, process.pid)
  const ctx = createContext({
    env: { PATH: join(pc.homedir, 'no-programs') },
    ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: async () => {} },
    ...{ runner: pc.world.runner, stdout: () => {}, stderr: () => {} },
  })
  await runJobTask(ctx, pc.home, labJobName(repo), task, { ...jobDeps, ...pc.ports }, Date.now())
  return readJob(pc.home, labJobName(repo)).result
}

/** Kovo asks about the lab of `repo`, and nothing was started. */
function asks(pc, { envelope, said }, repo) {
  assert.equal(envelope.status, 'needs_human', said)
  assert.match(envelope.data.message, /Kovo did not start its Docker/)
  assert.ok(envelope.data.message.includes(`whether the lab of ${repo} still belongs`), said)
  assert.deepEqual([pc.world.on, pc.world.did, pc.boots], [false, [], []])
}

for (const how of ['off', 'offByRestart'])
  test(`a typed boot of a lab whose first start did not end asks before Docker starts, and with the yes boots in one go: ${how}`, async t => {
    const pc = await computer(t, how)
    isUnfinished(pc, pc.deskProject)
    pc.link()
    asks(pc, await pc.boot(pc.desk), pc.desk)
    const yes = await pc.boot(pc.desk, '--same-app')
    assert.equal(yes.envelope.status, 'ok', yes.said)
    // Docker started it with the folder that the user said yes to.
    assert.deepEqual(pc.boots, [{ repo: pc.desk, runs: true }])
    assert.ok(!pc.world.did.includes('the lab of desk stopped'))
    assert.doesNotMatch(yes.said, /may have run on this lab's data/)
  })

test('the job of a boot asks too: about its own lab without a yes, and about another one', async t => {
  const pc = await computer(t)
  isUnfinished(pc, pc.deskProject)
  pc.link()
  for (const [repo, sameApp] of [
    [pc.desk, null],
    [pc.desk, { repo: pc.desk, real: '/somewhere/else' }],
    [pc.shop, yesTo(pc.shop)],
  ]) {
    const result = await runJob(pc, repo, sameApp)
    assert.deepEqual([result.kind, result.status], ['error', 'needs_human'], result.reason)
    assert.ok(result.reason.includes(`whether the lab of ${pc.desk} still belongs`), result.reason)
    assert.deepEqual([pc.world.on, pc.world.did, pc.boots], [false, [], []])
    rmSync(join(pc.home, 'run', `${labJobName(repo)}.json`))
  }
  assert.equal((await runJob(pc, pc.desk, yesTo(pc.desk))).kind, 'ready')
  assert.deepEqual(pc.boots, [{ repo: pc.desk, runs: true }])
})

test('the job of a typed boot in a plain folder stops what Docker started of that lab, says so, and goes on', async t => {
  const pc = await computer(t)
  isUnfinished(pc, pc.deskProject)
  const result = await runJob(pc, pc.desk, null)
  assert.equal(result.kind, 'ready', result.reason)
  assert.deepEqual(pc.boots, [{ repo: pc.desk, runs: false }])
  const { did } = pc.world
  assert.ok(did.indexOf('the lab of desk stopped') < did.indexOf('Kovo started'), did.join())
  const [said] = result.warnings.filter(({ code }) => code === 'lab_stopped')
  assert.match(said.message, /Docker started the lab of \S+desk .*may have run on this lab's data/)
})

test('of two such labs whose links lead to one folder, each needs its own yes, and the first one is kept', async t => {
  const pc = await computer(t)
  const attic = join(pc.homedir, 'attic')
  const project = pc.lab(attic)
  pc.labs.shutdown()
  pc.link()
  renameSync(attic, `${attic}-before`)
  symlinkSync(pc.other, attic)
  const first = await pc.boot(pc.desk, '--same-app')
  asks(pc, first, attic)
  assert.ok(!first.said.includes(`whether the lab of ${pc.desk} still belongs`), first.said)
  assert.ok(first.said.includes(`Kovo keeps the user's yes for the lab of ${pc.desk}`), first.said)

  assert.equal((await pc.boot(attic, '--same-app')).envelope.status, 'ok')
  assert.equal(pc.labs.runs(pc.deskProject), true)
  assert.equal((await pc.boot(pc.desk, '--same-app')).envelope.status, 'ok')
  assert.deepEqual(
    pc.boots.map(({ repo }) => repo),
    [attic, pc.desk],
  )
  for (const one of [project, pc.deskProject])
    assert.ok(existsSync(join(pc.home, 'labs', `${one}.started-in`)))
})

for (const flags of [[], ['--same-app']])
  test(`a boot that Kovo refuses starts no Docker, also after a restart of the computer: ${flags.join() || 'no flags'}`, async t => {
    const pc = await computer(t, 'offByRestart')
    recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
    rmSync(recordPath(pc.home, pc.deskProject))
    pc.link()
    const { envelope, said } = await pc.boot(pc.desk, ...flags)
    assert.equal(envelope.status, 'lab_boot_failed', said)
    assert.ok(envelope.data.message.includes(`that path leads to ${pc.other} now`), said)
    assert.deepEqual([pc.world.on, pc.world.did, pc.boots], [false, [], []])
  })

for (const between of [['status'], ['lab', 'boot', '--repo', 'desk'], ['status', 'status']])
  test(`a yes that Kovo keeps for a lab still counts after \`kovo ${between.join(' ')}\``, async t => {
    const pc = await computer(t)
    const attic = join(pc.homedir, 'attic')
    pc.lab(attic)
    pc.labs.shutdown()
    pc.link()
    renameSync(attic, `${attic}-before`)
    symlinkSync(pc.other, attic)
    const state = loadSetupState(pc.home, 0)
    saveSetupState(pc.home, { ...state, app: { kind: 'repo', path: pc.desk } })
    asks(pc, await pc.boot(pc.desk, '--same-app'), attic)

    const command = `kovo lab boot --repo ${pc.desk} --same-app`
    const calls =
      between[0] === 'status' ? between.map(word => [word]) : [['lab', 'boot', '--repo', pc.desk]]
    const answers = []
    for (const call of calls) answers.push(await pc.cli(...call, '--json'))
    assert.ok(answers[0].said.includes(command), answers[0].said)
    // Said once.
    for (const { said } of answers.slice(1)) assert.ok(!said.includes(command), said)

    // Only the lab without an answer is asked about.
    const next = await pc.boot(attic, '--same-app')
    assert.equal(next.envelope.status, 'ok', next.said)
    assert.equal(pc.labs.runs(pc.deskProject), true)
    assert.equal((await pc.boot(pc.desk, '--same-app')).envelope.status, 'ok')
    assert.deepEqual(
      pc.boots.map(({ repo }) => repo),
      [attic, pc.desk],
    )
  })

/**
 * `desk` is setup's app, and its boot with `--same-app` and more flags waits, because Kovo asks about `attic` first. Both are behind links.
 */
async function keptYes(t, ...more) {
  const pc = await computer(t)
  const attic = join(pc.homedir, 'attic')
  pc.lab(attic)
  pc.labs.shutdown()
  pc.link()
  renameSync(attic, `${attic}-before`)
  symlinkSync(`${attic}-before`, attic)
  const state = loadSetupState(pc.home, 0)
  const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: {} }
  const steps = { ...state.steps, model_key: done, app: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.desk } })
  const flags = []
  const { labBoot } = pc.ports
  pc.ports.labBoot = async (ctx, input) => {
    const { repo, service, port, force, learnBuildHosts } = input
    flags.push({ repo, service, port, force, learnBuildHosts })
    return labBoot(ctx, input)
  }
  const first = await pc.boot(pc.desk, ...more, '--same-app')
  asks(pc, first, attic)
  return { ...pc, attic, flags, first }
}
const FLAGS = ['--service', 'always', '--port', '4000', '--force', '--learn-build-hosts']

/** What the user or the agent runs once the other lab is answered for. */
const GOES_ON = {
  'kovo setup': () => ['setup'],
  'kovo lab boot without a flag': pc => ['lab', 'boot', '--repo', pc.desk],
  'the command that Kovo printed': pc => {
    const command = `kovo lab boot --repo ${pc.desk} ${FLAGS.join(' ')} --same-app --json`
    assert.ok(pc.first.said.includes(`\`${command}\``), pc.first.said)
    return command.split(' ').slice(1, -1)
  },
}
for (const [what, argsOf] of Object.entries(GOES_ON))
  for (const between of [[], ['status']])
    test(`a yes that Kovo keeps is used, with the flags of its boot, by ${what}${between.length > 0 ? ', also after kovo status' : ''}`, async t => {
      const pc = await keptYes(t, ...FLAGS)
      for (const command of between) await pc.cli(command, '--json')
      assert.equal((await pc.boot(pc.attic, '--same-app')).envelope.status, 'ok')
      const { said } = await pc.cli(...argsOf(pc), '--json')
      assert.doesNotMatch(said, /did not start the lab of|still belongs/)
      assert.deepEqual(pc.flags.slice(1), [
        { repo: pc.desk, service: 'always', port: 4000, force: true, learnBuildHosts: true },
      ])
      assert.ok(existsSync(join(pc.home, 'labs', `${pc.deskProject}.started-in`)))
      // It is used up: another folder at the path is asked about anew.
      assert.equal(readJob(pc.home, labJobName(pc.desk)), null)
    })

test('a call that names an entry of its own starts the lab with it, and with the yes that Kovo keeps', async t => {
  const pc = await keptYes(t, ...FLAGS)
  assert.equal((await pc.boot(pc.attic, '--same-app')).envelope.status, 'ok')
  const { said, envelope } = await pc.boot(pc.desk, '--port', '5000')
  assert.equal(envelope.status, 'ok', said)
  assert.deepEqual([pc.flags[1].service, pc.flags[1].port], ['always', 5000])
})

test('kovo setup keeps the yes for its app while Kovo still asks about another lab', async t => {
  const pc = await keptYes(t)
  for (let call = 0; call < 2; call++) asks(pc, await pc.cli('setup', '--json'), pc.attic)
  assert.equal((await pc.boot(pc.attic, '--same-app')).envelope.status, 'ok')
  await pc.cli('setup', '--json')
  assert.deepEqual(
    pc.boots.map(({ repo }) => repo),
    [pc.attic, pc.desk],
  )
})

test('a yes that Kovo keeps does not count for another folder that is at the path by then', async t => {
  const pc = await keptYes(t)
  assert.equal((await pc.boot(pc.attic, '--same-app')).envelope.status, 'ok')
  rmSync(pc.desk)
  symlinkSync(pc.shop, pc.desk)
  for (let call = 0; call < 2; call++) {
    const { said, envelope } = await pc.cli('setup', '--json')
    assert.equal(envelope.status, 'needs_human', said)
  }
  const { said, envelope } = await pc.boot(pc.desk)
  assert.equal(envelope.status, 'needs_human', said)
  assert.ok(said.includes(`whether the lab of ${pc.desk} still belongs`), said)
  assert.equal(pc.boots.length, 1)
})

test('kovo lab stop of a lab for which Kovo keeps a yes needs no other answer, and the lab stays off', async t => {
  const pc = await keptYes(t)
  const stop = await pc.cli('lab', 'stop', '--app-folder', pc.desk, '--json')
  assert.equal(stop.envelope.status, 'ok', stop.said)
  // Whoever wants it again is asked again.
  const { said, envelope } = await pc.boot(pc.attic, '--same-app')
  assert.equal(envelope.status, 'needs_human', said)
  assert.ok(said.includes(`whether the lab of ${pc.desk} still belongs`), said)
  assert.deepEqual([pc.world.on, pc.boots], [false, []])
})

test('kovo lab down leaves nothing of a lab for which Kovo keeps a yes: no command speaks of it again', async t => {
  const pc = await keptYes(t)
  for (const repo of [pc.desk, pc.attic]) {
    const down = await pc.cli('lab', 'down', '--repo', repo, '--json')
    assert.equal(down.envelope.status, 'ok', down.said)
  }
  for (const project of [pc.deskProject, labProjectName(pc.attic)])
    assert.deepEqual(pc.labs.look(project), [])
  for (const command of ['status', 'setup']) {
    const { said } = await pc.cli(command, '--json')
    assert.doesNotMatch(said, /did not start the lab of|--same-app/)
  }
})
