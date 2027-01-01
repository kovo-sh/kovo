/**
 * The user's yes that the folder at the path of a lab is the lab's (`kovo lab boot --same-app`, or a yes in a terminal) goes with the job
 * that starts the lab, and only the start writes it down, together with the restart policies. A boot that ends before that leaves the
 * lab without a record, held, and named by setup and status. The yes holds the real path that the user was asked about: with another
 * folder there by the time of the start it does not count, also when Kovo starts a killed job again.
 * A typed boot without a yes asks when no start of the lab is on record, its path leads through a link, and Docker has something of it.
 * The real commands and the real look before a start run on the Docker of `helpers/lab-docker.mjs`; the rest of a start is a stand-in.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import {
  JOB_SCHEMA,
  JOB_STARTING,
  publishJob,
  readJob,
} from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  heldRestarts,
  recordStart,
  rememberLabFolder,
  yesTo,
} from '../packages/cli/src/lab-folders.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { startApart } from '../packages/cli/src/nested-labs.mjs'
import { labBootTask, labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { dockerOf, LOCK, NONE, POLICIES } from './helpers/lab-docker.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

function writeLab(repo) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: web:1\n')
  // From before setup began: setup leaves a lab alone whose files changed since.
  utimesSync(join(repo, LAB_COMPOSE_FILE), 1, 1)
}
const recordOf = repo => ({
  ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://always:3000' },
  ...{ hostPorts: [], database: { kind: 'none' } },
  restore: {
    ...{
      args: ['-p', labProjectName(repo)],
      override: '{"services":{}}',
      service: 'always',
      network: 'n',
    },
    ...{ alias: 'a', root: repo, composeFile: LAB_COMPOSE_FILE },
  },
})

/** Setup is finished for `shop`, and `desk` has a lab too. Both run. `early.end`: how a start ends before it begins, once set. */
async function computer(t) {
  const h = harness(t)
  const top = realpathSync(dirname(h.repo))
  const [shop, desk, other] = ['shop', 'desk', 'other'].map(name => join(top, name))
  for (const repo of [shop, desk, other]) writeLab(repo)
  const pc = dockerOf(h.home)
  const [starts, early] = [[], { end: null }]
  const start =
    (kind, otherFolder) =>
    async (ctx, { repo, sameApp }) => {
      const project = labProjectName(repo)
      const at = { engine: pc.engine, home: h.home, repo, otherFolder, sameApp }
      const no = { blockedHosts: [], baseImageRegistries: [], credentialChecks: [] }
      const built = { buildHosts: { kind: 'not_built' } }
      const refused = ({ reason, fixes }) => ({
        ...{ kind: 'failed', stage: 'start', fixBy: 'kovo', services: [], hint: reason, fixes },
        ...{ ...no, ...built },
      })
      return startApart(ctx, at, refused, async () => {
        if (early.end !== null) return early.end(refused)
        const begun = await beginStart(pc.engine, h.home, project, repo, LAB_COMPOSE_FILE)
        if (begun.kind === 'failed') return refused({ reason: begun.reason, fixes: [] })
        starts.push([kind, repo])
        pc.up(project)
        writeLabRecord(h.home, project, recordOf(repo))
        rememberLabFolder(h.home, project, repo)
        return {
          ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
          ...{ services: [{ name: 'always', healthy: true }], warnings: [], ...no, ...built },
        }
      })
    }
  Object.assign(h.setup, {
    ...{ resolveChoice: undefined, listCandidates: undefined },
    labEngine: () => pc.engine,
    labLive: async (_ctx, _engine, _home, repo) =>
      pc.runs(labProjectName(repo)) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' },
    ...{ labBoot: start('boot', 'start'), labRestore: start('restore', 'refuse') },
  })
  const run = { cwd: top, runner: async () => ok() }
  const kovo = (...args) => h.cli([...args, '--json'], run)
  const done = await kovo('setup', '--skip-model-key', '--app-folder', shop)
  assert.equal(done.data.complete, true, done.stdout)
  assert.equal((await kovo('lab', 'boot', '--repo', desk)).envelope.status, 'ok')
  starts.length = 0
  const lab = repo => {
    const project = labProjectName(repo)
    const file = ending => join(h.home, 'labs', `${project}${ending}`)
    return {
      ...{ repo, project },
      place: () =>
        existsSync(file('.started-in'))
          ? (JSON.parse(readFileSync(file('.started-in'), 'utf8')).real ?? null)
          : null,
      /** An older Kovo started it, and wrote down no folder. */
      isOlder: () => rmSync(file('.started-in'), { force: true }),
      /** Its first start did not end: Kovo prepared the folder, and nothing else is on record. */
      isUnfinished: () => {
        for (const ending of ['.started-in', '.json']) rmSync(file(ending), { force: true })
      },
      link: (to = other) => {
        if (existsSync(`${repo}-before`)) unlinkSync(repo)
        else renameSync(repo, `${repo}-before`)
        symlinkSync(to, repo)
      },
      putBack: () => {
        unlinkSync(repo)
        renameSync(`${repo}-before`, repo)
      },
      boot: (...more) => kovo('lab', 'boot', '--repo', repo, ...more),
      isOff: () => {
        assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
      },
      isBack: () => {
        assert.deepEqual([pc.runs(project), pc.policies(project)], [true, POLICIES])
        assert.deepEqual(heldRestarts(h.home, project), {})
      },
      /** Its boot job, whose process is `pid`. `more`: of its task. */
      job: (pid, more) =>
        publishJob(h.home, labJobName(repo), {
          ...{ schema: JOB_SCHEMA, pid, identity: null, startedAt: Date.now(), kind: 'running' },
          task: {
            ...labBootTask(repo, {
              ...{ composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: null },
              ...{ learnBuildHosts: false, force: false, sameApp: null },
            }),
            ...more,
          },
          progress: JOB_STARTING,
        }),
    }
  }
  return {
    ...pc,
    ...{ h, home: h.home, top, other, starts, early, kovo, run },
    ...{ shop: lab(shop), desk: lab(desk) },
  }
}
const bootCommand = repo => `kovo lab boot --repo ${repo} --same-app --json`
/** The answer asks whose lab it is, with the command for after a yes, and nothing has started. */
function asks(pc, { envelope, stdout }, repo) {
  assert.equal(envelope.status, 'needs_human', stdout)
  assert.ok(envelope.data.message.includes(`whether the lab of ${repo} still belongs`), stdout)
  assert.equal(envelope.remediation[0].command, bootCommand(repo))
  assert.deepEqual(pc.starts, [])
}
const saidOf = ({ envelope }) =>
  [envelope.data.message, ...envelope.warnings.map(({ message }) => message)].join('\n')
/** A process that has ended. */
const gone = () => spawnSync(process.execPath, ['--version']).pid

test('a typed boot asks about a lab without a start on record behind a link, while Docker has something of it', async t => {
  const pc = await computer(t)
  pc.desk.isUnfinished()
  pc.stop(pc.desk.project)
  pc.desk.link()
  for (const more of [[], ['--force'], ['--compose-file', '.kovo/typo.yml']]) {
    asks(pc, await pc.desk.boot(...more), pc.desk.repo)
    assert.equal(pc.desk.place(), null)
  }
  // The question names the lab file of the call.
  writeFileSync(join(pc.other, '.kovo/more.yml'), 'services: {}\n')
  // In a terminal, where an answer may say a long command twice.
  const args = ['lab', 'boot', '--repo', pc.desk.repo, '--compose-file', '.kovo/more.yml']
  const { stderr } = await pc.h.cli(args, pc.run)
  const command = `kovo lab boot --repo ${pc.desk.repo} --compose-file .kovo/more.yml --same-app`
  assert.ok(stderr.includes(`\`${command}\``), stderr)
  const yes = await pc.desk.boot('--same-app')
  assert.equal(yes.envelope.status, 'ok', yes.stdout)
  assert.deepEqual([pc.starts, pc.desk.place()], [[['boot', pc.desk.repo]], pc.other])
})

test('a typed boot of such a lab starts nothing while Docker does not answer, and goes on when Docker has nothing of it', async t => {
  const pc = await computer(t)
  pc.desk.isUnfinished()
  pc.stop(pc.desk.project)
  pc.desk.link()
  const { docker } = pc.engine
  pc.engine.docker = async args =>
    args[0] === 'ps' && args.join(' ').includes(pc.desk.project)
      ? { code: 1, stdout: '', stderr: 'the Docker daemon is not there' }
      : docker(args)
  const refused = await pc.desk.boot()
  assert.equal(refused.envelope.status, 'lab_boot_failed', refused.stdout)
  assert.match(refused.data.message, /did not start the lab of .*: the Docker daemon is not there/)
  assert.deepEqual([pc.starts, pc.desk.place()], [[], null])
  // The job of the boot, which asks where the command did not, starts nothing either.
  assert.equal(readJob(pc.home, labJobName(pc.desk.repo)), null)

  pc.engine.docker = docker
  pc.remove(pc.desk.project)
  assert.equal((await pc.desk.boot()).envelope.status, 'ok')
  assert.deepEqual(pc.starts, [['boot', pc.desk.repo]])
})

test('a boot job without a yes asks too, and stops what runs of the lab behind the link', async t => {
  const pc = await computer(t)
  for (const kind of ['isUnfinished', 'isOlder']) {
    pc.desk[kind]()
    pc.desk.link()
    assert.equal(pc.runs(pc.desk.project), true)
    pc.starts.length = 0
    pc.desk.job(process.pid)
    const { task, startedAt } = readJob(pc.home, labJobName(pc.desk.repo))
    // The task of an older Kovo says nothing of a yes.
    if (kind === 'isOlder') delete task.sameApp
    const ctx = createContext({
      ...{ env: { KOVO_HOME: pc.home }, homedir: dirname(pc.home), platform: 'linux', ...pc.run },
      ...{ sleep: async () => {}, stdout: () => {}, stderr: () => {} },
    })
    await runJobTask(ctx, pc.home, labJobName(pc.desk.repo), task, pc.h.setup, startedAt)
    const asked = await pc.desk.boot()
    asks(pc, asked, pc.desk.repo)
    assert.equal(saidOf(asked).split("may have run on this lab's data").length, 2, asked.stdout)
    pc.desk.isOff()
    assert.equal(pc.desk.place(), null)

    assert.equal((await pc.desk.boot('--same-app')).envelope.status, 'ok')
    pc.desk.isBack()
    pc.desk.putBack()
    assert.equal((await pc.desk.boot('--same-app')).envelope.status, 'ok')
    pc.starts.length = 0
  }
})

/** What ends a boot with the user's yes before its start begins. */
const EARLY = {
  'the lab file is not there': pc => pc.desk.boot('--same-app', '--compose-file', '.kovo/typo.yml'),
  'the port is none': pc => pc.desk.boot('--same-app', '--port', '0'),
  'a vendor has to be chosen first': pc => {
    pc.early.end = async () => ({ kind: 'vendor_choice', reason: 'Which Stripe?', questions: [] })
    return pc.desk.boot('--same-app')
  },
  'the lab file is refused': pc => {
    pc.early.end = async refused => refused({ reason: 'privileged is refused', fixes: [] })
    return pc.desk.boot('--same-app')
  },
  'the copy of the app fails': pc => {
    pc.early.end = async () => assert.fail('no space left')
    return pc.desk.boot('--same-app')
  },
  'its job is killed': async pc => {
    pc.desk.job(gone(), { sameApp: yesTo(pc.desk.repo) })
    return pc.desk.boot()
  },
}
for (const [what, boot] of Object.entries(EARLY))
  test(`a boot with a yes that ends early leaves the lab held, without a record, and named: ${what}`, async t => {
    const pc = await computer(t)
    const { desk } = pc
    desk.isOlder()
    await pc.kovo('setup')
    const [held, before] = [heldRestarts(pc.home, desk.project), pc.look(desk.project)]
    assert.equal(Object.keys(held).length, 3)
    const ended = await boot(pc)
    assert.notEqual(ended.envelope.status, 'ok', ended.stdout)
    pc.early.end = null
    assert.deepEqual([pc.starts, desk.place()], [[], null])
    assert.deepEqual([heldRestarts(pc.home, desk.project), pc.look(desk.project)], [held, before])
    pc.restart()
    desk.isOff()
    for (const command of ['status', 'setup']) {
      const said = saidOf(await pc.kovo(command))
      assert.ok(said.includes(bootCommand(desk.repo)), said)
    }
    asks(pc, await desk.boot(), desk.repo)
    const yes = await desk.boot('--same-app')
    assert.equal(yes.envelope.status, 'ok', yes.stdout)
    assert.equal(desk.place(), desk.repo)
    desk.isBack()
  })

test('a boot with a yes is the first command of this Kovo and ends early: nothing but Kovo starts that lab, or another one like it', async t => {
  for (const runs of [true, false]) {
    const pc = await computer(t)
    const { desk, shop } = pc
    for (const lab of [desk, shop]) lab.isOlder()
    pc.addToList(desk.project)
    if (!runs) pc.stop(desk.project)
    pc.early.end = async refused => refused({ reason: 'the build failed', fixes: [] })
    const { spawnJob } = pc.h.setup
    // Its record names the job as at work from the first moment on.
    pc.h.setup.spawnJob =
      (...args) =>
      async (home, name, task, ...more) => {
        desk.job(process.pid, task)
        return spawnJob(...args)(home, name, task, ...more)
      }
    const failed = await desk.boot('--same-app')
    pc.h.setup.spawnJob = spawnJob
    assert.match(failed.data.message, /the build failed/)
    // One that ran goes on.
    assert.equal(pc.runs(desk.project), runs)
    for (const { project } of [desk, shop]) {
      assert.deepEqual(pc.policies(project), NONE)
      assert.equal(Object.keys(heldRestarts(pc.home, project)).length, 3)
    }
    assert.ok(!pc.list().some(name => name.includes(desk.project)))

    // Another app is at the path when the computer restarts.
    desk.link()
    pc.restart()
    desk.isOff()
    desk.putBack()
    pc.early.end = null
    assert.equal((await desk.boot('--same-app')).envelope.status, 'ok')
    desk.isBack()
  }
})

test('a lab that was started with another app is asked about again after a boot with a yes that ended early', async t => {
  const pc = await computer(t)
  const { desk } = pc
  desk.isOlder()
  await pc.kovo('setup')
  desk.link()
  assert.equal((await desk.boot('--same-app')).envelope.status, 'ok')
  desk.putBack()
  pc.starts.length = 0
  const asksAgain = async () => {
    const { envelope, stdout } = await desk.boot()
    assert.equal(envelope.status, 'needs_human', stdout)
    assert.match(envelope.data.message, /used another folder: that path led to \S+other then/)
    assert.deepEqual([pc.starts, desk.place()], [[], pc.other])
    assert.notEqual(readLabRecord(pc.home, desk.project).restore, null)
  }
  // A slip in the call changes nothing, and stops nothing either.
  assert.equal(pc.runs(desk.project), true)
  const slip = await desk.boot('--same-app', '--compose-file', '.kovo/typo.yml')
  assert.match(slip.data.message, /Nothing was started or changed\. Lab folder/)
  desk.isBack()
  await asksAgain()

  pc.early.end = async refused => refused({ reason: 'the build failed', fixes: [] })
  const failed = await desk.boot('--same-app')
  assert.match(failed.data.message, /the build failed/)
  assert.doesNotMatch(failed.data.message, /goes on with the data/)
  desk.isOff()
  await asksAgain()
  pc.early.end = null
  const yes = await desk.boot('--same-app')
  assert.match(
    yes.data.message,
    /goes on with the data in its volumes\. Its last start used the app/,
  )
  assert.deepEqual([pc.starts, desk.place()], [[['boot', desk.repo]], desk.repo])
  desk.isBack()
})

test('a yes in a terminal is written down by the start only: after a restore that failed, setup asks again', async t => {
  const pc = await computer(t)
  const { shop } = pc
  shop.isOlder()
  await pc.kovo('setup')
  pc.restart()
  const asked = []
  const inTerminal = answer => {
    const ask = async question => (asked.push(question), answer)
    return pc.h.cli(['setup'], { ...pc.run, setup: { ask } })
  }
  pc.early.end = async refused => refused({ reason: 'the mail catcher is missing', fixes: [] })
  const failed = await inTerminal('y')
  assert.match(failed.stdout + failed.stderr, /the mail catcher is missing/)
  assert.deepEqual([pc.starts, shop.place()], [[], null])
  shop.isOff()
  pc.early.end = null
  await inTerminal('')
  assert.deepEqual([pc.starts, shop.place()], [[], null])
  await inTerminal('y')
  assert.equal(asked.length, 3)
  assert.deepEqual([pc.starts, shop.place()], [[['restore', shop.repo]], shop.repo])
  shop.isBack()
})

test('a call without the flag tells of the boot with a yes that is at work, and asks nothing', async t => {
  const pc = await computer(t)
  const { desk } = pc
  desk.isOlder()
  await pc.kovo('setup')
  desk.job(process.pid, { sameApp: yesTo(desk.repo) })
  for (const more of [[], ['--same-app']]) {
    const { envelope, stdout } = await desk.boot(...more)
    assert.equal(envelope.status, 'ok', stdout)
    assert.match(envelope.data.message, /Lab boot in progress/)
  }
  // One without a yes: whose folder that is, nobody has said.
  desk.job(process.pid)
  asks(pc, await desk.boot(), desk.repo)
})

/** Why nothing but a yes starts the lab of `shop`, and the kind of start setup would choose by itself. */
const WAITING = {
  'an older Kovo started': pc => pc.shop.isOlder(),
  'whose first start did not end': pc => pc.shop.isUnfinished(),
  'that was started with another app': pc => {
    const real = readFileSync(join(pc.home, 'labs', `${pc.shop.project}.started-in`), 'utf8')
    pc.shop.link()
    recordStart(pc.home, pc.shop.project, pc.shop.repo, LAB_COMPOSE_FILE)
    pc.shop.putBack()
    assert.notEqual(
      readFileSync(join(pc.home, 'labs', `${pc.shop.project}.started-in`), 'utf8'),
      real,
    )
  },
}
for (const [what, wait] of Object.entries(WAITING)) {
  test(`setup starts a killed boot with a yes again, of a lab ${what}`, async t => {
    const pc = await computer(t)
    wait(pc)
    pc.shutdown()
    pc.shop.job(gone(), { sameApp: yesTo(pc.shop.repo) })
    const answer = await pc.kovo('setup')
    assert.equal(answer.data.complete, true, answer.stdout)
    assert.match(answer.data.message, /setup started it again/)
    // The lab of the other app ran before the restart, and follows.
    assert.deepEqual(pc.starts, [
      ['boot', pc.shop.repo],
      ['restore', pc.desk.repo],
    ])
    assert.equal(pc.shop.place(), pc.shop.repo)
  })

  test(`setup does not start a killed boot again whose yes was about another folder, or that has none, of a lab ${what}`, async t => {
    for (const sameApp of [{ real: '/somewhere/else' }, undefined]) {
      const pc = await computer(t)
      wait(pc)
      const place = pc.shop.place()
      pc.shutdown()
      pc.shop.job(gone(), { sameApp: sameApp && { repo: pc.shop.repo, ...sameApp } })
      const { envelope, stdout } = await pc.kovo('setup')
      assert.equal(envelope.status, 'needs_human', stdout)
      assert.deepEqual(envelope.data.live, { kind: 'lab_folder_unclear' })
      assert.deepEqual([pc.starts, pc.shop.place()], [[['restore', pc.desk.repo]], place])
    }
  })
}

test('kovo status tells of a killed boot, and setup starts it again with the yes that it had', async t => {
  const pc = await computer(t)
  pc.shop.isOlder()
  pc.shutdown()
  pc.shop.job(gone(), { sameApp: yesTo(pc.shop.repo) })
  const status = await pc.kovo('status')
  assert.match(status.data.message, /stopped before it finished/, status.stdout)
  const answer = await pc.kovo('setup')
  assert.equal(answer.data.complete, true, answer.stdout)
  assert.deepEqual(pc.starts, [
    ['boot', pc.shop.repo],
    ['restore', pc.desk.repo],
  ])
  assert.equal(pc.shop.place(), pc.shop.repo)
})

test('a killed boot with a yes that kovo status told of is over: the next plain boot boots, or asks for the yes again', async t => {
  for (const [kind, isAsked] of [
    [null, false],
    ['isOlder', true],
    ['isUnfinished', true],
  ]) {
    const pc = await computer(t)
    const { shop } = pc
    if (kind !== null) shop[kind]()
    if (kind === 'isUnfinished') shop.link()
    pc.shutdown()
    shop.job(gone(), { sameApp: yesTo(shop.repo) })
    const status = await pc.kovo('status')
    assert.match(status.data.message, /stopped before it finished/, status.stdout)
    const answer = await shop.boot()
    assert.doesNotMatch(answer.stdout, /stopped before it finished/)
    if (isAsked) {
      asks(pc, answer, shop.repo)
      continue
    }
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    assert.deepEqual(pc.starts, [['boot', shop.repo]])
  }
})

test('a boot job whose path leads elsewhere by the time it starts does not count the yes', async t => {
  const pc = await computer(t)
  const { desk } = pc
  const third = join(pc.top, 'third')
  writeLab(third)
  for (const kind of ['isOlder', 'isUnfinished']) {
    desk[kind]()
    pc.stop(desk.project)
    desk.link()
    const { spawnJob } = pc.h.setup
    // Between the call and its job.
    pc.h.setup.spawnJob =
      (...args) =>
      async (...job) => {
        desk.link(third)
        return spawnJob(...args)(...job)
      }
    const answer = await desk.boot('--same-app')
    pc.h.setup.spawnJob = spawnJob
    asks(pc, answer, desk.repo)
    assert.ok(answer.data.message.includes(`It leads to ${third} now`), answer.stdout)
    assert.equal(desk.place(), null)
    assert.equal((await desk.boot('--same-app')).envelope.status, 'ok')
    assert.equal(desk.place(), third)
    desk.putBack()
    assert.equal((await desk.boot('--same-app')).envelope.status, 'ok')
    pc.starts.length = 0
  }
})

test('a start that Docker refuses halfway leaves the lab held, and without a record', async t => {
  const pc = await computer(t)
  const { desk } = pc
  desk.isOlder()
  pc.stop(desk.project)
  await pc.kovo('setup')
  const { docker } = pc.engine
  let given = 0
  pc.engine.docker = async args =>
    args[1] === '--restart' && args[2] !== 'no' && ++given === 2
      ? { code: 1, stdout: '', stderr: 'no space left' }
      : docker(args)
  const failed = await desk.boot('--same-app')
  assert.match(failed.data.message, /no space left/)
  assert.equal(given, 2)
  desk.isOff()
  assert.equal(desk.place(), null)
  assert.equal(Object.keys(heldRestarts(pc.home, desk.project)).length, 3)
  for (const { networks } of pc.look(desk.project))
    assert.deepEqual(networks[LOCK], { NetworkID: '' })
  pc.engine.docker = docker
  assert.equal((await desk.boot('--same-app')).envelope.status, 'ok')
  desk.isBack()
})
