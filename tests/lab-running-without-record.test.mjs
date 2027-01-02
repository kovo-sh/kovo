/**
 * A lab without a record of the real folder it was last started with starts only when somebody types `kovo lab boot`, also after Docker or
 * the computer starts again. `kovo setup` and `kovo up` see to that before anything else of Kovo starts: a lab that runs in a plain folder
 * goes on without its restart policies and off Kovo's start list, one that rests starts only through Kovo, and one that runs behind a link
 * or that Docker started after `kovo down` stops. The typed boot, with the user's yes (`--same-app`), gives the policies back and writes the record.
 * The real commands run on a fake engine that keeps the containers of each lab and restarts them as Docker does; a boot or a restore is a
 * stand-in that begins its start for real. `lab-restart-policy-docker.test.ts` does the same on a real engine.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import {
  heldRestarts,
  isDockerStartNoted,
  markStoppedByDown,
  noteDockerStart,
  recordStart,
  rememberLabFolder,
} from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { isStartedByUp, planOf } from '../packages/cli/src/lab-now.mjs'
import { beginStart, stopRunningLabs } from '../packages/cli/src/lab-stop.mjs'
import { labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { dockerOf, LOCK, NONE, POLICIES } from './helpers/lab-docker.mjs'
import { leftByOlderKovo } from './helpers/older-kovo.mjs'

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

const startFile = (pc, repo) => join(pc.home, 'labs', `${labProjectName(repo)}.started-in`)
const RECORDS = {
  'without a start record': (pc, repo) => rmSync(startFile(pc, repo), { force: true }),
  'with a start record that names no real path': (pc, repo) => {
    const { real, ...started } = JSON.parse(readFileSync(startFile(pc, repo), 'utf8'))
    assert.equal(typeof real, 'string')
    writeFileSync(startFile(pc, repo), JSON.stringify(started))
  },
}
const drop = RECORDS['without a start record']
const recordedPlace = (pc, repo) =>
  existsSync(startFile(pc, repo))
    ? JSON.parse(readFileSync(startFile(pc, repo), 'utf8')).real
    : null
const isMarked = (pc, repo) =>
  existsSync(join(pc.home, 'labs', `${labProjectName(repo)}.stopped-by-down`))

/** Setup is finished for `shop`, and `desk` has a lab too. Both run. */
async function computer(t) {
  const h = harness(t)
  const top = realpathSync(dirname(h.repo))
  const [shop, desk] = ['shop', 'desk'].map(name => join(top, name))
  for (const repo of [shop, desk]) writeLab(repo)
  const pc = dockerOf(h.home)
  const events = []
  const start =
    kind =>
    async (_ctx, { repo, labSource }) => {
      events.push(`${kind} ${repo}`)
      if (kind === 'boot') await labSource()
      const project = labProjectName(repo)
      assert.equal(
        (await beginStart(pc.engine, h.home, project, repo, LAB_COMPOSE_FILE)).kind,
        'begun',
      )
      pc.up(project)
      writeLabRecord(h.home, project, recordOf(repo))
      rememberLabFolder(h.home, project, repo)
      return {
        ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
        services: [{ name: 'always', healthy: true }],
        ...{ blockedHosts: [], baseImageRegistries: [], warnings: [] },
        buildHosts: { kind: 'not_built' },
      }
    }
  Object.assign(h.setup, {
    ...{ resolveChoice: undefined, listCandidates: undefined },
    labEngine: () => pc.engine,
    labLive: async (_ctx, _engine, _home, repo) =>
      pc.runs(labProjectName(repo)) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' },
    ...{ labBoot: start('boot'), labRestore: start('restore') },
  })
  const kovo = (...args) => h.cli([...args, '--json'], { cwd: top, runner: async () => ok() })
  const done = await kovo('setup', '--skip-model-key', '--app-folder', shop)
  assert.equal(done.data.complete, true, done.stdout)
  assert.equal((await kovo('lab', 'boot', '--repo', desk)).envelope.status, 'ok')
  for (const said of [events, pc.changes, pc.asked]) said.length = 0
  /** `kovo setup` finds Kovo off, as after an update or a restart: its start job starts Kovo first. */
  const setupStartsKovo = async () => {
    let healthy = false
    const { checkHealth, startStack } = h.setup
    h.setup.checkHealth = async () => ({ ok: healthy, status: healthy ? 200 : 0 })
    h.setup.startStack = async () => {
      events.push(`Kovo starts, policies ${Object.values(pc.policies(labProjectName(desk)))}`)
      healthy = true
      return startStack()
    }
    const answer = await kovo('setup')
    Object.assign(h.setup, { checkHealth, startStack })
    return answer
  }
  /** The start job of an earlier setup call runs to its end, and the server is healthy. No call has read what it says. */
  const startJobEnds = () =>
    runJobTask(
      createContext({
        ...{ env: { KOVO_HOME: h.home }, homedir: dirname(h.home), cwd: top, platform: 'linux' },
        ...{ sleep: async () => {}, runner: async () => ok(), stdout: () => {}, stderr: () => {} },
      }),
      ...[h.home, 'start', { kind: 'start' }, h.setup, 0],
    )
  return {
    ...pc,
    ...{ h, home: h.home, top, shop, desk, events, kovo, setupStartsKovo, startJobEnds },
  }
}

/** `kovo up` on a computer with a lab of `desk` that runs. */
function upComputer(t) {
  const machine = SYSTEMS.macOS.make(t)
  const top = realpathSync(machine.homedir)
  const desk = join(top, 'desk')
  writeLab(desk)
  const pc = dockerOf(machine.homedir)
  const project = labProjectName(desk)
  recordStart(machine.home, project, desk, LAB_COMPOSE_FILE)
  writeLabRecord(machine.home, project, recordOf(desk))
  pc.up(project)
  // The machine's Docker is the one that has the lab.
  const runner = async (cmd, args, options) => {
    const words = args.slice(args.findIndex(arg => arg.endsWith('/docker')) + 1)
    if (words[0] === '--host') words.splice(0, 2)
    const isLab = words.length < args.length && words.some(word => word.includes('kovo-lab-'))
    if (!isLab) return machine.world.runner(cmd, args, options)
    return words[0] === 'compose' ? pc.engine.compose(words.slice(1)) : pc.engine.docker(words)
  }
  const run = async (...args) => {
    let stdout = ''
    const code = await runCli(['up', '--no-wait', ...args], {
      env: { PATH: join(top, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
      ...{ homedir: machine.homedir, cwd: top, platform: machine.platform },
      sleep: async () => {},
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request: async url => assert.fail(url),
      runner,
      ...{ stdout: text => (stdout += text), stderr: () => {} },
      setup: { labEngine: () => pc.engine, spawnJob: () => async () => process.pid },
    })
    assert.equal(code, 0, stdout)
    return stdout
  }
  const kovo = async (...args) => {
    const stdout = await run(...args, '--json')
    const envelope = JSON.parse(stdout)
    // A question ends with 0 too.
    assert.equal(envelope.status, 'ok', stdout)
    return { stdout, envelope }
  }
  return { ...pc, ...{ home: machine.home, top, desk, kovo, run } }
}

/** The two commands that do it, each on its computer with the lab of `desk`. `again`: the command. */
const COMMANDS = {
  'kovo setup': async t => {
    const pc = await computer(t)
    return { ...pc, again: () => pc.kovo('setup') }
  },
  'kovo up': async t => {
    const pc = upComputer(t)
    return { ...pc, again: () => pc.kovo() }
  },
}
const saidOf = ({ envelope }) =>
  [envelope.data.message, ...envelope.warnings.map(({ message }) => message)].join('\n')
/** The question whose folder it is, and the command for after a yes, once. */
function names(answer, repo) {
  const said = saidOf(answer)
  const question = `Kovo does not know whether the lab of ${repo} still belongs to the folder at that path`
  assert.equal(said.split(question).length, 2, said)
  assert.ok(said.includes(`\`kovo lab boot --repo ${repo} --same-app --json\``), said)
}
const namesNone = answer =>
  assert.doesNotMatch(answer.stdout, /does not know whether|lab_stays_off|lab boot --repo/)
/** The lab runs: the answer says so, and until when Kovo does not start it again; never that it is off. */
function namesRunning(answer, repo) {
  names(answer, repo)
  const said = saidOf(answer)
  const runs = `The lab of ${repo} runs, and Kovo does not start it again by itself until the user confirms the folder.`
  assert.equal(said.split(runs).length, 2, said)
  assert.doesNotMatch(answer.stdout, /lab_stays_off|is off|stays off/)
}
const onLinux = process.platform === 'linux'

for (const [command, make] of Object.entries(COMMANDS)) {
  for (const [record, forget] of Object.entries(RECORDS))
    test(`${command}: a lab that runs ${record} goes on without its restart policies, and off the start list`, async t => {
      const pc = await make(t)
      const project = labProjectName(pc.desk)
      forget(pc, pc.desk)
      if (onLinux) pc.addToList(project)
      const before = pc.look(project)
      const answer = await pc.again()
      assert.equal(answer.envelope.status, 'ok', answer.stdout)
      namesRunning(answer, pc.desk)
      const free = before.map(one => ({ ...one, policy: 'no' }))
      // The same containers, start times and networks.
      assert.deepEqual(pc.look(project), free)
      const { plain, ...held } = POLICIES
      const written = Object.fromEntries(
        Object.entries(held).map(([name, policy]) => [`${name}-of-${project}`, policy]),
      )
      assert.deepEqual(heldRestarts(pc.home, project), written)
      if (onLinux) assert.deepEqual(pc.list(), ['stopped-of-other'])
      assert.equal(recordedPlace(pc, pc.desk) ?? null, null)

      // Once more: nothing changes, and what was written down stays.
      pc.changes.length = 0
      namesRunning(await pc.again(), pc.desk)
      assert.deepEqual([pc.changes, pc.look(project)], [[], free])
      assert.deepEqual(heldRestarts(pc.home, project), written)
    })

  test(`${command}: a lab that rests without a start record starts only through Kovo, and is named`, async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    drop(pc, pc.desk)
    pc.stop(project)
    names(await pc.again(), pc.desk)
    assert.deepEqual(pc.policies(project), NONE)
    for (const { networks } of pc.look(project)) assert.deepEqual(networks[LOCK], { NetworkID: '' })
    pc.changes.length = 0
    names(await pc.again(), pc.desk)
    assert.deepEqual(pc.changes, [])
    pc.restart()
    assert.equal(pc.runs(project), false)
  })

  test(`${command}: a lab that runs without a start record is off after a restart, and is named`, async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    drop(pc, pc.desk)
    await pc.again()
    pc.restart()
    assert.equal(pc.runs(project), false)
    names(await pc.again(), pc.desk)
    assert.equal(isMarked(pc, pc.desk), false)
  })

  for (const update of ['refuses', 'does nothing'])
    test(`${command} says that a lab may start by itself when docker update ${update}`, async t => {
      const pc = await make(t)
      const project = labProjectName(pc.desk)
      drop(pc, pc.desk)
      pc.world.update = update
      const before = pc.look(project)
      const answer = await pc.again()
      const why = update === 'refuses' ? 'no space left' : 'still have a restart policy'
      assert.match(
        saidOf(answer),
        new RegExp(`Docker may start the lab of ${pc.desk} by itself.*${why}`),
      )
      if (command === 'kovo setup') {
        assert.deepEqual([answer.envelope.status, answer.data.complete], ['error', false])
        assert.equal(answer.data.next.command, 'kovo setup --json')
      } else assert.match(await pc.run(), new RegExp(why))
      assert.deepEqual(pc.look(project), before)

      pc.world.update = null
      assert.equal((await pc.again()).envelope.status, 'ok')
      assert.deepEqual(pc.policies(project), NONE)
      assert.equal(heldRestarts(pc.home, project)[`failing-of-${project}`], 'on-failure:3')
    })

  test(`${command} leaves a lab with a start record as it is, also on the start list, and does not ask about it`, async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    if (onLinux) pc.addToList(project)
    const before = pc.look(project)
    pc.asked.length = 0
    namesNone(await pc.again())
    assert.deepEqual(pc.look(project), before)
    assert.deepEqual(
      pc.asked.filter(cmd => cmd.includes(project) && !/^ps --filter .*compose\.service/.test(cmd)),
      [],
      'it only asks which of its services run',
    )
    if (onLinux) assert.deepEqual(pc.list(), [`stopped-of-${project}`, 'stopped-of-other'])
    pc.restart()
    assert.equal(pc.runs(project), true)
  })

  test(`${command} stops a lab without a start record that Docker started after kovo down, and says what ran`, async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    drop(pc, pc.desk)
    markStoppedByDown(pc.home, project, pc.desk)
    const answer = await pc.again()
    assert.match(
      saidOf(answer),
      /The app in that folder may have run on this lab's data\. Kovo stopped it/,
    )
    names(answer, pc.desk)
    assert.deepEqual([pc.runs(project), isMarked(pc, pc.desk)], [false, true])
    assert.deepEqual(pc.policies(project), NONE)
    const again = await pc.again()
    assert.doesNotMatch(again.stdout, /may have run on this lab/)
    names(again, pc.desk)
    pc.restart()
    assert.equal(pc.runs(project), false)
  })
}

for (const [command, make] of Object.entries(COMMANDS)) {
  /** A first start that did not end: Kovo prepared the folder and wrote down nothing else. */
  const unfinished = async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    rememberLabFolder(pc.home, project, pc.desk)
    for (const file of [`${project}.json`, `${project}.started-in`])
      rmSync(join(pc.home, 'labs', file))
    leftByOlderKovo(pc.home)
    return { ...pc, project }
  }

  test(`${command}: a first start that did not end goes on, is off after a restart, and is named`, async t => {
    const pc = await unfinished(t)
    if (onLinux) pc.addToList(pc.project)
    const before = pc.look(pc.project)
    const answer = await pc.again()
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    namesRunning(answer, pc.desk)
    assert.deepEqual(
      pc.look(pc.project),
      before.map(one => ({ ...one, policy: 'no' })),
    )
    if (onLinux) assert.deepEqual(pc.list(), ['stopped-of-other'])
    pc.restart()
    assert.equal(pc.runs(pc.project), false)
    names(await pc.again(), pc.desk)
    pc.restart()
    assert.equal(pc.runs(pc.project), false)
  })

  for (const [record, forget] of Object.entries({
    ...RECORDS,
    'whose first start did not end': (pc, repo) => {
      const project = labProjectName(repo)
      rememberLabFolder(pc.home, project, repo)
      for (const file of [`${project}.json`, `${project}.started-in`])
        rmSync(join(pc.home, 'labs', file))
      leftByOlderKovo(pc.home)
    },
  }))
    test(`${command}: a lab ${record} that runs behind a link is stopped at once and keeps its data, and a typed boot starts it`, async t => {
      const pc = await make(t)
      const project = labProjectName(pc.desk)
      forget(pc, pc.desk)
      const other = join(pc.top, 'other')
      writeLab(other)
      renameSync(pc.desk, `${pc.desk}-before`)
      symlinkSync(other, pc.desk)
      const answer = await pc.again()
      const said = saidOf(answer)
      const ran = `The lab of ${pc.desk} runs, and its path leads to ${other} now: ${pc.desk} is a link to ${other}. Kovo has no record of the folder it was last started with. The app in that folder may have run on this lab's data. Kovo stopped it and kept the data.`
      assert.equal(said.split(ran).length, 2, said)
      assert.doesNotMatch(said, /Docker started/)
      names(answer, pc.desk)
      assert.ok(said.includes(`It leads to ${other} now`), said)
      assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
      assert.equal(pc.look(project).length, Object.keys(POLICIES).length)
      const again = await pc.again()
      assert.doesNotMatch(again.stdout, /may have run on this lab/)
      names(again, pc.desk)
      pc.restart()
      assert.equal(pc.runs(project), false)
      if (command === 'kovo up') return
      assert.equal(
        (await pc.kovo('lab', 'boot', '--repo', pc.desk, '--same-app')).envelope.status,
        'ok',
      )
      assert.deepEqual(
        [pc.runs(project), pc.policies(project), recordedPlace(pc, pc.desk)],
        [true, POLICIES, other],
      )
      namesNone(await pc.again())
      assert.equal(pc.runs(project), true)
    })

  test(`${command} stops a lab without a start record that Kovo's own start of Docker started, once`, async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    drop(pc, pc.desk)
    noteDockerStart(pc.home)
    pc.world.update = 'refuses'
    const refused = await pc.again()
    assert.match(
      refused.stdout,
      /may have run on this lab's data, and Kovo could not stop it for certain/,
    )
    assert.deepEqual([pc.runs(project), isDockerStartNoted(pc.home)], [false, true])

    pc.world.update = null
    pc.up(project)
    const answer = await pc.again()
    assert.match(
      saidOf(answer),
      /Docker started the lab of \S+desk together with itself, and Kovo has no record.*may have run on this lab's data\. Kovo stopped it/,
    )
    names(answer, pc.desk)
    assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
    assert.equal(isDockerStartNoted(pc.home), false)
  })

  test(`${command} leaves a lab with a start record that runs behind the link of its start`, async t => {
    const pc = await make(t)
    const project = labProjectName(pc.desk)
    const real = join(pc.top, 'disk')
    renameSync(pc.desk, real)
    symlinkSync(real, pc.desk)
    recordStart(pc.home, project, pc.desk, LAB_COMPOSE_FILE)
    const before = pc.look(project)
    namesNone(await pc.again())
    assert.deepEqual(pc.look(project), before)
  })

  test(`${command}: a prepared folder of which Docker has nothing is not named, and nothing changes`, async t => {
    const pc = await unfinished(t)
    pc.remove(pc.project)
    namesNone(await pc.again())
    assert.deepEqual([pc.changes, pc.look(pc.project)], [[], []])
  })
}

test('a typed boot stops another lab without a start record that Docker started after kovo down, and says what ran', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  for (const repo of [pc.shop, pc.desk]) drop(pc, repo)
  markStoppedByDown(pc.home, project, pc.desk)
  const booted = await pc.kovo('lab', 'boot', '--repo', pc.shop, '--same-app')
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.match(
    booted.envelope.warnings.map(({ message }) => message).join('\n'),
    /Docker started the lab of \S+desk together with itself.*may have run on this lab's data/,
  )
  assert.deepEqual([pc.runs(project), isMarked(pc, pc.desk)], [false, true])
  assert.deepEqual(pc.policies(project), NONE)
  const shop = labProjectName(pc.shop)
  assert.deepEqual([pc.runs(shop), pc.policies(shop)], [true, POLICIES])
  assert.equal(recordedPlace(pc, pc.desk), null)
})

/** Nothing at all is on record of a lab. */
function forgetAll(pc, repo) {
  const project = labProjectName(repo)
  for (const ending of ['.folder', '.json', '.started-in'])
    rmSync(join(pc.home, 'labs', `${project}${ending}`), { force: true })
  leftByOlderKovo(pc.home)
}

test("setup's own lab, of which nothing is on record, in a plain folder: it runs on, and is off after a restart", async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.shop)
  forgetAll(pc, pc.shop)
  await pc.kovo('setup')
  assert.deepEqual([pc.runs(project), pc.policies(project)], [true, NONE])
  pc.restart()
  assert.equal(pc.runs(project), false)
})

test('a lab that a job is starting keeps its policies, and when Docker started it, it stops without that job', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  for (const ending of ['.json', '.started-in'])
    rmSync(join(pc.home, 'labs', `${project}${ending}`))
  leftByOlderKovo(pc.home)
  const name = labJobName(pc.desk)
  publishJob(pc.home, name, {
    ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: Date.now() },
    ...{ kind: 'running', task: { kind: 'lab_boot', repo: pc.desk, sameApp: null } },
    progress: { label: 'x', step: 1, total: null },
  })
  await pc.kovo('setup')
  assert.deepEqual([pc.runs(project), pc.policies(project)], [true, POLICIES])
  noteDockerStart(pc.home)
  const { stdout } = await pc.kovo('setup')
  assert.match(stdout, /Docker started the lab of \S+desk together with itself/)
  assert.equal(pc.runs(project), false)
  assert.equal(readJob(pc.home, name)?.kind, 'running')
})

test('before Kovo itself starts, the labs without a start record have lost their restart policies', async t => {
  const pc = await computer(t)
  drop(pc, pc.desk)
  const answer = await pc.setupStartsKovo()
  assert.equal(answer.data.complete, true, answer.stdout)
  assert.deepEqual(pc.events, ['Kovo starts, policies no,no,no,no'])
})

test('what the start job stops after kovo down, the setup call says, also when Kovo does not start', async t => {
  for (const starts of [true, false]) {
    const pc = await computer(t)
    drop(pc, pc.desk)
    markStoppedByDown(pc.home, labProjectName(pc.desk), pc.desk)
    if (!starts) pc.h.setup.startStack = async () => assert.fail('no server')
    const answer = await pc.setupStartsKovo()
    assert.equal(answer.data.complete, starts, answer.stdout)
    assert.equal(count(answer.stdout, RAN), 1, answer.stdout)
    assert.equal(pc.runs(labProjectName(pc.desk)), false)
  }
})

/** Another app is at the path of `desk`, through a link or as a plain folder. */
const REPLACED = {
  'a link': pc => {
    renameSync(pc.desk, `${pc.desk}-before`)
    symlinkSync(pc.shop, pc.desk)
    return `Its path leads to ${pc.shop} now: ${pc.desk} is a link to ${pc.shop}.`
  },
  'a plain folder': pc => {
    renameSync(pc.desk, `${pc.desk}-before`)
    writeLab(pc.desk)
    return null
  },
}
const RAN = "The app in that folder may have run on this lab's data."
const count = (text, part) => text.split(part).length - 1

for (const [what, replace] of Object.entries(REPLACED))
  for (const json of [true, false])
    test(`a start job that ended between two calls: the next kovo setup ${json ? '--json' : 'in a terminal'} says once which lab ran behind ${what}, with a server that is healthy`, async t => {
      const pc = await computer(t)
      const project = labProjectName(pc.desk)
      drop(pc, pc.desk)
      markStoppedByDown(pc.home, project, pc.desk)
      const link = replace(pc)
      await pc.startJobEnds()
      assert.equal(pc.runs(project), false)

      const said = []
      for (let call = 0; call < 2; call++) {
        const { stdout, stderr } = await pc.h.cli(['setup', ...(json ? ['--json'] : [])], {
          ...{ cwd: pc.top, runner: async () => ok() },
          setup: { ask: async question => assert.fail(question) },
        })
        said.push(json ? stdout : `${stdout}${stderr}`)
      }
      assert.deepEqual(
        said.map(text => count(text, RAN)),
        [1, 0],
        said.join('\n'),
      )
      assert.ok(said[0].includes('although `kovo down` had stopped it.'), said[0])
      if (link !== null) assert.ok(said[0].includes(link), said[0])
    })

/** What a user sees of a command: its answer with `--json`, or all it prints in a terminal. */
async function seen(pc, args, json) {
  const { stdout, stderr } = await pc.h.cli([...args, ...(json ? ['--json'] : [])], {
    ...{ cwd: pc.top, runner: async () => ok() },
    setup: { ask: async question => assert.fail(question) },
  })
  return json ? stdout : `${stdout}${stderr}`
}

for (const json of [true, false]) {
  const where = json ? 'with --json' : 'in a terminal'

  test(`${where}, setup says that the app in that folder may have run on the data, whether or not Kovo could stop it`, async t => {
    for (const stops of [true, false]) {
      const pc = await computer(t)
      drop(pc, pc.desk)
      markStoppedByDown(pc.home, labProjectName(pc.desk), pc.desk)
      const { docker, compose } = pc.engine
      if (!stops) {
        const busy = async () => ({ code: 1, stdout: '', stderr: 'Docker is busy' })
        pc.engine.docker = args => (args[0] === 'stop' ? busy() : docker(args))
        pc.engine.compose = args => (args.includes('stop') ? busy() : compose(args))
      }
      const said = await seen(pc, ['setup'], json)
      const end = stops
        ? '. Kovo stopped it and kept the data.'
        : ', and Kovo could not stop it for'
      assert.equal(
        count(said, `The app in that folder may have run on this lab's data${end}`),
        1,
        said,
      )
      assert.doesNotMatch(said, /folder ran /)
    }
  })

  test(`${where}, setup and status say of a lab that runs without a start record that it runs, and never that it is off`, async t => {
    for (const app of ['desk', 'shop']) {
      const pc = await computer(t)
      const repo = pc[app]
      drop(pc, repo)
      const runs = `The lab of ${repo} runs, and Kovo does not start it again by itself until the user confirms the folder.`
      for (const command of ['status', 'setup', 'status']) {
        const said = await seen(pc, [command], json)
        assert.equal(count(said, runs), 1, said)
        assert.ok(said.includes(`kovo lab boot --repo ${repo} --same-app --json`), said)
        assert.doesNotMatch(said, /is off|stays_off|stays off/)
      }
      assert.equal(pc.runs(labProjectName(repo)), true)
    }
  })
}

test('kovo up says the same in a terminal, also when no folder or another one is at the path of a first start that did not end', async t => {
  for (const [change, says] of [
    [() => {}, 'Is that the app this lab was started with?'],
    [pc => renameSync(pc.desk, `${pc.desk}-before`), 'No folder is at'],
    [REPLACED['a plain folder'], 'The folder there is not the one the lab was started with.'],
  ]) {
    const pc = upComputer(t)
    // The start is on record, and its end is not.
    rememberLabFolder(pc.home, labProjectName(pc.desk), pc.desk)
    rmSync(join(pc.home, 'labs', `${labProjectName(pc.desk)}.json`))
    if (says.startsWith('Is that')) drop(pc, pc.desk)
    change(pc)
    const said = await pc.run()
    assert.equal(
      count(said, `The lab of ${pc.desk} runs, and Kovo does not start it again`),
      1,
      said,
    )
    assert.ok(said.includes(says), said)
    assert.doesNotMatch(said, /is off|did not start/)
  }
})

test('what a start job has to say of the start itself is in the next answer too, once, also when that one fails', async t => {
  for (const healthy of [true, false]) {
    const pc = await computer(t)
    const note = 'Kovo uses the name `kovo-2`.'
    publishJob(pc.home, 'start', {
      ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: 0, kind: 'finished' },
      ...{
        task: { kind: 'start' },
        result: { kind: 'ready', origin: 'http://127.0.0.1:8000', note, past: note },
      },
    })
    if (!healthy) {
      pc.h.setup.checkHealth = async () => ({ ok: false, status: 0 })
      pc.h.setup.startStack = async () => assert.fail('no server')
    }
    const answer = await pc.kovo('setup')
    assert.equal(answer.envelope.status, healthy ? 'ok' : 'error', answer.stdout)
    assert.equal(count(answer.data.message, note), 1, answer.stdout)
    assert.equal(count((await pc.kovo('setup')).stdout, note), 0)
  }
})

test("setup's own lab: untouched while it runs, off after a restart, back with one typed boot", async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.shop)
  drop(pc, pc.shop)
  for (const command of ['setup', 'status']) {
    const answer = await pc.kovo(command)
    assert.equal(answer.data.complete, true, answer.stdout)
    namesRunning(answer, pc.shop)
  }
  assert.deepEqual(pc.policies(project), NONE)
  pc.restart()
  for (const command of ['status', 'setup', 'status']) {
    const answer = await pc.kovo(command)
    assert.equal(answer.envelope.status, 'needs_human', answer.stdout)
    assert.equal(answer.data.live.kind, 'lab_folder_unclear')
    names(answer, pc.shop)
  }
  assert.deepEqual(pc.events, [])
  assert.equal(
    (await pc.kovo('lab', 'boot', '--repo', pc.shop, '--same-app')).envelope.status,
    'ok',
  )
  assert.deepEqual([pc.policies(project), recordedPlace(pc, pc.shop)], [POLICIES, pc.shop])
  pc.restart()
  assert.equal(pc.runs(project), true)
  assert.equal((await pc.kovo('setup')).data.complete, true)
})

for (const when of ['while it runs and answers', 'after a restart'])
  test(`one typed boot ${when} gives the policies back and writes the record`, async t => {
    const pc = await computer(t)
    const project = labProjectName(pc.desk)
    // Control: a lab with a record that stands is answered for without a start.
    const stands = await pc.kovo('lab', 'boot', '--repo', pc.desk, '--same-app')
    assert.match(stands.data.message, /nothing was started/)
    assert.deepEqual(pc.events, [])

    drop(pc, pc.desk)
    await pc.kovo('setup')
    assert.deepEqual(pc.policies(project), NONE)
    if (when === 'after a restart') pc.restart()
    const ids = pc.look(project).map(({ id }) => id)
    const booted = await pc.kovo('lab', 'boot', '--repo', pc.desk, '--same-app')
    assert.equal(booted.envelope.status, 'ok', booted.stdout)
    assert.deepEqual(pc.events.splice(0), [`boot ${pc.desk}`])
    assert.deepEqual([pc.policies(project), recordedPlace(pc, pc.desk)], [POLICIES, pc.desk])
    assert.deepEqual(heldRestarts(pc.home, project), {})
    assert.deepEqual(
      pc.look(project).map(({ id }) => id),
      ids,
    )

    // From here on it is a lab like any other.
    assert.match(
      (await pc.kovo('lab', 'boot', '--repo', pc.desk, '--same-app')).data.message,
      /nothing was started/,
    )
    namesNone(await pc.kovo('setup'))
    assert.deepEqual([pc.events, pc.policies(project)], [[], POLICIES])
  })

test('a "ready" that nobody has read, from before there was a record, does not stand for the typed boot', async t => {
  const pc = await computer(t)
  drop(pc, pc.desk)
  const project = labProjectName(pc.desk)
  await pc.kovo('setup')
  const { result } = JSON.parse(
    readFileSync(join(pc.home, 'labs', `${project}.standing.json`), 'utf8'),
  )
  const task = { kind: 'lab_boot', repo: pc.desk }
  const owner = { schema: JOB_SCHEMA, pid: 1, identity: null, task, startedAt: 0 }
  publishJob(pc.home, labJobName(pc.desk), { ...owner, kind: 'finished', result })
  const booted = await pc.kovo('lab', 'boot', '--repo', pc.desk, '--same-app')
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.deepEqual([pc.events, recordedPlace(pc, pc.desk)], [[`boot ${pc.desk}`], pc.desk])
  assert.deepEqual(pc.policies(project), POLICIES)
})

test('status names a lab that is off after a restart, says while it runs that it runs, and changes nothing', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  drop(pc, pc.desk)
  const before = pc.look(project)
  namesRunning(await pc.kovo('status'), pc.desk)
  assert.deepEqual([pc.changes, pc.look(project)], [[], before])

  // One that runs after `kovo down` is not off either: the next setup stops it.
  markStoppedByDown(pc.home, project, pc.desk)
  const runs = await pc.kovo('status')
  assert.doesNotMatch(runs.stdout, /is off/)
  assert.match(
    saidOf(runs),
    /Docker started the lab of \S+desk together with itself, although `kovo down` had stopped it.*The next `kovo setup --json` stops it/,
  )
  assert.equal(pc.runs(project), true)
  await pc.kovo('setup')
  names(await pc.kovo('status'), pc.desk)
})

test('status says of a lab without a start record that runs behind a link that the next setup stops it, and changes nothing', async t => {
  const pc = await computer(t)
  drop(pc, pc.desk)
  renameSync(pc.desk, `${pc.desk}-before`)
  symlinkSync(pc.shop, pc.desk)
  const before = pc.look(labProjectName(pc.desk))
  for (const [note, starts] of [
    [() => {}, /The lab of \S+desk runs, and its path leads to \S+shop now: /],
    [
      () => noteDockerStart(pc.home),
      /Docker started the lab of \S+desk together with itself, and /,
    ],
  ]) {
    note()
    const said = saidOf(await pc.kovo('status'))
    assert.match(said, starts)
    assert.match(said, /desk is a link to \S+shop\..* The next `kovo setup --json` stops it/)
    assert.doesNotMatch(said, /goes on|does not start it again/)
    assert.deepEqual([pc.changes, pc.look(labProjectName(pc.desk))], [[], before])
  }
})

test('a lab that the user stopped is held too, and is not named', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  await pc.kovo('lab', 'stop', '--app-folder', pc.desk)
  drop(pc, pc.desk)
  // As an older Kovo stopped it: Docker starts it again.
  pc.asOlderKovoLeftIt(project)
  assert.deepEqual(pc.policies(project), POLICIES)
  for (const command of ['setup', 'status']) namesNone(await pc.kovo(command))
  assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
  for (const { networks } of pc.look(project)) assert.deepEqual(networks[LOCK], { NetworkID: '' })
})

test('of two nested labs without start records that both run, setup stops the inner one, keeps its data and names it', async t => {
  const pc = await computer(t)
  const inner = join(pc.shop, 'api')
  writeLab(inner)
  const project = labProjectName(inner)
  writeLabRecord(pc.home, project, recordOf(inner))
  rememberLabFolder(pc.home, project, inner)
  pc.up(project)
  drop(pc, pc.shop)
  const answer = await pc.kovo('setup')
  assert.match(answer.data.message, /Kovo stopped the lab of \S+\/shop\/api and kept its data/)
  names(answer, inner)
  assert.deepEqual([pc.runs(labProjectName(pc.shop)), pc.runs(project)], [true, false])
  assert.equal(pc.look(project).length, Object.keys(POLICIES).length)
  for (const one of [pc.shop, inner]) assert.deepEqual(pc.policies(labProjectName(one)), NONE)
})

test('kovo down of a lab that lost its policies holds it, and its next typed boot gives them back', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  drop(pc, pc.desk)
  await pc.kovo('setup')
  const clock = { now: () => 0, sleep: async () => {}, platform: 'linux' }
  const { labs } = await stopRunningLabs(clock, pc.engine, pc.home, true)
  assert.ok(labs.some(({ repo }) => repo === pc.desk))
  assert.equal(isStartedByUp(planOf(clock, pc.home, pc.desk)), false)
  assert.ok(pc.look(project).every(({ networks }) => LOCK in networks))
  await pc.kovo('lab', 'boot', '--repo', pc.desk, '--same-app')
  assert.deepEqual([pc.policies(project), pc.runs(project)], [POLICIES, true])
})

test('while Kovo is off, status asks Docker nothing about these labs', async t => {
  const pc = await computer(t)
  drop(pc, pc.desk)
  pc.h.setup.checkHealth = async () => ({ ok: false, status: 0 })
  pc.asked.length = 0
  await pc.kovo('status')
  assert.deepEqual([pc.asked, pc.changes], [[], []])
})

/** What is at the path of a lab without a start record: how it got there, after Kovo has asked about the swapped folder too. */
const AT_PATH = {
  'its folder, never moved': () => {},
  'a link to another app': (pc, repo) => {
    renameSync(repo, `${repo}-before`)
    symlinkSync(join(pc.top, 'other'), repo)
  },
  'its folder, back in its place': async (pc, repo, ask) => {
    AT_PATH['a link to another app'](pc, repo)
    await ask()
    rmSync(repo)
    renameSync(`${repo}-before`, repo)
  },
}
const CONFIRM = "Confirm the folder, if the user says that it is the lab's own"
const BACK = "it is the right one again, and only the user's yes is missing."
/** The question stands once in the answer, with the command for a yes, and says when only that yes is missing. */
function asksOnce(answer, repo, at) {
  assert.equal(answer.envelope.exitCode, 0)
  names(answer, repo)
  const said = saidOf(answer)
  assert.equal(count(said, 'Is that the app this lab was started with?'), 1, said)
  assert.equal(count(said, BACK), at === 'a link to another app' ? 0 : 1, said)
}

/** Kovo may have stopped it before, behind the link, and then only the containers' own start is left. */
function letRun(pc, repo, runs) {
  const project = labProjectName(repo)
  if (!runs) return pc.stop(project)
  pc.asOlderKovoLeftIt(project)
  pc.up(project)
  assert.equal(pc.runs(project), true)
}

for (const [at, put] of Object.entries(AT_PATH))
  for (const runs of [true, false]) {
    const what = `a lab that ${runs ? 'runs' : 'is off'}, with ${at} at its path`

    test(`${what}: status, setup and kovo lab boot ask the same question once, and offer to confirm the folder`, async t => {
      for (const isOpen of [true, false]) {
        const pc = await computer(t)
        const repo = pc.shop
        writeLab(join(pc.top, 'other'))
        drop(pc, repo)
        if (isOpen) {
          const state = loadSetupState(pc.home, 0)
          const open = { lab_boot: { status: 'pending' }, ready: { status: 'pending' } }
          saveSetupState(pc.home, { ...state, steps: { ...state.steps, ...open } })
        }
        await put(pc, repo, () => pc.kovo('setup'))
        letRun(pc, repo, runs)
        // The lab of a finished setup runs on in a plain folder: that is a warning, and no command waits for the user.
        const goesOn = runs && !isOpen && at !== 'a link to another app'
        for (const command of ['status', 'setup', 'status', 'lab boot']) {
          const isBoot = command === 'lab boot'
          const answer = await pc.kovo(...(isBoot ? ['lab', 'boot', '--repo', repo] : [command]))
          asksOnce(answer, repo, at)
          const { status, remediation } = answer.envelope
          assert.equal(status, goesOn && !isBoot ? 'ok' : 'needs_human', answer.stdout)
          if (status === 'ok') continue
          assert.deepEqual(
            [remediation[0].message, remediation[0].command],
            [CONFIRM, `kovo lab boot --repo ${repo} --same-app --json`],
          )
          assert.ok(!remediation.some(({ message }) => /Start the lab/.test(message)))
        }
        assert.deepEqual(pc.events, [])
      }
    })

    test(`${what}: kovo up asks the same question once`, async t => {
      const pc = upComputer(t)
      writeLab(join(pc.top, 'other'))
      drop(pc, pc.desk)
      await put(pc, pc.desk, () => pc.kovo())
      letRun(pc, pc.desk, runs)
      asksOnce(await pc.kovo(), pc.desk, at)
    })
  }

test('status asks about another folder at the path of a lab that runs with a start record, as the next setup does', async t => {
  const pc = await computer(t)
  REPLACED['a plain folder']({ ...pc, desk: pc.shop })
  const steps = [
    'Confirm the folder that is there now',
    'Start the lab with the folder that is there now',
  ]
  for (const [i, command] of ['status', 'setup'].entries()) {
    const { envelope, stdout } = await pc.kovo(command)
    assert.equal(envelope.status, 'needs_human', stdout)
    const [{ message, command: boot }] = envelope.remediation
    assert.deepEqual([message, boot], [steps[i], `kovo lab boot --repo ${pc.shop} --json`])
  }
})
