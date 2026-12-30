/**
 * A lab without a record of the real folder it was last started with starts only when somebody types `kovo lab boot`, also after Docker or
 * the computer starts again. `kovo setup` and `kovo up` see to that before anything else of Kovo starts: a lab that runs goes on without
 * its restart policies and off Kovo's start list, one that rests starts only through Kovo, and one that Docker started after `kovo down`
 * stops. The typed boot gives the policies back and writes the record.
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
import { JOB_SCHEMA, publishJob } from '../packages/cli/src/background-job.mjs'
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
import { beginStart, stopRunningLabs } from '../packages/cli/src/lab-stop.mjs'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { labJobName } from '../packages/cli/src/setup-jobs.mjs'
import { defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const PROJECT = 'com.docker.compose.project'
const LOCK = 'kovo:start-this-lab-with-kovo-lab-boot'
/** A service per restart policy. */
const POLICIES = {
  always: 'always',
  stopped: 'unless-stopped',
  failing: 'on-failure:3',
  plain: 'no',
}
const NONE = Object.fromEntries(Object.keys(POLICIES).map(name => [name, 'no']))

/** A Docker with labs of one container per policy, and the start list of Kovo's own Docker on Linux. */
function dockerOf(homedir) {
  /** @type {Map<string, any>} by id */
  const containers = new Map()
  /** Every command that is no question, and every question about a lab. */
  const [changes, asked] = [[], []]
  /** How `docker update` goes wrong. @type {{ update: 'refuses' | 'does nothing' | null }} */
  const world = { update: null }
  let seconds = 0
  const start = one =>
    LOCK in one.networks ||
    Object.assign(one.state, {
      ...{ Status: 'running', ExitCode: 0 },
      StartedAt: new Date(Date.UTC(2026, 0, 1) + ++seconds * 1000).toISOString(),
    })
  const end = one => Object.assign(one.state, { Status: 'exited', ExitCode: 137 })
  const isOn = one => one.state.Status === 'running'
  const list = linuxPaths(homedir, {}).labsToStart
  mkdirSync(dirname(list), { recursive: true })
  const of = project => [...containers.values()].filter(one => one.project === project)
  const docker = async args => {
    const cmd = args.join(' ')
    const label = new RegExp(`label=${PROJECT}=(kovo-lab-\\S+)`).exec(cmd)?.[1]
    if (cmd.includes('kovo-lab-')) asked.push(cmd)
    if (args[0] === 'ps') {
      if (cmd.includes(`{{.Label "${PROJECT}"}} {{.Names}}`)) {
        const one = containers.get(/ id=(\S+)/.exec(cmd)[1])
        return ok(one ? `${one.project} ${one.project}-${one.name}-1\n` : '')
      }
      if (cmd.endsWith(`--filter label=${PROJECT} --format {{.Label "${PROJECT}"}}`))
        return ok(
          [...containers.values()].flatMap(one => (isOn(one) ? [one.project] : [])).join('\n'),
        )
      const listed = label === undefined ? [] : of(label)
      return ok(
        listed
          .filter(one => args[1].includes('a') || isOn(one))
          .map(({ id }) => `${id}\n`)
          .join(''),
      )
    }
    const named = args.flatMap(arg => containers.get(arg) ?? [])
    if (cmd.startsWith('container inspect'))
      return ok(
        named
          .map(({ id, policy, state, networks }) => {
            const [Name, retries = '0'] = policy.split(':')
            const policyOf = { Name, MaximumRetryCount: Number(retries) }
            return `${JSON.stringify({ id, policy: policyOf, state, mode: 'default', networks })}\n`
          })
          .join(''),
      )
    if (named.length > 0) changes.push(cmd)
    if (args[0] === 'update') {
      if (world.update === 'refuses') return no('Error response from daemon: no space left')
      if (world.update === null) for (const one of named) one.policy = args[2]
    }
    if (args[0] === 'network')
      for (const one of named)
        if (args[1] === 'connect') one.networks[LOCK] = { NetworkID: '' }
        else delete one.networks[LOCK]
    if (args[0] === 'stop') named.forEach(end)
    return ok()
  }
  const compose = async args => {
    const project = args[args.indexOf('-p') + 1]
    if (args.includes('stop')) {
      changes.push(`compose stop ${project}`)
      of(project).filter(isOn).forEach(end)
    }
    const rows = of(project).map(({ id, name, state }) =>
      JSON.stringify({ ID: id, Service: name, State: state.Status, ExitCode: 0, Health: '' }),
    )
    return ok(args.includes('ps') ? rows.join('\n') : '')
  }
  const clock = { now: () => 0, sleep: async () => {} }
  // The script that takes a lab off the start list runs for real.
  const runner = async (cmd, args, options) =>
    cmd === 'sh' ? defaultRunner(cmd, args, options) : ok()
  const env = { PATH: process.env.PATH }
  const engine = {
    ...{ kovoProject: 'kovo', docker, compose },
    sandbox: { ...clock, homedir, env, err: () => {}, runner },
  }
  return {
    ...{ engine, changes, asked, world },
    up: project => {
      for (const [name, policy] of Object.entries(POLICIES)) {
        const id = `${name}-of-${project}`
        const fresh = {
          id,
          project,
          name,
          policy,
          networks: { lab: { NetworkID: 'n1' } },
          state: {},
        }
        if (!containers.has(id)) containers.set(id, fresh)
        if (!isOn(containers.get(id))) start(containers.get(id))
      }
    },
    remove: project => of(project).forEach(({ id }) => containers.delete(id)),
    /** `docker stop`, as an older Kovo did it: the policies stay. */
    stop: project => of(project).forEach(end),
    runs: project => of(project).some(isOn),
    look: project => structuredClone(of(project)),
    policies: project => Object.fromEntries(of(project).map(({ name, policy }) => [name, policy])),
    list: () => (existsSync(list) ? readFileSync(list, 'utf8').split('\n').filter(Boolean) : []),
    addToList: project => writeFileSync(list, `stopped-of-${project}\nstopped-of-other\n`),
    /** The computer restarts: Kovo's scripts at the stop and the start of its Docker, and the policies. */
    restart: () => {
      const all = [...containers.values()]
      const listed = all.filter(one => isOn(one) && one.policy === 'unless-stopped')
      all.filter(isOn).forEach(end)
      for (const one of all) if (/^(always|on-failure)/.test(one.policy)) start(one)
      listed.forEach(start)
    },
  }
}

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
    ...{ args: ['-p', labProjectName(repo)], override: '{}', service: 'always', network: 'n' },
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
  return { ...pc, ...{ h, home: h.home, top, shop, desk, events, kovo, setupStartsKovo } }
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
      runner: machine.world.runner,
      ...{ stdout: text => (stdout += text), stderr: () => {} },
      setup: { labEngine: () => pc.engine, spawnJob: () => async () => process.pid },
    })
    assert.equal(code, 0, stdout)
    return stdout
  }
  const kovo = async (...args) => {
    const stdout = await run(...args, '--json')
    return { stdout, envelope: JSON.parse(stdout) }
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
/** Which lab is off, the question for the user and the command, once. */
function names(answer, repo) {
  const said = saidOf(answer)
  assert.equal(said.split(`The lab of ${repo} is off: `).length, 2, said)
  assert.match(said, /Ask the user whether the app in that folder is theirs/)
  assert.ok(said.includes(`\`kovo lab boot --repo ${repo} --json\``), said)
}
const namesNone = answer =>
  assert.doesNotMatch(answer.stdout, /is off|lab_stays_off|lab boot --repo/)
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
      namesNone(answer)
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
      namesNone(await pc.again())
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
      pc.asked.filter(cmd => cmd.includes(project)),
      [],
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
    assert.match(saidOf(answer), /The app in that folder ran on this lab's data\. Kovo stopped it/)
    names(answer, pc.desk)
    assert.deepEqual([pc.runs(project), isMarked(pc, pc.desk)], [false, true])
    assert.deepEqual(pc.policies(project), NONE)
    const again = await pc.again()
    assert.doesNotMatch(again.stdout, /ran on this lab/)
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
    return { ...pc, project }
  }

  test(`${command}: a first start that did not end goes on, is off after a restart, and is named`, async t => {
    const pc = await unfinished(t)
    if (onLinux) pc.addToList(pc.project)
    const before = pc.look(pc.project)
    const answer = await pc.again()
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    namesNone(answer)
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
    },
  }))
    test(`${command} stops a lab ${record} that runs behind a link, says what ran and where the path leads, and a typed boot starts it`, async t => {
      const pc = await make(t)
      const project = labProjectName(pc.desk)
      forget(pc, pc.desk)
      const other = join(pc.top, 'other')
      writeLab(other)
      renameSync(pc.desk, `${pc.desk}-before`)
      symlinkSync(other, pc.desk)
      const answer = await pc.again()
      const said = saidOf(answer)
      const ran = `The lab of ${pc.desk} runs, its path leads through a link (${pc.desk} is a link to ${other}), and Kovo has no record of the folder it was last started with. The app in that folder ran on this lab's data. Kovo stopped it and kept the data.`
      assert.equal(said.split(ran).length, 2, said)
      names(answer, pc.desk)
      assert.ok(said.includes(`its path leads to ${other} now`), said)
      assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
      assert.equal(pc.look(project).length, Object.keys(POLICIES).length)
      const again = await pc.again()
      assert.doesNotMatch(again.stdout, /ran on this lab/)
      names(again, pc.desk)
      pc.restart()
      assert.equal(pc.runs(project), false)
      if (command === 'kovo up') return
      assert.equal((await pc.kovo('lab', 'boot', '--repo', pc.desk)).envelope.status, 'ok')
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
    assert.match(refused.stdout, /ran on this lab's data/)
    assert.deepEqual([pc.runs(project), isDockerStartNoted(pc.home)], [false, true])

    pc.world.update = null
    pc.up(project)
    const answer = await pc.again()
    assert.match(
      saidOf(answer),
      /Docker started the lab of \S+desk together with itself, and Kovo has no record.*ran on this lab's data\. Kovo stopped it/,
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

for (const [verb, folder] of [
  ['stop', '--app-folder'],
  ['down', '--repo'],
])
  test(`kovo lab ${verb} of one lab stops another one that a start of Docker for it started, and says so`, async t => {
    const pc = await computer(t)
    const project = labProjectName(pc.desk)
    drop(pc, pc.desk)
    noteDockerStart(pc.home)
    const answer = await pc.kovo('lab', verb, folder, pc.shop)
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    assert.match(saidOf(answer), /Docker started the lab of \S+desk together with itself/)
    assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
    assert.equal(isDockerStartNoted(pc.home), false)
  })

test('a typed boot stops another lab without a start record that Docker started after kovo down, and says what ran', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  for (const repo of [pc.shop, pc.desk]) drop(pc, repo)
  markStoppedByDown(pc.home, project, pc.desk)
  const booted = await pc.kovo('lab', 'boot', '--repo', pc.shop)
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.match(
    booted.data.warnings.map(({ message }) => message).join('\n'),
    /Docker started the lab of \S+desk together with itself.*ran on this lab's data/,
  )
  assert.deepEqual([pc.runs(project), isMarked(pc, pc.desk)], [false, true])
  assert.deepEqual(pc.policies(project), NONE)
  const shop = labProjectName(pc.shop)
  assert.deepEqual([pc.runs(shop), pc.policies(shop)], [true, POLICIES])
  assert.equal(recordedPlace(pc, pc.desk), null)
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
    assert.match(answer.data.message, /ran on this lab's data/)
    assert.equal(pc.runs(labProjectName(pc.desk)), false)
  }
})

test("setup's own lab: untouched while it runs, off after a restart, back with one typed boot", async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.shop)
  drop(pc, pc.shop)
  for (const command of ['setup', 'status']) {
    const answer = await pc.kovo(command)
    assert.equal(answer.data.complete, true, answer.stdout)
    namesNone(answer)
  }
  assert.deepEqual(pc.policies(project), NONE)
  pc.restart()
  for (const command of ['status', 'setup', 'status']) {
    const answer = await pc.kovo(command)
    assert.equal(answer.envelope.status, 'needs_human', answer.stdout)
    names(answer, pc.shop)
  }
  assert.deepEqual(pc.events, [])
  assert.equal((await pc.kovo('lab', 'boot', '--repo', pc.shop)).envelope.status, 'ok')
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
    const stands = await pc.kovo('lab', 'boot', '--repo', pc.desk)
    assert.match(stands.data.message, /nothing was started/)
    assert.deepEqual(pc.events, [])

    drop(pc, pc.desk)
    await pc.kovo('setup')
    assert.deepEqual(pc.policies(project), NONE)
    if (when === 'after a restart') pc.restart()
    const ids = pc.look(project).map(({ id }) => id)
    const booted = await pc.kovo('lab', 'boot', '--repo', pc.desk)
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
      (await pc.kovo('lab', 'boot', '--repo', pc.desk)).data.message,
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
  const booted = await pc.kovo('lab', 'boot', '--repo', pc.desk)
  assert.equal(booted.envelope.status, 'ok', booted.stdout)
  assert.deepEqual([pc.events, recordedPlace(pc, pc.desk)], [[`boot ${pc.desk}`], pc.desk])
  assert.deepEqual(pc.policies(project), POLICIES)
})

test('status names a lab that is off after a restart, says nothing while it runs, and changes nothing', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  drop(pc, pc.desk)
  const before = pc.look(project)
  namesNone(await pc.kovo('status'))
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

test('status says of a lab without a start record that runs behind a link that the next setup stops it', async t => {
  const pc = await computer(t)
  drop(pc, pc.desk)
  renameSync(pc.desk, `${pc.desk}-before`)
  symlinkSync(pc.shop, pc.desk)
  const before = pc.look(labProjectName(pc.desk))
  assert.match(
    saidOf(await pc.kovo('status')),
    /desk is a link to \S+shop\).*The next `kovo setup --json` stops it/,
  )
  assert.deepEqual([pc.changes, pc.look(labProjectName(pc.desk))], [[], before])
})

test('a lab that the user stopped is held too, and is not named', async t => {
  const pc = await computer(t)
  const project = labProjectName(pc.desk)
  await pc.kovo('lab', 'stop', '--app-folder', pc.desk)
  drop(pc, pc.desk)
  for (const command of ['setup', 'status']) namesNone(await pc.kovo(command))
  assert.deepEqual([pc.runs(project), pc.policies(project)], [false, NONE])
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
  const { labs } = await stopRunningLabs(
    { now: () => 0, sleep: async () => {} },
    pc.engine,
    pc.home,
    true,
  )
  assert.equal(labs.find(({ name }) => name === pc.desk).returns, false)
  assert.ok(pc.look(project).every(({ networks }) => LOCK in networks))
  await pc.kovo('lab', 'boot', '--repo', pc.desk)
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
