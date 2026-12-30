/**
 * A lab belongs to the folder its path led to when it was last started. When the path leads to another folder now, no command starts the
 * lab: `kovo lab boot`, `kovo setup`, `kovo status` and `kovo up` say where the path led and where it leads. The other folder has a lab
 * of its own when somebody names it. A folder made anew at the same real path is the same place.
 * By itself (`kovo up`, setup, a restore after a restart) Kovo starts only a lab whose last start is on record with the real folder, and
 * only where that led then. Any other lab waits for `kovo lab boot`, which writes that record. A lab without any record of which Docker has
 * a container or a volume is such a lab too; without them it is a first boot, which setup does itself.
 * The real commands run; the engine keeps one container per lab, and a boot or a restore is a stand-in that writes down its start.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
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
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { markStoppedByDown, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { recordPath, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { beginStart, stopRunningLabs } from '../packages/cli/src/lab-stop.mjs'
import {
  labBootTask,
  labJobName,
  runJobTask,
  startStoppedLabs,
} from '../packages/cli/src/setup-jobs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { startForTest } from './helpers/spawn-async.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SKIP_KEY = ['setup', '--skip-model-key']

/** An engine that keeps one container for each lab that was started. */
function engineOf(homedir) {
  /** @type {Map<string, boolean>} whether it runs, by project */
  const labs = new Map()
  /** Every command that is no question. @type {string[]} */
  const changes = []
  /** The volume of a lab, by project. @type {Map<string, string>} */
  const volumes = new Map()
  /** The listing that Docker does not answer. */
  const deaf = { to: null }
  const docker = async args => {
    const cmd = args.join(' ')
    if (deaf.to !== null && cmd.startsWith(deaf.to))
      return { code: 1, stdout: '', stderr: 'the Docker daemon is not there' }
    if (cmd.startsWith('volume ls'))
      return ok(
        [...volumes].flatMap(([name, of]) => (cmd.includes(name) ? [`${of}\n`] : [])).join(''),
      )
    if (cmd.startsWith('volume rm'))
      for (const [name, of] of volumes) if (args.includes(of)) volumes.delete(name)
    if (!['ps', 'inspect'].includes(args[0]) && !cmd.startsWith('container inspect'))
      changes.push(cmd)
    const project = [...labs.keys()].find(name => cmd.includes(name))
    if (args[0] === 'stop' && project) labs.set(project, false)
    if (args[0] === 'rm' && project) labs.delete(project)
    if (args[0] === 'ps' && cmd.endsWith('--format {{.Label "com.docker.compose.project"}}'))
      return ok([...labs].flatMap(([name, runs]) => (runs ? [`${name}\n`] : [])).join(''))
    if (args[0] === 'ps' && project && cmd.includes(`com.docker.compose.project=${project}`))
      return ok(labs.get(project) || args[1].includes('a') ? `web-of-${project}\n` : '')
    if (cmd.startsWith('container inspect') && project) {
      const Status = labs.get(project) ? 'running' : 'exited'
      const state = { Status, ExitCode: 0, Error: '', StartedAt: '2026-01-01T00:00:00Z' }
      const policy = { Name: 'no', MaximumRetryCount: 0 }
      const networks = { 'kovo:start-this-lab-with-kovo-lab-boot': { NetworkID: '' } }
      const id = `web-of-${project}`
      return ok(`${JSON.stringify({ id, policy, state, mode: 'default', networks })}\n`)
    }
    return ok()
  }
  const sandbox = {
    ...{ homedir, env: {}, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: async () => ok(),
  }
  return { labs, volumes, deaf, changes, engine: { docker, compose: async () => ok(), sandbox } }
}

function writeLab(repo) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: web:1\n')
  // From before setup began: setup leaves a lab alone whose files changed since.
  utimesSync(join(repo, LAB_COMPOSE_FILE), 1, 1)
}

const recordOf = repo => ({
  ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://web:3000' },
  ...{ hostPorts: [], database: { kind: 'none' } },
  restore: {
    ...{ args: ['-p', 'x'], override: '{}', service: 'web', network: 'n', alias: 'a' },
    ...{ root: repo, composeFile: LAB_COMPOSE_FILE },
  },
})

/** Setup is finished for the app in `top/code/shop`, and its lab runs. `git`: whether `top/code` is a git repository. */
async function finished(t, { git = false, prepare = () => {} } = {}) {
  const h = harness(t)
  const top = realpathSync(dirname(h.repo))
  const code = join(top, 'code')
  prepare(top)
  const shop = join(code, 'shop')
  writeLab(shop)
  if (git) mkdirSync(join(code, '.git'))
  const { labs, volumes, deaf, changes, engine } = engineOf(h.home)
  /** Each start of a lab: which kind, and of which app folder. */
  const starts = []
  const start =
    kind =>
    async (_ctx, { repo }) => {
      starts.push([kind, repo])
      labs.set(labProjectName(repo), true)
      await beginStart(engine, h.home, labProjectName(repo), repo, LAB_COMPOSE_FILE)
      writeLabRecord(h.home, labProjectName(repo), recordOf(repo))
      return {
        ...{ kind: 'ready', origin: 'http://web:3000', projectId: 'project-1', vendors: [] },
        ...{
          services: [{ name: 'web', healthy: true }],
          blockedHosts: [],
          baseImageRegistries: [],
        },
        ...{ buildHosts: { kind: 'not_built' }, warnings: [] },
      }
    }
  const isRunning = repo => labs.get(labProjectName(repo)) === true
  Object.assign(h.setup, {
    // The real choice of a folder, not the harness's fixed one.
    ...{ resolveChoice: undefined, listCandidates: undefined },
    labEngine: () => engine,
    labLive: async (_ctx, _engine, _home, repo) => {
      if (!existsSync(recordPath(h.home, labProjectName(repo)))) return { kind: 'unrecorded' }
      return isRunning(repo) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' }
    },
    ...{ labBoot: start('boot'), labRestore: start('restore') },
  })
  const cli = (...args) => h.cli([...args, '--json'], { cwd: top, runner: async () => ok() })
  const done = await cli(...SKIP_KEY, '--app-folder', shop)
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(starts.splice(0), [['boot', shop]])
  return {
    ...h,
    h,
    changes,
    cli,
    deaf,
    engine,
    isRunning,
    labs,
    shop,
    starts,
    top,
    volumes,
    project: labProjectName(shop),
  }
}

const boot = (pc, ...more) => pc.cli('lab', 'boot', '--repo', pc.shop, ...more)

/** The answer names the path, where it led and where it leads, and no command starts the lab. */
function saysElsewhere(pc, answer, status, { from = pc.shop, to }) {
  assert.equal(answer.envelope.status, status, answer.stdout)
  assert.ok(answer.data.message.includes(`the lab of ${pc.shop}: that path leads to ${to} now`))
  if (from !== null)
    assert.ok(answer.data.message.includes(`and led to ${from} when`), answer.stdout)
  assert.match(answer.data.message, /Put the folder back, or name the other folder itself/)
  assert.deepEqual(pc.starts, [])
  assert.equal(pc.isRunning(pc.shop), false)
}

/** `kovo status` and `kovo setup` say the same, and suggest no boot of a lab. */
async function setupSaysElsewhere(pc, led) {
  for (const [command, status] of [
    ['status', 'ok'],
    ['setup', 'needs_human'],
    ['status', 'ok'],
  ]) {
    const answer = await pc.cli(command)
    saysElsewhere(pc, answer, status, led)
    assert.doesNotMatch(answer.stdout, /kovo lab boot/)
    assert.equal(answer.data.complete, false)
    assert.deepEqual(answer.data.live, { kind: 'lab_led_elsewhere' })
    assert.equal(answer.data.next.command, 'kovo setup --json')
    const commands = answer.envelope.remediation.map(fix => fix.command)
    assert.ok(commands.includes(`kovo setup --json --app-folder ${led.to}`), answer.stdout)
  }
}

for (const git of [true, false]) {
  const where = git ? 'in a git repository' : 'outside of git'

  test(`${where}: a path that leads to another app starts nothing, and that app has a lab of its own`, async t => {
    const pc = await finished(t, { git })
    const other = join(pc.top, 'other')
    writeLab(other)
    writeFileSync(join(other, '.kovo/lab.json'), '{}')
    utimesSync(join(other, '.kovo/lab.json'), 1, 1)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(other, pc.shop)
    // What a start of Kovo has to bring back is still on record afterwards.
    markStoppedByDown(pc.home, pc.project, pc.shop)
    pc.engine.docker(['stop', pc.project])
    for (const more of [[], ['--force'], ['--plan', '--service', 'web', '--port', '3000']]) {
      const refused = await boot(pc, ...more)
      saysElsewhere(pc, refused, 'lab_boot_failed', { to: other })
      assert.deepEqual(
        refused.envelope.remediation.map(fix => fix.command),
        [`kovo lab boot --repo ${other} --json`],
      )
    }
    // Also from inside of it: there the system says the real path.
    const inside = await pc.h.cli(['lab', 'boot', '--json'], {
      ...{ cwd: other, runner: async () => ok() },
    })
    saysElsewhere(pc, inside, 'lab_boot_failed', { to: other })
    assert.ok(existsSync(join(pc.home, 'labs', `${pc.project}.stopped-by-down`)))
    await setupSaysElsewhere(pc, { to: other })

    const own = await pc.cli('lab', 'boot', '--repo', other)
    assert.equal(own.envelope.status, 'ok', own.stdout)
    assert.deepEqual(pc.starts.splice(0), [['boot', other]])
    assert.equal(own.data.labRepo.path, other)
    const chosen = await pc.cli('setup', '--app-folder', other)
    assert.match(chosen.data.message, new RegExp(`Kovo now tests ${other} instead of ${pc.shop}`))
    assert.equal(chosen.data.complete, true, chosen.stdout)
  })

  test(`${where}: a path that leads to a folder without a lab file does not ask for one there`, async t => {
    const pc = await finished(t, { git })
    const empty = join(pc.top, 'empty')
    mkdirSync(empty)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(empty, pc.shop)
    // It ran until now. What Kovo does not start, it does not leave running either.
    assert.equal(pc.isRunning(pc.shop), true)
    saysElsewhere(pc, await boot(pc), 'lab_boot_failed', { to: empty })
    await setupSaysElsewhere(pc, { to: empty })
    assert.equal(existsSync(join(empty, '.kovo')), false)

    unlinkSync(pc.shop)
    renameSync(`${pc.shop}-before`, pc.shop)
    const status = await pc.cli('status')
    assert.doesNotMatch(status.data.message, /that path leads/)
    const back = await pc.cli('setup')
    assert.equal(back.data.complete, true, back.stdout)
    assert.deepEqual(pc.starts, [['restore', pc.shop]])
  })

  test(`${where}: a repository that was moved and linked back is named by its new path`, async t => {
    const pc = await finished(t, { git })
    const code = dirname(pc.shop)
    renameSync(code, join(pc.top, 'disk'))
    symlinkSync(join(pc.top, 'disk'), code)
    const to = join(pc.top, 'disk/shop')
    saysElsewhere(pc, await boot(pc), 'lab_boot_failed', { to })
    await setupSaysElsewhere(pc, { to })
    const own = await pc.cli('lab', 'boot', '--repo', to)
    assert.equal(own.envelope.status, 'ok', own.stdout)
    assert.deepEqual(pc.starts, [['boot', to]])
  })

  test(`${where}: a folder that was made anew at the same place starts`, async t => {
    const pc = await finished(t, { git })
    renameSync(pc.shop, `${pc.shop}-before`)
    writeLab(pc.shop)
    const again = await boot(pc)
    assert.equal(again.envelope.status, 'ok', again.stdout)
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })
}

test('a link on the way that was always there does not count, also with a folder made anew below it', async t => {
  const pc = await finished(t, {
    prepare: top => {
      mkdirSync(join(top, 'disk'))
      symlinkSync(join(top, 'disk'), join(top, 'code'))
    },
  })
  assert.equal((await boot(pc, '--force')).envelope.status, 'ok')
  renameSync(pc.shop, `${pc.shop}-before`)
  writeLab(pc.shop)
  assert.equal((await boot(pc, '--force')).envelope.status, 'ok')
  assert.equal(pc.starts.length, 2)

  // The same link, to another place.
  pc.starts.length = 0
  writeLab(join(pc.top, 'disk-2/shop'))
  unlinkSync(join(pc.top, 'code'))
  symlinkSync(join(pc.top, 'disk-2'), join(pc.top, 'code'))
  const led = { from: join(pc.top, 'disk/shop'), to: join(pc.top, 'disk-2/shop') }
  saysElsewhere(pc, await boot(pc), 'lab_boot_failed', led)
})

test('a link that leads nowhere is named too, without a command for that place', async t => {
  const pc = await finished(t)
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(join(pc.top, 'nowhere'), pc.shop)
  const refused = await boot(pc)
  saysElsewhere(pc, refused, 'lab_boot_failed', { to: join(pc.top, 'nowhere') })
  assert.deepEqual(refused.envelope.remediation, [])
})

test('what Kovo brings back by itself stays off, and comes back once the folder is back', async t => {
  const pc = await finished(t)
  const other = join(pc.top, 'other')
  writeLab(other)
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(other, pc.shop)
  markStoppedByDown(pc.home, pc.project, pc.shop)
  // As after an update or a restart of the computer: the start job brings Kovo back, and goes on with its labs.
  let healthy = false
  const { startStack } = pc.setup
  pc.setup.checkHealth = async () => ({ ok: healthy, status: healthy ? 200 : 0 })
  pc.setup.startStack = async () => {
    healthy = true
    return startStack()
  }
  const back = await pc.cli('setup')
  assert.equal(healthy, true)
  saysElsewhere(pc, back, 'needs_human', { to: other })

  let time = 0
  const ctx = { now: () => time, sleep: async ms => void (time += ms), platform: 'linux' }
  const jobs = []
  const deps = {
    spawnJob: () => async (_home, name) => {
      jobs.push(name)
      return process.pid
    },
  }
  const mark = join(pc.home, 'labs', `${pc.project}.stopped-by-down`)
  // The setup call above stopped the lab, which is the last word on it.
  markStoppedByDown(pc.home, pc.project, pc.shop)
  const { starting, off } = await startStoppedLabs(ctx, pc.home, deps, null)
  assert.deepEqual([starting, off.map(({ repo }) => repo), jobs], [[], [pc.shop], []])
  assert.ok(off[0].reason.includes(`leads to ${other} now`))
  assert.ok(existsSync(mark))

  unlinkSync(pc.shop)
  renameSync(`${pc.shop}-before`, pc.shop)
  assert.deepEqual((await startStoppedLabs(ctx, pc.home, deps, null)).starting, [pc.shop])
  assert.equal(jobs.length, 1)
})

test('kovo up says of a lab whose path leads elsewhere that it stays off', async t => {
  const pc = SYSTEMS.macOS.make(t)
  const top = realpathSync(pc.homedir)
  const [shop, other] = [join(top, 'shop'), join(top, 'other')]
  for (const repo of [shop, other]) writeLab(repo)
  const project = labProjectName(shop)
  recordStart(pc.home, project, shop, LAB_COMPOSE_FILE)
  writeLabRecord(pc.home, project, recordOf(shop))
  markStoppedByDown(pc.home, project, shop)
  renameSync(shop, `${shop}-before`)
  symlinkSync(other, shop)
  const up = await pc.cli('up', '--no-wait', '--json')
  assert.equal(up.code, 0, up.said)
  assert.deepEqual(up.envelope.data.labs, [])
  const [warning] = up.envelope.warnings.filter(({ code }) => code === 'lab_led_elsewhere')
  assert.ok(warning.message.includes(`leads to ${other} now, and led to ${shop} when`), up.said)
  assert.ok((await pc.cli('up', '--no-wait')).said.includes(warning.message))
  assert.ok(existsSync(join(pc.home, 'labs', `${project}.stopped-by-down`)))
})

test('in a terminal, setup does not ask to start a lab whose path leads elsewhere', async t => {
  const pc = await finished(t)
  await pc.cli('lab', 'stop', '--app-folder', pc.shop)
  mkdirSync(join(pc.top, 'other'))
  renameSync(pc.shop, `${pc.shop}-before`)
  symlinkSync(join(pc.top, 'other'), pc.shop)
  const ask = async question => assert.fail(question)
  const { stdout, stderr } = await pc.h.cli(['setup'], {
    ...{ cwd: pc.top, runner: async () => ok(), setup: { ask } },
  })
  assert.match(stdout + stderr, /that path leads to \S+other now/)
  assert.deepEqual(pc.starts, [])
})

for (const [kind, start] of Object.entries({ boot: labBoot, restore: labRestore }))
  test(`a ${kind} that has begun already looks at the path itself, before anything starts`, async t => {
    const pc = await finished(t)
    const other = join(pc.top, 'other')
    writeLab(other)
    renameSync(pc.shop, `${pc.shop}-before`)
    symlinkSync(other, pc.shop)
    const compose = async args => (args.includes('stop') ? ok() : assert.fail(args.join(' ')))
    const engine = { ...pc.engine, compose }
    const result = await start(
      {
        ...{ cwd: pc.shop, now: () => 0, sleep: async () => {}, platform: 'linux', env: {} },
        runner: async () => ok(),
      },
      {
        ...{ repo: pc.shop, home: pc.home, engine, composeFile: LAB_COMPOSE_FILE },
        ...{ service: null, port: null, knownProjectId: null, learnBuildHosts: false, force: true },
        onProgress: () => {},
        labSource: async () => assert.fail('nothing to start'),
        rpc: async method => assert.fail(method),
        enableLocalLab: async () => assert.fail('nothing to start'),
      },
    )
    assert.equal(result.kind, 'failed', JSON.stringify(result))
    assert.ok(result.hint.includes(`that path leads to ${other} now, and led to ${pc.shop} when`))
    assert.equal(pc.isRunning(pc.shop), false)
  })

/**
 * What can be at the path of a lab after `after`; it was booted with what `before` made. `to`: where the path leads when a link is on
 * it, `link`: that link and its target.
 */
const FOLDERS = {
  'its folder, untouched': {},
  'a folder made anew': {
    after: (_top, shop) => {
      renameSync(shop, `${shop}-before`)
      writeLab(shop)
    },
  },
  'a link to another app': {
    after: (top, shop) => {
      writeLab(join(top, 'other'))
      renameSync(shop, `${shop}-before`)
      symlinkSync(join(top, 'other'), shop)
    },
    to: 'other',
    link: ['code/shop', 'other'],
  },
  'a folder above it that was moved into place with an older link in it': {
    before: top => {
      writeLab(join(top, 'other'))
      mkdirSync(join(top, 'aside'))
      symlinkSync(join(top, 'other'), join(top, 'aside/shop'))
    },
    after: top => {
      renameSync(join(top, 'code'), join(top, 'code-before'))
      renameSync(join(top, 'aside'), join(top, 'code'))
    },
    to: 'other',
    link: ['code/shop', 'other'],
  },
  'a link that was always there': {
    before: top => {
      mkdirSync(join(top, 'disk'))
      symlinkSync(join(top, 'disk'), join(top, 'code'))
    },
    to: 'disk/shop',
    link: ['code', 'disk'],
  },
}
const startFile = pc => join(pc.home, 'labs', `${pc.project}.started-in`)
/** What the lab of an older Kovo has on record of its last start. */
const RECORDS = {
  'without a start record': pc => rmSync(startFile(pc), { force: true }),
  'with a start record that names no real path': pc => {
    const { real, ...started } = JSON.parse(readFileSync(startFile(pc), 'utf8'))
    assert.equal(typeof real, 'string')
    writeFileSync(startFile(pc), JSON.stringify(started))
  },
}
const recordedPlace = pc =>
  existsSync(startFile(pc)) ? (JSON.parse(readFileSync(startFile(pc), 'utf8')).real ?? null) : null
const isMarked = pc => existsSync(join(pc.home, 'labs', `${pc.project}.stopped-by-down`))
const bootCommand = (pc, named = '') => `kovo lab boot --repo ${pc.shop}${named} --json`

/**
 * Kovo says once where the path of the lab leads now, by which link, and why the lab stays off; then what to ask the user, and last the
 * command for after their yes. `lies`: what is at the path, as in `FOLDERS`.
 */
function saysOff(
  pc,
  message,
  lies = {},
  { state = 'The lab of @ is off', why = NO_RECORD, command = bootCommand(pc) } = {},
) {
  const { to, link } = lies
  const named =
    link === undefined ? '' : ` (${join(pc.top, link[0])} is a link to ${join(pc.top, link[1])})`
  const text =
    `${state.replace('@', pc.shop)}: its path leads to ${to === undefined ? pc.shop : join(pc.top, to)} now${named}, and ${why}. ` +
    'Ask the user whether the app in that folder is theirs. Only when they say yes, start the lab with the data that was kept: ' +
    `\`${command}\`.`
  assert.equal(message.split(text).length, 2, `${message}\n\n${text}`)
}
const NO_RECORD = 'Kovo has no record of the folder it was last started with'
/** The same as a warning beside the answer about something else. */
function warnsOff(pc, { envelope }, lies) {
  const said = envelope.warnings.filter(({ code }) => code === 'lab_stays_off')
  saysOff(pc, said.map(({ message }) => message).join('\n'), lies)
}
/** The answer is about this lab: a question for the user, and no command as the next step. */
function asksUser(pc, { data, envelope }, lies, says) {
  assert.equal(envelope.status, 'needs_human')
  saysOff(pc, data.message, lies, says)
  assert.deepEqual(data.live, { kind: 'lab_stays_off' })
  assert.deepEqual([data.complete, data.next], [false, { kind: 'needs_human', step: 'lab_boot' }])
  const [{ message, command }] = envelope.remediation
  assert.equal(message, 'Only after the user said that the app in that folder is theirs')
  assert.equal(command, bootCommand(pc))
}

/** What `kovo down` does with the labs. It says that Kovo brings back those whose last start is on record. */
async function down(pc, ...repos) {
  const ctx = { now: () => 0, sleep: async () => {} }
  const placeOf = repo => recordedPlace({ ...pc, project: labProjectName(repo) })
  const returns = new Map(repos.map(repo => [repo, placeOf(repo) === realpathSync(repo)]))
  const { labs } = await stopRunningLabs(ctx, pc.engine, pc.home, false)
  const stopped = repos.map(name => ({
    name,
    stop: { kind: 'stopped' },
    returns: returns.get(name),
  }))
  const byName = (a, b) => a.name.localeCompare(b.name)
  assert.deepEqual(labs.sort(byName), stopped.sort(byName))
}

/** `kovo setup` finds Kovo off, as after an update or a restart of the computer: its start job goes on with the labs. */
async function setupStartsKovo(pc, ...args) {
  let healthy = false
  const { checkHealth, startStack } = pc.setup
  pc.setup.checkHealth = async () => ({ ok: healthy, status: healthy ? 200 : 0 })
  pc.setup.startStack = async () => {
    healthy = true
    return startStack()
  }
  const answer = await pc.cli('setup', ...args)
  assert.equal(healthy, true)
  Object.assign(pc.setup, { checkHealth, startStack })
  return answer
}

/** `kovo up` on a computer with a lab that ran before `kovo down`. `record`: what is on record of its start. */
async function up(t, { git = false, before = () => {}, after = () => {} }, record) {
  const machine = SYSTEMS.macOS.make(t)
  const top = realpathSync(machine.homedir)
  const shop = join(top, 'code/shop')
  before(top)
  writeLab(shop)
  if (git) mkdirSync(join(top, 'code/.git'))
  const pc = { home: machine.home, project: labProjectName(shop), shop, top }
  recordStart(pc.home, pc.project, shop, LAB_COMPOSE_FILE)
  writeLabRecord(pc.home, pc.project, recordOf(shop))
  record(pc)
  markStoppedByDown(pc.home, pc.project, shop)
  after(top, shop)
  const jobs = []
  const spawnJob = () => async (_home, _name, task) => {
    jobs.push([task.kind, task.repo])
    return process.pid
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
      runner: machine.world.runner,
      stdout: text => (stdout += text),
      stderr: () => {},
      setup: { spawnJob },
    })
    assert.equal(code, 0, stdout)
    return stdout
  }
  const { data, warnings } = JSON.parse(await run('--json'))
  assert.deepEqual(
    jobs,
    data.labs.map(repo => ['lab_restore', repo]),
  )
  const said = warnings.filter(({ code }) => code === 'lab_stays_off')
  return { pc, run, labs: data.labs, said: said.map(({ message }) => message).join('\n') }
}

for (const git of [true, false])
  for (const [record, drop] of Object.entries(RECORDS))
    for (const [name, lies] of Object.entries(FOLDERS)) {
      const { before, after, to } = lies
      const where = `${git ? 'in a git repository' : 'outside of git'}, a lab ${record} and ${name} at its path`

      test(`${where} stays off with kovo up`, async t => {
        const { pc, run, labs, said } = await up(t, { git, before, after }, drop)
        saysOff(pc, said, lies)
        saysOff(pc, await run(), lies)
        assert.deepEqual([labs, isMarked(pc), recordedPlace(pc)], [[], true, null])
      })

      test(`${where} stays off with setup, and one typed boot starts it`, async t => {
        const pc = await finished(t, { git, prepare: before })
        drop(pc)
        await down(pc, pc.shop)
        after?.(pc.top, pc.shop)
        asksUser(pc, await setupStartsKovo(pc), lies)
        for (const command of ['status', 'setup', 'setup', 'status'])
          asksUser(pc, await pc.cli(command), lies)
        assert.deepEqual([pc.starts, isMarked(pc), recordedPlace(pc)], [[], true, null])

        const asked = await boot(pc, ...(git ? ['--force'] : []))
        assert.equal(asked.envelope.status, 'ok', asked.stdout)
        assert.deepEqual(pc.starts.splice(0), [['boot', pc.shop]])
        assert.equal(recordedPlace(pc), to === undefined ? pc.shop : join(pc.top, to))
        // From here on it is a lab like any other.
        await down(pc, pc.shop)
        const back = await setupStartsKovo(pc)
        assert.equal(back.data.complete, true, back.stdout)
        assert.deepEqual(pc.starts, [['restore', pc.shop]])
      })

      test(`${where} stays off with setup for a third app, which names it, as status does`, async t => {
        const pc = await finished(t, { git, prepare: before })
        drop(pc)
        await down(pc, pc.shop)
        after?.(pc.top, pc.shop)
        const third = join(pc.top, 'third')
        writeLab(third)
        const moved = await setupStartsKovo(pc, '--app-folder', third)
        assert.equal(moved.data.complete, true, moved.stdout)
        assert.deepEqual([pc.starts.splice(0), isMarked(pc)], [[['boot', third]], true])
        warnsOff(pc, moved, lies)
        warnsOff(pc, await pc.cli('status'), lies)
        // Also when Kovo starts again.
        await down(pc, third)
        warnsOff(pc, await setupStartsKovo(pc), lies)
        assert.deepEqual([pc.starts, isMarked(pc)], [[['restore', third]], true])
        assert.equal(recordedPlace(pc), null)
      })

      const isLinked = lies.link !== undefined
      test(`${where} ${isLinked ? 'stops when it runs, and asks the user' : 'runs through setup and status untouched'}`, async t => {
        const pc = await finished(t, { git, prepare: before })
        drop(pc)
        after?.(pc.top, pc.shop)
        pc.changes.length = 0
        if (isLinked) {
          const stopped = await setupStartsKovo(pc)
          asksUser(pc, stopped, lies)
          assert.match(stopped.data.message, /The app in that folder ran on this lab's data/)
          for (const command of ['status', 'setup']) asksUser(pc, await pc.cli(command), lies)
          assert.deepEqual([pc.starts, recordedPlace(pc)], [[], null])
          assert.equal(pc.isRunning(pc.shop), false)
          return
        }
        for (const answer of [
          await setupStartsKovo(pc),
          await pc.cli('status'),
          await pc.cli('setup'),
        ]) {
          assert.equal(answer.data.complete, true, answer.stdout)
          assert.doesNotMatch(answer.stdout, /lab_stays_off|kovo lab boot/)
        }
        assert.deepEqual([pc.starts, pc.changes, recordedPlace(pc)], [[], [], null])
        assert.equal(pc.isRunning(pc.shop), true)
      })

      test(`${where} is not started by a restore that has begun already`, async t => {
        const pc = await finished(t, { git, prepare: before })
        drop(pc)
        await down(pc, pc.shop)
        after?.(pc.top, pc.shop)
        const { hint, fixes } = await realRestore(pc)
        saysOff(pc, hint, lies)
        assert.ok(fixes.some(({ command }) => command === bootCommand(pc)))
        // The end of that job is no failure of setup's.
        for (const command of ['status', 'setup', 'status'])
          asksUser(pc, await pc.cli(command), lies)
        assert.deepEqual([pc.starts, recordedPlace(pc)], [[], null])
      })
    }

/** The job of a restore, with the real restore and an engine that starts nothing. */
async function realRestore(pc) {
  const compose = async args => (args.includes('stop') ? ok() : assert.fail(args.join(' ')))
  const deps = { ...pc.setup, labRestore, labEngine: () => ({ ...pc.engine, compose }) }
  const ctx = { cwd: pc.shop, now: () => 0, sleep: async () => {}, platform: 'linux', env: {} }
  const name = labJobName(pc.shop)
  await runJobTask(ctx, pc.home, name, { kind: 'lab_restore', repo: pc.shop }, deps, 0)
  const { result } = readJob(pc.home, name)
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  return result
}

for (const git of [true, false]) {
  const where = git ? 'in a git repository' : 'outside of git'

  for (const app of ['a third app', 'the inner app'])
    test(`${where}, of two nested labs without start records the inner one, a link now, stays off with setup for ${app}`, async t => {
      const outer = await finished(t, { git })
      const shop = join(outer.shop, 'api')
      const pc = { ...outer, shop, project: labProjectName(shop) }
      writeLab(shop)
      assert.equal((await pc.cli('setup', '--app-folder', shop)).data.complete, true)
      assert.deepEqual(pc.starts.splice(0), [['boot', shop]])
      // Both run.
      pc.labs.set(outer.project, true)
      for (const lab of [outer, pc]) RECORDS['without a start record'](lab)
      FOLDERS['a link to another app'].after(pc.top, shop)
      await down(pc, outer.shop, shop)

      const third = join(pc.top, 'third')
      writeLab(third)
      const isThird = app === 'a third app'
      const answer = await setupStartsKovo(pc, ...(isThird ? ['--app-folder', third] : []))
      const said = answer.envelope.warnings.map(({ message }) => message)
      saysOff(pc, [answer.data.message, ...said].join('\n'), {
        to: 'other',
        link: ['code/shop/api', 'other'],
      })
      assert.deepEqual(pc.starts, isThird ? [['boot', third]] : [])
      assert.deepEqual([outer, pc].map(isMarked), [true, true])
      const { stdout } = await pc.cli('status')
      for (const lab of [outer, pc]) assert.ok(stdout.includes(bootCommand(lab)), stdout)
    })

  /** The lab was started through a link, and its path is a folder of its own now. */
  const throughLink = {
    git,
    before: top => {
      writeLab(join(top, 'disk'))
      mkdirSync(join(top, 'code'))
      symlinkSync(join(top, 'disk'), join(top, 'code/shop'))
    },
    after: (_top, shop) => {
      unlinkSync(shop)
      writeLab(shop)
    },
  }
  const led = pc => ({ why: `led to ${join(pc.top, 'disk')} when the lab was last started` })

  test(`${where}: a lab started through a link stays off with kovo up when a folder is at its path`, async t => {
    const { pc, labs, said } = await up(t, throughLink, () => {})
    assert.deepEqual([labs, isMarked(pc)], [[], true])
    saysOff(pc, said, {}, led(pc))
  })

  test(`${where}: a lab started through a link stays off with setup when a folder is at its path, until a typed boot`, async t => {
    const pc = await finished(t, { git, prepare: throughLink.before })
    await down(pc, pc.shop)
    throughLink.after(pc.top, pc.shop)
    saysOff(pc, (await setupStartsKovo(pc)).data.message, {}, led(pc))
    assert.deepEqual([pc.starts, isMarked(pc)], [[], true])
    const asked = await boot(pc)
    assert.equal(asked.envelope.status, 'ok', asked.stdout)
    assert.deepEqual([pc.starts, recordedPlace(pc)], [[['boot', pc.shop]], pc.shop])
  })

  test(`${where}: a path that leads to itself starts with a typed boot, whatever the record says`, async t => {
    for (const more of [[], ['--force']]) {
      const pc = await finished(t, { git })
      RECORDS['without a start record'](pc)
      const { after } = FOLDERS['a link to another app']
      after(pc.top, pc.shop)
      const [other, third] = ['other', 'third'].map(name => join(pc.top, name))
      assert.equal((await boot(pc, '--force')).envelope.status, 'ok')
      assert.deepEqual([pc.starts.splice(0), recordedPlace(pc)], [[['boot', pc.shop]], other])

      // A link to a third place is another matter.
      await down(pc, pc.shop)
      writeLab(third)
      unlinkSync(pc.shop)
      symlinkSync(third, pc.shop)
      saysElsewhere(pc, await boot(pc, ...more), 'lab_boot_failed', { from: other, to: third })
      assert.equal(recordedPlace(pc), other)

      unlinkSync(pc.shop)
      renameSync(`${pc.shop}-before`, pc.shop)
      const back = await boot(pc, ...more)
      assert.equal(back.envelope.status, 'ok', back.stdout)
      assert.deepEqual([pc.starts, recordedPlace(pc)], [[['boot', pc.shop]], pc.shop])
    }
  })

  for (const name of ['its folder, untouched', 'a link that was always there'])
    test(`${where}: a lab with a start record and ${name} at its path comes back with kovo up and with setup`, async t => {
      const { before } = FOLDERS[name]
      const { pc: started, labs, said } = await up(t, { git, before }, () => {})
      assert.deepEqual([labs, said], [[started.shop], ''])
      const pc = await finished(t, { git, prepare: before })
      await down(pc, pc.shop)
      const back = await setupStartsKovo(pc)
      assert.equal(back.data.complete, true, back.stdout)
      assert.deepEqual(pc.starts, [['restore', pc.shop]])
    })
}

test('the command for a lab that stays off names its lab file when that is not the usual one', async t => {
  const other = '.kovo/other.compose.yml'
  const { pc, said } = await up(t, {}, lab => {
    RECORDS['without a start record'](lab)
    const record = recordOf(lab.shop)
    const restore = { ...record.restore, composeFile: other }
    writeLabRecord(lab.home, lab.project, { ...record, restore })
  })
  saysOff(pc, said, {}, { command: bootCommand(pc, ` --compose-file ${other}`) })
})

test('in a terminal, setup does not ask to start a lab without a start record', async t => {
  const pc = await finished(t)
  RECORDS['without a start record'](pc)
  await down(pc, pc.shop)
  const ask = async question => assert.fail(question)
  const { stdout, stderr } = await pc.h.cli(['setup'], {
    ...{ cwd: pc.top, runner: async () => ok(), setup: { ask } },
  })
  saysOff(pc, (stdout + stderr).replace(/\s+/g, ' '))
  assert.deepEqual(pc.starts, [])
})

/** What Docker has of a lab whose start ended early. */
const LEFT = {
  'only a volume': pc => pc.volumes.set(pc.project, `${pc.project}_data`),
  'only a stopped container': pc => pc.labs.set(pc.project, false),
}
/** Where setup finds the lab: it has booted one before, or its lab step is still to come. */
const STEPS = { 'a finished setup': 'done', 'the lab step of setup': 'pending' }

/** Kovo has no record of the lab. `leave`: what Docker has of it. */
async function unrecorded(t, { leave = () => {}, step = 'pending', name }) {
  const { before, after } = FOLDERS[name]
  const pc = await finished(t, { prepare: before })
  pc.labs.delete(pc.project)
  for (const path of [recordPath(pc.home, pc.project), startFile(pc)]) rmSync(path)
  leave(pc)
  after?.(pc.top, pc.shop)
  if (step === 'pending') {
    const state = JSON.parse(readFileSync(pc.stateFile, 'utf8'))
    for (const open of ['lab_boot', 'ready']) state.steps[open] = { status: 'pending' }
    writeFileSync(pc.stateFile, JSON.stringify(state))
  }
  return pc
}
const hasNoRecord = pc =>
  assert.deepEqual(
    [pc.starts, existsSync(recordPath(pc.home, pc.project)), existsSync(startFile(pc))],
    [[], false, false],
  )
/** The first typed boot starts the lab and writes the record; from then on setup is content. */
async function bootStarts(pc, { to } = {}) {
  const asked = await boot(pc)
  assert.equal(asked.envelope.status, 'ok', asked.stdout)
  assert.deepEqual(pc.starts.splice(0), [['boot', pc.shop]])
  assert.equal(recordedPlace(pc), to === undefined ? pc.shop : join(pc.top, to))
  const done = await pc.cli('setup')
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(pc.starts, [])
}
/** The record of a boot job of the lab, whose process is `pid`. */
const jobOf = (pc, pid) =>
  publishJob(pc.home, labJobName(pc.shop), {
    ...{ schema: JOB_SCHEMA, pid, identity: null, startedAt: Date.now(), kind: 'running' },
    task: labBootTask(pc.shop, {
      ...{ composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: null },
      ...{ learnBuildHosts: false, force: false },
    }),
    progress: JOB_STARTING,
  })
const HERE = ['its folder, untouched', 'a folder made anew', 'a link to another app']

for (const [where, step] of Object.entries(STEPS))
  for (const name of HERE) {
    const lies = FOLDERS[name]
    for (const [left, leave] of Object.entries(LEFT)) {
      const what = `${where}, a lab without any record, with ${left} in Docker and ${name} at its path`

      test(`${what}: Kovo asks the user, and a typed boot starts it`, async t => {
        const pc = await unrecorded(t, { leave, step, name })
        for (const command of ['status', 'setup', 'setup', 'status'])
          asksUser(pc, await pc.cli(command), lies)
        asksUser(pc, await setupStartsKovo(pc), lies)
        hasNoRecord(pc)
        await bootStarts(pc, lies)
      })

      test(`${what}: a boot job that was killed is not started again`, async t => {
        for (const first of ['status', 'setup']) {
          const pc = await unrecorded(t, { leave, step, name })
          jobOf(pc, spawnSync(process.execPath, ['--version']).pid)
          for (const command of [first, 'setup', 'status'])
            asksUser(pc, await pc.cli(command), lies)
          hasNoRecord(pc)
          await bootStarts(pc, lies)
        }
      })
    }

    test(`${where}, a lab without any record, with nothing in Docker and ${name} at its path: setup boots it`, async t => {
      const pc = await unrecorded(t, { step, name })
      assert.doesNotMatch((await pc.cli('status')).stdout, /lab_stays_off/)
      const done = await pc.cli('setup')
      assert.equal(done.data.complete, true, done.stdout)
      assert.deepEqual(pc.starts, [['boot', pc.shop]])
    })
  }

for (const [where, step] of Object.entries(STEPS)) {
  const name = 'its folder, untouched'

  for (const listing of ['ps -aq', 'ps -q', 'volume ls'])
    test(`${where}: nothing starts while Docker does not answer \`${listing}\` about a lab without any record`, async t => {
      const leave = listing === 'ps -q' ? LEFT['only a stopped container'] : undefined
      const pc = await unrecorded(t, { leave, step, name })
      pc.deaf.to = listing
      for (const [command, status] of [
        ['status', 'ok'],
        ['setup', 'error'],
        ['status', 'ok'],
      ]) {
        const answer = await pc.cli(command)
        assert.equal(answer.envelope.status, status, answer.stdout)
        assert.match(answer.data.message, /did not start the lab of .*: the Docker daemon is not/)
        assert.deepEqual(
          [answer.data.complete, answer.data.next.command],
          [false, 'kovo setup --json'],
        )
        assert.doesNotMatch(answer.stdout, /kovo lab boot|stopped on purpose/)
      }
      hasNoRecord(pc)
      pc.deaf.to = null
      if (leave !== undefined) return asksUser(pc, await pc.cli('setup'))
      assert.equal((await pc.cli('setup')).data.complete, true)
      assert.deepEqual(pc.starts, [['boot', pc.shop]])
    })

  for (const isRecorded of [false, true])
    test(`${where}: a boot job that is killed while setup waits for it ${isRecorded ? 'starts again when its start is on record' : 'does not start again without a start record'}`, async t => {
      const pc = await unrecorded(t, { leave: LEFT['only a stopped container'], step, name })
      if (isRecorded) recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
      const waits = ['-e', 'setInterval(() => {}, 1000)']
      const { child: job } = startForTest(t, process.execPath, waits, {
        cwd: pc.top,
        env: process.env,
      })
      jobOf(pc, job.pid)
      const sleep = async () => {
        if (job.exitCode !== null || job.signalCode !== null) return
        job.kill('SIGKILL')
        await once(job, 'exit')
      }
      const setup = { cwd: pc.top, runner: async () => ok(), sleep }
      const answer = await pc.h.cli(['setup', '--json'], setup)
      assert.equal(job.signalCode, 'SIGKILL')
      if (isRecorded) {
        assert.equal(answer.data.complete, true, answer.stdout)
        assert.equal(pc.starts.length, 1)
      } else {
        asksUser(pc, answer)
        hasNoRecord(pc)
        await bootStarts(pc)
      }
    })

  test(`${where}: a first boot that failed after its start was written down is booted again by setup`, async t => {
    const pc = await unrecorded(t, { leave: LEFT['only a stopped container'], step, name })
    recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
    assert.doesNotMatch((await pc.cli('status')).stdout, /lab_stays_off/)
    assert.equal((await pc.cli('setup')).data.complete, true)
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })

  for (const [left, leave] of Object.entries(LEFT))
    test(`${where}: with ${left} of a first boot that failed, and a folder made anew at its path, Kovo asks the user`, async t => {
      const pc = await unrecorded(t, { leave, step, name })
      recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
      FOLDERS['a folder made anew'].after(pc.top, pc.shop)
      const why = 'the folder there is not the one that the lab was last started with'
      for (const command of ['status', 'setup', 'status'])
        asksUser(pc, await pc.cli(command), {}, { why })
      assert.deepEqual(pc.starts, [])
      await bootStarts(pc)
    })

  test(`${where}: a first boot that failed and left nothing in Docker is booted again with a folder made anew`, async t => {
    const pc = await unrecorded(t, { step, name })
    recordStart(pc.home, pc.project, pc.shop, LAB_COMPOSE_FILE)
    FOLDERS['a folder made anew'].after(pc.top, pc.shop)
    assert.equal((await pc.cli('setup')).data.complete, true)
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })

  test(`${where}: the volume of the app's folder alone, which a boot makes before it starts, holds back no first boot`, async t => {
    const leave = pc => pc.volumes.set(pc.project, `${pc.project}_kovo-app-folder`)
    const pc = await unrecorded(t, { leave, step, name })
    assert.equal((await pc.cli('setup')).data.complete, true)
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })

  test(`${where}: after kovo lab down setup boots the lab that it left off`, async t => {
    const pc = await unrecorded(t, { leave: LEFT['only a volume'], step, name })
    LEFT['only a stopped container'](pc)
    asksUser(pc, await pc.cli('setup'))
    const down = await pc.cli('lab', 'down', '--repo', pc.shop)
    assert.equal(down.envelope.status, 'ok', down.stdout)
    assert.deepEqual([pc.labs.size, pc.volumes.size], [0, 0])
    assert.equal((await pc.cli('setup')).data.complete, true)
    assert.deepEqual(pc.starts, [['boot', pc.shop]])
  })
}

for (const [where, step] of Object.entries(STEPS))
  for (const name of HERE)
    test(`${where}, a first start whose containers still run, with ${name} at its path: Kovo asks the user, and leaves them`, async t => {
      const lies = FOLDERS[name]
      const state =
        'The first start of the lab of @ did not end, its containers run, and Kovo does not go on with it by itself'
      const pc = await unrecorded(t, { leave: pc => pc.labs.set(pc.project, true), step, name })
      for (const command of ['status', 'setup', 'setup', 'status'])
        asksUser(pc, await pc.cli(command), lies, { state })
      hasNoRecord(pc)
      assert.equal(pc.labs.get(pc.project), true)
      await bootStarts(pc, lies)
    })

test('a restore that has begun already does not start a lab without any record either', async t => {
  for (const leave of Object.values(LEFT)) {
    const pc = await unrecorded(t, { leave, name: 'a link to another app' })
    saysOff(pc, (await realRestore(pc)).hint, FOLDERS['a link to another app'])
    hasNoRecord(pc)
  }
})
