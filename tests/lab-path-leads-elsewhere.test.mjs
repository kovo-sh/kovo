/**
 * A lab belongs to the folder its path led to when it was last started. When the path leads to another folder now, no command starts the
 * lab: `kovo lab boot`, `kovo setup`, `kovo status` and `kovo up` say where the path led and where it leads. The other folder has a lab
 * of its own when somebody names it. A folder made anew at the same real path is the same place.
 * The real commands run; the engine keeps one container per lab, and a boot or a restore is a stand-in that writes down its start.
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
  unlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { ledElsewhere, markStoppedByDown, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { startStoppedLabs } from '../packages/cli/src/setup-jobs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SKIP_KEY = ['setup', '--skip-model-key']

/** An engine that keeps one container for each lab that was started. */
function engineOf(homedir) {
  /** @type {Map<string, boolean>} whether it runs, by project */
  const labs = new Map()
  const docker = async args => {
    const cmd = args.join(' ')
    const project = [...labs.keys()].find(name => cmd.includes(name))
    if (args[0] === 'stop' && project) labs.set(project, false)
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
  return { labs, engine: { docker, compose: async () => ok(), sandbox } }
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
  const { labs, engine } = engineOf(h.home)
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
    labLive: async (_ctx, _engine, _home, repo) =>
      isRunning(repo) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' },
    ...{ labBoot: start('boot'), labRestore: start('restore') },
  })
  const cli = (...args) => h.cli([...args, '--json'], { cwd: top, runner: async () => ok() })
  const done = await cli(...SKIP_KEY, '--app-folder', shop)
  assert.equal(done.data.complete, true, done.stdout)
  assert.deepEqual(starts.splice(0), [['boot', shop]])
  return { ...h, h, cli, engine, isRunning, shop, starts, top, project: labProjectName(shop) }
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

test('a start that did not write down the real path refuses nothing, and the next start writes it down', async t => {
  // The app was always named through a link.
  const pc = await finished(t, {
    prepare: top => {
      mkdirSync(join(top, 'code'))
      mkdirSync(join(top, 'clone'))
      symlinkSync(join(top, 'clone'), join(top, 'code/shop'))
    },
  })
  const [clone, other] = [join(pc.top, 'clone'), join(pc.top, 'other')]
  const started = join(pc.home, 'labs', `${pc.project}.started-in`)
  const forget = (from, instead) => {
    const { real, ...mark } = JSON.parse(readFileSync(started, 'utf8'))
    assert.equal(real, from)
    writeFileSync(started, JSON.stringify({ ...mark, ...instead }))
  }
  const starts = async (to, ...more) => {
    const answer = await boot(pc, ...more)
    assert.equal(answer.envelope.status, 'ok', answer.stdout)
    assert.deepEqual(pc.starts.splice(0), [['boot', pc.shop]])
    assert.equal(JSON.parse(readFileSync(started, 'utf8')).real, to)
  }
  // The folder is made anew at the same target, as by a fresh clone. The link never changed.
  for (const [at, [instead, ...more]] of [[{}], [{}, '--force'], [{ real: null }]].entries()) {
    forget(clone, instead)
    renameSync(clone, `${clone}-before-${at}`)
    writeLab(clone)
    await starts(clone, ...more)
  }
  // Nothing says whether the link led to another folder before.
  forget(clone, {})
  writeLab(other)
  unlinkSync(pc.shop)
  symlinkSync(other, pc.shop)
  await starts(other)

  // The lab has started: from here on, Kovo knows where the path led.
  unlinkSync(pc.shop)
  symlinkSync(clone, pc.shop)
  saysElsewhere(pc, await boot(pc), 'lab_boot_failed', { from: other, to: clone })

  // The same with a link above the folder.
  forget(other, {})
  unlinkSync(pc.shop)
  renameSync(dirname(pc.shop), join(pc.top, 'disk'))
  symlinkSync(join(pc.top, 'disk'), dirname(pc.shop))
  writeLab(pc.shop)
  await starts(join(pc.top, 'disk/shop'))
  // Without any record of a start there is nothing to compare.
  rmSync(started)
  assert.equal(ledElsewhere(pc.home, pc.project, pc.shop), null)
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
