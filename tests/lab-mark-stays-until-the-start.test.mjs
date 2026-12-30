/**
 * The mark of `kovo down` on a lab stays until a start of the lab has begun, and then until that start has ended, when Kovo can restore
 * the lab. Until then every `kovo up` starts the lab again,
 * or says why it stays off and with which command it starts. A typed `kovo lab boot` boots, whatever an earlier restore ended with.
 * The real commands, jobs and checks run; Docker is a stand-in.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { JOB_SCHEMA, publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import { runCli } from '../packages/cli/src/cli.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { markStoppedByDown, recordStart } from '../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../packages/cli/src/lab-record.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { beginStart } from '../packages/cli/src/lab-stop.mjs'
import { jobDeps, labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { SYSTEMS } from './helpers/kovo-machines.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const LAB_FILE = 'services:\n  web:\n    image: web:1\n'

function writeLab(repo) {
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), LAB_FILE)
}

const ended = (task, end) => ({
  ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, startedAt: Date.now(), task },
  ...{ kind: 'finished', ...end },
})
const FAILED = { result: { kind: 'error', reason: 'the old failure', fixes: [] } }

/** A computer whose lab `kovo down` stopped. `up` is the real command; `during` runs before the job that it starts. */
function afterDown(t) {
  const pc = SYSTEMS.macOS.make(t)
  const top = realpathSync(pc.homedir)
  const shop = join(top, 'shop')
  writeLab(shop)
  const project = labProjectName(shop)
  recordStart(pc.home, project, shop, LAB_COMPOSE_FILE)
  writeLabRecord(pc.home, project, {
    ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://web:3000' },
    ...{ hostPorts: [], database: { kind: 'none' } },
    restore: {
      ...{
        args: ['-p', project],
        override: '{"services":{}}',
        service: 'web',
        network: 'n',
        alias: 'a',
      },
      ...{ root: shop, composeFile: LAB_COMPOSE_FILE },
    },
  })
  markStoppedByDown(pc.home, project, shop)
  const sandbox = {
    ...{ homedir: pc.homedir, env: {}, now: () => 0, sleep: async () => {}, err: () => {} },
    runner: async () => ok(),
  }
  const engine = { docker: async () => ok(), compose: async () => ok(), sandbox }
  const tasks = []
  const up = async ({ during = () => {}, setup = {} } = {}) => {
    let stdout = ''
    const spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
      tasks.push(task.kind)
      during()
      await runJobTask(ctx, home, name, task, deps, startedAt)
      return process.pid
    }
    await runCli(['up', '--no-wait', '--json'], {
      env: { PATH: join(top, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
      ...{ homedir: pc.homedir, cwd: top, platform: pc.platform, runner: pc.world.runner },
      ...{ sleep: () => delay(5), readTextFile: () => assert.fail('no such file') },
      request: async () => {
        throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
      },
      ...{ stdout: text => (stdout += text), stderr: () => {} },
      setup: { ...jobDeps, spawnJob, labEngine: () => engine, labRestore, ...setup },
    })
    const { data, warnings } = JSON.parse(stdout)
    const off = warnings.filter(({ code }) => code === 'lab_led_elsewhere')
    return { labs: data.labs, off: off.map(({ message }) => message), tasks: tasks.splice(0) }
  }
  const replace = () => {
    renameSync(shop, `${shop}-before`)
    writeLab(shop)
  }
  const isMarked = () => existsSync(join(pc.home, 'labs', `${project}.stopped-by-down`))
  const job = () => readJob(pc.home, labJobName(shop))
  const leave = record => publishJob(pc.home, labJobName(shop), record)
  return { ...pc, engine, isMarked, job, leave, project, replace, shop, up }
}

/** Every `kovo up` names the lab with its command, and starts nothing. */
async function staysOff(pc) {
  for (const _ of [1, 2]) {
    const { labs, off, tasks } = await pc.up()
    assert.deepEqual([labs, tasks, off.length], [[], [], 1])
    assert.ok(off[0].includes(`The folder at ${pc.shop} is not the one the lab was started with`))
    assert.ok(off[0].includes(`\`kovo lab boot --repo ${pc.shop} --json\``), off[0])
    assert.ok(pc.isMarked())
  }
}

test('kovo up says each time that a lab with another folder at its path stays off, and starts it once the folder is back', async t => {
  const pc = afterDown(t)
  pc.replace()
  await staysOff(pc)
  rmSync(pc.shop, { recursive: true })
  for (const _ of [1, 2]) {
    const { labs, off, tasks } = await pc.up()
    assert.deepEqual([labs, tasks, off.length], [[], [], 1])
    assert.ok(off[0].includes(`No folder is at ${pc.shop} any more`), off[0])
  }
  renameSync(`${pc.shop}-before`, pc.shop)
  const { labs, off, tasks } = await pc.up()
  assert.deepEqual([labs, off, tasks], [[pc.shop], [], ['lab_restore']])
})

test('a restore that finds another folder when it begins keeps the mark, and the next kovo up names the lab', async t => {
  const pc = afterDown(t)
  assert.deepEqual((await pc.up({ during: pc.replace })).tasks, ['lab_restore'])
  assert.match(pc.job().result.hint, /not the one the lab was started with/)
  assert.ok(pc.isMarked())
  await staysOff(pc)
})

test('after a restore that failed before the start began, each kovo up starts a new one', async t => {
  const pc = afterDown(t)
  const setup = { labRestore: async () => assert.fail('the engine went away') }
  for (const _ of [1, 2]) {
    assert.deepEqual(await pc.up({ setup }), { labs: [pc.shop], off: [], tasks: ['lab_restore'] })
    assert.match(pc.job().result.reason, /the engine went away/)
    assert.ok(pc.isMarked())
  }
})

test('kovo up names a lab whose last boot failed and was not read, and leaves that failure for the boot', async t => {
  const pc = afterDown(t)
  pc.leave(ended({ kind: 'lab_boot', repo: pc.shop }, FAILED))
  const { labs, off, tasks } = await pc.up()
  assert.deepEqual([labs, tasks, off.length], [[], [], 1])
  assert.ok(off[0].includes(`\`kovo lab boot --repo ${pc.shop} --json\``), off[0])
  assert.equal(pc.job().result.reason, 'the old failure')
  assert.ok(pc.isMarked())
})

test('a boot that fails before the start begins keeps the mark', async t => {
  const pc = afterDown(t)
  const deps = { ...jobDeps, labBoot: async () => assert.fail('the lab file is wrong') }
  const ctx = { now: Date.now, sleep: async () => {}, platform: 'linux', homedir: pc.homedir }
  const task = { kind: 'lab_boot', repo: pc.shop, source: { kind: 'not_copied' } }
  await runJobTask(ctx, pc.home, labJobName(pc.shop), task, deps, 1)
  assert.equal(pc.job().result.kind, 'error')
  assert.ok(pc.isMarked())
})

test('the mark of a lab that Kovo cannot restore goes when the start begins, and stays when Docker does not let it begin', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-lab-mark-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const repo = join(home, 'shop')
  writeLab(repo)
  const project = labProjectName(repo)
  markStoppedByDown(home, project, repo)
  const mark = join(home, 'labs', `${project}.stopped-by-down`)
  const start = docker => beginStart({ docker }, home, project, repo, LAB_COMPOSE_FILE)
  const busy = async () => ({ code: 1, stdout: '', stderr: 'Docker is busy' })
  assert.equal((await start(busy)).kind, 'failed')
  assert.ok(existsSync(mark))
  assert.deepEqual(await start(async () => ok()), { kind: 'begun' })
  assert.ok(!existsSync(mark))
})

/** The shared setup harness with a lab job that an earlier call left. */
function withJob(t) {
  const h = harness(t)
  writeLab(h.repo)
  const name = labJobName(h.repo)
  const task = { kind: 'lab_restore', repo: h.repo }
  const boot = (...flags) => h.cli(['lab', 'boot', '--repo', h.repo, ...flags, '--json'])
  const boots = () => h.calls.filter(call => call === 'lab_boot').length
  const leave = record => publishJob(h.home, name, record)
  return { ...h, boot, boots, job: () => readJob(h.home, name), leave, task }
}

const { pid: GONE } = spawnSync(process.execPath, ['-e', ''])
const RUNNING = { kind: 'running', progress: { label: 'restarting the lab', step: 1, total: 3 } }
const ENDS = {
  failed: FAILED,
  cancelled: { result: { kind: 'cancelled', was: 'restarting the lab', task: 'lab_restore' } },
  crashed: { ...RUNNING, pid: GONE },
}

for (const [how, end] of Object.entries(ENDS))
  test(`a typed boot starts the lab after a restore that ${how}, which nobody read`, async t => {
    const pc = withJob(t)
    pc.leave(ended(pc.task, end))
    const booted = await pc.boot()
    assert.equal(booted.envelope.status, 'ok', booted.stdout)
    assert.match(booted.data.message, /The lab is healthy/)
    assert.deepEqual([pc.boots(), pc.job()], [1, null])
  })

test('a typed boot with a wrong lab file name leaves the end of a restore as it is', async t => {
  const pc = withJob(t)
  const left = ended(pc.task, FAILED)
  pc.leave(left)
  const slip = await pc.boot('--compose-file', '.kovo/labb.compose.yml')
  assert.equal(slip.envelope.status, 'usage', slip.stdout)
  assert.deepEqual([pc.boots(), pc.job()], [0, left])
})

test('a typed boot reports a restore at work, and the call after its end boots', async t => {
  const pc = withJob(t)
  pc.leave(ended(pc.task, RUNNING))
  // It ends as soon as somebody waits for it.
  const sleep = async () => pc.leave(ended(pc.task, FAILED))
  const during = await pc.cli(['lab', 'boot', '--repo', pc.repo, '--json'], { sleep })
  assert.equal(during.envelope.status, 'ok', during.stdout)
  assert.match(during.data.message, /Lab boot in progress: restarting the lab/)
  assert.equal(pc.boots(), 0)
  await sleep()
  assert.match((await pc.boot()).data.message, /The lab is healthy/)
  assert.equal(pc.boots(), 1)
})

test('a boot at work, and one whose failure nobody read, still answer a typed boot', async t => {
  const pc = withJob(t)
  const task = { ...pc.task, kind: 'lab_boot', source: { kind: 'not_copied' } }
  pc.leave(ended(task, RUNNING))
  assert.match((await pc.boot()).data.message, /Lab boot in progress/)
  pc.leave(ended(task, FAILED))
  const failed = await pc.boot()
  assert.equal(failed.envelope.status, 'lab_boot_failed', failed.stdout)
  assert.match(failed.data.message, /the old failure/)
  assert.deepEqual([pc.boots(), pc.job()], [0, null])
})
