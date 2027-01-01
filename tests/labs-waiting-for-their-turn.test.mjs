// @linux-only: the stand-in computers run Kovo's real host code, which reads /proc
/**
 * What the user asks for while a lab waits for its turn to come back: nothing of it has been started yet, so it is in nobody's way.
 * The real commands and jobs run on the stand-in computer of `helpers/lab-computer.mjs`; only the start of the containers is a stand-in.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { readJob } from '../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { beginStart, runningLabJobs } from '../packages/cli/src/lab-stop.mjs'
import { labProjectName } from '../packages/cli/src/lab-engine.mjs'
import { mayRunHere } from '../packages/cli/src/nested-labs.mjs'
import { labJobName, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { atWork, withJobs } from './helpers/lab-jobs.mjs'

const READY = {
  ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
  ...{ services: [{ name: 'always', healthy: true }], warnings: [], blockedHosts: [] },
  ...{ baseImageRegistries: [], credentialChecks: [], externalServices: [] },
  ...{ database: { kind: 'none' }, buildHosts: { kind: 'not_built' } },
}

/**
 * Setup is finished for `shop`, and the app at `name` has a lab too. `kovo down` stopped both, and `kovo up` brings them back: the
 * restore of `shop` is at work in a process of its own for as long as the test lasts. `fails`: what a boot ends with before it begins.
 */
async function slowRestoreOfShop(t, name, fails = null) {
  const pc = await labComputer(t, SYSTEMS.Linux.make)
  pc.labs.remove(pc.deskProject)
  const second = join(pc.homedir, name)
  recordStart(pc.home, pc.lab(second), second, LAB_COMPOSE_FILE)
  const state = loadSetupState(pc.home, 0)
  const { start: done } = state.steps
  const steps = { ...state.steps, app: done, model_key: done, lab_boot: done, ready: done }
  saveSetupState(pc.home, { ...state, steps, app: { kind: 'repo', path: pc.shop } })
  withJobs(pc)
  const ends = []
  /** How each start of a lab ended, in order. */
  const starts = []
  pc.world.setup.spawnJob = (ctx, deps) => async (home, job, task, startedAt) => {
    if (task.repo === pc.shop) {
      await atWork(t, pc, pc.shop)
      return readJob(home, job).pid
    }
    // The real check whether the lab may run beside the others, and the real begin of a start.
    const start = async (own, { repo, sameApp }) => {
      const may = await mayRunHere(own, pc.labs.engine, home, repo, sameApp ?? null)
      starts.push([task.kind, repo, may.kind])
      const hint = may.kind === 'free' ? (task.kind === 'lab_boot' ? fails : null) : may.reason
      if (hint !== null)
        return {
          ...{ kind: 'failed', stage: 'start', fixBy: 'kovo', services: [], logs: [] },
          ...{ hint, fixes: may.fixes ?? [], baseImageRegistries: [], credentialChecks: [] },
          ...{ blockedHosts: [], buildHosts: { kind: 'not_built' } },
        }
      await beginStart(pc.labs.engine, home, labProjectName(repo), repo, LAB_COMPOSE_FILE)
      pc.labs.up(labProjectName(repo))
      return READY
    }
    const ports = { ...deps, labBoot: start, labRestore: start, labEngine: () => pc.labs.engine }
    // As the real one: it returns once the process is there, which goes on by itself.
    ends.push(runJobTask(ctx, home, job, task, ports, startedAt))
    return process.pid
  }
  assert.equal((await pc.cli('down')).code, 0)
  const { envelope, said } = await pc.cli('up', '--no-wait', '--json')
  assert.ok(envelope.data.labs.includes(second), said)
  assert.equal(pc.labs.runs(labProjectName(second)), false)
  const finish = async () => {
    process.kill(readJob(pc.home, labJobName(pc.shop)).pid, 'SIGKILL')
    await Promise.all(ends)
    while (runningLabJobs(pc.home, Date.now()).length > 0) await delay(5)
  }
  return { pc, second, starts, finish }
}

test('kovo lab boot of an app starts it while the restore of another app takes its time', async t => {
  const { pc, second, starts, finish } = await slowRestoreOfShop(t, 'zoo')
  const call = ['lab', 'boot', '--repo', second, '--service', 'always', '--port', '3000', '--json']
  const { said } = await pc.cli(...call)
  const isOn = pc.labs.runs(labProjectName(second))
  const begun = starts.slice()
  await finish()
  assert.deepEqual([isOn, begun], [true, [['lab_boot', second, 'free']]], said)
  assert.doesNotMatch(said, /did not take --service and --port/)
})

test('kovo lab boot of an app inside the folder of a lab that only waits for its turn starts it', async t => {
  const { pc, second, starts, finish } = await slowRestoreOfShop(t, 'mono')
  const inner = join(second, 'web')
  mkdirSync(join(inner, '.kovo'), { recursive: true })
  writeFileSync(join(inner, LAB_COMPOSE_FILE), 'services:\n  always:\n    image: web:1\n')
  const { said } = await pc.cli('lab', 'boot', '--repo', inner, '--json')
  const begun = starts.slice()
  await finish()
  assert.deepEqual(begun, [['lab_boot', inner, 'free']], said)
})

test('after a boot that failed Kovo does not start the lab by itself at the turn that it had', async t => {
  const { pc, second, starts, finish } = await slowRestoreOfShop(t, 'zoo', 'the lab file is wrong')
  const { envelope, said } = await pc.cli('lab', 'boot', '--repo', second, '--json')
  assert.equal(envelope.status, 'lab_boot_failed', said)
  await finish()
  assert.deepEqual(starts, [['lab_boot', second, 'free']])
  assert.equal(pc.labs.runs(labProjectName(second)), false)
})
