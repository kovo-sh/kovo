/**
 * The background jobs of a stand-in computer of `lab-computer.mjs`. The job of a lab is the real one, around a start that begins as the
 * real one does; the jobs that start Kovo itself are stand-ins. Kovo's server answers.
 */
import { spawnSync } from 'node:child_process'
import { setTimeout as delay } from 'node:timers/promises'
import { JOB_SCHEMA, publishJob, readJob } from '../../packages/cli/src/background-job.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { beginStart, isStartingLabs, runningLabJobs } from '../../packages/cli/src/lab-stop.mjs'
import { identityOf } from '../../packages/cli/src/process-identity.mjs'
import { RUNTIME_JOB } from '../../packages/cli/src/setup-job-poll.mjs'
import { labJobName, runJobTask } from '../../packages/cli/src/setup-jobs.mjs'
import { runUntilItWaits } from './job-turn.ts'
import { startForTest } from './spawn-async.ts'

/** A process that has ended. */
export const { pid: GONE } = spawnSync(process.execPath, ['-e', ''])
export const RUNNING = {
  kind: 'running',
  progress: { label: 'restarting the lab', step: 1, total: 3 },
}
export const jobOf = (task, more) => ({
  ...{ schema: JOB_SCHEMA, pid: GONE, identity: null, startedAt: Date.now(), task },
  ...more,
})
export const restoreOf = repo => ({ kind: 'lab_restore', repo, sameApp: null })

export const READY = {
  ...{ kind: 'ready', origin: 'http://always:3000', projectId: 'project-1', vendors: [] },
  ...{ services: [{ name: 'always', healthy: true }], warnings: [], blockedHosts: [] },
  ...{ baseImageRegistries: [], credentialChecks: [], externalServices: [] },
  ...{ database: { kind: 'none' }, buildHosts: { kind: 'not_built' } },
}
const never = new Promise(() => {})

/** Setup's ports, for a Kovo whose server answers. @param {(repo: string) => Promise<boolean>} runs whether the lab of this app does */
export const portsOf = runs => ({
  checkHealth: async () => ({ ok: true, status: 200 }),
  scanWorkerReady: async () => ({ kind: 'started' }),
  ...{ removeOlderImages: async () => {}, imageDownloads: async () => [] },
  startStack: async () => ({
    config: { url: 'http://127.0.0.1:8000', origin: 'http://127.0.0.1:8000' },
    note: null,
  }),
  publishLabPorts: async () => ({ kind: 'ports', ports: [] }),
  readContainerSessionToken: async () => 'b'.repeat(64),
  labLive: async (_ctx, _engine, _home, repo) =>
    (await runs(repo)) ? { kind: 'live' } : { kind: 'down', reason: 'it exited' },
  liveProof: {
    ...{ observe: async () => ({ kind: 'unknown' }), save: async () => {} },
    holds: async () => false,
  },
})

/**
 * @returns {any[]} the tasks of the jobs. `pc.world.starts` says what becomes of the start of a lab: `killed before it begins`,
 *   `killed once it has begun`, `killed once its containers run`, `killed once Kovo is on its network`, `fails before it begins`, `fails
 *   once it has begun`; else the lab runs. `pc.world.onlyOf`: of this app only. `pc.world.joined`: the labs that Kovo reaches. The call that starts a job goes
 *   on when that has ended, or waits for a lab. A command of `pc.cli` ends once every lab has started whose turn had come
 */
export function withJobs(pc) {
  const jobs = []
  /** Those of labs that this process runs, and that have not ended. */
  const here = new Set()
  const spawnJob = (ctx, deps) => async (home, name, task, startedAt) => {
    jobs.push(task)
    if (task.repo === undefined && task.kind !== 'labs') {
      const result = { kind: 'ready', origin: 'http://always:3000', warnings: [], note: null }
      publishJob(home, name, jobOf(task, { startedAt, kind: 'finished', result }))
      return process.pid
    }
    let kill = () => {}
    const isKilled = new Promise(resolve => (kill = () => resolve('killed')))
    const reach = async where => {
      if (pc.world.onlyOf !== undefined && pc.world.onlyOf !== task.repo) return
      if (pc.world.starts === `fails ${where}`) throw new Error('the disk is full')
      if (pc.world.starts !== `killed ${where}`) return
      kill()
      await never
    }
    const start = async (_ctx, { repo }) => {
      await reach('before it begins')
      const project = labProjectName(repo)
      await beginStart(pc.labs.engine, home, project, repo, LAB_COMPOSE_FILE)
      await reach('once it has begun')
      pc.labs.up(project)
      await reach('once its containers run')
      pc.world.joined?.add(project)
      await reach('once Kovo is on its network')
      return READY
    }
    const ports = { ...deps, labBoot: start, labRestore: start }
    if (task.repo !== undefined) here.add(name)
    const { ends, pauses } = runUntilItWaits(ctx, name, own =>
      runJobTask(own, home, name, task, ports, startedAt),
    )
    const over = () => here.delete(name)
    ends.then(over, over)
    if ((await Promise.race([pauses, isKilled])) === 'killed')
      publishJob(home, name, jobOf(task, { ...RUNNING, startedAt }))
    return process.pid
  }
  pc.world.setup = {
    ...pc.world.setup,
    ...portsOf(async repo => pc.labs.runs(labProjectName(repo))),
    spawnJob,
  }
  const { cli } = pc
  pc.cli = async (...args) => {
    const answer = await cli(...args)
    const now = Date.now
    const isOurTurn = () => runningLabJobs(pc.home, now()).every(name => here.has(name))
    while (isStartingLabs(pc.home, now()) && isOurTurn()) await delay(5)
    return answer
  }
  return jobs
}

/** The process of the job that starts this lab is at work from here on, and does `code` meanwhile. */
export async function atWork(t, pc, repo, code = '') {
  const run = `${code};setInterval(() => {}, 1000);console.log('on')`
  const { child } = startForTest(t, process.execPath, ['-e', run], {
    ...{ cwd: pc.homedir, env: process.env, detached: true },
  })
  await new Promise(resolve => child.stdout.once('data', resolve))
  const own = { pid: child.pid, identity: identityOf(child.pid) }
  const name = labJobName(repo)
  publishJob(pc.home, name, {
    ...(readJob(pc.home, name) ?? jobOf(restoreOf(repo), RUNNING)),
    ...own,
  })
}

/** The process of the job that prepares the sandbox is at work from here on. */
export async function sandboxJobAtWork(t, pc) {
  const run = "setInterval(() => {}, 1000);console.log('on')"
  const { child } = startForTest(t, process.execPath, ['-e', run], {
    ...{ cwd: pc.homedir, env: process.env, detached: true },
  })
  const over = new Promise(resolve => child.once('exit', () => resolve(true)))
  await new Promise(resolve => child.stdout.once('data', resolve))
  const own = { pid: child.pid, identity: identityOf(child.pid) }
  publishJob(pc.home, RUNTIME_JOB, { ...jobOf({ kind: 'runtime' }, RUNNING), ...own })
  return { isOver: () => over, kill: () => child.kill('SIGKILL') }
}
