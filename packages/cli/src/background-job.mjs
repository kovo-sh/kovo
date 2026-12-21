// Detached background jobs for slow setup work (starting Kovo, booting or restoring a lab).
//
// A coding agent's tool call times out after about two minutes, so no `--json` call may block on a multi-minute boot.
// Like the OpenRouter sign-in listener, the work runs in a DETACHED child process. It publishes non-secret progress
// to `<kovoHome>/run/<name>.json` (schema `kovo.job/v1`, which carries its pid). Every caller polls the same file
// for a bounded time, and
// one job per name runs at a time: starting a job takes `<name>.claim` (exclusive create), so `kovo setup` and
// `kovo lab boot` share one per-lab lock. A finished result is handed to exactly one caller, which consumes it,
// unless that caller only shows it (`keep`) so the caller that must act on it still reads it.
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { uptime } from 'node:os'
import { join } from 'node:path'
import { startDetachedNode } from './detached-process.mjs'
import { isPidAlive, runDir } from './openrouter-signin.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'

export const JOB_SCHEMA = 'kovo.job/v1'
/** How long one `--json` call waits on a job before reporting progress (agent tool calls time out at ~2 min). */
export const JOB_WAIT_MS = 25_000
/** Progress of a job whose process has not published its own yet (no content: the window does not print it). */
export const JOB_STARTING = Object.freeze({ label: 'starting', step: 0, total: null })
/** Shortest wait even when the call's budget is spent, so quick jobs still finish in the same call. */
const JOB_MIN_WAIT_MS = 1_000
const JOB_POLL_MS = 500
/** A `running` record older than this is a dead job whose pid may have been recycled (e.g. after a reboot). */
const JOB_MAX_AGE_MS = 30 * 60_000
/** `os.uptime()` has whole-second precision. */
const BOOT_SLACK_MS = 5_000

/**
 * @typedef {{ label: string, step: number, total: number | null }} JobProgress
 * @typedef {{ schema: typeof JOB_SCHEMA, kind: 'running', pid: number, task: object, startedAt: number,
 *   progress: JobProgress }
 *   | { schema: typeof JOB_SCHEMA, kind: 'finished', pid: number, task: object, startedAt: number, result: object }
 * } JobRecord
 * @typedef {{ kind: 'finished', result: any }
 *   | { kind: 'running', progress: JobProgress, startedAt: number }
 *   | { kind: 'crashed', reason: string }} JobPoll
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} JobClock
 * @typedef {(home: string, name: string, task: object, startedAt: number) => Promise<number>} SpawnJob starts the
 *   job and returns its pid; the job itself publishes progress and its result with {@link publishJob}
 */

const jobPath = (home, name) => join(runDir(home), `${name}.json`)
const claimPath = (home, name) => join(runDir(home), `${name}.claim`)
const isJobName = name => /^[a-z0-9][a-z0-9-]{0,120}$/.test(name)

/** @returns {JobRecord | null} */
export function readJob(home, name) {
  let parsed
  try {
    parsed = JSON.parse(readPrivateFile(jobPath(home, name)))
  } catch (error) {
    // Missing, or caught between create and write: no record yet.
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
  const known = parsed?.schema === JOB_SCHEMA && ['running', 'finished'].includes(parsed?.kind)
  return known && Number.isSafeInteger(parsed.pid) ? parsed : null
}

/**
 * Atomic write of the job record (called by the job process itself). A `running` record is advisory progress: if it
 * cannot be written (even after the Windows sharing retries) the job carries on and its next record replaces it, so
 * a progress write never fails the job. The `finished` record is the result and throws on failure.
 * @param {string} home @param {string} name @param {JobRecord} record
 */
export function publishJob(home, name, record) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  try {
    writePrivateFile(jobPath(home, name), `${JSON.stringify(record)}\n`)
  } catch (error) {
    if (record.kind !== 'running') throw error
    // Readers keep the previous record, which still names this live pid; the next progress or the result supersedes it.
  }
}

/**
 * A `running` record whose job can still be alive: its pid answers, it is younger than {@link JOB_MAX_AGE_MS}, and it
 * started during this boot (after a reboot its pid may belong to an unrelated process).
 */
const alive = (record, now, isAlive = isPidAlive) =>
  isAlive(record.pid) && now - record.startedAt < JOB_MAX_AGE_MS && record.startedAt >= now - uptime() * 1000 - BOOT_SLACK_MS

/** Why a `running` record is dead. @param {Extract<JobRecord, { kind: 'running' }>} record */
const crashReason = record => `The background job stopped before it finished (it was ${record.progress.label}).`

/**
 * Read-only view of job `name` for status surfaces: never consumes a result and never starts a job. A `running`
 * record whose process is gone reads as `crashed` (the next {@link awaitJob} reports it once and starts afresh).
 * @param {string} home @param {string} name @param {number} now @returns {JobPoll | null}
 */
export function peekJob(home, name, now) {
  const record = readJob(home, name)
  if (record === null) return null
  if (record.kind === 'finished') return { kind: 'finished', result: record.result }
  if (!alive(record, now)) return { kind: 'crashed', reason: crashReason(record) }
  return { kind: 'running', progress: record.progress, startedAt: record.startedAt }
}

/** Exclusive claim to start job `name`; a claim whose owner is gone is taken over once. @returns {boolean} */
function claim(home, name) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      writeFileSync(claimPath(home, name), `${process.pid}\n`, { mode: 0o600, flag: 'wx' })
      return true
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
      const owner = Number(readFileSync(claimPath(home, name), 'utf8').trim())
      // A live owner (this process included: claims never outlive the spawn that took them) is busy.
      if (isPidAlive(owner)) return false
      rmSync(claimPath(home, name), { force: true })
    }
  }
  return false
}

/**
 * Start job `name` unless one is live, then wait until it finishes or `deadline` passes.
 * @param {JobClock} ctx @param {string} home @param {string} name @param {object} task JSON-safe task description
 * @param {{ spawnJob: SpawnJob, deadline: number, yieldOn: (progress: JobProgress) => boolean,
 *   keep: (end: Exclude<JobPoll, { kind: 'running' }>) => boolean }} options `yieldOn`: a progress that waits on a
 *   person (a permission dialog) ends the wait at once, so the caller can say so right away. `keep`: an end this
 *   caller only shows stays in the record for the next caller (which reads it, and consumes it unless it keeps it too)
 * @returns {Promise<JobPoll>}
 */
export async function awaitJob(ctx, home, name, task, { spawnJob, deadline, yieldOn, keep }) {
  if (!isJobName(name)) throw new Error(`invalid job name ${name}`)
  const minUntil = ctx.now() + JOB_MIN_WAIT_MS
  const until = Math.max(deadline, minUntil)
  for (;;) {
    const record = readJob(home, name)
    if (record?.kind === 'finished') {
      // Hand the result to one caller; a concurrent caller sees no record and starts a fresh job.
      const end = /** @type {Extract<JobPoll, { kind: 'finished' }>} */ ({ kind: 'finished', result: record.result })
      if (!keep(end)) rmSync(jobPath(home, name), { force: true })
      return end
    }
    if (record?.kind === 'running' && !alive(record, ctx.now())) {
      const end = /** @type {Extract<JobPoll, { kind: 'crashed' }>} */ ({ kind: 'crashed', reason: crashReason(record) })
      if (!keep(end)) rmSync(jobPath(home, name), { force: true })
      return end
    }
    // After the minimum wait, so a caller that re-polls in a loop (the resume window) never spins.
    if (record?.kind === 'running' && ctx.now() >= minUntil && yieldOn(record.progress))
      return { kind: 'running', progress: record.progress, startedAt: record.startedAt }
    if (record === null && claim(home, name)) {
      try {
        if (readJob(home, name) === null) {
          const startedAt = ctx.now()
          const pid = await spawnJob(home, name, task, startedAt)
          const progress = JOB_STARTING
          try {
            const text = `${JSON.stringify({ schema: JOB_SCHEMA, kind: 'running', pid, task, startedAt, progress })}\n`
            writeFileSync(jobPath(home, name), text, { mode: 0o600, flag: 'wx' })
          } catch (error) {
            // The job already published its own first record.
            if (error?.code !== 'EEXIST') throw error
          }
        }
      } finally {
        rmSync(claimPath(home, name), { force: true })
      }
      continue
    }
    if (ctx.now() >= until) {
      const now = readJob(home, name)
      if (now?.kind === 'running')
        return { kind: 'running', progress: now.progress, startedAt: now.startedAt }
      if (now === null) {
        const progress = JOB_STARTING
        return { kind: 'running', progress, startedAt: ctx.now() }
      }
      continue
    }
    await ctx.sleep(JOB_POLL_MS)
  }
}

/**
 * Stop every live Kovo background job (`kovo uninstall`): signal its process group, then remove its files.
 * @param {string} home @param {{ kill: (pid: number) => void, isAlive: (pid: number) => boolean }} port
 * @returns {string[]} names of the jobs that were stopped
 */
export function stopAllJobs(home, port) {
  let entries
  try {
    entries = readdirSync(runDir(home))
  } catch (error) {
    if (error?.code === 'ENOENT') return []
    throw error
  }
  const stopped = []
  for (const file of entries.filter(f => f.endsWith('.json'))) {
    const name = file.slice(0, -'.json'.length)
    const record = isJobName(name) ? readJob(home, name) : null
    if (record === null) continue
    if (record.kind === 'running' && alive(record, Date.now(), port.isAlive)) {
      signal(record.pid, port.kill)
      stopped.push(name)
    }
    rmSync(jobPath(home, name), { force: true })
    rmSync(claimPath(home, name), { force: true })
  }
  return stopped
}

/** The job's whole process group where supported (its docker/compose children too), else the job itself. */
function signal(pid, kill) {
  for (const target of process.platform === 'win32' ? [pid] : [-pid, pid]) {
    try {
      kill(target)
      return
    } catch (error) {
      if (error?.code === 'ESRCH') continue
      throw error
    }
  }
}

/**
 * Default {@link SpawnJob}: `entry` as a detached, hidden Node process that outlives the CLI call.
 * @param {string} entry absolute path of the job entry module @param {Record<string, string | undefined>} env
 * @returns {SpawnJob}
 */
export function detachedSpawner(entry, env) {
  // Jobs never handle the provider key (the shared spawner drops it).
  return async (home, name, task, startedAt) =>
    startDetachedNode({ entry, payload: { home, name, task, startedAt }, env: { ...env, KOVO_HOME: home } })
}
