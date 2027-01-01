// @ts-check
// Detached background jobs for slow setup work (starting Kovo, booting or restoring a lab).
//
// A coding agent's tool call times out after about two minutes, so no `--json` call may block on a multi-minute boot.
// Like the OpenRouter sign-in listener, the work runs in a DETACHED child process. It publishes non-secret progress
// to `<kovoHome>/run/<name>.json` (schema `kovo.job/v1`, which carries its pid). Every caller polls the same file
// for a bounded time, and
// one job per name runs at a time: starting a job takes the lock file `<name>.claim` (the shared race-free
// `acquireLockFile`), so `kovo setup` and
// `kovo lab boot` share one per-lab lock. A finished result is handed to exactly one caller, which consumes it,
// unless that caller only shows it (`keep`) so the caller that must act on it still reads it.
//
// A job is alive while its very process is (`process-identity.mjs`: the start time the OS reports for its pid), however
// long it runs: a first image build can take an hour. A record is only ever removed under the job's claim, after
// checking that it is still the ended job's own, so a live job's record is never removed.
//
// A record names the version of Kovo that wrote it (`THIS_KOVO`); one without a name is from before that. A job of another version that is
// at work is waited for like an own one, because to end it could leave a half-made sandbox or server. Its end is not this Kovo's: nobody
// is told it, and the next caller starts the job anew.
import { mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { startDetachedNode } from './detached-process.mjs'
import { fullDiskNow } from './full-disk.mjs'
import { runDir } from './openrouter-signin.mjs'
import { MUST_LAND_MS, readPrivateFile, retryWhileOpen, writePrivateFile } from './private-file.mjs'
import { HOST_PROCESSES, identityOf, isSameProcess } from './process-identity.mjs'
import { acquireLockFile, lockRecord } from './setup-lock.mjs'
import { nameEnd } from './told.mjs'
import { THIS_KOVO } from './version.mjs'

export const JOB_SCHEMA = 'kovo.job/v1'
/** How long the call that starts a job waits on it before reporting progress (agent tool calls time out at ~2 min). */
export const JOB_WAIT_MS = 25_000
/** Progress of a job whose process has not published its own yet (no content: the window does not print it). */
export const JOB_STARTING = Object.freeze({ label: 'starting', step: 0, total: null })
/** Shortest wait even when the call's budget is spent, so quick jobs still finish in the same call. */
const JOB_MIN_WAIT_MS = 1_000
/** How often a caller that waits looks at the job. */
export const JOB_POLL_MS = 500

/**
 * @typedef {{ label: string, step: number, total: number | null }} StageProgress
 * @typedef {StageProgress | (StageProgress & { build: import('./lab-build-progress.mjs').BuildStatus })
 *   | (StageProgress & { amount: import('./terminal-progress.mjs').Amount })
 *   | (StageProgress & { database: string })} JobProgress `amount`: only where it is known; `database`: what the new server does on its
 *   database meanwhile, as a clause (`databaseWork`)
 * @typedef {import('./setup-jobs.mjs').JobTask} JobTask
 * @typedef {import('./setup-jobs.mjs').JobResult} JobResult every result a job stores: writers and readers share this one type
 * @typedef {{ schema: typeof JOB_SCHEMA, pid: number, identity: string | null, task: JobTask, startedAt: number }} JobOwner
 *   `identity`: which process instance `pid` is (`process-identity.mjs`); null when the OS did not tell, or in a
 *   record an older CLI wrote
 * @typedef {JobOwner & { kind: 'running', progress: JobProgress, read?: true }} RunningRecord
 * @typedef {JobOwner & { kind: 'finished', result: JobResult, finishedAt?: number, read?: true }} FinishedRecord `finishedAt`: absent in
 *   one that an older Kovo wrote, and for a job that did not run to its end. `read`: a command has given this end in full
 *   ({@link markRead}), so the next one need not; a record without it is unread. A `running` record has it only once its job crashed,
 *   and what that job was starting still has to come back
 * @typedef {RunningRecord | FinishedRecord} JobRecord
 * @typedef {{ kind: 'absent' } | { kind: 'running', record: RunningRecord } | { kind: 'crashed', record: RunningRecord }
 *   | { kind: 'finished', record: FinishedRecord } | { kind: 'outdated', record: JobRecord }} JobView `outdated`: a job of another version
 *   of Kovo that has ended, however it did
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} JobClock
 * @typedef {(running: { progress: JobProgress, startedAt: number }) => void} OnJobProgress hears what the job does at each look at it
 * @typedef {(tookMs: number) => void} OnJobEnded hears how long a job worked, when its end is handed out and that is known
 * @typedef {(home: string, name: string, task: JobTask, startedAt: number) => Promise<number>} SpawnJob starts the
 *   job and returns its pid; the job itself publishes progress and its result with {@link publishJob}
 */

/**
 * @template {JobResult} [R=JobResult]
 * @typedef {{ kind: 'finished', result: R }
 *   | { kind: 'running', progress: JobProgress, startedAt: number }
 *   | { kind: 'crashed', reason: string }} JobPoll
 */

const jobPath = (home, name) => join(runDir(home), `${name}.json`)
const claimPath = (home, name) => join(runDir(home), `${name}.claim`)
/** The Node error code of a caught `error`, if any. @param {any} error @returns {string | undefined} */
const errorCode = error => error?.code
const isJobName = name => /^[a-z0-9][a-z0-9-]{0,120}$/.test(name)

/**
 * The record of job `name` as it stands in its file, whichever Kovo wrote it.
 * @param {string} home @param {string} name @returns {{ record: JobRecord, isOwn: boolean } | null}
 */
function storedJob(home, name) {
  let parsed
  try {
    parsed = JSON.parse(readPrivateFile(jobPath(home, name)))
  } catch (error) {
    // Missing, or caught between create and write: no record yet.
    if (errorCode(error) === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
  const known = parsed?.schema === JOB_SCHEMA && ['running', 'finished'].includes(parsed?.kind)
  if (!known || !Number.isSafeInteger(parsed.pid)) return null
  const { version, ...record } = parsed
  return { record: { ...record, identity: typeof record.identity === 'string' ? record.identity : null }, isOwn: version === THIS_KOVO }
}

/**
 * The record of job `name`; null without one, and when it is the end of a job of another version.
 * @param {string} home @param {string} name @returns {JobRecord | null}
 */
export function readJob(home, name) {
  const stored = storedJob(home, name)
  if (stored === null || stored.isOwn) return stored?.record ?? null
  const view = viewJob(home, name)
  return view.kind === 'absent' || view.kind === 'outdated' ? null : view.record
}

/** @param {JobRecord} record */
const recordText = record => `${JSON.stringify({ ...record, version: THIS_KOVO })}\n`

/**
 * Atomic write of the job record (called by the job process itself). A `running` record is advisory progress: if it
 * cannot be written (even after the Windows sharing retries) the job carries on and its next record replaces it, so
 * a progress write never fails the job. The `finished` record is the result: it waits longer for a reader that has the
 * record open, and throws on failure.
 * @param {string} home @param {string} name @param {JobRecord} record
 */
export function publishJob(home, name, record) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  try {
    const text = recordText(record)
    if (record.kind === 'finished') writePrivateFile(jobPath(home, name), text, undefined, MUST_LAND_MS)
    else writePrivateFile(jobPath(home, name), text)
  } catch (error) {
    if (record.kind !== 'running') throw error
    // Readers keep the previous record, which still names this live pid; the next progress or the result supersedes it.
  }
}

/**
 * When job `name`'s record was written last, NaN once it is gone. Its `startedAt` is from before its process was made.
 * @param {string} home @param {string} name
 */
function recordedAt(home, name) {
  try {
    return statSync(jobPath(home, name)).mtimeMs
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return NaN
    throw error
  }
}

/**
 * Whether the file still has the record `seen` of the same job in the same state (its progress may differ).
 * @param {ReturnType<typeof storedJob>} stored @param {JobRecord} seen
 */
const isSameRecord = (stored, seen) =>
  stored !== null && stored.record.kind === seen.kind && stored.record.pid === seen.pid && stored.record.startedAt === seen.startedAt

/**
 * Job `name` as it is right now.
 * @param {string} home @param {string} name @param {import('./process-identity.mjs').IdentityPort} [processes]
 * @returns {JobView}
 */
function viewJob(home, name, processes = HOST_PROCESSES) {
  for (;;) {
    const stored = storedJob(home, name)
    if (stored === null) return { kind: 'absent' }
    const { record, isOwn } = stored
    if (record.kind === 'finished') return isOwn ? { kind: 'finished', record } : { kind: 'outdated', record }
    // Read as an end already ({@link markRead}), which wrote the file anew: its time no longer says when the job wrote it.
    if (record.read === true) return { kind: isOwn ? 'crashed' : 'outdated', record }
    if (isSameProcess(record, () => recordedAt(home, name), processes)) return { kind: 'running', record }
    // A job's last act is to publish its result: gone, with the record still `running`, is a crash.
    if (isSameRecord(storedJob(home, name), record)) return { kind: isOwn ? 'crashed' : 'outdated', record }
  }
}

/**
 * Why a `running` record is dead. On a full disk the job could not write that down, so the disk is asked now.
 * @param {string} home @param {RunningRecord} record
 */
const crashReason = (home, record) =>
  [`The background job stopped before it finished (it was ${record.progress.label}).`, fullDiskNow(home)].filter(Boolean).join(' ')

/**
 * Read-only view of job `name` for status surfaces: never consumes a result and never starts a job. A `running`
 * record whose process is gone reads as `crashed` (the next {@link awaitJob} reports it once and starts afresh).
 * @param {string} home @param {string} name @param {number} now @returns {JobPoll | null}
 */
export function peekJob(home, name, now) {
  const view = viewJob(home, name)
  switch (view.kind) {
    case 'absent':
    case 'outdated':
      return null
    case 'running':
      return { kind: 'running', progress: view.record.progress, startedAt: view.record.startedAt }
    default:
      return jobEnd(home, view)
  }
}

/** @param {string} home @param {Extract<JobView, { kind: 'finished' | 'crashed' }>} view @returns {Exclude<JobPoll, { kind: 'running' }>} */
const jobEnd = (home, view) =>
  view.kind === 'finished'
    ? { kind: 'finished', result: view.record.result }
    : { kind: 'crashed', reason: crashReason(home, view.record) }

/**
 * Exclusive claim to start job `name`: its release handle, or null while another live process (or this one: claims
 * never outlive the spawn that took them) holds it. A claim whose owner is gone is taken over.
 * @returns {(() => void) | null}
 */
function claim(home, name, now) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  const held = acquireLockFile(claimPath(home, name), lockRecord(process.pid, now), 'held')
  return held.kind === 'acquired' ? held.release : null
}

/**
 * Remove the record of an ended job. The claim keeps every other caller from starting a job meanwhile, so the record
 * checked is the record removed.
 * @param {string} home @param {string} name @param {JobRecord} ended @param {number} now
 * @returns {'removed' | 'replaced' | 'busy'} `replaced`: another caller took this end first (its record is gone, or
 *   already a new job's); `busy`: another caller holds the claim
 */
function removeEnded(home, name, ended, now) {
  const release = claim(home, name, now)
  if (release === null) return 'busy'
  try {
    if (!isSameRecord(storedJob(home, name), ended)) return 'replaced'
    retryWhileOpen(() => rmSync(jobPath(home, name), { force: true }))
    return 'removed'
  } finally {
    release()
  }
}

/**
 * Forget job `name`'s unread "ready": the caller just saw that what the job started is down, so that result is from
 * before (e.g. a reboot) and {@link awaitJob} must start a fresh job instead of handing it out. A failure stays: its
 * reader has not seen it yet. While another caller holds the claim, that caller is the one taking the result.
 * @param {string} home @param {string} name @param {number} now
 * @returns {JobResult | null} the "ready" that this caller took: what it has to tell the user, nobody has said
 */
export function takeOutdatedReady(home, name, now) {
  const view = viewJob(home, name)
  if (view.kind !== 'finished' || view.record.result?.kind !== 'ready') return null
  return removeEnded(home, name, view.record, now) === 'removed' && view.record.read !== true ? view.record.result : null
}

/** @typedef {(end: Exclude<JobPoll, { kind: 'running' }>) => boolean} EndTest which ends of a job a caller means */

/**
 * This very end of job `name`, for `told.mjs`. It names this version: what another one has told of a job says nothing of this one's.
 * @param {string} name @param {JobRecord} record @returns {import('./told.mjs').End}
 */
export const endOf = (name, { kind, pid, startedAt }) => ({ thing: `job:${name}`, mark: `${kind} ${pid} ${startedAt} ${THIS_KOVO}` })

/**
 * The answer of the caller gives the end of job `name` in full, if it is one `which` accepts: that end counts as read, and as told once
 * the answer is out. The record stays for a reader that polls the job; {@link dropRead} forgets it. Any other end is untouched: nobody
 * has seen it. While another caller holds the claim, that caller is the one taking the end.
 * @param {{ now: () => number } & import('./told.mjs').Names} ctx @param {string} home @param {string} name @param {EndTest} which
 */
export function markRead(ctx, home, name, which) {
  const release = claim(home, name, ctx.now())
  if (release === null) return
  try {
    const view = viewJob(home, name)
    if ((view.kind === 'finished' || view.kind === 'crashed') && which(jobEnd(home, view))) {
      publishJob(home, name, { ...view.record, read: true })
      nameEnd(ctx, home, endOf(name, view.record))
    }
  } finally {
    release()
  }
}

/** The end `kovo lab down` leaves. @type {EndTest} */
export const isStop = end => end.kind === 'finished' && end.result?.kind === 'cancelled'

/**
 * Forget the end of job `name` when it counts as read ({@link markRead}) and `which` accepts it, so {@link awaitJob} starts a
 * fresh job.
 * @param {string} home @param {string} name @param {number} now @param {EndTest} which
 */
export function dropRead(home, name, now, which) {
  const view = viewJob(home, name)
  if ((view.kind === 'finished' || view.kind === 'crashed') && view.record.read === true && which(jobEnd(home, view)))
    removeEnded(home, name, view.record, now)
}

/**
 * Take job `name` for this process, which goes on with it after the job it runs now: whoever polls sees the next job
 * running before this one ends. False when the job has a record (it runs, or its end is unread) or is being started. The end of another
 * version gives way.
 * @param {string} home @param {string} name @param {JobTask} task @param {number} startedAt @returns {boolean}
 */
export function takeJob(home, name, task, startedAt) {
  const view = viewJob(home, name)
  if (view.kind === 'outdated') removeEnded(home, name, view.record, startedAt)
  const release = claim(home, name, startedAt)
  if (release === null) return false
  try {
    if (storedJob(home, name) !== null) return false
    recordStarted(home, name, task, startedAt, process.pid)
    return true
  } finally {
    release()
  }
}

/** Write the first record of a job, unless its process already published its own (call under the job's claim). */
function recordStarted(home, name, task, startedAt, pid) {
  const owner = { schema: JOB_SCHEMA, pid, identity: identityOf(pid), task, startedAt }
  const record = /** @type {RunningRecord} */ ({ ...owner, kind: 'running', progress: JOB_STARTING })
  try {
    writeFileSync(jobPath(home, name), recordText(record), { mode: 0o600, flag: 'wx' })
  } catch (error) {
    if (errorCode(error) !== 'EEXIST') throw error
  }
}

/**
 * Start job `name` unless one is live, then wait until it finishes or `deadline` passes.
 * @template {JobTask} T
 * @param {JobClock & { onJobProgress?: OnJobProgress, onJobEnded?: OnJobEnded }} ctx
 * @param {string} home @param {string} name the job of `task`: one name only ever runs tasks that store
 *   the same results @param {T} task JSON-safe task description
 * @param {{ spawnJob: SpawnJob, deadline: number, yieldOn: (progress: JobProgress) => boolean,
 *   keep: (end: Exclude<JobPoll, { kind: 'running' }>) => boolean, onRunning: 'report' | 'wait' }} options
 *   `onRunning`: what a caller does with a job an earlier call started. `report` (a `--json` poll): give its progress
 *   after the minimum wait, since the caller polls again anyway. `wait`: stay until the deadline (the resume window,
 *   which re-polls in a loop). The call that starts a job always waits. `yieldOn`: a progress that waits on a
 *   person (a permission dialog) ends the wait at once, so the caller can say so right away. `keep`: an end this
 *   caller only shows stays in the record for the next caller (which reads it, and consumes it unless it keeps it too)
 * @returns {Promise<JobPoll<import('./setup-jobs.mjs').JobResultOf<T>>>}
 */
export async function awaitJob(ctx, home, name, task, { spawnJob, deadline, yieldOn, keep, onRunning }) {
  if (!isJobName(name)) throw new Error(`invalid job name ${name}`)
  const minUntil = ctx.now() + JOB_MIN_WAIT_MS
  const until = Math.max(deadline, minUntil)
  let startedHere = false
  for (;;) {
    const view = viewJob(home, name)
    if (view.kind === 'finished' || view.kind === 'crashed') {
      const end = /** @type {Exclude<JobPoll<import('./setup-jobs.mjs').JobResultOf<T>>, { kind: 'running' }>} */ (jobEnd(home, view))
      const { record } = view
      const handOut = () => {
        if (record.kind === 'finished' && record.finishedAt !== undefined)
          ctx.onJobEnded?.(Math.max(0, Math.floor(record.finishedAt - record.startedAt)))
        return end
      }
      if (keep(end)) return handOut()
      // Hand the end to one caller; a concurrent caller sees no record and starts a fresh job.
      const removal = removeEnded(home, name, view.record, ctx.now())
      if (removal === 'removed') return handOut()
      if (removal === 'replaced') continue
      // Out of time while another caller holds the claim: report the end and leave its record for the next call.
      if (ctx.now() >= until) return handOut()
      await ctx.sleep(JOB_POLL_MS)
      continue
    }
    // One that another caller is taking away is waited for below.
    if (view.kind === 'outdated' && removeEnded(home, name, view.record, ctx.now()) !== 'busy') continue
    if (view.kind === 'running') ctx.onJobProgress?.(view.record)
    // After the minimum wait, so a caller that re-polls in a loop (the resume window) never spins.
    const reportNow = view.kind === 'running' && ((onRunning === 'report' && !startedHere) || yieldOn(view.record.progress))
    if (reportNow && ctx.now() >= minUntil)
      return { kind: 'running', progress: view.record.progress, startedAt: view.record.startedAt }
    const release = view.kind === 'absent' ? claim(home, name, ctx.now()) : null
    if (release !== null) {
      try {
        if (storedJob(home, name) === null) {
          const startedAt = ctx.now()
          const pid = await spawnJob(home, name, task, startedAt)
          startedHere = true
          recordStarted(home, name, task, startedAt, pid)
        }
      } finally {
        release()
      }
      continue
    }
    if (ctx.now() >= until) {
      // Null too for an end of another version that is still there: the next call starts the job.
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

/** The names that have a file like a job record's. @param {string} home @returns {string[]} */
function jobNames(home) {
  let entries
  try {
    entries = readdirSync(runDir(home))
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return []
    throw error
  }
  return entries.filter(f => f.endsWith('.json')).map(f => f.slice(0, -'.json'.length)).filter(isJobName)
}

/** The jobs at work now. @param {string} home @param {number} now @returns {string[]} */
export const runningJobs = (home, now) => jobNames(home).filter(name => viewJob(home, name).kind === 'running')

/**
 * The jobs that have ended, and how. @param {string} home
 * @returns {{ name: string, end: import('./told.mjs').End, poll: Exclude<JobPoll, { kind: 'running' }>, isRead: boolean }[]}
 */
export const endedJobs = home =>
  jobNames(home).flatMap(name => {
    const view = viewJob(home, name)
    if (view.kind !== 'finished' && view.kind !== 'crashed') return []
    return [{ name, end: endOf(name, view.record), poll: jobEnd(home, view), isRead: view.record.read === true }]
  })

/** How often {@link endJob} re-checks that the job process is gone. */
const END_POLL_MS = 200

/**
 * Ask a running job to stop, and wait (on the budget of a job poll) until its process is gone. Its record stays as it was:
 * the caller says how the job ended ({@link publishJob}) or forgets it ({@link forgetEnded}).
 * @param {string} home @param {string} name
 * @param {JobClock & { kill: (pid: number) => void, isAlive: (pid: number) => boolean }} port
 * @returns {Promise<{ kind: 'idle' } | { kind: 'ended' | 'outlived', record: RunningRecord }>}
 */
export async function endJob(home, name, port) {
  const view = viewJob(home, name)
  if (view.kind !== 'running') return { kind: 'idle' }
  const { record } = view
  signalJob(record.pid, port.kill)
  const until = port.now() + JOB_WAIT_MS
  while (port.isAlive(record.pid)) {
    if (port.now() >= until) return { kind: 'outlived', record }
    await port.sleep(END_POLL_MS)
  }
  return { kind: 'ended', record }
}

/** Forget a job {@link endJob} ended. @param {string} home @param {string} name @param {JobRecord} ended @param {number} now */
export const forgetEnded = (home, name, ended, now) => void removeEnded(home, name, ended, now)

/**
 * End job `name` and forget how it ended: Kovo no longer wants its work, so that is no failure and its result counts for nothing.
 * @param {string} home @param {string} name @param {Parameters<typeof endJob>[2]} port
 * @returns {Promise<'idle' | 'ended' | 'outlived'>} `idle`: it was not running; an end nobody had read is forgotten too
 */
export async function discardJob(home, name, port) {
  const { kind } = await endJob(home, name, port)
  if (kind === 'outlived') return kind
  // Read again: it may have ended by itself meanwhile.
  const view = viewJob(home, name)
  if (view.kind !== 'absent' && view.kind !== 'running') removeEnded(home, name, view.record, port.now())
  return kind
}

/**
 * Stop every live Kovo background job (`kovo uninstall`): signal its process group, then remove its files.
 * @param {string} home @param {{ kill: (pid: number) => void, isAlive: (pid: number) => boolean }} port
 * @returns {string[]} names of the jobs that were stopped
 */
export function stopAllJobs(home, port) {
  const stopped = []
  for (const name of jobNames(home)) {
    const view = viewJob(home, name, { ...HOST_PROCESSES, answers: port.isAlive })
    if (view.kind === 'absent') continue
    if (view.kind === 'running') {
      signalJob(view.record.pid, port.kill)
      stopped.push(name)
    }
    rmSync(jobPath(home, name), { force: true })
    rmSync(claimPath(home, name), { force: true })
  }
  return stopped
}

/**
 * Signal a job's whole process group where supported (its docker/compose children too), else the job itself.
 * @param {number} pid @param {(pid: number) => void} kill
 */
export function signalJob(pid, kill) {
  for (const target of process.platform === 'win32' ? [pid] : [-pid, pid]) {
    try {
      kill(target)
      return
    } catch (error) {
      if (errorCode(error) === 'ESRCH') continue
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
