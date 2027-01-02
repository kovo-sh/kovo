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
//
// A job that a command ended on purpose ({@link endJob}) leaves a record that says so (`told`). It is there for the calls that wait for
// that very job, however many there are: each ends with it and starts nothing. For everybody else the job is gone, as that command has
// said, and the next call that starts one puts its own record in that place.
import { mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { startDetachedNode } from './detached-process.mjs'
import { fullDiskNow } from './full-disk.mjs'
import { unreadError } from './lab-own-files.mjs'
import { runDir } from './openrouter-signin.mjs'
import { firstUnreadable, MUST_LAND_MS, readPrivateFile, retryWhileOpen, writePrivateFile } from './private-file.mjs'
import { HOST_PROCESSES, identityOf, isSameProcess, isSurelySameProcess } from './process-identity.mjs'
import { acquireLockFile, lockHolder, lockRecord } from './setup-lock.mjs'
import { aboutNow } from './setup-state.mjs'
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
 * @typedef {{ schema: typeof JOB_SCHEMA, pid: number, identity: string | null, task: JobTask, startedAt: number,
 *   setupId?: string }} JobOwner
 *   `identity`: which process instance `pid` is (`process-identity.mjs`); null when the OS did not tell, or in a
 *   record an older CLI wrote. `setupId`: the setup, with its server, that this is about (`aboutNow`), written with the record
 * @typedef {JobOwner & { kind: 'running', progress: JobProgress, read?: true }} RunningRecord
 * @typedef {JobOwner & { kind: 'finished', result: JobResult, finishedAt?: number, boot?: string | null, read?: true,
 *   told?: true }} FinishedRecord
 *   `finishedAt`: absent in one that an older Kovo wrote, and for a job that did not run to its end. `boot`: of a job that failed, the start
 *   of the computer it failed in, where `identity` does not name that; null when the system did not tell. `read`: a command has given this end
 *   in full ({@link markRead}), so the next one need not; a record without it is unread. A `running` record has it only once its job
 *   crashed, and what that job was starting still has to come back. `told`: a command ended the job on purpose, and that has been said:
 *   only a call that waits for this very job still gets it
 * @typedef {RunningRecord | FinishedRecord} JobRecord
 * @typedef {{ kind: 'absent' } | { kind: 'running', record: RunningRecord } | { kind: 'crashed', record: RunningRecord }
 *   | { kind: 'finished', record: FinishedRecord } | { kind: 'stopped', record: FinishedRecord }
 *   | { kind: 'outdated', record: JobRecord }} JobView `stopped`: its record is `told`; `outdated`: a job of another version
 *   of Kovo that has ended, however it did
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void> }} JobClock
 * @typedef {(running: { progress: JobProgress, startedAt: number }) => void} OnJobProgress hears what the job does at each look at it
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, seenJobs?: Set<string> }} WaitClock `seenJobs`: the jobs that this
 *   command has seen at work, which all its calls share (`createContext`); without it, one call of {@link awaitJob} is the whole command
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
    const unread = firstUnreadable([jobPath(home, name)])
    throw unread === null ? error : unreadError(unread)
  }
  const known = parsed?.schema === JOB_SCHEMA && ['running', 'finished'].includes(parsed?.kind)
  if (!known || !Number.isSafeInteger(parsed.pid)) return null
  const { version, ...record } = parsed
  return { record: { ...record, identity: typeof record.identity === 'string' ? record.identity : null }, isOwn: version === THIS_KOVO }
}

/** @param {JobRecord} record */
const isTold = record => record.kind === 'finished' && record.told === true

/**
 * The record of job `name`; null without one, when it was ended on purpose and that has been said, and when it is the end of a job of
 * another version.
 * @param {string} home @param {string} name @returns {JobRecord | null}
 */
export function readJob(home, name) {
  const stored = storedJob(home, name)
  if (stored === null || isTold(stored.record)) return null
  if (stored.isOwn) return stored.record
  const view = viewJob(home, name)
  return view.kind === 'absent' || view.kind === 'outdated' || view.kind === 'stopped' ? null : view.record
}

/** A job that goes on while the user begins anew is one of the new setup. @param {string} home @param {JobRecord} record */
const recordText = (home, record) => `${JSON.stringify({ ...aboutNow(home), ...record, version: THIS_KOVO })}\n`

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
    const text = recordText(home, record)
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
    if (record.kind === 'finished' && isTold(record)) return { kind: 'stopped', record }
    if (record.kind === 'finished') return isOwn ? { kind: 'finished', record } : { kind: 'outdated', record }
    // Read as an end already ({@link markRead}), which wrote the file anew: its time no longer says when the job wrote it.
    if (record.read === true) return { kind: isOwn ? 'crashed' : 'outdated', record }
    if (isSameProcess(record, () => recordedAt(home, name), processes)) return { kind: 'running', record }
    // A job's last act is to publish its result: gone, with the record still `running`, is a crash.
    // Unless a command is ending it, which writes that down next.
    const isBeingEnded = lockHolder(claimPath(home, name), process.pid, 'held')?.step === ENDING
    if (isSameRecord(storedJob(home, name), record)) return { kind: isBeingEnded ? 'running' : isOwn ? 'crashed' : 'outdated', record }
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
    case 'stopped':
      return null
    case 'running':
      return { kind: 'running', progress: view.record.progress, startedAt: view.record.startedAt }
    default:
      return jobEnd(home, view)
  }
}

/** @param {string} home @param {Extract<JobView, { kind: 'finished' | 'stopped' | 'crashed' }>} view @returns {JobEnd} */
const jobEnd = (home, view) =>
  view.kind === 'crashed'
    ? { kind: 'crashed', reason: crashReason(home, view.record) }
    : { kind: 'finished', result: view.record.result }

/** The `step` in the claim of a call that ends the job ({@link endJob}). */
const ENDING = 'ending'

/**
 * Exclusive claim to start job `name`: its release handle, or null while another live process (or this one: claims
 * never outlive the spawn that took them) holds it. A claim whose owner is gone is taken over.
 * @param {string} home @param {string} name @param {number} now @param {typeof ENDING | null} [step]
 * @returns {(() => void) | null}
 */
function claim(home, name, now, step = null) {
  mkdirSync(runDir(home), { recursive: true, mode: 0o700 })
  const held = acquireLockFile(claimPath(home, name), { ...lockRecord(process.pid, now), step }, 'held')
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
 * An end on purpose ({@link isStop}) has been said: from here on it is there only for the calls that wait for that job.
 * @param {string} home @param {string} name @param {FinishedRecord} ended @param {number} now
 */
function tellStop(home, name, ended, now) {
  const release = claim(home, name, now)
  if (release === null) return
  try {
    if (isSameRecord(storedJob(home, name), ended)) publishJob(home, name, { ...ended, read: true, told: true })
  } finally {
    release()
  }
}

/**
 * @typedef {Exclude<JobPoll, { kind: 'running' }>} JobEnd
 * @typedef {(end: JobEnd) => boolean} EndTest which ends of a job a caller means
 */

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

/** The end of a lab's job that a command ended on purpose. @type {EndTest} */
export const isStop = end => end.kind === 'finished' && end.result?.kind === 'cancelled'

/**
 * Forget the end of job `name` when `which` accepts it, so {@link awaitJob} starts a fresh job. One on purpose stays for the calls that
 * wait for that job. While another caller holds the claim, that caller is the one taking the end.
 * @param {string} home @param {string} name @param {number} now @param {(end: JobEnd, record: JobRecord) => boolean} which
 * @returns {JobEnd | null} the end that this caller took and nobody has read: what it has to tell the user, nobody has said
 */
export function takeEnd(home, name, now, which) {
  const view = viewJob(home, name)
  if (view.kind !== 'finished' && view.kind !== 'crashed') return null
  const end = jobEnd(home, view)
  if (!which(end, view.record)) return null
  if (view.kind === 'finished' && isStop(end)) tellStop(home, name, view.record, now)
  else if (removeEnded(home, name, view.record, now) !== 'removed') return null
  return view.record.read === true ? null : end
}

/**
 * {@link takeEnd} for an end that counts as read ({@link markRead}).
 * @param {string} home @param {string} name @param {number} now @param {EndTest} which
 */
export const dropRead = (home, name, now, which) =>
  void takeEnd(home, name, now, (end, record) => record.read === true && which(end))

/**
 * Take job `name` for this process, which goes on with it after the job it runs now: whoever polls sees the next job
 * running before this one ends. False when the job has a record (it runs, or its end is unread) or is being started. The end of another
 * version gives way, and so does one on purpose that has been said.
 * @param {string} home @param {string} name @param {JobTask} task @param {number} startedAt @returns {boolean}
 */
export function takeJob(home, name, task, startedAt) {
  const view = viewJob(home, name)
  if (view.kind === 'outdated') removeEnded(home, name, view.record, startedAt)
  const release = claim(home, name, startedAt)
  if (release === null) return false
  try {
    if (!makeRoom(home, name)) return false
    recordStarted(home, name, task, startedAt, process.pid)
    return true
  } finally {
    release()
  }
}

/**
 * Whether the next job of this name can be recorded: nothing is there any more (call under the job's claim). A file that says nothing goes
 * too, as the computer went off while it was written: nobody else writes it now, and with it there every look would find no job, and start
 * one more.
 * @param {string} home @param {string} name
 */
function makeRoom(home, name) {
  const stored = storedJob(home, name)
  if (stored !== null && !isTold(stored.record)) return false
  retryWhileOpen(() => rmSync(jobPath(home, name), { force: true }))
  return true
}

/** Which job of this computer's a record is of. @param {string} name @param {Pick<JobOwner, 'pid' | 'startedAt'>} record */
const jobMark = (name, { pid, startedAt }) => `${name} ${pid} ${startedAt}`

/**
 * This command goes by the job that is at work now, if any: when somebody ends it on purpose, {@link awaitJob} and {@link seenStop} tell
 * this command so, and it starts nothing.
 * @param {{ seenJobs: Set<string> }} ctx @param {string} home @param {string} name
 */
export function seeJob(ctx, home, name) {
  const view = viewJob(home, name)
  if (view.kind === 'running') ctx.seenJobs.add(jobMark(name, view.record))
}

/**
 * How the job ended that this command has seen at work, when somebody ended it on purpose; else null.
 * @param {{ now: () => number, seenJobs: Set<string> }} ctx @param {string} home @param {string} name
 * @returns {JobResult | null}
 */
export function seenStop(ctx, home, name) {
  const view = viewJob(home, name)
  if (view.kind !== 'stopped' && (view.kind !== 'finished' || !isStop(jobEnd(home, view)))) return null
  if (!ctx.seenJobs.has(jobMark(name, view.record))) return null
  if (view.kind === 'finished') tellStop(home, name, view.record, ctx.now())
  return view.record.result
}

/** Write the first record of a job, unless its process already published its own (call under the job's claim). */
function recordStarted(home, name, task, startedAt, pid) {
  const owner = { schema: JOB_SCHEMA, pid, identity: identityOf(pid), task, startedAt }
  const record = /** @type {RunningRecord} */ ({ ...owner, kind: 'running', progress: JOB_STARTING })
  try {
    writeFileSync(jobPath(home, name), recordText(home, record), { mode: 0o600, flag: 'wx' })
  } catch (error) {
    if (errorCode(error) !== 'EEXIST') throw error
  }
}

/**
 * Start job `name` unless it has a record, or somebody else is starting it, and wait for nothing.
 * @param {{ now: () => number }} ctx @param {string} home @param {string} name @param {JobTask} task @param {SpawnJob} spawnJob
 * @param {() => boolean} isDue asked once nobody else can start it any more: whether it is still to be started
 * @returns {Promise<{ kind: 'started', pid: number, startedAt: number } | { kind: 'there' | 'not_due' | 'busy' }>} `busy`: somebody has
 *   the claim
 */
export async function startJob(ctx, home, name, task, spawnJob, isDue) {
  const view = viewJob(home, name)
  if (view.kind === 'outdated') removeEnded(home, name, view.record, ctx.now())
  const release = claim(home, name, ctx.now())
  if (release === null) return { kind: 'busy' }
  try {
    if (!makeRoom(home, name)) return { kind: 'there' }
    if (!isDue()) return { kind: 'not_due' }
    const startedAt = ctx.now()
    const pid = await spawnJob(home, name, task, startedAt)
    recordStarted(home, name, task, startedAt, pid)
    return { kind: 'started', pid, startedAt }
  } finally {
    release()
  }
}

/**
 * The end of a job whose end is no news: its record goes, unless there is more to do. Nobody can start the next one between that look and
 * the removal, so whoever leaves it work and finds its record there knows that it does that work.
 * @param {string} home @param {string} name @param {Pick<JobOwner, 'pid' | 'startedAt'>} own @param {number} now
 * @param {() => boolean} isOver @returns {boolean} false: it goes on, also because somebody has the claim
 */
export function leaveJob(home, name, { pid, startedAt }, now, isOver) {
  const release = claim(home, name, now)
  if (release === null) return false
  try {
    if (!isOver()) return false
    const record = storedJob(home, name)?.record
    if (record?.kind === 'running' && record.pid === pid && record.startedAt === startedAt)
      retryWhileOpen(() => rmSync(jobPath(home, name), { force: true }))
    return true
  } finally {
    release()
  }
}

/** Forget a job that was killed and whose end is no news. @param {string} home @param {string} name @param {number} now */
export function dropCrashed(home, name, now) {
  const view = viewJob(home, name)
  if (view.kind === 'crashed') removeEnded(home, name, view.record, now)
}

/**
 * Start job `name` unless one is live, then wait until it finishes or `deadline` passes. One that this command has seen at work and that
 * somebody ended on purpose is not started again: that end is the answer.
 * @template {JobTask} T
 * @param {WaitClock & { onJobProgress?: OnJobProgress, onJobEnded?: OnJobEnded }} ctx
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
  const seen = ctx.seenJobs ?? new Set()
  let startedHere = false
  for (;;) {
    const view = viewJob(home, name)
    const isSeenStop = view.kind === 'stopped' && seen.has(jobMark(name, view.record))
    if (view.kind === 'finished' || view.kind === 'crashed' || isSeenStop) {
      const end = /** @type {Exclude<JobPoll<import('./setup-jobs.mjs').JobResultOf<T>>, { kind: 'running' }>} */ (jobEnd(home, view))
      const { record } = view
      const handOut = () => {
        if (record.kind === 'finished' && record.finishedAt !== undefined)
          ctx.onJobEnded?.(Math.max(0, Math.floor(record.finishedAt - record.startedAt)))
        return end
      }
      if (isSeenStop || keep(end)) return handOut()
      if (view.kind === 'finished' && isStop(end)) {
        tellStop(home, name, view.record, ctx.now())
        return handOut()
      }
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
    if (view.kind === 'running') {
      seen.add(jobMark(name, view.record))
      ctx.onJobProgress?.(view.record)
    }
    // After the minimum wait, so a caller that re-polls in a loop (the resume window) never spins.
    const reportNow = view.kind === 'running' && ((onRunning === 'report' && !startedHere) || yieldOn(view.record.progress))
    if (reportNow && ctx.now() >= minUntil)
      return { kind: 'running', progress: view.record.progress, startedAt: view.record.startedAt }
    const start = view.kind === 'absent' || view.kind === 'stopped' ? await startJob(ctx, home, name, task, spawnJob, () => true) : null
    if (start?.kind === 'started') {
      startedHere = true
      seen.add(jobMark(name, start))
    }
    if (start !== null && start.kind !== 'busy') continue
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

/**
 * The names that have a file like a job record's. On btrfs a listing can lack a file that is being replaced meanwhile, as the record of a
 * job at work is: then the folder has changed since, and is listed again.
 * @param {string} home @returns {string[]}
 */
function jobNames(home) {
  const changedAt = () => statSync(runDir(home), { bigint: true }).mtimeNs
  let entries
  try {
    let before
    do {
      before = changedAt()
      entries = readdirSync(runDir(home))
    } while (changedAt() !== before)
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return []
    throw error
  }
  return entries.filter(f => f.endsWith('.json')).map(f => f.slice(0, -'.json'.length)).filter(isJobName)
}

/** What of job `name` this user may not read: its record, or who starts it now. @param {string} home @param {string} name */
export const unreadableJob = (home, name) => firstUnreadable([jobPath(home, name), claimPath(home, name)])

/**
 * The jobs whose record this user may read. Of another one only its own name is known, and that says nothing of all the others: whoever is
 * about to start that very job asks {@link unreadableJob}. @param {string} home
 */
const readableJobs = home => jobNames(home).filter(name => firstUnreadable([jobPath(home, name)]) === null)

/** The jobs at work now. @param {string} home @param {number} now @returns {string[]} */
export const runningJobs = (home, now) => readableJobs(home).filter(name => viewJob(home, name).kind === 'running')

/**
 * The jobs that have ended, and how. @param {string} home
 * @returns {{ name: string, record: JobRecord, end: import('./told.mjs').End, poll: JobEnd, isStopped: boolean }[]}
 *   `isStopped`: on purpose, which has been said: it is only for who has waited for that job
 */
export const endedJobs = home =>
  readableJobs(home).flatMap(name => {
    const view = viewJob(home, name)
    if (view.kind !== 'finished' && view.kind !== 'crashed' && view.kind !== 'stopped') return []
    const { record } = view
    const isStopped = view.kind === 'stopped'
    return [{ name, record, end: endOf(name, record), poll: jobEnd(home, view), isStopped }]
  })

/** What {@link endJob} takes from the command that ends the job. @param {WaitClock} ctx @returns {WaitClock} */
export const clockOf = ({ now, sleep, seenJobs }) => ({ now, sleep, seenJobs })

/** How often {@link endJob} re-checks that the job process is gone. */
const END_POLL_MS = 200

/**
 * The record of a job that was ended on purpose.
 * @param {RunningRecord} record @param {string} reason @param {'told' | 'untold'} said `untold`: the next command that asks says it first
 * @returns {FinishedRecord}
 */
function stoppedRecord({ schema, pid, identity, task, startedAt }, reason, said) {
  const isLab = task.kind === 'lab_boot' || task.kind === 'lab_restore'
  return {
    ...{ schema, pid, identity, task, startedAt }, kind: 'finished',
    result: isLab ? { kind: 'cancelled', reason } : { kind: 'error', reason, fixes: [] },
    ...(said === 'told' ? { read: true, told: true } : {}),
  }
}

/**
 * Whether the file still has a record of the job of `seen`, which no command has ended.
 * @param {ReturnType<typeof storedJob>} stored @param {JobRecord} seen
 */
const isOfJob = (stored, seen) =>
  stored !== null && !isTold(stored.record) && stored.record.pid === seen.pid && stored.record.startedAt === seen.startedAt

/** Whether job `name` may be signalled. @param {string} home @param {string} name @param {JobRecord} record @param {StopPort} port */
const isSurelyJob = (home, name, record, port) =>
  isSurelySameProcess(record, () => recordedAt(home, name), { ...HOST_PROCESSES, answers: port.isAlive })

/** What the user is told of a job that Kovo did not end, as a clause. @param {string} name @param {RunningRecord} record */
const unsureText = (name, { pid, progress }) =>
  `the background job "${name}" of Kovo (process ${pid}, last at: ${progress.label}) may still run; Kovo did not end it, because the ` +
  'system does not say whose process that is, and a restart of the computer ends it'

/**
 * Ask a running job to stop, wait (on the budget of a job poll) until its process is gone, and write down that it was ended on purpose.
 * The claim is held meanwhile, so nobody takes the job for crashed, or starts the next one, before that is written.
 * A process that is not surely the job's gets no signal.
 * @typedef {{ kill: (pid: number) => void, isAlive: (pid: number) => boolean }} StopPort
 * @param {string} home @param {string} name @param {WaitClock & StopPort} port a command that ends a job itself does not
 *   wait for it any more, and may start the next one
 * @param {(record: RunningRecord) => string} reasonOf what every call is told that waits for it @param {'told' | 'untold'} said
 * @returns {Promise<{ kind: 'idle' } | { kind: 'ended', record: RunningRecord }
 *   | { kind: 'outlived', record: RunningRecord, unsure: string | null }>} `unsure`: why it got no signal ({@link unsureText})
 */
export async function endJob(home, name, port, reasonOf, said) {
  let until = port.now() + JOB_WAIT_MS
  for (;;) {
    const view = viewJob(home, name)
    if (view.kind !== 'running') {
      // Whoever has the claim may be starting it right now, and its record comes next.
      if (lockHolder(claimPath(home, name), process.pid, 'held') === null || port.now() >= until) return { kind: 'idle' }
      await port.sleep(END_POLL_MS)
      continue
    }
    const { record } = view
    const release = claim(home, name, port.now(), ENDING)
    if (release === null) {
      // Somebody is starting it, or ends it too.
      if (port.now() >= until) return { kind: 'outlived', record, unsure: null }
      await port.sleep(END_POLL_MS)
      continue
    }
    try {
      if (!isSameRecord(storedJob(home, name), record)) continue
      const asked = port.now()
      if (!isSurelyJob(home, name, record, port)) {
        // It may have ended by itself meanwhile.
        if (!port.isAlive(record.pid)) continue
        return { kind: 'outlived', record, unsure: unsureText(name, record) }
      }
      // A system that answers slowly takes nothing off the time that the job has to end.
      until += port.now() - asked
      signalJob(record.pid, port.kill)
      while (port.isAlive(record.pid)) {
        if (port.now() >= until) return { kind: 'outlived', record, unsure: null }
        await port.sleep(END_POLL_MS)
      }
      publishJob(home, name, stoppedRecord(record, reasonOf(record), said))
      port.seenJobs?.delete(jobMark(name, record))
      return { kind: 'ended', record }
    } finally {
      release()
    }
  }
}

/**
 * End job `name`, whose work Kovo no longer wants: that is no failure, and how it ended by itself before counts for nothing.
 * @param {string} home @param {string} name @param {Parameters<typeof endJob>[2]} port
 * @param {string} reason for the calls that wait for it
 * @returns {ReturnType<typeof endJob>} `idle`: it was not running; an end nobody had read is forgotten too
 */
export async function discardJob(home, name, port, reason) {
  const ended = await endJob(home, name, port, () => reason, 'told')
  if (ended.kind === 'outlived') return ended
  // Read again: it may have ended by itself meanwhile.
  const view = viewJob(home, name)
  if (view.kind === 'finished' || view.kind === 'crashed' || view.kind === 'outdated') removeEnded(home, name, view.record, port.now())
  return ended
}

/**
 * Stop every live Kovo background job (`kovo uninstall`): signal its process group, and leave `reason` for the calls that wait for it. The
 * records of all others go.
 * @param {string} home @param {StopPort} port @param {string} reason
 * @returns {{ stopped: string[], unsure: string[] }} `stopped`: names of the jobs; `unsure`: of each one that got no signal, why
 */
export function stopAllJobs(home, port, reason) {
  /** @type {ReturnType<typeof stopAllJobs>} */
  const jobs = { stopped: [], unsure: [] }
  for (const name of jobNames(home)) {
    const view = viewJob(home, name, { ...HOST_PROCESSES, answers: port.isAlive })
    if (view.kind === 'absent' || view.kind === 'stopped') continue
    if (view.kind !== 'running') {
      rmSync(jobPath(home, name), { force: true })
      continue
    }
    // Somebody who has the claim right now does not hold up an uninstall.
    const release = claim(home, name, Date.now(), ENDING)
    try {
      if (!isSurelyJob(home, name, view.record, port)) {
        if (port.isAlive(view.record.pid)) jobs.unsure.push(unsureText(name, view.record))
        // It has ended by itself meanwhile: no call that waits for it starts it again. Another job's record is not touched.
        else if (isOfJob(storedJob(home, name), view.record)) publishJob(home, name, stoppedRecord(view.record, reason, 'told'))
        continue
      }
      signalJob(view.record.pid, port.kill)
      publishJob(home, name, stoppedRecord(view.record, reason, 'told'))
      jobs.stopped.push(name)
    } finally {
      release?.()
    }
  }
  return jobs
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
