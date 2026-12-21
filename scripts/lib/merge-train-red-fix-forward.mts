/**
 * Merge train: land an emergency main-red fix-forward while `main-red.lock` is present.
 *
 * A ticket admitted `critical` because main was red (merge-train-critical-scope.mts scope `emergency`: a `main_red`
 * admission or an operator `--critical-reason main-red`) is the fix for that red. The standing consumer
 * (`merge-queue-daemon.mjs --daemon`) and a `--drain` pass used to idle on the lock and never claim it, so the fix
 * had to be landed by hand (`merge-batch.mjs <branch> --clear-red-lock --push`). `attemptRedFixForward()` is the
 * train's lane for it, beside the red-revert (merge-train-red-revert.mts):
 *   1. reads the lock once (main-red-lock-ownership.mts `readRedLock`) and pins its id (`token`). A lock only an
 *      operator lifts (a manual `--set-red-lock` hold, an unknown writer: `ciHealMayWaiveRedLock` false) is never
 *      waived: the ticket stays queued (`RED_FIX_FORWARD_SKIPPED reason=lock_not_waivable`);
 *   2. under the consumer flock, claims the OLDEST emergency ticket alone (`dequeueReadyBatch` `max: 1`,
 *      `criticalOnly: 'emergency'`). Every non-emergency ticket stays queued behind the lock;
 *   3. lands it through the normal gate with the red-revert's lock-waiving child (merge-train-red-revert-landing.mts
 *      `runWaivingMergeBatch`: `merge-batch.mjs <branch> --clear-red-lock-if <token>`), so merge-batch waives and
 *      clears only the lock it observed — a lock another writer stamped meanwhile has a new id and blocks it;
 *   4. settles the claim through the shared verdict classifier (merge-train-queue.mjs `applyBatchResults`). A gate
 *      failure fails the ticket and leaves the lock: a `MAIN_RED` verdict (the gate's failing tests also fail on the
 *      red base) is the fix not fixing the red, so it settles `GATE_FAILED`, never a neutral re-queue that would
 *      re-gate it every wake. A gate the stop signal killed before any verdict returns the claim unsettled.
 * One `RED_FIX_FORWARD branch=… lock=… outcome=…` line per attempt; the last attempt is ledgered in
 * `<gate state>/red-fix-forward.json` and reported by `merge-queue-daemon.mjs --status`.
 */
import { join } from 'node:path'
import { writeFileAtomic } from './ci-heal-state.mts'
import { readFileTextOrNull } from './file-lock.mts'
import { ciHealMayWaiveRedLock, isRedLockToken, readRedLock } from './main-red-lock-ownership.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import {
  applyBatchResults,
  criticalClaimable,
  dequeueReadyBatch,
  markFailed,
  releaseClaims,
} from './merge-train-queue.mjs'
import {
  type MergeBatchRow,
  type WaivedGate,
  runWaivingMergeBatch,
} from './merge-train-red-revert-landing.mts'

export const RED_FIX_FORWARD_RECORD_FILE = 'red-fix-forward.json'
const RED_FIX_FORWARD_RECORD_SCHEMA = 'kovo.merge-train.red-fix-forward/v1'

export interface RedFixForwardDeps {
  readonly repo: string
  readonly base: string
  readonly lockFile: string
  /** Gate state dir: `red-fix-forward.json` lives here. */
  readonly stateDir: string
  readonly queueFile: string
  /** The shared consumer flock (null: busy, retried on the next wake). */
  readonly acquireLock: () => { release(): void } | null
  /** Land `branch` through the normal gate waiving only the lock whose id is `lockToken`. */
  readonly runMergeBatch: (branch: string, lockToken: string) => Promise<WaivedGate>
  /** The daemon's stop abort: a gate it killed before any verdict leaves the claim unsettled. */
  readonly abortSignal: AbortSignal
  readonly log: (line: string) => void
  readonly now: () => string
}

/** How the claimed ticket settled (`released`: no verdict, claim returned; `stale`: re-enqueued meanwhile). */
export type RedFixForwardOutcome =
  | 'landed'
  | 'failed'
  | 'requeued'
  | 'released'
  | 'stale'
  | 'head_moved'

export interface RedFixForwardRecord {
  readonly schema: typeof RED_FIX_FORWARD_RECORD_SCHEMA
  readonly branch: string
  readonly sha: string
  /** The waived lock's id (`redLockToken`). */
  readonly lock: string
  readonly lockSource: string
  readonly outcome: RedFixForwardOutcome
  /** merge-batch's verdict for the branch ('' when the gate never ran). */
  readonly status: string
  readonly detail: string
  /** Whether that lock is gone after the attempt (a landing clears it). */
  readonly lockCleared: boolean
  readonly at: string
}

export type RedFixForwardAttempt =
  | {
      readonly kind: 'none'
      readonly reason: 'no_lock' | 'no_emergency_ticket' | 'lock_not_waivable' | 'flock_busy'
    }
  | { readonly kind: 'attempted'; readonly record: RedFixForwardRecord }

const short = (s: string) => s.slice(0, 12)

type RefRead =
  | { readonly kind: 'sha'; readonly sha: string }
  | { readonly kind: 'missing' }
  | { readonly kind: 'fault'; readonly detail: string }

/** `ref`'s commit through the train's git primitive: a git fault is never read as "missing" (or "moved"). */
function readRef(repo: string, ref: string): RefRead {
  const args = ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]
  const v = gitVerdict(trainGit(repo, args, process.env), `rev-parse ${ref}`, [0, 1])
  if (v.kind === 'infra_fault') return { kind: 'fault', detail: v.detail }
  return v.code === 0 ? { kind: 'sha', sha: v.stdout.trim() } : { kind: 'missing' }
}
const shaOf = (r: RefRead) => (r.kind === 'sha' ? r.sha : '')

/** The one log line of an attempt (also the `--status` line). */
export function redFixForwardLine(rec: RedFixForwardRecord): string {
  return (
    `RED_FIX_FORWARD branch=${rec.branch} sha=${short(rec.sha)} lock=${rec.lock} source=${rec.lockSource || '-'} ` +
    `outcome=${rec.outcome} status=${rec.status || '-'} lock_cleared=${rec.lockCleared} at=${rec.at}` +
    (rec.detail ? ` detail=${rec.detail}` : '')
  )
}

/** The last ledgered attempt (null when none / not this schema). */
export function readRedFixForwardRecord(stateDir: string): RedFixForwardRecord | null {
  const text = readFileTextOrNull(join(stateDir, RED_FIX_FORWARD_RECORD_FILE))
  if (text === null) return null
  const rec = JSON.parse(text) as RedFixForwardRecord | null
  return rec?.schema === RED_FIX_FORWARD_RECORD_SCHEMA ? rec : null
}

/** `--status` line for the last fix-forward attempt (null when none was ever made). */
export function redFixForwardStatusLine(rec: RedFixForwardRecord | null): string | null {
  return rec ? `  ${redFixForwardLine(rec)}` : null
}

type Settled = {
  readonly outcome: RedFixForwardOutcome
  readonly status: string
  readonly detail: string
}

/** Settle the one claim from the gate's verdict (shared classifier); MAIN_RED fails it (see the module doc). */
function settleGate(
  d: RedFixForwardDeps,
  claim: { readonly branch: string; readonly sha: string },
  gate: WaivedGate | { readonly kind: 'threw'; readonly detail: string },
): Settled {
  if (gate.kind !== 'reported' && d.abortSignal.aborted) {
    releaseClaims([claim], { file: d.queueFile })
    const detail = gate.kind === 'threw' ? gate.detail : gate.status
    return { outcome: 'released', status: '', detail: `stopped before a verdict (${detail})` }
  }
  let row: MergeBatchRow | null = gate.kind === 'reported' ? gate.row : null
  if (row?.status === 'MAIN_RED') {
    const note = `red fix-forward still fails tests red on the base: ${row.note ?? ''}`.trim()
    row = { ...row, status: 'GATE_FAILED', note }
  }
  const s = applyBatchResults([claim], row ? [row] : [], {
    file: d.queueFile,
    mainSha: shaOf(readRef(d.repo, `refs/heads/${d.base}`)),
  })
  const outcome: RedFixForwardOutcome = s.landed.length
    ? 'landed'
    : s.failed.length
      ? 'failed'
      : s.requeued.length
        ? 'requeued'
        : 'stale'
  const detail = gate.kind === 'threw' ? gate.detail : gate.kind === 'unreported' ? gate.status : ''
  return { outcome, status: row?.status ?? '', detail: row?.note ?? detail }
}

/** Claim the oldest emergency ticket (flock held by the caller) and land it waiving `lock`. */
async function landOne(
  d: RedFixForwardDeps,
  lock: { readonly token: string; readonly source: string },
): Promise<RedFixForwardRecord | null> {
  const [claim] = dequeueReadyBatch({ file: d.queueFile, max: 1, criticalOnly: 'emergency' })
  if (!claim) return null
  const { branch, sha } = claim
  d.log(`RED_FIX_FORWARD_START branch=${branch} sha=${short(sha)} lock=${lock.token}`)
  let settled: Settled
  const head = readRef(d.repo, `refs/heads/${branch}`)
  if (head.kind === 'fault') {
    // No verdict on the branch head: never gate it, never fail the ticket; the claim goes back.
    releaseClaims([claim], { file: d.queueFile })
    settled = { outcome: 'released', status: '', detail: head.detail }
  } else if (head.kind === 'missing' || head.sha !== sha) {
    // The claim pins the ticket's sha; the gate child lands the branch's tip. Never land an unticketed head.
    const detail = `branch head ${short(shaOf(head)) || '(missing)'} is not the ticketed ${short(sha)}; re-enqueue it`
    markFailed(branch, sha, {
      file: d.queueFile,
      status: 'FAILED',
      reason: `RED_FIX_FORWARD: ${detail}`,
    })
    settled = { outcome: 'head_moved', status: '', detail }
  } else {
    let gate: WaivedGate | { readonly kind: 'threw'; readonly detail: string }
    try {
      gate = await d.runMergeBatch(branch, lock.token)
    } catch (err) {
      gate = { kind: 'threw', detail: (err as Error).message }
    }
    settled = settleGate(d, claim, gate)
  }
  return {
    schema: RED_FIX_FORWARD_RECORD_SCHEMA,
    branch,
    sha,
    lock: lock.token,
    lockSource: lock.source,
    ...settled,
    lockCleared: readRedLock(d.lockFile)?.token !== lock.token,
    at: d.now(),
  }
}

/**
 * One red fix-forward attempt for the current `main-red.lock`: the oldest queued emergency ticket, claimed alone,
 * landed through the gate with the observed lock id waived. `none`: nothing to attempt (or the flock is busy).
 */
export async function attemptRedFixForward(d: RedFixForwardDeps): Promise<RedFixForwardAttempt> {
  const lock = readRedLock(d.lockFile)
  if (!lock) return { kind: 'none', reason: 'no_lock' }
  if (!criticalClaimable(d.queueFile, 'emergency'))
    return { kind: 'none', reason: 'no_emergency_ticket' }
  if (!isRedLockToken(lock.token) || !ciHealMayWaiveRedLock(lock)) {
    d.log(
      `RED_FIX_FORWARD_SKIPPED lock=${lock.token} source=${lock.source || '-'} reason=lock_not_waivable ` +
        '(an operator hold: only an operator lifts it)',
    )
    return { kind: 'none', reason: 'lock_not_waivable' }
  }
  const flock = d.acquireLock()
  if (!flock) {
    d.log('RED_FIX_FORWARD_DEFERRED consumer flock busy; retried on the next wake')
    return { kind: 'none', reason: 'flock_busy' }
  }
  let rec: RedFixForwardRecord | null
  try {
    rec = await landOne(d, lock)
  } finally {
    flock.release()
  }
  if (!rec) return { kind: 'none', reason: 'no_emergency_ticket' }
  d.log(redFixForwardLine(rec))
  writeFileAtomic(
    join(d.stateDir, RED_FIX_FORWARD_RECORD_FILE),
    `${JSON.stringify(rec, null, 2)}\n`,
    0o644,
  )
  return { kind: 'attempted', record: rec }
}

/**
 * `--drain` entry: one fix-forward attempt before the drain (a no-op without a lock), its gate killed by the first
 * SIGINT/SIGTERM (the drain's own stop handlers install after it). The landing clears the lock, so the drain that
 * follows lands the rest of the queue; otherwise it reports BLOCKED_RED_LOCK as before.
 */
export async function drainRedFixForward(
  attempt: (abortSignal: AbortSignal) => Promise<RedFixForwardAttempt>,
): Promise<RedFixForwardAttempt> {
  const stop = new AbortController()
  const onSignal = () => stop.abort()
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  try {
    return await attempt(stop.signal)
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

/** Production deps: the lock-waiving gate child runs off-loop in its own process group (`io.abortSignal` kills it). */
export function defaultRedFixForwardDeps(
  opts: {
    readonly repo: string
    readonly base: string
    readonly remoteGate: string
    readonly push: boolean
  },
  io: {
    readonly lockFile: string
    readonly stateDir: string
    readonly queueFile: string
    readonly env: Record<string, string | undefined>
    readonly acquireLock: () => { release(): void } | null
    readonly log: (line: string) => void
    readonly abortSignal: AbortSignal
  },
): RedFixForwardDeps {
  const gateOpts = { ...opts, env: io.env, abortSignal: io.abortSignal }
  return {
    repo: opts.repo,
    base: opts.base,
    lockFile: io.lockFile,
    stateDir: io.stateDir,
    queueFile: io.queueFile,
    acquireLock: io.acquireLock,
    runMergeBatch: (branch, lockToken) => runWaivingMergeBatch(gateOpts, branch, lockToken),
    abortSignal: io.abortSignal,
    log: io.log,
    now: () => new Date().toISOString(),
  }
}
