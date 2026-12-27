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
 *      `runWaivingMergeBatch`: `merge-batch.mjs <branch> --pin <branch>=<sha> --clear-red-lock-if <token>`), so
 *      merge-batch waives only the lock it observed (and clears it only once all it names passes on the landed base:
 *      main-red-lock-proof.mts; an unrelated landing keeps the lock) — a lock another writer stamped meanwhile has a
 *      new id and blocks it — and gates exactly the claimed sha: a push to the branch after the head check never lands under
 *      the waived lock (a claimed sha no longer on the branch: MISSING naming the new head, nothing gated). A reported
 *      row of another head than the claim (or a MERGED tip without it) never lands the ticket: `head_moved`;
 *   4. settles the claim through the shared verdict classifier (merge-train-settlement.mts `applyBatchResults`). A gate
 *      failure fails the ticket and leaves the lock: a `MAIN_RED` verdict (the gate's failing tests also fail on the
 *      red base) is the fix not fixing the red, so it settles `GATE_FAILED`, never a neutral re-queue that would
 *      re-gate it every wake. A gate the stop signal killed before any verdict returns the claim unsettled; any other
 *      gate that named no verdict settles as an infra fault (merge-infra-verdict `runFaultRow`): a gate child that never
 *      spawned is an environment fault (re-queued, never charged). A child that left no row first has the base read,
 *      as the red-revert lane does (`observeBase`): the ticket head on `<base>` is MERGED (its lock id cleared once
 *      what it names passes there), an unreadable base returns the claim uncharged, and only an absent head is a head
 *      fault (RETRY_BUDGET).
 *   5. the lane boundary: anything that throws between the claim and its settlement (a `QUEUE_LOCK_BUSY` settle, a
 *      git fault) releases the claim (queue CAS: in_flight -> queued only) and records `outcome=fault`, so the
 *      emergency ticket is never stranded in_flight under the daemon's live pid (merge-train-critical-lane `laneFault`).
 *      When that release throws too (the queue flock still busy), the claim is ledgered as `stranded` in the record and
 *      the next attempt releases it first (only while the queue still names that exact claim), so an owned claim that
 *      no dead-pid reclaim will ever free is never left behind.
 * Before any claim, a landing whose lock proof ended without a verdict is proven again (`reproveLanding`): its ticket is
 * settled, so no other wake would ever clear the lock of a main that is green.
 * One `RED_FIX_FORWARD branch=… lock=… outcome=…` line per attempt; the last attempt is ledgered in
 * `<gate state>/red-fix-forward.json` and reported by `merge-queue-daemon.mjs --status`.
 */
import { join } from 'node:path'
import { writeFileAtomic } from './ci-heal-state.mts'
import { readFileTextOrNull } from './file-lock.mts'
import {
  type RedLock,
  ciHealMayWaiveRedLock,
  isRedLockToken,
  readRedLock,
} from './main-red-lock-ownership.mts'
import { pendingRedLockProof } from './main-red-lock-proof.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { assertNever, runFaultRow } from './merge-infra-verdict.mts'
import { rowHeadMismatch } from './merge-batch-pin.mts'
import { type TrainRemoteGate } from './merge-batch-ticket-landing.mts'
import { MERGE_STATUS } from './merge-status.mts'
import {
  applyBatchResults,
  markFailed,
  releaseClaims,
  releaseOwnedClaim,
} from './merge-train-settlement.mts'
import { criticalClaimable, dequeueReadyBatch } from './merge-train-queue.mjs'
import {
  type BaseObservation,
  type ClearProvenLock,
  type MergeBatchRow,
  type WaivedGate,
  observeBase,
  runWaivingMergeBatch,
} from './merge-train-red-revert-landing.mts'
import { provenLockClear } from './merge-train-red-revert.mts'

export const RED_FIX_FORWARD_RECORD_FILE = 'red-fix-forward.json'
const RED_FIX_FORWARD_RECORD_SCHEMA = 'kovo.merge-train.red-fix-forward/v1'

export interface RedFixForwardDeps {
  readonly repo: string
  readonly base: string
  /** The gate publishes to origin (merge-batch --push): a no-verdict gate reads origin's `<base>` too. */
  readonly push: boolean
  readonly lockFile: string
  /** Gate state dir: `red-fix-forward.json` lives here. */
  readonly stateDir: string
  readonly queueFile: string
  /** The shared consumer flock (null: busy, retried on the next wake). */
  readonly acquireLock: () => { release(): void } | null
  /** Land `branch` pinned to the claimed `sha` through the normal gate, waiving only the lock whose id is `lockToken`. */
  readonly runMergeBatch: (branch: string, sha: string, lockToken: string) => Promise<WaivedGate>
  /** The clear of a landing whose gate child left no verdict or whose proof is owed (else merge-batch's own step clears). */
  readonly clearProvenLock: ClearProvenLock
  /** The daemon's stop abort: a gate it killed before any verdict leaves the claim unsettled. */
  readonly abortSignal: AbortSignal
  readonly log: (line: string) => void
  readonly now: () => string
}

/**
 * How the claimed ticket settled (`released`: no verdict, claim returned; `stale`: re-enqueued meanwhile; `fault`: the
 * settlement threw, the lane boundary released the claim — `detail` says whether that release itself succeeded).
 */
export type RedFixForwardOutcome =
  | 'landed'
  | 'failed'
  | 'requeued'
  | 'released'
  | 'stale'
  | 'head_moved'
  | 'fault'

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
  /** The claim the lane boundary could not release (null: none); the next attempt releases it first. */
  readonly stranded: StrandedClaim | null
  readonly at: string
}

/** An in_flight claim whose settle and release both threw; its claimant identity pins exactly that claim. */
export interface StrandedClaim {
  readonly branch: string
  readonly sha: string
  readonly claimedBy: number
  readonly claimedAt: string
}

export type RedFixForwardAttempt =
  | {
      readonly kind: 'none'
      readonly reason:
        | 'no_lock'
        | 'no_emergency_ticket'
        | 'lock_not_waivable'
        | 'flock_busy'
        | 'stranded_release_failed'
    }
  /** An earlier landing's owed proof passed: the lock is cleared. */
  | { readonly kind: 'reproved' }
  | { readonly kind: 'attempted'; readonly record: RedFixForwardRecord }

const short = (s: string) => s.slice(0, 12)
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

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
    (rec.stranded ? ` stranded=${short(rec.stranded.sha)}` : '') +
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

type Gate = WaivedGate | { readonly kind: 'threw'; readonly detail: string }

type Claim = { readonly branch: string; readonly sha: string }

/** The verdict row a gate names; a no-verdict gate is an infra fault row (`threw`: the child never ran, uncharged). */
function gateRow(claim: Claim, gate: Gate) {
  if (gate.kind === 'reported') {
    const row = gate.row
    if (row.status !== 'MAIN_RED') return row
    const note = `red fix-forward still fails tests red on the base: ${row.note ?? ''}`.trim()
    return { ...row, status: 'GATE_FAILED', note }
  }
  const [fault, note] = gate.kind === 'threw' ? ['spawn', gate.detail] : ['no_verdict', gate.status]
  return {
    branch: claim.branch,
    status: MERGE_STATUS.UNRESOLVED,
    note,
    ...runFaultRow(fault, claim.sha, false),
  }
}

/** Settle the claim from `rows` (shared classifier) into an attempt outcome. */
function applyRow(
  d: RedFixForwardDeps,
  claim: Claim,
  row: { readonly branch: string; readonly status: string; readonly note?: string },
): Settled {
  const s = applyBatchResults([claim], [row], {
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
  return { outcome, status: row.status, detail: row.note ?? '' }
}

/**
 * A gate child that left no verdict row (killed after it pushed, OOM, `INVALID_SUMMARY`) says nothing about the base,
 * so the base is read (merge-train-red-revert-landing.mts `observeBase`, as the red-revert lane does): the ticket head
 * on `<base>` is a landing (MERGED, and the validated lock id is cleared as merge-batch's post-landing step would
 * have: only once what it names passes there); an unreadable base returns the claim uncharged (fail closed as unknown,
 * never a head fault); absent: null.
 */
async function settleUnreported(
  d: RedFixForwardDeps,
  claim: Claim,
  gate: { readonly status: string },
  lockToken: string,
): Promise<Settled | null> {
  const seen: BaseObservation = observeBase(d.repo, d.base, d.push, claim.sha)
  d.log(
    `RED_FIX_FORWARD_LANDING_OBSERVED branch=${claim.branch} sha=${short(claim.sha)} status=${gate.status} ` +
      `observed=${seen.kind}` +
      (seen.kind === 'landed' ? ` ref=${seen.ref} landed=${short(seen.landedSha)}` : ''),
  )
  switch (seen.kind) {
    case 'landed': {
      if (await d.clearProvenLock(cur => cur.token === lockToken, seen.landedSha))
        d.log(`RED_FIX_FORWARD_LOCK_CLEARED branch=${claim.branch}`)
      const note = `${gate.status} left no verdict; ${seen.ref} contains it`
      const row = { branch: claim.branch, status: MERGE_STATUS.MERGED, sha: seen.landedSha, note }
      return applyRow(d, claim, row)
    }
    case 'unknown':
      releaseClaims([claim], { file: d.queueFile })
      return {
        outcome: 'released',
        status: '',
        detail: `${gate.status} left no verdict and ${d.base} could not be read (${seen.detail})`,
      }
    case 'absent':
      return null
    default:
      return assertNever(seen)
  }
}

type RowHead =
  | { readonly kind: 'claimed' }
  | { readonly kind: 'mismatch'; readonly detail: string }
  | { readonly kind: 'fault'; readonly detail: string }

/**
 * Whether a reported row is the claimed head's: a MERGED row's `sha` is the landing tip, so the claimed head itself
 * must be on `<base>` (`observeBase`, as a rowless gate is read); any other row names the head merge-batch resolved
 * (merge-batch-pin.mts `rowHeadMismatch`, the queue's own check).
 */
function rowHead(d: RedFixForwardDeps, claim: Claim, row: MergeBatchRow): RowHead {
  if (row.status !== MERGE_STATUS.MERGED) {
    const detail = rowHeadMismatch(claim.sha, row)
    return detail === null ? { kind: 'claimed' } : { kind: 'mismatch', detail }
  }
  const seen = observeBase(d.repo, d.base, d.push, claim.sha)
  switch (seen.kind) {
    case 'landed':
      return { kind: 'claimed' }
    case 'absent': {
      const tip = short(row.sha) || '(none)'
      const detail = `HEAD_MISMATCH: MERGED tip ${tip}, but the claimed ${short(claim.sha)} is not on ${d.base}`
      return { kind: 'mismatch', detail }
    }
    case 'unknown':
      return { kind: 'fault', detail: `MERGED, but ${d.base} could not be read (${seen.detail})` }
    default:
      return assertNever(seen)
  }
}

/**
 * A reported row of another head than the claim never lands the ticket: a mismatch fails it (`head_moved`, as a head
 * that moved before the gate does), an unreadable base returns the claim uncharged; null: the claim's own row.
 */
function settleOtherHead(d: RedFixForwardDeps, claim: Claim, row: MergeBatchRow): Settled | null {
  const head = rowHead(d, claim, row)
  switch (head.kind) {
    case 'claimed':
      return null
    case 'mismatch':
      d.log(
        `RED_FIX_FORWARD_HEAD_MISMATCH branch=${claim.branch} status=${row.status} ${head.detail}`,
      )
      markFailed(claim.branch, claim.sha, {
        file: d.queueFile,
        status: 'FAILED',
        reason: `RED_FIX_FORWARD: ${head.detail}`,
      })
      return { outcome: 'head_moved', status: row.status, detail: head.detail }
    case 'fault':
      releaseClaims([claim], { file: d.queueFile })
      return { outcome: 'released', status: row.status, detail: head.detail }
    default:
      return assertNever(head)
  }
}

/** Settle the one claim from the gate's verdict (shared classifier); MAIN_RED fails it (see the module doc). */
async function settleGate(
  d: RedFixForwardDeps,
  claim: Claim,
  gate: Gate,
  lockToken: string,
): Promise<Settled> {
  if (gate.kind === 'reported') {
    const other = settleOtherHead(d, claim, gate.row)
    if (other) return other
  }
  if (gate.kind === 'unreported') {
    // Even a gate the stop signal killed may have pushed first: read the base before releasing the claim.
    const observed = await settleUnreported(d, claim, gate, lockToken)
    if (observed) return observed
  }
  if (gate.kind !== 'reported' && d.abortSignal.aborted) {
    releaseClaims([claim], { file: d.queueFile })
    const detail = gate.kind === 'threw' ? gate.detail : gate.status
    return { outcome: 'released', status: '', detail: `stopped before a verdict (${detail})` }
  }
  return applyRow(d, claim, gateRow(claim, gate))
}

/** Gate the claimed ticket's head and settle the claim (every queue write here may throw: landOne's boundary). */
async function gateAndSettle(
  d: RedFixForwardDeps,
  claim: { readonly branch: string; readonly sha: string },
  lockToken: string,
): Promise<Settled> {
  const { branch, sha } = claim
  d.log(`RED_FIX_FORWARD_START branch=${branch} sha=${short(sha)} lock=${lockToken}`)
  const head = readRef(d.repo, `refs/heads/${branch}`)
  if (head.kind === 'fault') {
    // No verdict on the branch head: never gate it, never fail the ticket; the claim goes back.
    releaseClaims([claim], { file: d.queueFile })
    return { outcome: 'released', status: '', detail: head.detail }
  }
  if (head.kind === 'missing' || head.sha !== sha) {
    // The claim pins the ticket's sha; the gate child lands the branch's tip. Never land an unticketed head.
    const detail = `branch head ${short(shaOf(head)) || '(missing)'} is not the ticketed ${short(sha)}; re-enqueue it`
    markFailed(branch, sha, {
      file: d.queueFile,
      status: 'FAILED',
      reason: `RED_FIX_FORWARD: ${detail}`,
    })
    return { outcome: 'head_moved', status: '', detail }
  }
  let gate: Gate
  try {
    gate = await d.runMergeBatch(branch, sha, lockToken)
  } catch (err) {
    gate = { kind: 'threw', detail: errText(err) }
  }
  return settleGate(d, claim, gate, lockToken)
}

/** Settle a claim whose head `<base>` contains as landed; null: not there, or an unreadable base (it goes back). */
function settleIfLanded(d: RedFixForwardDeps, claim: Claim, why: string): Settled | null {
  const seen = observeBase(d.repo, d.base, d.push, claim.sha)
  if (seen.kind !== 'landed') return null
  const note = `${why}; ${seen.ref} contains it`
  const row = { branch: claim.branch, status: MERGE_STATUS.MERGED, sha: seen.landedSha, note }
  return applyRow(d, claim, row)
}

/**
 * The lane boundary for the claim a throwing settlement left in_flight: a fix the gate already landed settles landed
 * (a red-revert reads that record), any other goes back (CAS: in_flight -> queued only).
 */
function settleFault(
  d: RedFixForwardDeps,
  claim: { readonly branch: string; readonly sha: string },
  err: unknown,
): Settled & { readonly released: boolean } {
  const reasons = [errText(err)]
  let released = 0
  try {
    const landed = settleIfLanded(d, claim, `its settle threw (${errText(err)})`)
    if (landed) return { ...landed, released: true }
    releaseClaims([claim], { file: d.queueFile })
    released = 1
  } catch (releaseErr) {
    reasons.push(`release: ${errText(releaseErr)}`)
  }
  const detail = `released=${released} ${reasons.join('; ')}`
  return { outcome: 'fault', status: '', detail, released: released === 1 }
}

/** The ledgered claim of a claimed queue ticket (a claim without its claimant identity cannot be pinned: throws). */
function strandedOf(claim: {
  readonly branch: string
  readonly sha: string
  readonly claimedBy?: number | null
  readonly claimedAt?: string | null
}): StrandedClaim {
  const { branch, sha, claimedBy, claimedAt } = claim
  if (typeof claimedBy !== 'number' || typeof claimedAt !== 'string')
    throw new Error(`RED_FIX_FORWARD: claim of ${branch} carries no claimant identity`)
  return { branch, sha, claimedBy, claimedAt }
}

const writeRecord = (d: RedFixForwardDeps, rec: RedFixForwardRecord) =>
  writeFileAtomic(
    join(d.stateDir, RED_FIX_FORWARD_RECORD_FILE),
    `${JSON.stringify(rec, null, 2)}\n`,
    0o644,
  )

/**
 * Settle the claim the last attempt ledgered as stranded: landed when `<base>` contains its head, else released, only
 * while the queue still names that exact claim
 * (state, sha, claimant pid and claim time, compared under the queue flock by `releaseOwnedClaim`: a re-claim or
 * settlement since, even one landing while this release waits for the flock, is never touched), or ended as the claim a
 * re-enqueued head waits on. False: the release
 * threw again, so the ledger stays for the next attempt.
 */
function releaseStranded(
  d: RedFixForwardDeps,
  rec: RedFixForwardRecord,
  s: StrandedClaim,
): boolean {
  let release: ReturnType<typeof releaseOwnedClaim>
  try {
    if (settleIfLanded(d, s, 'its settle threw in an earlier attempt')?.outcome === 'landed') {
      d.log(`RED_FIX_FORWARD_STRANDED_LANDED branch=${s.branch} sha=${short(s.sha)}`)
      writeRecord(d, { ...rec, stranded: null })
      return true
    }
    release = releaseOwnedClaim(s, { file: d.queueFile })
  } catch (err) {
    d.log(
      `RED_FIX_FORWARD_STRANDED_RELEASE_FAILED branch=${s.branch} sha=${short(s.sha)} ${errText(err)}`,
    )
    return false
  }
  d.log(
    `RED_FIX_FORWARD_STRANDED_RELEASED branch=${s.branch} sha=${short(s.sha)} ` +
      `owned=${release !== 'not_owned'} release=${release}`,
  )
  writeRecord(d, { ...rec, stranded: null })
  return true
}

/** Claim the oldest emergency ticket (flock held by the caller) and land it waiving `lock`. */
async function landOne(
  d: RedFixForwardDeps,
  lock: { readonly token: string; readonly source: string },
): Promise<RedFixForwardRecord | null> {
  const [claim] = dequeueReadyBatch({ file: d.queueFile, max: 1, criticalOnly: 'emergency' })
  if (!claim) return null
  let settled: Settled
  let stranded: StrandedClaim | null = null
  try {
    settled = await gateAndSettle(d, claim, lock.token)
  } catch (err) {
    const { released, ...fault } = settleFault(d, claim, err)
    settled = fault
    if (!released) stranded = strandedOf(claim)
  }
  return {
    schema: RED_FIX_FORWARD_RECORD_SCHEMA,
    branch: claim.branch,
    sha: claim.sha,
    lock: lock.token,
    lockSource: lock.source,
    ...settled,
    lockCleared: readRedLock(d.lockFile)?.token !== lock.token,
    stranded,
    at: d.now(),
  }
}

/**
 * Run the proof an earlier landing still owes for `lock` (main-red-lock-proof.mts), once its backoff passed, on the
 * current tip of the base ref that holds the landing; whether it cleared the lock. A fault is logged and leaves the
 * proof owed: it never blocks the fix-forward lane behind it.
 */
async function reproveLanding(d: RedFixForwardDeps, lock: RedLock): Promise<boolean> {
  try {
    const owed = pendingRedLockProof(d.lockFile, lock)
    if (!owed || d.abortSignal.aborted || Date.parse(d.now()) < Date.parse(owed.retryAt))
      return false
    const flock = d.acquireLock()
    if (!flock) return false
    try {
      const seen = observeBase(d.repo, d.base, d.push, owed.sha)
      const tip = seen.kind === 'landed' ? readRef(d.repo, seen.ref) : null
      d.log(
        `RED_LOCK_REPROVE lock=${lock.token} landed=${short(owed.sha)} attempt=${owed.attempt + 1} ` +
          `observed=${seen.kind} tip=${tip ? short(shaOf(tip)) || '-' : '-'}`,
      )
      if (tip?.kind !== 'sha') return false
      return await d.clearProvenLock(cur => cur.ino === lock.ino && cur.text === lock.text, tip.sha)
    } finally {
      flock.release()
    }
  } catch (err) {
    d.log(`RED_LOCK_REPROVE_FAILED lock=${lock.token} ${errText(err)}`)
    return false
  }
}

/**
 * One red fix-forward attempt for the current `main-red.lock`: the oldest queued emergency ticket, claimed alone,
 * landed through the gate with the observed lock id waived. `none`: nothing to attempt (or the flock is busy).
 */
export async function attemptRedFixForward(d: RedFixForwardDeps): Promise<RedFixForwardAttempt> {
  const prior = readRedFixForwardRecord(d.stateDir)
  if (prior?.stranded && !releaseStranded(d, prior, prior.stranded))
    return { kind: 'none', reason: 'stranded_release_failed' }
  const lock = readRedLock(d.lockFile)
  if (!lock) return { kind: 'none', reason: 'no_lock' }
  if (await reproveLanding(d, lock)) return { kind: 'reproved' }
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
  writeRecord(d, rec)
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
    readonly remoteGate: TrainRemoteGate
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
  // The claimed ticket's queue: an operator drop mid-gate skips the publish (PUBLISH_SKIPPED_DROPPED), keeping the lock.
  const gateOpts = {
    ...opts,
    trainQueueFile: io.queueFile,
    env: io.env,
    abortSignal: io.abortSignal,
  }
  return {
    repo: opts.repo,
    base: opts.base,
    push: opts.push,
    lockFile: io.lockFile,
    stateDir: io.stateDir,
    queueFile: io.queueFile,
    acquireLock: io.acquireLock,
    runMergeBatch: (branch, sha, lockToken) =>
      runWaivingMergeBatch(gateOpts, branch, sha, lockToken),
    clearProvenLock: provenLockClear(opts, io),
    abortSignal: io.abortSignal,
    log: io.log,
    now: () => new Date().toISOString(),
  }
}
