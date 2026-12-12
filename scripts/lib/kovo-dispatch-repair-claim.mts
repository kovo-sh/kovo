/**
 * kovo-dispatch single repair owner per stream + per-row repair pipelining.
 *
 * Claim: an exclusive `flock` on `<state>/repair-claims/<stream>.lock` (the merge-train queue's
 * `acquireQueueLock`; `<state>` = KOVO_STATE_DIR or ~/.config/kovo). Every repair (DAG/--batch
 * auto-repair) and every implement dispatch (fresh or resuming `agents/<stream>`) takes it first; a claim held
 * by another live process logs `REPAIR_SKIPPED_OWNED stream=<s> owner=<pid>` and nothing is dispatched.
 * The flock dies with its process, so a crashed dispatcher never wedges a stream. Claims are
 * re-entrant inside one process (a resume dispatch that bounces may still auto-repair its own row).
 *
 * Pipelining: each job row is repaired the moment its own merge result is `merge-failed`, never after
 * the slowest sibling settles. Concurrency stays bounded by the pool scheduler admission in runBatch.
 *
 * Holder record: a fresh claim writes `<lock>.holder` (`pid=<n>`), which outlives the in-process release. One
 * owner process releases and re-takes the claim between its passes (timeout -> auto-resume, escalation hops), so a
 * free flock alone is NOT "owner done": only a free flock whose recorded holder process has ended is (that process
 * can run no further pass). A free flock with a live or unrecorded holder is inconclusive (merge-infra-verdict.mts).
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type InfraVerdict,
  conclusive,
  foldInfraVerdict,
  inconclusive,
} from './merge-infra-verdict.mts'
import { pidAlive } from './pid-claim.mts'
import type { WaitTicket } from './merge-train-dag-wait.mts'
import { followFreshMergeWait } from './merge-train-fresh-wait.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
interface QueueLock {
  release(): void
}
type AcquireLock = (lockPath: string, waitSeconds: number) => QueueLock | null
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { acquireQueueLock, queueStateDir, queuePath, readQueue } = (await import(
  sibling('./merge-train-queue.mjs')
)) as {
  acquireQueueLock: AcquireLock
  queueStateDir(env: Env): string
  queuePath(env: Env): string
  readQueue(file: string): { entries: readonly (WaitTicket & { readonly branch: string })[] }
}
const { WAIT_EXIT_CODE } = (await import(sibling('../pool-scheduler.mjs'))) as {
  WAIT_EXIT_CODE: number
}

export const REPAIR_OWNED_DETAIL = 'repair-owned'
/** A repair-owned node whose owner process ended without a merge-train ticket for the branch tip. */
export const REPAIR_NO_LANDING_DETAIL = 'repair-owned-no-landing'

export interface ClaimDeps {
  readonly env?: Env
  readonly say?: Say
  readonly acquire?: AcquireLock
}
export interface RepairClaim {
  readonly stream: string
  release(): void
}
export interface RepairRow {
  readonly stream: string
  readonly mode: string
  readonly detail: string | null
  readonly [k: string]: unknown
}

/** This process's live claims: stream -> { count, lock } (released at count 0; process exit drops all). */
const held = new Map<string, { count: number; lock: QueueLock }>()

export function repairClaimPath(stream: string, env: Env = process.env): string {
  return join(queueStateDir(env), 'repair-claims', `${stream}.lock`)
}

/** Owner pid from the lock's `.owner` sidecar (written by acquireQueueLock); a missing sidecar is `unknown`. */
export function repairClaimOwner(lockPath: string): string {
  let text
  try {
    text = readFileSync(`${lockPath}.owner`, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    if (e.code === 'ENOENT') return 'unknown'
    return `unknown(${e.code ?? e.message})`
  }
  return /^pid=(\d+)$/m.exec(text)?.[1] ?? 'unknown'
}

/** Persist this process as the claim's last holder (read by `repairOwnerDone`; never removed on release). */
function recordHolder(lockPath: string, say: Say): void {
  try {
    writeFileSync(`${lockPath}.holder`, `pid=${process.pid}\n`)
  } catch (err) {
    // No record: waiters treat a later release as inconclusive and keep waiting to their deadline (fail closed).
    say(
      `[kovo-dispatch] notice — repair claim holder record not written: ${(err as Error).message}`,
    )
  }
}

/** The recorded last holder pid; a missing / unreadable / malformed record is inconclusive. */
function recordedHolder(lockPath: string): InfraVerdict<number> {
  let text
  try {
    text = readFileSync(`${lockPath}.holder`, 'utf8')
  } catch (err) {
    const e = err as NodeJS.ErrnoException
    return inconclusive(
      'no_verdict',
      `claim released with no holder record (${e.code ?? e.message})`,
    )
  }
  const pid = Number(/^pid=(\d+)$/m.exec(text)?.[1])
  return Number.isSafeInteger(pid) && pid > 0
    ? conclusive(pid)
    : inconclusive('no_verdict', 'claim released with a malformed holder record')
}

/**
 * Waiter-side owner probe (never records a holder) -> conclusive(false) while the claim is held, conclusive(true)
 * once it is free AND its recorded holder process has ended, else inconclusive (released between passes).
 */
function repairOwnerDone(stream: string, env: Env): InfraVerdict<boolean> {
  if (held.has(stream)) return conclusive(false)
  const path = repairClaimPath(stream, env)
  const lock = acquireQueueLock(path, 0)
  if (!lock) return conclusive(false)
  lock.release()
  return foldInfraVerdict(recordedHolder(path), {
    conclusive: pid =>
      pidAlive(pid)
        ? inconclusive('no_verdict', `claim released by live owner pid=${pid} (between passes)`)
        : conclusive(true),
    inconclusive,
  })
}

function claimHandle(stream: string): RepairClaim {
  let released = false
  return {
    stream,
    release() {
      if (released) return
      released = true
      const h = held.get(stream)
      if (!h) return
      h.count -= 1
      if (h.count > 0) return
      held.delete(stream)
      h.lock.release()
    },
  }
}

/**
 * Take the exclusive repair claim on `stream` -> `{ stream, release }`, or null (logged
 * REPAIR_SKIPPED_OWNED) when another live process holds it.
 */
export function acquireRepairClaim(stream: string, deps: ClaimDeps = {}): RepairClaim | null {
  const { env = process.env, say = () => {}, acquire = acquireQueueLock } = deps
  const own = held.get(stream)
  if (own) {
    own.count += 1
    return claimHandle(stream)
  }
  const path = repairClaimPath(stream, env)
  const lock = acquire(path, 0)
  if (!lock) {
    say(`[kovo-dispatch] REPAIR_SKIPPED_OWNED stream=${stream} owner=${repairClaimOwner(path)}`)
    return null
  }
  held.set(stream, { count: 1, lock })
  recordHolder(path, say)
  return claimHandle(stream)
}

/**
 * Silent claim probe -> `{ claim }` when taken (re-entrant), else `{ owner }` (the live holder's pid). Used by
 * the pre-placement resume checkpoint so it never commits into a worktree another live session owns.
 */
export function probeRepairClaim(
  stream: string,
  deps: Omit<ClaimDeps, 'say'> = {},
): { readonly claim: RepairClaim } | { readonly owner: string } {
  const claim = acquireRepairClaim(stream, { ...deps, say: () => {} })
  if (claim) return { claim }
  return { owner: repairClaimOwner(repairClaimPath(stream, deps.env ?? process.env)) }
}

/** Run `fn` under the stream's claim -> `{ owned: true }` (skipped) or `{ owned: false, value }`. */
export async function withRepairClaim<T>(
  stream: string,
  fn: () => Promise<T>,
  deps: ClaimDeps = {},
): Promise<{ owned: true } | { owned: false; value: T }> {
  const claim = acquireRepairClaim(stream, deps)
  if (!claim) return { owned: true }
  try {
    return { owned: false, value: await fn() }
  } finally {
    claim.release()
  }
}

/** `--auto-repair` eligibility: an implement row whose own merge gate bounced, with budget left. */
export function needsMergeRepair(row: RepairRow, attempts: number): boolean {
  return row.detail === 'merge-failed' && row.mode === 'implement' && attempts > 0
}

/**
 * Settle every job row and repair each merge-failed one as soon as IT settles. `settle(job)` -> row;
 * `repairRow(row)` -> the repair result merged over the row. Rows keep `jobs` order.
 */
export function settleAndRepairRows<J, R extends RepairRow>(
  jobs: readonly J[],
  deps: ClaimDeps & {
    readonly settle: (job: J) => Promise<R>
    readonly attempts: number
    readonly repairRow: (row: R) => Promise<Record<string, unknown>>
  },
): Promise<R[]> {
  const { settle, attempts, repairRow } = deps
  return Promise.all(
    jobs.map(async job => {
      const row = await settle(job)
      if (!needsMergeRepair(row, attempts)) return row
      const r = await withRepairClaim(row.stream, () => repairRow(row), deps)
      return r.owned ? { ...row, repairSkipped: REPAIR_OWNED_DETAIL } : { ...row, ...r.value }
    }),
  )
}

interface PlanJob {
  readonly stream: string
  readonly mode: string
  readonly model: string
  readonly branch: string | null
}
interface PlanLike {
  readonly jobs: readonly PlanJob[]
}
interface OptsLike {
  readonly jobs: readonly { readonly stream: string }[]
}

/**
 * Claim every implement job's stream before dispatch: fresh (no `agents/<stream>` yet), resume and repair alike, so
 * a concurrent dispatcher for the same stream sees the worktree as owned from before wt-new.sh creates it. Jobs owned
 * elsewhere become `repair-owned` rows (exit WAIT_EXIT_CODE, never spawned); the rest are re-planned via `planFor`
 * when anything was dropped. Call `release()` once the dispatch is done.
 */
export function claimStreamJobs<P extends PlanLike, O extends OptsLike>(
  plan: P,
  opts: O,
  deps: ClaimDeps & {
    readonly planFor: (o: O) => P
  },
) {
  const claims: RepairClaim[] = []
  const refused: PlanJob[] = []
  for (const j of plan.jobs) {
    if (j.mode !== 'implement') continue
    const claim = acquireRepairClaim(j.stream, deps)
    if (claim) claims.push(claim)
    else refused.push(j)
  }
  const release = () => {
    for (const c of claims) c.release()
  }
  if (refused.length === 0) return { plan: plan as P | null, opts, rows: [], release }
  const rows = refused.map(j => ({
    stream: j.stream,
    mode: j.mode,
    model: j.model,
    branch: j.branch,
    node: null,
    exit: WAIT_EXIT_CODE,
    detail: REPAIR_OWNED_DETAIL,
    merge: null,
    out: null,
    worktree: null,
    log: null,
    tail: '',
  }))
  const keep: O = {
    ...opts,
    jobs: opts.jobs.filter(j => !refused.some(r => r.stream === j.stream)),
  }
  try {
    return { plan: keep.jobs.length ? deps.planFor(keep) : null, opts: keep, rows, release }
  } catch (err) {
    release()
    throw err
  }
}

/** Final DAG status of a repair-owned node once the owner's landing settles. */
export type RepairLanding =
  | { readonly status: 'ok'; readonly exit: 0; readonly detail: string }
  | { readonly status: 'failed'; readonly exit: 1; readonly detail: string }

export interface RepairLandingDeps {
  readonly repoRoot: string
  readonly env: Env
  readonly say: Say
  readonly now: () => number
  readonly sleep: (ms: number) => Promise<unknown>
  /** The dispatcher's merge-wait deadline (MERGE_LOCK_TIMEOUT_MS) and poll interval. */
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}

/**
 * A `repair-owned` DAG node is a pending handoff, not a failure: wait (merge-train-dag-wait.mts
 * waitForRepairLanding) until the owner's merge-train ticket for `branch` settles. Landed / superseded -> ok;
 * failed, an ended owner with no ticket (REPAIR_NO_LANDING_DETAIL) or the deadline -> failed with that reason.
 * Passive: the owner's own ticket waiter and the merge-queue daemon drive the sweeps.
 */
export async function awaitRepairOwnedLanding(
  id: string,
  row: { readonly stream: string; readonly branch: string | null },
  deps: RepairLandingDeps,
): Promise<RepairLanding> {
  const { repoRoot, env, say } = deps
  const { branch, stream } = row
  if (!branch) return { status: 'failed', exit: 1, detail: REPAIR_OWNED_DETAIL }
  say(`[kovo-dispatch] DAG_WAIT_REPAIR id=${id} branch=${branch}`)
  const file = queuePath(env)
  const ctx = { lockTimeoutMs: deps.lockTimeoutMs, now: deps.now, say }
  let lastInconclusive = ''
  const result = await followFreshMergeWait(ctx, step =>
    step.impl.waitForRepairLanding<RepairLanding>(branch, REPAIR_NO_LANDING_DETAIL, {
      ...deps,
      lockTimeoutMs: step.lockTimeoutMs,
      checkCode: step.checkCode,
      readTicket: b => readQueue(file).entries.find(e => e.branch === b),
      kick: async () => ({ status: 'IDLE' }),
      redLock: () => null,
      // passive: the owner's ticket waiter / standing consumer sweep, so this never kicks
      sweepDriver: () => `repair owner of ${stream}`,
      backoffCapMs: deps.lockPollMs,
      outcome: (b, status, exit, note = '') => {
        if (exit === 0) return { status: 'ok', exit: 0, detail: `merge-train: ${status} ${b}` }
        if (status === REPAIR_NO_LANDING_DETAIL)
          return { status: 'failed', exit: 1, detail: status }
        return {
          status: 'failed',
          exit: 1,
          detail: `merge-train: ${status} ${b}${note ? ` — ${note}` : ''}`,
        }
      },
      tip: b => {
        const r = spawnSync('git', ['rev-parse', '--verify', '-q', `refs/heads/${b}^{commit}`], {
          cwd: repoRoot,
          encoding: 'utf8',
        })
        return r.status === 0 ? r.stdout.trim() : null
      },
      // Owner done only with a recorded final outcome (holder process ended); a release between the owner's
      // passes is inconclusive: keep waiting to the existing deadline (STILL_QUEUED), never REPAIR_NO_LANDING.
      claimReleased: () =>
        foldInfraVerdict(repairOwnerDone(stream, env), {
          conclusive: done => done,
          inconclusive: (_fault, detail) => {
            if (detail !== lastInconclusive)
              say(`[kovo-dispatch] DAG_WAIT_REPAIR id=${id} owner ${detail}`)
            lastInconclusive = detail
            return false
          },
        }),
    }),
  )
  say(
    `[kovo-dispatch] DAG_REPAIR_RESOLVED id=${id} status=${result.status} detail=${result.detail}`,
  )
  return result
}
