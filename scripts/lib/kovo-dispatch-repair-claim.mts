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
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
interface QueueLock {
  release(): void
}
type AcquireLock = (lockPath: string, waitSeconds: number) => QueueLock | null
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const { acquireQueueLock, queueStateDir } = (await import(sibling('./merge-train-queue.mjs'))) as {
  acquireQueueLock: AcquireLock
  queueStateDir(env: Env): string
}
const { WAIT_EXIT_CODE } = (await import(sibling('../pool-scheduler.mjs'))) as {
  WAIT_EXIT_CODE: number
}

export const REPAIR_OWNED_DETAIL = 'repair-owned'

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
