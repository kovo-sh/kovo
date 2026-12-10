/**
 * kovo-dispatch single repair owner per stream + per-row repair pipelining.
 *
 * Claim: an exclusive `flock` on `<state>/repair-claims/<stream>.lock` (the merge-train queue's
 * `acquireQueueLock`; `<state>` = KOVO_STATE_DIR or ~/.config/kovo). Every repair (DAG/--batch
 * auto-repair) and every resume dispatch of an existing `agents/<stream>` takes it first; a claim held
 * by another live process logs `REPAIR_SKIPPED_OWNED stream=<s> owner=<pid>` and nothing is dispatched.
 * The flock dies with its process, so a crashed dispatcher never wedges a stream. Claims are
 * re-entrant inside one process (a resume dispatch that bounces may still auto-repair its own row).
 *
 * Pipelining: each job row is repaired the moment its own merge result is `merge-failed`, never after
 * the slowest sibling settles. Concurrency stays bounded by the pool scheduler admission in runBatch.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { acquireQueueLock, queueStateDir } from './merge-train-queue.mjs'
import { WAIT_EXIT_CODE } from '../pool-scheduler.mjs'

export const REPAIR_OWNED_DETAIL = 'repair-owned'

/** This process's live claims: stream -> { count, lock } (released at count 0; process exit drops all). */
const held = new Map()

export function repairClaimPath(stream, env = process.env) {
  return join(queueStateDir(env), 'repair-claims', `${stream}.lock`)
}

/** Owner pid from the lock's `.owner` sidecar (written by acquireQueueLock); a missing sidecar is `unknown`. */
export function repairClaimOwner(lockPath) {
  let text
  try {
    text = readFileSync(`${lockPath}.owner`, 'utf8')
  } catch (err) {
    if (err.code === 'ENOENT') return 'unknown'
    return `unknown(${err.code ?? err.message})`
  }
  return /^pid=(\d+)$/m.exec(text)?.[1] ?? 'unknown'
}

function claimHandle(stream) {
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
export function acquireRepairClaim(
  stream,
  { env = process.env, say = () => {}, acquire = acquireQueueLock } = {},
) {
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

/** Run `fn` under the stream's claim -> `{ owned: true }` (skipped) or `{ owned: false, value }`. */
export async function withRepairClaim(stream, fn, deps = {}) {
  const claim = acquireRepairClaim(stream, deps)
  if (!claim) return { owned: true }
  try {
    return { owned: false, value: await fn() }
  } finally {
    claim.release()
  }
}

/** `--auto-repair` eligibility: an implement row whose own merge gate bounced, with budget left. */
export function needsMergeRepair(row, attempts) {
  return row.detail === 'merge-failed' && row.mode === 'implement' && attempts > 0
}

/**
 * Settle every job row and repair each merge-failed one as soon as IT settles. `settle(job)` -> row;
 * `repairRow(row)` -> the repair result merged over the row. Rows keep `jobs` order.
 */
export function settleAndRepairRows(jobs, { settle, attempts, repairRow, env, say, acquire }) {
  return Promise.all(
    jobs.map(async job => {
      const row = await settle(job)
      if (!needsMergeRepair(row, attempts)) return row
      const r = await withRepairClaim(row.stream, () => repairRow(row), { env, say, acquire })
      return r.owned ? { ...row, repairSkipped: REPAIR_OWNED_DETAIL } : { ...row, ...r.value }
    }),
  )
}

/**
 * Claim every implement job resuming an existing `agents/<stream>` (`existingTip(branch)` non-null) before
 * dispatch. Jobs owned elsewhere become `repair-owned` rows (exit WAIT_EXIT_CODE, never spawned); the rest
 * are re-planned via `planFor` when anything was dropped. Call `release()` once the dispatch is done.
 */
export function claimResumeJobs(plan, opts, { planFor, existingTip, env, say, acquire }) {
  const claims = []
  const refused = []
  for (const j of plan.jobs) {
    if (j.mode !== 'implement' || !j.branch || !existingTip(j.branch)) continue
    const claim = acquireRepairClaim(j.stream, { env, say, acquire })
    if (claim) claims.push(claim)
    else refused.push(j)
  }
  const release = () => {
    for (const c of claims) c.release()
  }
  if (refused.length === 0) return { plan, opts, rows: [], release }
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
  const keep = { ...opts, jobs: opts.jobs.filter(j => !refused.some(r => r.stream === j.stream)) }
  try {
    return { plan: keep.jobs.length ? planFor(keep) : null, opts: keep, rows, release }
  } catch (err) {
    release()
    throw err
  }
}
