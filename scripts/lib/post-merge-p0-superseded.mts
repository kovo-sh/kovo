/**
 * Post-merge P0 fix-forward supersession: the ONE check that a `fix-p0-<id>` stream must stop landing.
 *
 * A P0's fix-forward dispatcher (post-merge-p0-dispatch.mts, stream `fix-p0-<id>`) keeps auto-repairing and
 * re-enqueueing its branch. Once the P0 is closed elsewhere (a sibling `Fixes-post-merge: <id>` landing) or
 * deferred, that branch must never land: a conflict resolution against the sibling fix would re-add the code the
 * sibling deleted. Exception: a deferral (pause) whose `ticket` names the landing's own stream key is that stream's
 * ownership grant, not a supersession — the named owner lands and closes the P0; every other stream stays superseded. Both landing seams consult the post-merge review ledger here:
 *   - kovo-dispatch: every landing (first merge-train enqueue and every auto-repair remerge) passes
 *     `landWithLeaseGate`, which settles a superseded row as a clean, non-failing `SUPERSEDED` exit.
 *   - the merge train: `dequeueReadyBatch` drops a queued superseded ticket (state `superseded`) and never merges it.
 */
import { parseP0Id } from './post-merge-p0-id.mts'
import { foldLedger, ledgerPath, readLedger, resolveStateDir } from './post-merge-review-ledger.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'

export const P0_REPAIR_SUPERSEDED = 'POST_MERGE_P0_REPAIR_SUPERSEDED'
/** Ticket / row status of a superseded fix-forward landing (non-failure). */
export const SUPERSEDED_STATUS = 'SUPERSEDED'

/** The fix-forward stream that owns P0 `<id>` (kovo-dispatch branch `agents/fix-p0-<id>`). */
export const p0Stream = (id: string): string => `fix-p0-${id}`
/** The single lease-widened retry stream of P0 `<id>` (post-merge-p0-widen.mts): `fix-p0-<id>-w`. */
export const p0WidenedStream = (id: string): string => `${p0Stream(id)}-w`
/** Neither P0 id family ends in `-w` (hex / ordinal tails), so the widened suffix is unambiguous. */
const P0_STREAM_RE = /^fix-p0-(.+?)(-w)?$/
const p0StreamParts = (stream: string): { id: string; widened: boolean } | null => {
  const m = P0_STREAM_RE.exec(stream)
  const id = m ? parseP0Id(m[1]!) : null
  return id ? { id: id.id, widened: m?.[2] === '-w' } : null
}

/** Is `stream` a P0's lease-widened retry stream (`fix-p0-<id>-w`)? */
export const isWidenedP0Stream = (stream: string): boolean =>
  p0StreamParts(stream)?.widened === true

/** P0 id owned by a stream key (first or widened attempt), or null when the stream is not a P0 fix-forward stream. */
export const p0IdOfStream = (stream: string): string | null => p0StreamParts(stream)?.id ?? null

/** P0 id owned by a branch named exactly `agents/fix-p0-<id>` or `agents/fix-p0-<id>-w`, else null. */
export const p0IdOfBranch = (branch: string): string | null =>
  branch.startsWith(STREAM_BRANCH_PREFIX) ? p0IdOfStream(streamKeyOf(branch)) : null

export interface P0Supersession {
  readonly id: string
  /** Closing sha (`close` record `by`), or `deferred:<ticket>` for a deferred P0. */
  readonly closedBy: string
}

/**
 * Is the landing of `branch` (stream `stream`) a superseded P0 fix-forward? Null for any non-P0 stream and for a
 * P0 that is still open (unchanged behavior).
 */
export function p0RepairSuperseded(
  landing: { readonly branch: string; readonly stream?: string | null },
  env: NodeJS.ProcessEnv,
): P0Supersession | null {
  const ownStreams = [
    landing.branch.startsWith(STREAM_BRANCH_PREFIX) ? streamKeyOf(landing.branch) : null,
    landing.stream ? streamKeyOf(landing.stream) : null,
  ].filter((k): k is string => k !== null)
  const id =
    p0IdOfBranch(landing.branch) ??
    (landing.stream ? p0IdOfStream(streamKeyOf(landing.stream)) : null)
  if (!id) return null
  const { findings, deferrals } = foldLedger(readLedger(ledgerPath(resolveStateDir(env))).records)
  const f = findings.find(x => x.id === id)
  if (f?.status === 'closed') return { id, closedBy: f.closedBy ?? '-' }
  const d = deferrals.get(id)
  if (!d || ownStreams.includes(d.ticket)) return null
  return { id, closedBy: `deferred:${d.ticket}` }
}

export const p0SupersededLine = (s: P0Supersession): string =>
  `${P0_REPAIR_SUPERSEDED} id=${s.id} closedBy=${s.closedBy}`

/** Merge-train ticket fields the consume-time drop reads and settles (merge-train-queue.mjs entries). */
export interface SupersedableTicket {
  branch: string
  stream?: string | null
  state: string
  status: string | null
  reason: string
  claimedBy?: number | null
  updatedAt?: string
}

/**
 * Consume-time check (merge-train-queue.mjs `dequeueReadyBatch`, under the queue lock): every queued fix-p0
 * ticket whose P0 closed (or was deferred) after it was enqueued is settled `superseded` / SUPERSEDED, never
 * claimed. Returns one log line per dropped ticket.
 */
export function dropSupersededP0Tickets(
  entries: SupersedableTicket[],
  env: NodeJS.ProcessEnv,
  at: string,
): string[] {
  const lines: string[] = []
  for (const e of entries) {
    if (e.state !== 'queued') continue
    const s = p0RepairSuperseded(e, env)
    if (!s) continue
    const line = p0SupersededLine(s)
    Object.assign(e, { state: 'superseded', status: SUPERSEDED_STATUS, reason: line })
    Object.assign(e, { claimedBy: null, updatedAt: at })
    lines.push(`${line} branch=${e.branch} (ticket dropped, not merged)`)
  }
  return lines
}
