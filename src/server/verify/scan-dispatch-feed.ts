/**
 * Lets a retest hear the requests its run sends meanwhile. A retest records into a fact log of its own
 * (`retestFactLogOf`), so the ordered list its proof is judged by would miss a write that a page or a worker of the
 * running scan makes to the same app. While both are active, every request on the scan's list also stands on the
 * retest's list, as one of somebody else that no fact of the retest records: a write that overlaps the proof makes the
 * retest `inconclusive`. A retest of a run with no active scan hears nothing.
 *
 * It does not matter which of the two starts first. One registry serves the whole server process, which holds this
 * module twice (`module-copy-brand.ts`). Sign-ins reach both lists by a way of their own (`scan-sign-in-marks.ts`).
 */
import type { HostFactLog } from '../host-fact-log.ts'
import {
  originDispatchLedgerOf,
  type OriginDispatchLedger,
} from './coding-prove/prove-origin-dispatch-ledger.ts'

interface RunFeed {
  readonly scans: Set<OriginDispatchLedger>
  /** Each active retest's list, and how it stops hearing the scans it is joined to. */
  readonly retests: Map<OriginDispatchLedger, Set<() => void>>
}

const FEEDS = Symbol.for('kovo.scanDispatchFeeds')

function feeds(): Map<string, RunFeed> {
  const g = globalThis as Record<symbol, Map<string, RunFeed> | undefined>
  return (g[FEEDS] ??= new Map())
}

function feedOf(runId: string): RunFeed {
  const feed = feeds().get(runId) ?? { scans: new Set(), retests: new Map() }
  feeds().set(runId, feed)
  return feed
}

function dropIfIdle(runId: string, feed: RunFeed): void {
  if (feed.scans.size === 0 && feed.retests.size === 0 && feeds().get(runId) === feed)
    feeds().delete(runId)
}

/** Until the returned (idempotent) call, the retests of run `runId` hear every request on the list beside `factLog`. */
export function shareScanDispatches(runId: string, factLog: HostFactLog): () => void {
  const feed = feedOf(runId)
  const scan = originDispatchLedgerOf(factLog)
  feed.scans.add(scan)
  for (const [retest, leaves] of feed.retests) leaves.add(scan.mirrorRequestsTo(retest))
  return () => {
    feed.scans.delete(scan)
    dropIfIdle(runId, feed)
  }
}

/** Until the returned (idempotent) call, the list beside a retest's `factLog` hears the active scans of run `runId`. */
export function hearScanDispatches(runId: string, factLog: HostFactLog): () => void {
  const feed = feedOf(runId)
  const retest = originDispatchLedgerOf(factLog)
  feed.retests.set(retest, new Set([...feed.scans].map(scan => scan.mirrorRequestsTo(retest))))
  return () => {
    for (const leave of feed.retests.get(retest) ?? []) leave()
    feed.retests.delete(retest)
    dropIfIdle(runId, feed)
  }
}
