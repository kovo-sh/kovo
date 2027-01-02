/**
 * What a render sweep reports about its visits beside their verdict (`layer: verify`): why a pre-write clean twin is
 * missing, and which passive subresources a page was refused. Nothing here decides a round.
 */
import { custodyErrorDetail } from '../../boundary/browser/browser-custody-failure.ts'
import type { RuntimeBrowserSubresources } from '../../core/ports/kovo-scan-runtime.ts'
import { redact, redactSignedUrlQueryParams } from '../../redact.ts'
import type { BrowserAttestationRecord } from './prove-round-state.ts'

/** Why a visit gave no page. */
export type VisitFailureCause =
  /** It took all the time it was given (a page that hangs, or no free browser slot). */
  | 'timed_out'
  /** The round itself ended. */
  | 'round_aborted'
  /** The visit ended, but the WireTap recorded no document load to place it by. */
  | 'document_load_unrecorded'
  /** The guard ended the visit on a request that is a read. */
  | 'guard_refused'
  | 'browser_error'

/** The cause of a visit that threw `err`. The round's own end comes first: its signal aborts with a timeout too. */
export function thrownVisitCauseOf(
  err: unknown,
  visit: { readonly roundEnded: boolean; readonly tookMs: number; readonly timeoutMs: number },
): VisitFailureCause {
  if (visit.roundEnded) return 'round_aborted'
  const timedOut = err instanceof Error && err.name === 'TimeoutError'
  return timedOut || visit.tookMs >= visit.timeoutMs ? 'timed_out' : 'browser_error'
}

/** The counters name only the cause of a failed visit: the error's own words go to the log. */
export function logFailedVisit(visit: {
  readonly cause: VisitFailureCause
  readonly reason: string
}): void {
  const detail = redact(redactSignedUrlQueryParams(custodyErrorDetail(visit.reason)))
  console.warn(`[coding-prove] render visit failed (${visit.cause}): ${detail}`)
}

/**
 * Why a pre-write twin is missing. `left_to_write.likely` counts each page skipped; `left_to_write.loaded_only` and a
 * halt end the capture, so each counts once for every page left.
 */
type DroppedTwinReason =
  | 'wire_unsafe_method'
  | 'probe_before_write'
  | 'budget_exhausted'
  | 'round_clock_unarmed'
  | `visit_failed.${VisitFailureCause}`
  | 'left_to_write.likely'
  | 'left_to_write.loaded_only'

interface CounterSink {
  readonly emitCounter: (name: string) => void
}

export const countDroppedTwin = (sink: CounterSink, reason: DroppedTwinReason): void =>
  sink.emitCounter(`coding_prove.browser_render_sweep.prewrite_twin_dropped.${reason}`)

/** A page the run merely loaded, whose settled render from an earlier capture of the round was kept. */
export const countReusedTwin = (sink: CounterSink): void =>
  sink.emitCounter('coding_prove.browser_render_sweep.prewrite_twin_reused')

/**
 * Passive subresource gate facts of each recorded navigation (keyed by its frozen round record, so they live and die
 * with the round).
 */
const navigationSubresources = new WeakMap<BrowserAttestationRecord, RuntimeBrowserSubresources>()

/** Keep what the port reported of `rec`'s subresources (`null`: nothing); returns `rec`. */
export function recordNavigationSubresources(
  rec: BrowserAttestationRecord,
  subresources: RuntimeBrowserSubresources | null,
): BrowserAttestationRecord {
  if (subresources !== null) navigationSubresources.set(rec, subresources)
  return rec
}

export const navigationSubresourcesOf = (
  rec: BrowserAttestationRecord,
): RuntimeBrowserSubresources | undefined => navigationSubresources.get(rec)
