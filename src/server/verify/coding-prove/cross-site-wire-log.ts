/**
 * The three readings of one browser context's wire log (`layer: verify`). `wireLog()` is a page session's only wire
 * accessor, so every reader says here what a log that is not whole means to it.
 */
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireLog,
} from '../../core/ports/browser-witness.ts'
import { assertNever } from '../../run-status.ts'

/**
 * Every exchange the host did witness, for a reader that takes each one as a positive fact: a request missing from an
 * overflowed or incomplete log can only cost it a finding. Never count these, nor read one's absence as a fact.
 */
export function witnessedExchangesOf(
  log: CrossSiteWireLog,
): readonly CrossSiteRecordedWireExchange[] {
  switch (log.kind) {
    case 'lossless':
    case 'overflow':
    case 'incomplete':
      return log.exchanges
    default:
      return assertNever(log, 'CrossSiteWireLog')
  }
}

/** Every request the context issued (`null`: some went unseen, so the kept part is not the whole). */
export function completeExchangesOf(
  log: CrossSiteWireLog,
): readonly CrossSiteRecordedWireExchange[] | null {
  switch (log.kind) {
    case 'lossless':
      return log.exchanges
    case 'overflow':
    case 'incomplete':
      return null
    default:
      return assertNever(log, 'CrossSiteWireLog')
  }
}

/** Host time no request missing from `log` was sent before (`Infinity`: none is missing; `-Infinity`: unknown). */
export function unseenSinceOf(log: CrossSiteWireLog): number {
  switch (log.kind) {
    case 'lossless':
      return Number.POSITIVE_INFINITY
    case 'overflow':
      return log.since
    case 'incomplete':
      return Math.min(
        ...log.gaps.map(g =>
          g.kind === 'attach_failed' && g.target === 'popup' ? Number.NEGATIVE_INFINITY : g.since,
        ),
      )
    default:
      return assertNever(log, 'CrossSiteWireLog')
  }
}
