// @closed-union
/**
 * DJ-SDR S2: the live role-denial ledger's same-origin veto transcript (`layer: engine`, run-scoped). The ledger's pair
 * index is deliberately lossy (anonymous / tenantless hops never index, a same-identity re-witness overwrites), so a
 * soft-200 differential needs its own complete record: EVERY exchange fed to the ledger, anonymous and tenantless hops
 * included, kept per origin in host order. An origin reads `truncated` once any of its bodies carried the broker cut
 * mark (`x-kovo-truncated`, stamped on every custody plane by `live-egress.ts`) or the run ceiling
 * (`LIVE_ROLE_DENIAL_LEDGER_BUDGETS.maxTranscriptExchanges`) dropped one of its hops: no soft verdict rests on a
 * transcript that may be missing the template's refuting receipt. A Phase-0 backfilled hop (fed without a fact-log
 * `seq`: the round's fact log never sequenced it) is recorded but named `backfilled`, so it vetoes and never credits.
 * A feeder that drops a hop before recording it (unattested, truncated, or superseded) marks its origin cut
 * ({@link SameOriginTranscriptLog.markOriginTruncated}): a hop never silently vanishes from the veto transcript.
 */
import {
  ANONYMOUS_PERSONA,
  isUnauthenticatedPersonaId,
} from '../core/auth/unauthenticated-persona.ts'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { carriesBrokerCutMark } from '../core/http/stream-horizon.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import type { SameOriginTranscript } from '../verify/coding-prove/prove-host-ports.ts'
import { attestedAuthHeaderNames } from '../verify/inline/live-dynamic-role-premises.ts'
import { toWitnessSnapshot } from './live-role-denial-classify.ts'
import type { LedgerHostOrder, VetoTranscriptExchange } from './live-role-denial-ledger.ts'

interface TranscriptEntry {
  readonly snapshot: RecordedRequestExchange
  /** Fact-log `seq` (`null`: a Phase-0 backfill, ordered before every live hop in feed order). */
  readonly seq: number | null
  readonly arrival: number
}

const normOrigin = (origin: string): string => origin.trim().toLowerCase().replace(/\/+$/, '')

export class SameOriginTranscriptLog {
  private readonly byOrigin = new Map<string, TranscriptEntry[]>()
  private readonly cut = new Set<string>()
  private readonly truncated: () => void
  private size = 0

  constructor(truncated: () => void) {
    this.truncated = truncated
  }

  /** Record one ledger-fed exchange (before any classification: anonymous / tenantless hops included). */
  record(ex: VetoTranscriptExchange, hostOrder: LedgerHostOrder): void {
    const origin = normOrigin(ex.origin)
    if (carriesBrokerCutMark(ex.responseHeaders)) this.cut.add(origin)
    if (this.size >= LIVE_ROLE_DENIAL_LEDGER_BUDGETS.maxTranscriptExchanges) {
      this.cut.add(origin)
      return this.truncated()
    }
    const credKey = (ex.credKey ?? '').trim()
    const anonymous = isUnauthenticatedPersonaId(credKey) || credKey.toLowerCase() === 'none'
    const seq = hostOrder.kind === 'fact_log' ? hostOrder.seq : null
    const snapshot = toWitnessSnapshot(
      ex,
      origin,
      ex.method.trim().toUpperCase(),
      anonymous ? ANONYMOUS_PERSONA : credKey,
      seq ?? 0,
      attestedAuthHeaderNames(ex.attestedAuthHeaders),
    )
    const entries = this.byOrigin.get(origin) ?? []
    entries.push({ snapshot, seq, arrival: this.size })
    this.byOrigin.set(origin, entries)
    this.size += 1
  }

  /** An upstream feeder dropped or truncated a hop of `origin` before recording it: the origin reads `truncated`. */
  markOriginTruncated(origin: string): void {
    this.cut.add(normOrigin(origin))
  }

  /** Every recorded exchange of `origin` in host order, or `truncated` (fail closed). */
  transcript(origin: string): SameOriginTranscript {
    const key = normOrigin(origin)
    if (this.cut.has(key)) return { kind: 'truncated' }
    const entries = [...(this.byOrigin.get(key) ?? [])].sort(
      (a, b) => (a.seq ?? -1) - (b.seq ?? -1) || a.arrival - b.arrival,
    )
    return {
      kind: 'complete',
      exchanges: Object.freeze(entries.map(e => e.snapshot)),
      backfilled: new Set(entries.filter(e => e.seq === null).map(e => e.snapshot.exchangeId)),
    }
  }

  dispose(): void {
    this.byOrigin.clear()
    this.cut.clear()
    this.size = 0
  }
}
