/**
 * Attested browser-visit feed of the live role-denial ledger (`layer: engine`, run-scoped): a rendered visit is ledger
 * evidence only with a wire-tap-attested `credentialFingerprint` and a host `factLogSeq` (else dropped and counted).
 */
import type { LedgerSession, LiveRoleDenialExchange } from './live-role-denial-ledger.ts'

export const LIVE_DENIAL_LEDGER_BROWSER_UNATTESTED_DROPPED =
  'rbac.live_denial_ledger.browser_unattested_dropped'

/** A rendered browser visit projected for the ledger plus its wire-tap attestation stamps (absent = unattested). */
export interface BrowserVisitEvidence {
  readonly exchange: Omit<LiveRoleDenialExchange, 'hostOrder' | 'session'>
  /** The visit's session-liveness verdict reads expired (login redirect, auth challenge). */
  readonly sessionExpired: boolean
  readonly credentialFingerprint: string | undefined
  readonly factLogSeq: number | undefined
}

/** A hop's session reading: expiry first (its generation proves nothing), then the attested generation when known. */
export const sessionReadingOf = (expired: boolean, generation: string | null): LedgerSession => {
  if (expired) return { kind: 'expired' }
  return generation === null ? { kind: 'unattested' } : { kind: 'attested', generation }
}

/** The run ledger surface the attested browser feed writes to (`LiveRoleDenialLedger`). */
export interface BrowserLedgerSink {
  recordExchange(ex: LiveRoleDenialExchange): void
  markOriginTruncated(origin: string): void
}

/**
 * Attested browser feed: a persona visit reaches the ledger only with a wire-tap-attested credential fingerprint and a
 * host fact-log stamp (its generation is that fingerprint); otherwise it is dropped, counted, and its origin's
 * same-origin veto transcript is cut (DJ-SDR S2: no browser hop silently vanishes from it). An anonymous visit is never
 * pair evidence: fact-log stamped, it rides the ledger's veto transcript (anonymous hops never classify); unstamped (an
 * absent or clipped request plane) it cuts its origin as well.
 */
export function createAttestedBrowserLedgerFeed(ledger: BrowserLedgerSink): {
  feed(visit: BrowserVisitEvidence): boolean
  readonly dropped: number
} {
  let dropped = 0
  const sequenced = (seq: number | undefined): seq is number =>
    seq !== undefined && Number.isFinite(seq)
  return {
    feed: ({ exchange, sessionExpired, credentialFingerprint, factLogSeq }) => {
      if (!exchange.credKey) {
        if (sequenced(factLogSeq))
          ledger.recordExchange({
            ...exchange,
            hostOrder: { kind: 'fact_log', seq: factLogSeq },
            session: sessionReadingOf(sessionExpired, null),
          })
        else {
          dropped += 1
          ledger.markOriginTruncated(exchange.origin)
        }
        return false
      }
      if (!credentialFingerprint || !sequenced(factLogSeq)) {
        dropped += 1
        ledger.markOriginTruncated(exchange.origin)
        return false
      }
      ledger.recordExchange({
        ...exchange,
        hostOrder: { kind: 'fact_log', seq: factLogSeq },
        session: sessionReadingOf(sessionExpired, credentialFingerprint),
      })
      return true
    },
    get dropped() {
      return dropped
    },
  }
}
