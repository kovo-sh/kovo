// @closed-union
/**
 * C62 generation-keyed `memberAlive` windows of the live role-denial ledger (`layer: engine`, run-scoped).
 *
 * Denials and custody-anchored self reads are keyed by `(credKey, sessionGeneration)`: a read only re-checks the
 * liveness of a denial sent under the SAME broker-attested credential generation, ordered by the host fact log's
 * monotonic `factLogSeq`. An unknown (`null`) generation backs 403 / typed denials ONLY (`aliveSameGeneration: false`)
 * and never a 401 / redirect denial. Also hosts the attested browser-visit feed: a rendered visit is ledger evidence
 * only with a wire-tap-attested `credentialFingerprint` and a host `factLogSeq` (else dropped and counted).
 * Budgets: `LIVE_ROLE_DENIAL_LEDGER_BUDGETS`.
 */
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import type { LedgerSession, LiveRoleDenialExchange } from './live-role-denial-ledger.ts'

const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS
export const LIVE_DENIAL_LEDGER_BROWSER_UNATTESTED_DROPPED =
  'rbac.live_denial_ledger.browser_unattested_dropped'

/**
 * `soft_2xx`: a 2xx that is neither a substantive success nor a typed denial (never a typed pair; P0-1 only).
 * `other_status`: any other unsafe-method status (never paired; anti-forgery control evidence only).
 * `not_found`: a safe-method wire `404` (DJ-VIS S1): only a `visibility_not_found` witness, never a role denial window.
 */
export type MemberClass =
  | 'typed_denied'
  | 'forbidden'
  | 'unauth'
  | 'redirect_away'
  | 'soft_2xx'
  | 'other_status'
  | 'not_found'

export interface AliveEvent {
  readonly seq: number
  /** Ledger completions observed at dispatch: post-denial iff `sentAfter >= denial.seq` (never completion order). */
  readonly sentAfter: number
  readonly exchangeId: string
  readonly snapshot: RecordedRequestExchange
  readonly generation: string | null
}

/** Denial classes an unknown (`null`) session generation may back: a 403 or a typed denial, never 401 / redirect. */
const NULL_GENERATION_BACKED: Readonly<Record<MemberClass, boolean>> = {
  typed_denied: true,
  forbidden: true,
  unauth: false,
  redirect_away: false,
  soft_2xx: false,
  other_status: false,
  not_found: false,
}

/**
 * `memberAlive` admission of a self read against a denial: same generation key only. `same` = both generations known
 * and equal (the only bridge a 401 / redirect role witness accepts downstream).
 */
export function aliveAdmission(
  memberClass: MemberClass,
  memberGen: string | null,
  aliveGen: string | null,
): { readonly ok: boolean; readonly same: boolean } {
  if (memberGen !== aliveGen) return { ok: false, same: false }
  if (memberGen === null) return { ok: NULL_GENERATION_BACKED[memberClass], same: false }
  return { ok: true, same: true }
}

const windowKey = (credKey: string, generation: string | null): string =>
  generation === null ? `${credKey}\u0000null` : `${credKey}\u0000gen:${generation}`

/** Per `(credKey, generation)` denial windows and the first anchored self read inside each (run-scoped). */
export class LiveDenialAliveWindows {
  private readonly lastDenialSeq = new Map<string, number>()
  private readonly alive = new Map<string, AliveEvent[]>()
  private readonly targets = new Map<string, string>()
  /** The first observed anchored self-read target per origin, of any authenticated principal (`target` fallback). */
  private readonly originTargets = new Map<string, string>()
  private readonly truncated: () => void

  constructor(truncated: () => void) {
    this.truncated = truncated
  }

  /**
   * Observed custody-anchored GET endpoint for `(credKey, origin)` (re-checks session liveness post-denial). A principal
   * with none of its own (a prove-lane persona never sends explore traffic) falls back to the first same-origin `2xx`
   * GET target another authenticated principal's anchored self read recorded: the host sends it ONCE as `credKey`
   * (`EXCLUSIVE_PROVE`) and the untouched kernel's `differentialSelfIdentity` + id-free read check judge whether that
   * read anchors `credKey`'s own custody (fail closed otherwise). No path is ever named here.
   */
  target(credKey: string, origin: string): string | null {
    return this.targets.get(`${credKey}|${origin}`) ?? this.originTargets.get(origin) ?? null
  }

  noteDenial(credKey: string, generation: string | null, seq: number): void {
    const key = windowKey(credKey, generation),
      prior = this.lastDenialSeq.get(key)
    if (prior === undefined && this.lastDenialSeq.size >= B.maxIndexedKeys) return this.truncated()
    this.lastDenialSeq.set(key, Math.max(prior ?? seq, seq))
  }

  /**
   * Anchored self read `ev` of `credKey`: records its alive-probe target, and returns `true` when it is the first read
   * DISPATCHED after the latest denial of the same generation key completed (an in-flight straddle never bridges; the
   * caller back-fills that member's alive-less pairs).
   */
  admit(credKey: string, origin: string, pathAndQuery: string, ev: AliveEvent): boolean {
    const targetKey = `${credKey}|${origin}`
    if (this.targets.has(targetKey) || this.targets.size < B.maxIndexedKeys)
      this.targets.set(targetKey, pathAndQuery)
    if (!this.originTargets.has(origin) && this.originTargets.size < B.maxIndexedKeys)
      this.originTargets.set(origin, pathAndQuery)
    const key = windowKey(credKey, ev.generation),
      denied = this.lastDenialSeq.get(key),
      events = this.alive.get(key) ?? []
    if (denied === undefined || ev.sentAfter < denied || events.some(a => a.sentAfter >= denied))
      return false
    const full =
      (events.length === 0 && this.alive.size >= B.maxIndexedKeys) ||
      events.length >= B.maxEntriesPerKey
    if (full) {
      this.truncated()
      return false
    }
    this.alive.set(key, [...events, ev])
    return true
  }

  /** First admitted self read of the denial's own generation key DISPATCHED after `seq` completed, else `null`. */
  firstAfter(
    credKey: string,
    memberClass: MemberClass,
    generation: string | null,
    seq: number,
  ): AliveEvent | null {
    const events = this.alive.get(windowKey(credKey, generation)) ?? []
    return (
      events.find(
        a => a.sentAfter >= seq && aliveAdmission(memberClass, generation, a.generation).ok,
      ) ?? null
    )
  }

  dispose(): void {
    this.lastDenialSeq.clear()
    this.alive.clear()
    this.targets.clear()
    this.originTargets.clear()
  }
}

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
