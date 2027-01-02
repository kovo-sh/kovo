/**
 * The live seam's rendered-visit exchange sink (`layer: engine`, run-scoped). Every in-scope hop a `kovo.browser`
 * visit makes is a brokered wire exchange: it persists through the run's canonical exchange recorder AND lands in the
 * run's ONE host fact log (as every `kovo.get` hop does in `live-egress.ts`), so the attested browser ledger feed gets
 * the visit's real host `factLogSeq` on the same monotonic timeline as broker probes. A hop whose request body
 * projection is absent or clipped reached the app all the same, so it is a host fact whose body is marked unread
 * ({@link factRequestBodyOf}): a veto that asks whether another write ran counts it. The ledger feed still drops and
 * counts it, and marks its origin's same-origin veto transcript cut (DJ-SDR S2). Host custody planes (fact log, ledger)
 * read the wire tap's pre-redaction capture, as `live-egress.ts` does: a redacted body never matches the wire `Content-Length` (`declared_length_mismatch`).
 *
 * EP-W0 M4a: the recorder binds the run's browser dispatch opener (`wire-tap-dispatch-span.ts`), so every in-scope hop
 * opens its span on the run's dispatch-order ledger BEFORE the broker send, and closes it here when its host fact lands:
 * a page write sent inside a proof window but answered after its readback keeps its true send mark (never completion
 * order). The ledger feed reads that attested mark as the hop's `dispatchedAfter`; an unadmitted hop keeps `0`.
 *
 * A visit may dial a lab fork, whose grants and refusals never happened on the live target: its hop persists under that
 * fork and feeds only that fork's role-denial ledger (`roleDenialLedgerOf`; none open: no ledger at all). A hop no wire
 * tap attested a universe for is persisted without one and cuts its origin's canonical veto transcript (fail closed).
 */
import { createHash } from 'node:crypto'
import {
  bindBrowserDispatchOpener,
  takeVisitDispatch,
  type BrowserDispatchSpan,
} from '../boundary/browser/wire-tap-dispatch-span.ts'
import type { VisitExchangeSink } from '../boundary/browser/wire-tap-page-response.ts'
import type { BrokerExchangeResult, Grant } from '../boundary/transport/broker.ts'
import {
  octetFaithfulResponseBody,
  responseEgressAttestationOf,
} from '../boundary/transport/broker-response-custody.ts'
import { renderRecordedBody } from '../core/http/body-observation.ts'
import { sentHeaderFields } from '../core/http/header-planes.ts'
import { exchangeUniverseIdOf } from '../core/ids/exchange-universe.ts'
import type { SeamCounter } from '../core/ports/run-graph.ts'
import type { ExchangeOriginKind } from '../evidence-provenance.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import {
  originDispatchLedgerOf,
  type OriginDispatch,
} from '../verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { bodyTruncatedMark } from '../verify/coding-prove/prove-web-response.ts'
import { liveExchangeWallClock } from '../verify/coding-prove/support/host-tenancy-helpers.ts'
import { sessionExpiredOf } from './live-egress.ts'
import {
  factActorWitnessOf,
  type LiveRoleDenialSink,
  roleDenialLedgerOf,
} from './live-egress-witness-fields.ts'
import {
  credentialCustodySnapshotOf,
  recordFactCredentialCustody,
} from '../verify/fact-credential-custody.ts'
import { recordFactResponseBinary } from '../verify/fact-response-custody.ts'
import { createAttestedBrowserLedgerFeed } from './live-role-denial-alive.ts'

export interface BrowserVisitRecorderDeps {
  /** `scopePolicy`: the run scope object the wire tap's hops resolve this run's dispatch opener by. */
  readonly grant: Pick<Grant, 'personas' | 'scopePolicy'>
  readonly factLog: HostFactLog
  /** The run's canonical exchange recorder (`forkId`: the universe the hop ran in, absent = unattested); returns its id. */
  readonly persist: (exchange: BrokerExchangeResult, forkId: string | undefined) => string
  /** Counts toward the run's budget one request of a page that leaves and will have no record. */
  readonly chargeUnrecorded: () => void
  /** The run's live role-denial ledgers: attested visits record; a dropped visit cuts its origin's veto transcript. */
  readonly liveRoleDenial: LiveRoleDenialSink
  /** The run's seam counter sink (`dispatch_ledger.browser_dispatch_opened` per opened pre-send span). */
  readonly count: (name: SeamCounter) => void
}

/**
 * The request body a hop's host fact records. A clipped or unobserved body is never its kept prefix and never "none
 * sent": it is the body codec's digest mark (hashed, never read), which every reader takes as unread. An unobserved body
 * has no bytes to hash, so its digest names zero bytes.
 */
function factRequestBodyOf(sent: BrokerExchangeResult['reqBody']): {
  readonly text: string | null
  readonly isUnread: boolean
} {
  if (sent === null) return { text: null, isUnread: false }
  if (sent !== undefined && !sent.truncated) return { text: sent.text, isUnread: false }
  const hashed =
    sent === undefined
      ? { sha256: createHash('sha256').digest('hex'), bytes: 0 }
      : { sha256: sent.wireSha256, bytes: sent.wireBytes }
  return { text: renderRecordedBody({ kind: 'digest', ...hashed }), isUnread: true }
}

/** EP-W0 telemetry: the surface this recorder's hops come from. */
const BROWSER_ORIGIN_KIND = 'browser' satisfies ExchangeOriginKind
const BROWSER_DISPATCH_OPENED_COUNTER =
  `dispatch_ledger.${BROWSER_ORIGIN_KIND}_dispatch_opened` as const satisfies SeamCounter
/** A hop's fact closed a span the barrier never admitted (its send-time mark is kept; never silent). */
const BROWSER_DISPATCH_UNADMITTED_COUNTER =
  `dispatch_ledger.${BROWSER_ORIGIN_KIND}_dispatch_recorded_unadmitted` as const satisfies SeamCounter

export interface BrowserVisitRecorder {
  /** `bindLiveSeamBrowser`'s `onExchange`: persist, stamp in the fact log, feed the ledger; returns the exchange id. */
  readonly record: VisitExchangeSink
  /** Visits dropped from the ledger as unattested (no wire-tap fingerprint, universe or host fact-log stamp); each cuts its origin. */
  readonly dropped: number
}

export function createBrowserVisitRecorder(deps: BrowserVisitRecorderDeps): BrowserVisitRecorder {
  const { grant, factLog } = deps
  let dropped = 0
  const ledger = originDispatchLedgerOf(factLog)
  // The ledger dispatch behind each span the wire tap opened (it holds the span; only this recorder closes it).
  const opened = new WeakMap<BrowserDispatchSpan, OriginDispatch>()
  if (grant.scopePolicy)
    bindBrowserDispatchOpener(
      grant.scopePolicy,
      (origin, method, universe) => {
        const dispatch = ledger.dispatch(origin, method, universe)
        opened.set(dispatch, dispatch)
        deps.count(BROWSER_DISPATCH_OPENED_COUNTER)
        return dispatch
      },
      deps.chargeUnrecorded,
    )
  return {
    record(x, raw) {
      const hop = takeVisitDispatch(x)
      const universe = hop?.universe ?? null
      const dispatch = hop?.span ? opened.get(hop.span) : undefined
      const exchangeId = deps.persist(x, universe ? exchangeUniverseIdOf(universe) : undefined)
      const credKey = x.personaHandle,
        pRec = credKey ? grant.personas?.get(credKey) : undefined
      const { text: requestBody, isUnread } = factRequestBodyOf(x.reqBody)
      // `raw`: pre-redaction wire bytes + headers for host custody only; `persist(x)` keeps the redacted projection.
      const traceBody = raw?.body ?? x.body,
        traceHeaders = { ...(raw?.headers ?? x.respHeaders), ...bodyTruncatedMark(x) }
      const factBody = octetFaithfulResponseBody(x) ?? traceBody
      // Read the host clock as the hop lands (as `live-egress.ts` does): an unstamped fact is unplaced on the
      // sealed evidence timeline, which rejects every later verdict of the run as `host_clock_unplaced`.
      const clock = liveExchangeWallClock({ durationMs: x.durationMs })
      const fact = factLog.recordExchange({
        exchangeId,
        origin: x.origin,
        method: x.method,
        pathAndQuery: x.pathAndQuery,
        status: x.status,
        requestHeaders: sentHeaderFields(x.reqHeaders),
        rawRequestBody: requestBody,
        responseHeaders: { ...traceHeaders },
        rawResponseBody: factBody,
        // The ONE live-seam stamp (as `live-egress.ts`): actor, persona-hop provenance, and the broker's
        // pre-redaction wire-auth custody (HMAC atoms + `Set-Cookie` transitions) every brokered hop projects.
        ...factActorWitnessOf(credKey ?? null, pRec, Boolean(credKey), x),
        durationMs: x.durationMs,
        startedAt: clock.startedAt,
        endedAt: clock.endedAt,
        ...responseEgressAttestationOf(x),
        timestampMs: clock.startedAt, // hop start, as `live-egress.ts`: rate-limit custody reads it verbatim
      })
      // Close the hop's span on its fact: an admitted span's mark is the attested `dispatchedAfter` (else `0`, n14).
      const outcome = dispatch ? dispatch.recorded(fact) : null
      if (outcome === 'recorded_unadmitted') deps.count(BROWSER_DISPATCH_UNADMITTED_COUNTER)
      const dispatchedAfter = outcome === 'recorded' ? ledger.dispatchedAfterSeq(fact) : 0
      const custody = credentialCustodySnapshotOf(x)
      recordFactCredentialCustody(fact, custody) // EP-PROBE-ISO P0-2: the hop's immutable identity
      if (x.rawResponseBodyBase64 !== undefined) recordFactResponseBinary(fact)
      if (universe?.kind === 'fork') deps.count('rbac.live_denial_ledger.fork_excluded')
      const denials = roleDenialLedgerOf(deps.liveRoleDenial, universe ?? { kind: 'canonical' })
      if (denials === null) return exchangeId
      const feed = createAttestedBrowserLedgerFeed(denials)
      feed.feed({
        credentialFingerprint: custody.kind === 'attested' ? custody.fingerprint : undefined,
        factLogSeq: universe === null || isUnread ? undefined : fact.seq,
        exchange: {
          exchangeId,
          origin: x.origin,
          method: x.method,
          pathAndQuery: x.pathAndQuery,
          status: x.status,
          credKey,
          dispatchedAfter,
          tenant: pRec?.tenantRef ?? null,
          requestHeaders: x.reqHeaders,
          requestBody,
          responseHeaders: traceHeaders,
          responseBody: factBody,
          attestedAuthHeaders: custody.kind === 'attested' ? custody.vaultHeaderNames : [],
        },
        sessionExpired: sessionExpiredOf(
          x,
          traceHeaders,
          traceBody,
          pRec?.loginConfig?.loginUrl ?? null,
        ),
      })
      dropped += feed.dropped
      return exchangeId
    },
    get dropped() {
      return dropped
    },
  }
}
