/**
 * The ONE tail of a retest prove send (Verify-Fix replay retest and the Gate-6 patch trial): record a brokered hop into
 * the retest's own fact log and project the script-facing response. A broker-cut body (`bodyTruncated`) carries the
 * reserved `x-kovo-truncated` mark on BOTH planes, exactly as the live seam does (`live-egress.ts` /
 * `seam-runtime-assembly.ts`): the seal reads the recorded prefix as a cut capture (fail closed) and the script's
 * response view reports `bodyTruncated` instead of reading the prefix as a complete body. C104a W1: the recorded fact
 * also carries the hop's broker wire-auth custody (run-scoped HMAC atoms), like every live seam hop.
 *
 * Live-seam parity over the broker's pre-redaction capture (`onRawResponse`): the fact log stamps the wire's own body +
 * headers, and the script-facing response (the prove host's kernel input) is the shared exact-value agent view
 * (`broker-exact-wire-view.ts`: only Kovo's persona secrets scrubbed). A jar-custody CSRF scrub swaps a page token for a
 * longer `[redacted:csrf:…]` marker, so the broker's redacted projection never matches the wire `Content-Length`; the
 * seal read every such page as a cut capture, vetoing later binds fail-closed. A hop without a capture keeps the
 * broker's redacted projection on both planes.
 *
 * Request-byte parity with the live seam (`broker-wire-body.ts`): a multipart or raw binary request is recorded as the
 * envelope the broker framed (its boundary, text parts verbatim, binary bytes as a content digest) plus the host
 * attestation of the round canaries those bytes carry, so a retest settles an upload on the facts it was confirmed on.
 */
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import { hostCustodyFactStamps } from '../../boundary/transport/broker-host-cookie-custody.ts'
import {
  type BrokerRawCapture,
  currentWireSecrets,
  exactScrubbedWireView,
} from '../../boundary/transport/broker-exact-wire-view.ts'
import {
  capturedBodyText,
  hopJarLineageOf,
  octetFaithfulResponseBody,
  readCompleteBrokerBody,
  responseBinaryCustodyOf,
  responseCredentialAttestationOf,
  responseForkSessionOf,
  responseEgressAttestationOf,
  responseEvidenceInvalidOf,
  responseHeaderCustodyOf,
  responsePersonaSessionOf,
  responseSessionDoubtOf,
  responseTrailersOf,
  responseWireRequestAttestationOf,
} from '../../boundary/transport/broker-response-custody.ts'
import type { BrokerHttpRequest } from '../../boundary/transport/broker-types.ts'
import {
  recordedRequestBody,
  requestBinaryPayloads,
} from '../../boundary/transport/broker-wire-body.ts'
import { hostWireAuthCustodyOf } from '../../boundary/transport/wire-auth-atoms.ts'
import { type SentRequestHeaders, sentHeaderFields } from '../../core/http/header-planes.ts'
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import { NO_CSRF_BOUND, personaHopWireProvenance } from '../../core/ports/kernel-host-ports.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import {
  type LiveExchangeWallClock,
  liveExchangeWallClock,
} from '../coding-prove/oob/custody-snapshot.ts'
import {
  originDispatchLedgerOf,
  type RunHostOrder,
} from '../coding-prove/prove-origin-dispatch-ledger.ts'
import { bodyTruncatedMark } from '../coding-prove/prove-web-response.ts'
import { attestBinaryUpload } from '../coding-prove/support/binary-upload-attestation.ts'
import {
  credentialCustodySnapshotOf,
  recordFactCredentialCustody,
} from '../fact-credential-custody.ts'
import { recordFactRequestBinary } from '../fact-request-custody.ts'
import { recordFactResponseBinary } from '../fact-response-custody.ts'

/** Activation signal: a retest hop's multipart / raw binary request was sent and recorded (`onWireBodyRecorded`). */
export const RETEST_WIRE_BODY_RECORDED = 'retest.prove_hop.wire_body_recorded'

/** `req` armed with the raw-capture hook, plus the capture the broker delivered (`null` when it delivered none). */
function armRawCapture(req: BrokerHttpRequest): {
  readonly request: BrokerHttpRequest
  readonly capture: () => BrokerRawCapture | null
} {
  let raw: BrokerRawCapture | null = null
  return {
    request: {
      ...req,
      onRawResponse: capture => {
        raw = capture
      },
    },
    capture: () => raw,
  }
}

/** One brokered retest hop to record. */
interface BrokerProveHop {
  readonly factLog: HostFactLog
  readonly exchangeId: string
  /** The script's own request (its headers feed the wire-request attestation). */
  readonly scriptRequest: RuntimeHttpRequest
  readonly brokerRequest: BrokerHttpRequest
  readonly response: BrokerExchangeResult
  /** The hop's pre-redaction capture ({@link armRawCapture}); `null` keeps the broker's redacted projection. */
  readonly raw: BrokerRawCapture | null
  /** The hop's grant: its static secrets + persona credentials are the agent view's exact scrub needles. */
  readonly grant: Pick<Grant, 'personas' | 'secrets'>
  readonly actorTenant: string | null
  readonly clock: LiveExchangeWallClock
  readonly order: RunHostOrder
}

/**
 * The ONE retest prove send (Verify-Fix replay retest and the Gate-6 patch trial): open the run ledger's dispatch
 * BEFORE the broker send (admitted by the broker's origin quiesce barrier hook), record the hop, close the dispatch on
 * its fact, and settle it in a `finally`. Without it a retest fact carries no send mark: concurrent retest sends
 * (`Promise.all`, `kovo.burst`) would be placed by completion order, a fake host order every order consumer trusts.
 * A fact recorded on a dispatch the barrier never admitted keeps its fail-closed send-time mark and is surfaced through
 * `onRecordedUnadmitted` (never silent).
 */
export async function sendBrokerProveHop(hop: {
  readonly factLog: HostFactLog
  readonly brokerRequest: BrokerHttpRequest
  readonly scriptRequest: RuntimeHttpRequest
  readonly grant: Pick<Grant, 'personas' | 'secrets'>
  readonly actorTenant: string | null
  readonly execute: (req: BrokerHttpRequest) => Promise<BrokerExchangeResult>
  /** The recorded exchange id of the broker's result (read after the send). */
  readonly exchangeIdOf: (res: BrokerExchangeResult) => string
  readonly onRecordedUnadmitted: (fact: Readonly<HostExchangeFact>) => void
  /** The hop sent a multipart / raw binary body and its fact recorded it ({@link RETEST_WIRE_BODY_RECORDED}). */
  readonly onWireBodyRecorded: (fact: Readonly<HostExchangeFact>) => void
}): Promise<RuntimeHttpResponse> {
  const { brokerRequest } = hop
  const dispatch = originDispatchLedgerOf(hop.factLog).dispatch(
    brokerRequest.origin,
    brokerRequest.method,
    egressUniverseOf(brokerRequest.forkDial),
  )
  try {
    const startedAt = Date.now()
    const armed = armRawCapture({ ...brokerRequest, onQuiesceAdmitted: dispatch.admitted })
    const response = await hop.execute(armed.request)
    // Read the host clock as the response lands (the live seam's rule): the broker's own `durationMs` starts at its wire
    // send, so `startedAt + durationMs` closes the hop before a callback the target received inside it.
    const clock = liveExchangeWallClock({ sentAtMs: startedAt })
    const { fact, view } = recordBrokerProveHop({
      factLog: hop.factLog,
      exchangeId: hop.exchangeIdOf(response),
      scriptRequest: hop.scriptRequest,
      brokerRequest,
      response,
      raw: armed.capture(),
      grant: hop.grant,
      actorTenant: hop.actorTenant,
      clock,
      order: dispatch.landed(),
    })
    if (dispatch.recorded(fact) === 'recorded_unadmitted') hop.onRecordedUnadmitted(fact)
    if (carriesWireBody(brokerRequest)) hop.onWireBodyRecorded(fact)
    return view
  } finally {
    dispatch.settle()
  }
}

const carriesWireBody = (req: BrokerHttpRequest): boolean =>
  req.bodyBase64 !== undefined || (req.multipartParts?.length ?? 0) > 0

/**
 * The fact's request headers: the caller's under the broker's outbound ones. The broker owns a multipart boundary, so
 * no spelling of a caller `content-type` stays beside the one that frames the recorded envelope. A caller name the wire
 * carried is recorded once, as sent: `X-Hop` beside the wire's `x-hop` would read as a repeated header. A name the
 * caller itself repeated keeps every spelling.
 */
function recordedRequestHeaders(
  req: BrokerHttpRequest,
  sentHeaders: SentRequestHeaders,
): Record<string, string> {
  const outbound = sentHeaderFields(sentHeaders)
  const sent = new Set(Object.keys(outbound).map(k => k.toLowerCase()))
  const names = Object.keys(req.headers ?? {}).map(k => k.toLowerCase())
  const isRecordedAsSent = (name: string) =>
    sent.has(name) && names.indexOf(name) === names.lastIndexOf(name)
  const caller = Object.entries(req.headers ?? {}).filter(([k]) => {
    const name = k.toLowerCase()
    if (req.multipartParts?.length && name === 'content-type') return false
    return !isRecordedAsSent(name)
  })
  return { ...Object.fromEntries(caller), ...outbound }
}

/** Record one brokered retest hop (truncation-marked) under `exchangeId`: its fact and the script's response view. */
function recordBrokerProveHop(hop: BrokerProveHop): {
  readonly fact: Readonly<HostExchangeFact>
  readonly view: RuntimeHttpResponse
} {
  const res = hop.response
  const raw = hop.raw
  const mark = bodyTruncatedMark(res)
  // Host custody: the wire's own body + headers (clean binary keeps its exact octets), as `live-egress.ts` records.
  const factHeaders = { ...(raw?.headers ?? res.respHeaders), ...mark }
  const projected = capturedBodyText(readCompleteBrokerBody(res))
  const wire =
    raw === null
      ? null
      : { headers: raw.headers, body: capturedBodyText(readCompleteBrokerBody(raw)) }
  const factBody = octetFaithfulResponseBody(res) ?? wire?.body ?? projected
  const view =
    wire === null
      ? { headers: res.respHeaders, body: projected }
      : exactScrubbedWireView(
          wire,
          currentWireSecrets({
            secrets: hop.grant.secrets ?? [],
            personas: hop.grant.personas,
            rotation: {
              persona: res.personaHandle ?? null,
              rawHeaders: wire.headers,
              vaultCookieNames: res.wireCredentialProvenance?.vaultCookieNames ?? [],
            },
          }),
        )
  const req = hop.brokerRequest
  // The fact keeps binary bytes as a digest only: attest their carried canaries while the sent bytes are in hand.
  const binaryUploadCanariesCarried = attestBinaryUpload(
    requestBinaryPayloads(hop.scriptRequest),
    hop.scriptRequest.roundMints ?? [],
  )
  const provenance = personaHopWireProvenance(Boolean(req.persona), res.wireCredentialProvenance)
  const jarLineage = hopJarLineageOf(res)
  const actor = res.personaHandle ?? req.persona ?? null
  const fact = hop.factLog.recordExchange({
    exchangeId: hop.exchangeId,
    op: 'http',
    method: res.method || req.method,
    origin: res.origin || req.origin,
    // As `live-egress.ts`: the sent target. The broker result's own is `redact()`ed, so a secret-named query value is lost.
    pathAndQuery: req.pathAndQuery,
    status: res.status,
    ...hostCustodyFactStamps(
      hop.scriptRequest.hostCookieCustody,
      recordedRequestHeaders(req, res.reqHeaders),
      raw?.requestCookie,
      // As `live-egress.ts`: the answer as the wire spelled it, never its masked octets.
      { status: res.status, body: res.bodyTruncated ? '' : (wire?.body ?? projected) },
    ),
    rawRequestBody:
      recordedRequestBody(hop.scriptRequest, sentHeaderFields(res.reqHeaders)) ?? null,
    ...(binaryUploadCanariesCarried ? { binaryUploadCanariesCarried } : {}),
    responseHeaders: factHeaders,
    rawResponseBody: factBody,
    actor,
    actorTenant: hop.actorTenant,
    // One stamp rule with the live seam: the grant's typed privilege, so a retest settles the writer gates as the scan did.
    actorPrivilege: actor === null ? null : (hop.grant.personas?.get(actor)?.privilege ?? null),
    durationMs: res.durationMs,
    ...hop.clock,
    ...hop.order,
    timestampMs: hop.clock.startedAt,
    ...responseEgressAttestationOf(res),
    // One stamp rule with the live seam: an anonymous hop's round jar is broker isolation, never an actor identity. A
    // cookie that jar replays stays on the fact's own recorded `Cookie` header.
    ...(req.persona && req.session ? { sessionId: req.session } : {}),
    // ABN R8: one stamp rule with the live seam: a persona hop's provenance only.
    ...(provenance ? { wireCredentialProvenance: provenance } : {}),
    ...(res.secretMatches?.length
      ? { secretMatches: res.secretMatches.map(m => m.sha256Prefix) }
      : {}),
    // L9-05 K1: one lineage / framing stamp rule with the live seam (`factActorWitnessOf`).
    ...(jarLineage ? { jarLineage } : {}),
    ...(res.wireFraming ? { wireFraming: res.wireFraming } : {}),
    ...(res.responseSetCookieHeaderTruncated === true
      ? { responseSetCookieHeaderTruncated: true }
      : {}),
    // C104a W1: the hop's broker wire-auth custody, persona-bound by the broker's own provenance.
    ...(res.wireAuth
      ? {
          wireAuthCustody: hostWireAuthCustodyOf(
            res.wireAuth,
            res.wireCredentialProvenance ?? null,
          ),
        }
      : {}),
    // ABN R7: the binder's names-only CSRF wire binding (Verify-Fix retest and Gate-6 hops keep it).
    ...(res.csrfWireBinding === undefined
      ? {}
      : { csrfWireBinding: res.csrfWireBinding ?? NO_CSRF_BOUND }),
    // COUNCIL-ARM-IDENTITY W1 (E1): the broker's egress arm identity (one stamp rule with the live seam).
    ...(res.armIdentity ? { armIdentity: res.armIdentity } : {}),
  })
  // EP-PROBE-ISO P0-2: the hop's immutable exchange-time credential custody (the identity `priorRunGrants` read).
  recordFactCredentialCustody(fact, credentialCustodySnapshotOf(res))
  if (res.rawResponseBodyBase64 !== undefined) recordFactResponseBinary(fact)
  recordFactRequestBinary(fact, res.requestBinaryCustody)
  const scriptView: RuntimeHttpResponse = {
    status: res.status,
    headers: { ...view.headers, ...mark, [EXCHANGE_ID_HEADER]: hop.exchangeId },
    body: view.body,
    ...responseBinaryCustodyOf(res),
    ...responseTrailersOf(res),
    ...responseHeaderCustodyOf(res),
    ...responseCredentialAttestationOf(res),
    ...responseForkSessionOf(res),
    ...responseWireRequestAttestationOf(hop.scriptRequest.headers, hop.brokerRequest, res),
    ...responseEgressAttestationOf(res),
    ...responseEvidenceInvalidOf(res),
    ...responseSessionDoubtOf(res),
    ...responsePersonaSessionOf(res),
  }
  return { fact, view: scriptView }
}
