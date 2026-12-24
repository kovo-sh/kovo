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
 */
import type { BrokerExchangeResult, Grant } from '../../boundary/transport/broker.ts'
import {
  type BrokerRawCapture,
  currentWireSecrets,
  exactScrubbedWireView,
} from '../../boundary/transport/broker-exact-wire-view.ts'
import {
  responseBinaryCustodyOf,
  responseCredentialAttestationOf,
  responseEgressAttestationOf,
  responseEvidenceInvalidOf,
  responseHeaderCustodyOf,
  responseTrailersOf,
  responseWireRequestAttestationOf,
} from '../../boundary/transport/broker-response-custody.ts'
import {
  capturedBodyText,
  readCompleteBrokerBody,
} from '../../boundary/transport/broker-captured-body.ts'
import { octetFaithfulResponseBody } from '../../boundary/transport/broker-octet-text.ts'
import type { BrokerHttpRequest } from '../../boundary/transport/broker-types.ts'
import { hostWireAuthCustodyOf } from '../../boundary/transport/wire-auth-atoms.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { originDispatchLedgerOf } from '../coding-prove/prove-origin-dispatch-ledger.ts'
import { bodyTruncatedMark } from '../coding-prove/prove-web-response.ts'
import {
  credentialCustodySnapshotOf,
  recordFactCredentialCustody,
} from '../fact-credential-custody.ts'

const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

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
  readonly startedAt: number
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
}): Promise<RuntimeHttpResponse> {
  const { brokerRequest } = hop
  const dispatch = originDispatchLedgerOf(hop.factLog).dispatch(
    brokerRequest.origin,
    brokerRequest.method,
  )
  try {
    const startedAt = Date.now()
    const armed = armRawCapture({ ...brokerRequest, onQuiesceAdmitted: dispatch.admitted })
    const response = await hop.execute(armed.request)
    const { fact, view } = recordBrokerProveHop({
      factLog: hop.factLog,
      exchangeId: hop.exchangeIdOf(response),
      scriptRequest: hop.scriptRequest,
      brokerRequest,
      response,
      raw: armed.capture(),
      grant: hop.grant,
      actorTenant: hop.actorTenant,
      startedAt,
    })
    if (dispatch.recorded(fact) === 'recorded_unadmitted') hop.onRecordedUnadmitted(fact)
    return view
  } finally {
    dispatch.settle()
  }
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
  const fact = hop.factLog.recordBrokerExchange(
    hop.exchangeId,
    hop.brokerRequest,
    { ...res, respHeaders: factHeaders, body: factBody },
    {
      actorTenant: hop.actorTenant,
      startedAt: hop.startedAt,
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
      ...(res.csrfWireBinding ? { csrfWireBinding: res.csrfWireBinding } : {}),
      // COUNCIL-ARM-IDENTITY W1 (E1): the broker's egress arm identity (one stamp rule with the live seam).
      ...(res.armIdentity ? { armIdentity: res.armIdentity } : {}),
    },
  )
  // EP-PROBE-ISO P0-2: the hop's immutable exchange-time credential custody (the identity `priorRunGrants` read).
  recordFactCredentialCustody(fact, credentialCustodySnapshotOf(res))
  const scriptView: RuntimeHttpResponse = {
    status: res.status,
    headers: { ...view.headers, ...mark, [EXCHANGE_ID_HEADER]: hop.exchangeId },
    body: view.body,
    ...responseBinaryCustodyOf(res),
    ...responseTrailersOf(res),
    ...responseHeaderCustodyOf(res),
    ...responseCredentialAttestationOf(res),
    ...responseWireRequestAttestationOf(hop.scriptRequest.headers, hop.brokerRequest, res),
    ...responseEgressAttestationOf(res),
    ...responseEvidenceInvalidOf(res),
  }
  return { fact, view: scriptView }
}
