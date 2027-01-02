/**
 * The ONE `kovo.ws` exchange-recording primitive (`layer: verify`), shared by the prove host (its round exchange view)
 * and the live egress (the run fact log). The broker's one-shot WebSocket wire has no recording transport (unlike
 * `kovo.http`, whose hops the run transport stamps with a fact-log id), so the egress records the conversation here:
 *
 * - **Wire request.** The upgrade request view is the header set the broker actually put on the wire
 *   (`BrokerWebsocketResult.requestHeaders`: canonicalized caller headers with handles resolved, the pinned `Origin`,
 *   redacted persona credentials), never the planned request, whose persona-owned headers the egress drops and whose
 *   caller headers the broker re-canonicalizes; the tenancy kernel's anti-reflection / handle-redemption checks see
 *   exactly the request parts the probe carried.
 * - **Dispatch order.** The conversation opens a `WS` dispatch on the run's origin dispatch ledger BEFORE the broker call,
 *   is admitted by the broker's origin quiesce barrier hook, closes on its recorded fact and always settles, exactly as
 *   the broker barrier gates it (a mutating `WS` hop). A sibling conversation admitted inside a proof window therefore
 *   counts as a foreign mutation whether it settled, is still in flight, or was abandoned on a transport failure; one
 *   parked before the barrier and refused there never reached the target and leaves no trace.
 * - **An end the app attests.** A conversation the app never ended (no close frame) keeps its fact, and the ledger marks it
 *   unfinished: the app may still write for it after the fact landed, so a race window refuses it.
 * - **One fact, one id.** The fact is recorded under the caller's exchange id (the prove host's host-minted round id),
 *   `WS` is never a replay-safe read, and the target-authored `x-kovo-exchange-id` upgrade header is dropped (SL4-04).
 * - **Plane-1.** Frames and upgrade headers are recorded from the broker's host-only pre-redaction capture
 *   (`onRawWs`: seq-ordered raw bytes, unfolded header lines), re-redacted with the exact secrets the broker's projection
 *   used, never from the worker-facing projection. A capture the broker cut (`captureTruncated`) carries the reserved
 *   `x-kovo-truncated` mark on every recorded upgrade-response view, so the seal reads it as a cut capture.
 */
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import {
  type BrokerWebsocketRequest,
  type BrokerWebsocketResult,
  type BrokerWsRawCapture,
  type WsOutboundMessage,
  wsFrameText,
} from '../../boundary/transport/broker-ws.ts'
import { redactWsHeaders } from '../../boundary/transport/broker-ws-redaction.ts'
import type { WsCredentialAttestation } from '../../boundary/transport/broker-ws-plane1-custody.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { hostWireAuthCustodyOf } from '../../boundary/transport/wire-auth-atoms.ts'
import { responseCredentialAttestationOf } from '../../boundary/transport/broker-response-custody.ts'
import { personaHopWireProvenance } from '../../core/ports/kernel-host-ports.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../../boundary/egress/gateway-types.ts'
import { clipWireHeaders } from '../../boundary/egress/wire-header-value.ts'
import { asRawCallerHeaders, type RawCallerHeaders } from '../../core/http/header-planes.ts'
import { WS_EXCHANGE_METHOD } from '../../core/http/request-method.ts'
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
import { foldHeaderLines } from '../../boundary/transport/transport-websocket.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { WsCommitCustody } from '../../kernel/fact-graph/types.ts'
import { joinWsFrameTexts } from '../../protocol/operation-ir.ts'
import { redact, type NamedSecret } from '../../redact.ts'
import {
  credentialCustodySnapshotOf,
  recordFactCredentialCustody,
} from '../fact-credential-custody.ts'
import { recordFactResponseBinary } from '../fact-response-custody.ts'
import type { WriteAcceptance } from './prove-host-hop.ts'
import { originDispatchLedgerOf } from './prove-origin-dispatch-ledger.ts'
import { bodyTruncatedMark } from './prove-web-response.ts'
import { liveExchangeWallClock } from './support/host-tenancy-helpers.ts'

/**
 * A `kovo.ws` conversation's planned upgrade headers (the caller headers plus the pinned `Origin`): the script-facing
 * raw view only, as the frozen `RawCallerHeaders` plane. The recorded wire view is the broker's
 * `BrokerWebsocketResult.requestHeaders`.
 */
export function wsUpgradeRequestHeaders(
  req: Pick<BrokerWebsocketRequest, 'headers' | 'originHeader'>,
): RawCallerHeaders {
  return asRawCallerHeaders({
    ...req.headers,
    ...(req.originHeader ? { origin: req.originHeader } : {}),
  })
}

declare const wsUpgradeResponseViewBrand: unique symbol

/** The recorded upgrade response view, minted only by {@link wsUpgradeResponseHeaders}. */
type WsUpgradeResponseView = Readonly<Record<string, string>> & {
  readonly [wsUpgradeResponseViewBrand]: true
}

/**
 * The upgrade response headers minus the target-authored exchange-id header (never a host fact-log id), plus the
 * reserved truncation mark when the broker cut the capture.
 */
export function wsUpgradeResponseHeaders(
  res: Pick<BrokerWebsocketResult, 'upgradeHeaders' | 'captureTruncated'>,
): WsUpgradeResponseView {
  const { [EXCHANGE_ID_HEADER]: _targetExchangeId, ...headers } = res.upgradeHeaders
  const marked: Record<string, string> = {
    ...headers,
    ...bodyTruncatedMark({ bodyTruncated: res.captureTruncated }),
  }
  return marked as WsUpgradeResponseView
}

/**
 * The host-only custody hooks + `Origin` attestation a `kovo.ws` conversation carries to the broker: the barrier
 * admission mark, the planned `Origin` attestation the broker verifies, the Plane-1 capture this module records, the
 * message hook of an interactive conversation, and the
 * captured headers of a host sign-in the upgrade rides (`hostPersonaSessionWs`; never script-set).
 */
export type WsHostHooks = Pick<
  BrokerWebsocketRequest,
  'onQuiesceAdmitted' | 'originAttestation' | 'onRawWs' | 'personaHeaders' | 'onMessage'
>

/** Forward exactly the hooks a request carries (an egress port that re-plans the broker request never drops one). */
export function wsHostHooksOf(req: WsHostHooks): WsHostHooks {
  return {
    ...(req.onQuiesceAdmitted ? { onQuiesceAdmitted: req.onQuiesceAdmitted } : {}),
    ...(req.originAttestation ? { originAttestation: req.originAttestation } : {}),
    ...(req.onRawWs ? { onRawWs: req.onRawWs } : {}),
    ...(req.onMessage ? { onMessage: req.onMessage } : {}),
    ...(req.personaHeaders != null ? { personaHeaders: req.personaHeaders } : {}),
  }
}

/** Joined frame texts of one direction (the recorded body of a `kovo.ws` conversation). */
export function wsFrameTexts(res: BrokerWebsocketResult, dir: 'sent' | 'received'): string[] {
  return res.frames.filter(f => f.direction === dir).map(f => f.data)
}

/** The broker's terminal mid-stream credential downgrade of one conversation (`broker-ws-plane1-custody.ts`). */
export type WsUnattestedCustody = Extract<WsCredentialAttestation, { readonly kind: 'unattested' }>

/**
 * The broker's `unattested` custody downgrade of a settled conversation, else `null` (attested, anonymous, or a broker
 * port that projected no upgrade custody). A `c2s` frame changed the principal mid-stream, so the conversation is
 * attributable to no persona: the ONE reader every recorder of a `kovo.ws` result goes through, never dropped.
 */
export function wsUnattestedCustodyOf(
  res: Pick<BrokerWebsocketResult, 'credentialCustody'>,
): WsUnattestedCustody | null {
  const attestation = res.credentialCustody?.attestation
  if (attestation === undefined) return null
  switch (attestation.kind) {
    case 'unattested':
      return attestation
    case 'anonymous':
    case 'attested':
      return null
    default:
      return assertNever(attestation, 'WsCredentialAttestation')
  }
}

/**
 * The broker's credential attestation of one upgrade in an HTTP hop's shape, or `null` when nobody can be named for the
 * conversation: a frame changed its credential, or its port projected no custody.
 */
function wsHopCredentialOf(
  res: Pick<BrokerWebsocketResult, 'credentialCustody' | 'personaHandle'>,
) {
  const custody = res.credentialCustody
  if (custody === undefined || wsUnattestedCustodyOf(res) !== null) return null
  return {
    personaHandle: res.personaHandle,
    wireCredentialProvenance: custody.wireCredentialProvenance,
    credentialFingerprint: custody.wireCredentialFingerprint ?? undefined,
    ...(custody.wireAuth ? { wireAuth: custody.wireAuth } : {}),
  }
}

/** The persona fingerprint the broker attested on this upgrade (the one its HTTP hops carry), else `undefined`. */
export function wsAttestedFingerprintOf(
  res: Pick<BrokerWebsocketResult, 'credentialCustody' | 'personaHandle'>,
): string | undefined {
  const hop = wsHopCredentialOf(res)
  return hop === null ? undefined : responseCredentialAttestationOf(hop).credentialFingerprint
}

/** Who sent one conversation, and how its recorded strings are scrubbed of persona secrets. */
export interface WsConversationCustody {
  /** The run fact log (`null`: nothing to bound, the conversation is sent unrecorded). */
  readonly factLog: HostFactLog | null
  /** The universe the upgrade dials (the broker request's host-stamped fork dial). */
  readonly universe: EgressUniverse
  /** Host-minted fact-log id (the prove host's round exchange id). */
  readonly exchangeId: string
  readonly actor: string | null
  readonly actorTenant: string | null
  readonly actorPrivilege: string | null
  /** Strip persona secrets from every recorded string. */
  readonly clean: (text: string) => string
  /**
   * The run's attested persona credential secrets (the egress's exact custody set). An anonymous conversation
   * (`actor: null`) is sent with every byte-exact occurrence of them blanked from its client-to-server frames.
   */
  readonly credentialSecrets: readonly NamedSecret[]
  /** An anonymous conversation's frames carried attested credential bytes that were blanked (never silent). */
  readonly onAnonCredentialBlanked: (frames: number) => void
  /** The fact closed a dispatch the barrier never admitted (send-time mark kept, fail closed): surface it. */
  readonly onRecordedUnadmitted: (fact: Readonly<HostExchangeFact>) => void
}

/**
 * Send one `kovo.ws` conversation under its own `WS` dispatch of the run ledger and record its single run fact.
 * `send` receives the request with the barrier admission hook attached; a throw settles the dispatch (an admitted one
 * is retained as abandoned: it may have committed on the target) and rethrows.
 */
export async function sendRecordedWsConversation(
  custody: WsConversationCustody,
  req: BrokerWebsocketRequest,
  send: (req: BrokerWebsocketRequest) => Promise<BrokerWebsocketResult>,
): Promise<BrokerWebsocketResult> {
  const { factLog } = custody
  const wire = custody.actor === null ? blankAnonymousCredentialFrames(custody, req) : req
  if (!factLog) return send(wire)
  const ledger = originDispatchLedgerOf(factLog)
  const dispatch = ledger.dispatch(req.origin, WS_EXCHANGE_METHOD, custody.universe)
  try {
    const sentAtMs = Date.now()
    let plane1: BrokerWsRawCapture | null = null
    const onRawWs = (raw: BrokerWsRawCapture): void => {
      plane1 = raw
    }
    const res = await send({ ...wire, onQuiesceAdmitted: dispatch.admitted, onRawWs })
    const fact = factLog.recordExchange(wsFactInput(custody, res, plane1, sentAtMs))
    if (!isFinishedByApp(res)) ledger.leftUnfinished(fact)
    else if (!res.captureTruncated) WHOLE_CONVERSATIONS.add(fact)
    const credential = wsHopCredentialOf(res)
    if (credential !== null)
      recordFactCredentialCustody(fact, credentialCustodySnapshotOf(credential))
    if (receivedBinary(res, plane1)) recordFactResponseBinary(fact)
    if (dispatch.recorded(fact) === 'recorded_unadmitted') custody.onRecordedUnadmitted(fact)
    return res
  } finally {
    dispatch.settle()
  }
}

/**
 * Whether the app itself ended the conversation: it sent a close frame (its status code is optional), or answered the
 * upgrade with a whole HTTP refusal. Otherwise (a broken socket, an upgrade nobody answered, a close by this side alone) it may
 * still be at work on it.
 */
const isFinishedByApp = (res: BrokerWebsocketResult): boolean =>
  res.closeFrameReceived || (res.upgradeStatus !== null && res.upgradeStatus !== 101)

/**
 * Facts of the conversations the app itself ended and the broker recorded whole. Kept beside the frozen fact and keyed on
 * it (as `fact-response-custody.ts`): disposed with its run log.
 */
const WHOLE_CONVERSATIONS = new WeakSet<Readonly<HostExchangeFact>>()

/**
 * How one conversation ended, for the kernel: the round commit's one {@link WriteAcceptance}, `settled` only when the app
 * also ended it itself and the broker cut none of it. A socket that just went away is `cut`: its `101` and the frames sent
 * say nothing of what the app did with them. `null`: an HTTP hop, or one no script persona sent.
 */
export function wsCommitCustodyOf(
  fact: Readonly<HostExchangeFact> | undefined,
  acceptance: WriteAcceptance | null,
): WsCommitCustody | null {
  if (acceptance === null) return null
  switch (acceptance.kind) {
    case 'http':
      return null
    case 'ws_refused':
      return { kind: 'refused', status: acceptance.status }
    case 'ws_unsettled': {
      const { kind } = acceptance.end
      const named = kind === 'transport_error' || kind === 'frames_unsent'
      return { kind: 'unsettled', reason: named ? kind : 'cut' }
    }
    case 'ws_conversation':
      return fact !== undefined && WHOLE_CONVERSATIONS.has(fact)
        ? { kind: 'settled' }
        : { kind: 'unsettled', reason: 'cut' }
    default:
      return assertNever(acceptance, 'WriteAcceptance')
  }
}

/**
 * An anonymous conversation carries no persona credential: every byte-exact occurrence of an attested credential secret
 * is blanked from its client-to-server frames (text, binary, and the GraphQL-over-WS plan's string leaves) before the
 * dial. Strictly a byte match against the custody set, never a key-name heuristic; an untouched request is returned as is.
 */
function blankAnonymousCredentialFrames(
  custody: WsConversationCustody,
  req: BrokerWebsocketRequest,
): BrokerWebsocketRequest {
  const secrets = custody.credentialSecrets.map(s => s.value).filter(v => v.length > 0)
  if (secrets.length === 0) return req
  let blanked = 0
  const text = (t: string): string => {
    const out = blankSecretText(t, secrets)
    if (out !== t) blanked += 1
    return out
  }
  const message = (m: WsOutboundMessage): WsOutboundMessage => {
    if (typeof m === 'string') return text(m)
    const bytes = Buffer.from(m.binaryBase64, 'base64')
    const out = blankSecretBytes(bytes, secrets)
    if (out === bytes) return m
    blanked += 1
    return { binaryBase64: out.toString('base64') }
  }
  const sendMessages = req.sendMessages?.map(message)
  const plan = req.graphqlSubscription
  const graphqlSubscription = plan ? (blankJsonLeaves(plan, text) as typeof plan) : undefined
  const plannedBlanked = blanked
  const hook = req.onMessage
  // What the hook answers is blanked as it is sent, under the same byte match.
  const onMessage: typeof hook =
    hook &&
    (async received => {
      const reply = await hook(received)
      if (reply === null) return null
      const before = blanked
      const out = message(reply)
      if (blanked > before) custody.onAnonCredentialBlanked(blanked - before)
      return out
    })
  if (plannedBlanked > 0) custody.onAnonCredentialBlanked(plannedBlanked)
  if (plannedBlanked === 0 && onMessage === undefined) return req
  return {
    ...req,
    ...(onMessage ? { onMessage } : {}),
    ...(sendMessages ? { sendMessages } : {}),
    ...(graphqlSubscription ? { graphqlSubscription } : {}),
  }
}

function blankSecretText(text: string, secrets: readonly string[]): string {
  let out = text
  for (const s of secrets) if (out.includes(s)) out = out.split(s).join('')
  return out
}

/** Byte-level {@link blankSecretText} over a binary frame; the same buffer back when no secret occurs. */
function blankSecretBytes(bytes: Buffer, secrets: readonly string[]): Buffer {
  let out = bytes
  for (const s of secrets) {
    const needle = Buffer.from(s, 'utf8')
    if (out.indexOf(needle) < 0) continue
    const parts: Buffer[] = []
    let from = 0
    for (let at = out.indexOf(needle); at >= 0; at = out.indexOf(needle, from)) {
      parts.push(out.subarray(from, at))
      from = at + needle.length
    }
    parts.push(out.subarray(from))
    out = Buffer.concat(parts)
  }
  return out
}

/** Map every string leaf (keys untouched) of a JSON-safe value through `text`. */
function blankJsonLeaves(value: unknown, text: (t: string) => string): unknown {
  if (typeof value === 'string') return text(value)
  if (Array.isArray(value)) return value.map(v => blankJsonLeaves(v, text))
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, blankJsonLeaves(v, text)]))
  }
  return value
}

/**
 * The recorded frame texts + upgrade headers of one conversation: the broker's Plane-1 capture re-redacted with its
 * own redaction secrets (seq order, exact frame-body bytes, unfolded header lines folded once), or, for a broker port that
 * delivers no capture (`onRawWs` is optional on the port, `onRawResponse` parity), its redacted projection.
 */
function recordedWsPlanes(res: BrokerWebsocketResult, plane1: BrokerWsRawCapture | null) {
  if (plane1 === null) {
    return {
      sent: wsFrameTexts(res, 'sent'),
      received: wsFrameTexts(res, 'received'),
      upgradeHeaders: res.upgradeHeaders,
      // The broker's projection is already clipped: a value at the ceiling may be a cut one (fail closed).
      setCookieClipped:
        (res.upgradeHeaders['set-cookie'] ?? '').length >= HEADER_VALUE_CEILING_CHARS,
    }
  }
  const secrets = plane1.redactionSecrets
  const ordered = [...plane1.frames].sort((a, b) => a.seq - b.seq)
  const texts = (dir: 'sent' | 'received') =>
    ordered.filter(f => f.direction === dir).map(f => redact(wsFrameText(f), secrets))
  const folded = clipWireHeaders(foldHeaderLines(plane1.upgradeHeaderLines))
  return {
    sent: texts('sent'),
    received: texts('received'),
    upgradeHeaders: redactWsHeaders(folded.headers, secrets),
    setCookieClipped: folded.clippedNames.has('set-cookie'),
  }
}

/** Whether the target sent a binary frame: its recorded text is the frame's base64, never the value it held. */
const receivedBinary = (res: BrokerWebsocketResult, plane1: BrokerWsRawCapture | null): boolean =>
  (plane1 ?? res).frames.some(f => f.direction === 'received' && f.opcode === 'binary')

function wsFactInput(
  c: WsConversationCustody,
  res: BrokerWebsocketResult,
  plane1: BrokerWsRawCapture | null,
  sentAtMs: number,
): Parameters<HostFactLog['recordExchange']>[0] {
  const cleanAll = (h: Record<string, string>) =>
    Object.fromEntries(Object.entries(h).map(([k, v]) => [k, c.clean(v)]))
  const clock = liveExchangeWallClock({ sentAtMs, durationMs: res.durationMs })
  const planes = recordedWsPlanes(res, plane1)
  const responseHeaders = wsUpgradeResponseHeaders({
    upgradeHeaders: planes.upgradeHeaders,
    captureTruncated: res.captureTruncated,
  })
  // `null` when a frame changed the credential: the upgrade's own atoms then name nobody, and none are recorded.
  const credential = wsHopCredentialOf(res)
  const provenance = personaHopWireProvenance(
    c.actor !== null,
    credential?.wireCredentialProvenance,
  )
  return {
    exchangeId: c.exchangeId,
    op: 'ws',
    method: WS_EXCHANGE_METHOD,
    url: new URL(res.pathAndQuery, res.origin).href,
    origin: res.origin,
    pathAndQuery: res.pathAndQuery,
    // No upgrade status is unknown (the dial may still have committed): never a recorded `0`.
    status: res.upgradeStatus !== null && res.upgradeStatus > 0 ? res.upgradeStatus : null,
    requestHeaders: cleanAll(res.requestHeaders),
    rawRequestBody: c.clean(joinWsFrameTexts(planes.sent)),
    responseHeaders: cleanAll(responseHeaders),
    // A cut upgrade `Set-Cookie` lost its attribute tail: the fact log reads no SameSite off it (as an HTTP hop).
    ...(planes.setCookieClipped ? { responseSetCookieHeaderTruncated: true } : {}),
    rawResponseBody: c.clean(joinWsFrameTexts(planes.received)),
    actor: c.actor,
    actorTenant: c.actorTenant,
    actorPrivilege: c.actorPrivilege,
    sessionRole: 'websocket',
    ...(provenance ? { wireCredentialProvenance: provenance } : {}),
    ...(credential?.wireAuth
      ? { wireAuthCustody: hostWireAuthCustodyOf(credential.wireAuth, provenance ?? null) }
      : {}),
    durationMs: res.durationMs,
    startedAt: clock.startedAt,
    endedAt: clock.endedAt,
  }
}
