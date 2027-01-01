/**
 * Request-broker WebSocket layer: the default RFC 6455 wire client and the WebSocket exchange hooks.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { type CanonicalOrigin, requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { defaultMaxRpsPerOrigin, type HttpMethod } from '../../../domain.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { hasFieldValueCtl } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import { classifyTargetClass, type TargetClass } from '../../target-load-policy.ts'
import {
  hasDestructiveContent,
  isValidWebsocketSubprotocol,
  RequestAdmissionEngine,
} from './request-admission.ts'
import { boundSignal, requireWebsocketResult, websocketResponse } from './pipeline.ts'
import type { ExchangeHooks, WebsocketWireResult } from './spi.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { canonicalizeCallerHeaders, preferredPinnedAddress } from './broker-helpers.ts'
import { quiesceLaneOf } from './broker-origin-quiesce.ts'
import { openPersonaChannel } from './broker-jar-incarnation.ts'
import type {
  WsConversationCustody,
  WsResultCredentialCustody,
} from './broker-ws-plane1-custody.ts'
import type { StreamCaptureStop } from '../../core/http/stream-horizon.ts'
import { type WsReaderStop, wsScriptStop } from './broker-ws-frame-horizon.ts'
import {
  type RedactedWsHeaders,
  redactWsHeaders,
  wsRedactionSecrets,
} from './broker-ws-redaction.ts'
import {
  admitBrokerWsHop,
  admitWsFrame,
  type BrokerWsCustody,
  wsRoundCustodyOf,
} from './broker-ws-prewire.ts'
import { brokerDialOf } from './live-egress-judge.ts'
import {
  BrokerWsCredentialBase,
  hostCredentialHeadersOf,
  type WsUpgradeCredentials,
} from './broker-ws-upgrade-credentials.ts'
import { BrokerWsSession, type WsLiveHooks, type WsMutationGate } from './broker-ws-session.ts'
import { BrokerDenied, normalizeHeaders, type PublicAddress } from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'
import {
  type FrameLog,
  type WsCaptureAccounting,
  type WsEgress,
  type WsWireFrame,
  wsNegotiatedSubprotocolOf,
  wsUpgradeErrorOf,
} from './transport-websocket.ts'
import {
  type GraphqlWsConversationSummary,
  type GraphqlWsSubscriptionPlan,
  graphqlWsAdmissionFrames,
  graphqlWsSubprotocol,
  isGraphqlWsDialect,
} from './ws-broker.ts'

/**
 * One outbound WebSocket message: a string is a text frame (opcode `0x1`); `{ binaryBase64 }` is a binary frame
 * (opcode `0x2`) carrying the decoded bytes. JSON-safe so the request survives every port / record boundary.
 */
export type WsOutboundMessage = string | { readonly binaryBase64: string }

function isWsBinaryMessage(
  message: WsOutboundMessage,
): message is { readonly binaryBase64: string } {
  return typeof message !== 'string'
}

/** Wire bytes + opcode of an outbound message. */
function outboundFrameOf(message: WsOutboundMessage): {
  readonly opcode: 'text' | 'binary'
  readonly data: Buffer
} {
  return isWsBinaryMessage(message)
    ? { opcode: 'binary', data: Buffer.from(message.binaryBase64, 'base64') }
    : { opcode: 'text', data: Buffer.from(message) }
}

/** Admission text view: binary bytes are scanned (UTF-8 decoded) by the same destructive denylist as text frames. */
function admissionTextOf(message: WsOutboundMessage): string {
  return isWsBinaryMessage(message) ? outboundFrameOf(message).data.toString('utf8') : message
}

export interface BrokerWebsocketRequest {
  origin: string
  pathAndQuery: string
  originHeader?: string
  headers?: HeaderBag
  persona?: string
  personaHandle?: string
  personaHeaders?: HeaderBag
  subprotocols?: string[]
  sendMessages?: WsOutboundMessage[]
  maxFrames?: number
  maxBytes?: number
  timeoutMs?: number
  secrets?: readonly NamedSecret[]
  /**
   * GraphQL-over-WS subscription conversation (`ws-broker.ts`). The dialect subprotocol replaces any
   * caller offer; the init + subscribe frames pass the same admission as `sendMessages`.
   */
  graphqlSubscription?: GraphqlWsSubscriptionPlan
  /**
   * C47-MWPI: the caller's held `EXCLUSIVE_PROVE` quiesce lease (`acquireQuiesceLease` worker + token) on `origin`: the
   * upgrade re-enters it rather than waiting out its own hold (`BrokerHttpRequest.leaseToken` parity). Absent = a
   * broker-owned per-hop lease that waits out any exclusive hold (explore / non-prove callers).
   */
  quiesceHold?: { readonly workerId: string; readonly leaseToken: string }
  /**
   * Fired once when the origin quiesce barrier admits the upgrade (`BrokerHttpRequest.onQuiesceAdmitted` parity): the
   * run dispatch ledger turns the conversation from `queued` (zero bytes on the wire) into an in-flight mutating hop.
   */
  onQuiesceAdmitted?: () => void
  /**
   * Host-attested `Origin` of the upgrade (`kovo.ws` plans it): the broker refuses a wire `Origin` that disagrees and
   * echoes the attestation on the result. Absent = an unattested broker caller (`originAttestation: null`).
   */
  originAttestation?: WsOriginAttestation
  /**
   * Host-only in-process Plane-1 hook (`BrokerHttpRequest.onRawResponse` parity), fired once the wire settled: the
   * ordered pre-redaction frames and raw upgrade header lines. Never exposed on `BrokerWebsocketResult`;
   * `redactionSecrets` is the exact set the projection was redacted with, so a host handing bytes on re-redacts.
   */
  onRawWs?: (raw: BrokerWsRawCapture) => void
}

/** A planned conversation with its host-stamped custody: the only shape the broker sends. */
export interface BrokerWebsocketSend extends BrokerWebsocketRequest {
  readonly custody: BrokerWsCustody
}

/**
 * Who chose the upgrade `Origin`: the target origin itself, or a host-minted cross-site canary origin (`kovo.ws`
 * `origin` option, admitted only for a round-minted `corsCanaryOrigin`). Never an arbitrary third-party origin.
 */
export type WsOriginAttestation =
  | { readonly kind: 'same_origin' }
  | { readonly kind: 'host_minted_cross_site'; readonly canaryOrigin: string }

/** Plane-1 capture of one conversation (`BrokerWebsocketRequest.onRawWs`). */
export interface BrokerWsRawCapture {
  readonly frames: readonly WsWireFrame[]
  readonly upgradeHeaderLines: readonly string[]
  readonly redactionSecrets: readonly NamedSecret[]
}

export interface BrokerWebsocketFrame {
  direction: 'sent' | 'received'
  opcode: 'text' | 'binary'
  data: string
  bytes: number
  timestamp: number
}

export interface BrokerWebsocketResult extends WsCaptureAccounting {
  origin: string
  pathAndQuery: string
  personaHandle: string | null
  originHeader: string | null
  /**
   * The upgrade request headers the broker put on the wire (canonicalized caller headers, pinned `Origin`, host-owned
   * persona credentials), redacted: the recorded request view, never the caller's planned header set.
   */
  requestHeaders: RedactedWsHeaders
  connected: boolean
  upgradeStatus: number | null
  upgradeHeaders: RedactedWsHeaders
  subprotocol: string | null
  sentFrames: number
  receivedFrames: number
  totalBytes: number
  frames: BrokerWebsocketFrame[]
  /** The app sent a valid close frame; `closeCode` stays `null` for one without a status code. */
  closeFrameReceived: boolean
  closeCode: number | null
  closeReason: string | null
  error: string | null
  durationMs: number
  /** Structured GraphQL-over-WS conversation summary; `null` for raw frame probes. */
  graphqlWs: GraphqlWsConversationSummary | null
  /** The broker-verified upgrade `Origin` attestation; `null` for an unattested caller. */
  originAttestation: WsOriginAttestation | null
  /**
   * C91 M3 pre-redaction Plane-1 credential custody (`broker-ws-plane1-custody.ts`); absent on WS results no broker
   * upgrade projected (replayed / synthesized results), exactly like `BrokerExchangeResult.wireCredentialProvenance`.
   */
  credentialCustody?: WsResultCredentialCustody
}

export type WebsocketTransport = (
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  options: {
    headers: Record<string, string>
    subprotocols?: string[] | undefined
    sendMessages: WsOutboundMessage[]
    maxFrames: number
    maxBytes: number
    timeoutMs: number
    rejectUnauthorized: boolean
    /** Broker `TransportConfig` proxy + mTLS: every WebSocket dial rides the configured egress. */
    egress: WsEgress
    /**
     * C107 W0 host hooks of the live session (`broker-ws-session.ts`): the origin quiesce gate (upgrade hop released
     * after the `101`, one hop per client frame) and the live Plane-1 wire timeline.
     */
    live: WsLiveHooks
    /** `Host` of a hop remapped onto a lab fork (`remapWire`); `null`: the dialed authority. */
    logicalHost: string | null
  },
) => Promise<
  WsCaptureAccounting & {
    connected: boolean
    upgradeStatus: number | null
    upgradeHeaders: Record<string, string>
    /** Raw upgrade response header lines, wire order (unfolded, duplicates kept). */
    upgradeHeaderLines: readonly string[]
    subprotocol: string | null
    /** Ordered pre-redaction frames (Plane-1); the `redaction-projection` stage derives the recorded view. */
    frames: readonly WsWireFrame[]
    closeFrameReceived: boolean
    closeCode: number | null
    closeReason: string | null
    error: string | null
    /** Set only by the GraphQL-over-WS conversation (`runGraphqlWsExchange`). */
    graphqlWs?: GraphqlWsConversationSummary
  }
>

const WS_BUDGETS = STREAM_CAPTURE_BUDGETS.ws

const wsAbortedMessage = 'WebSocket probe aborted.'

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** GraphQL-over-WS message `type` of a JSON text frame (`connection_init` / `connection_ack` gating); else `null`. */
function graphqlWsFrameType(text: string): string | null {
  try {
    const parsed: unknown = JSON.parse(text)
    const type =
      parsed !== null && typeof parsed === 'object' ? (parsed as { type?: unknown }).type : null
    return typeof type === 'string' ? type : null
  } catch {
    return null
  }
}

/** Recorded text view of one wire frame: UTF-8 text, or the binary payload base64-encoded. */
export function wsFrameText(frame: Pick<WsWireFrame, 'opcode' | 'rawBytes'>): string {
  return frame.rawBytes.toString(frame.opcode === 'binary' ? 'base64' : 'utf8')
}

/** The wire `Origin` a host attestation pins: the target origin itself, or exactly the minted canary origin. */
function originMatchesAttestation(
  originHeader: string,
  targetOrigin: string,
  attestation: WsOriginAttestation | undefined,
): boolean {
  if (attestation === undefined) return true
  if (attestation.kind === 'same_origin') return originHeader === targetOrigin
  return originHeader === attestation.canaryOrigin && originHeader !== targetOrigin
}

/** Fail-closed budget report: the dropped frames/bytes are surfaced, never silently truncated. */
function budgetFailure(
  log: FrameLog,
  exhausted: 'frame_budget_exhausted' | 'byte_budget_exhausted',
) {
  const budget = exhausted === 'byte_budget_exhausted' ? 'byte' : 'frame'
  return `WebSocket ${budget} budget exhausted (${log.truncatedFrames} frame(s) / ${log.truncatedBytes} byte(s) not recorded).`
}

/**
 * Raw script over an accepted live session: send `sendMessages` (a `connection_init` opener holds the rest until the
 * server's `connection_ack`), then read up to `maxFrames` complete messages. The caller `timeoutMs` bounds the
 * exchange; once every sent message has drawn a reply it settles after `STREAM_CAPTURE_BUDGETS.ws.replyQuietMs` of server silence.
 * Planned frames carry no host-minted correlation nonce, so each keeps its origin mutation window open until close.
 * Returns the error message, or which bound ended its last wait (the caller's {@link wsScriptStop} says whether as a cut).
 */
async function runRawWsScript(
  session: BrokerWsSession,
  options: Parameters<WebsocketTransport>[3],
  endsAt: number,
  signal: AbortSignal,
): Promise<{ readonly kind: 'error'; readonly message: string } | WsReaderStop> {
  const log = session.log
  let sent = 0
  let received = 0
  const sendAll = async (messages: readonly WsOutboundMessage[]): Promise<string | null> => {
    for (const message of messages) {
      const outcome = await session.send(outboundFrameOf(message), { kind: 'until_close' })
      if (outcome.kind === 'budget_exhausted') return budgetFailure(log, outcome.exhausted)
      sent += 1
    }
    return null
  }
  const script = options.sendMessages.slice(0, options.maxFrames)
  // Planned frames past the frame budget are never sent: counted, never silently dropped.
  for (const unsent of options.sendMessages.slice(options.maxFrames)) {
    log.uncaptured(outboundFrameOf(unsent).data.length)
  }
  const [first, ...rest] = script
  const opensWithInit = typeof first === 'string' && graphqlWsFrameType(first) === 'connection_init'
  let held = opensWithInit ? rest : []
  const failed = (message: string) => ({ kind: 'error', message }) as const
  const openFailure = await sendAll(held.length > 0 && first !== undefined ? [first] : script)
  if (openFailure) return failed(openFailure)
  while (received < options.maxFrames) {
    const remaining = endsAt - Date.now()
    if (remaining <= 0 || signal.aborted) return { kind: 'deadline' }
    // A full quiet window fits inside the deadline only when it is shorter than what remains; otherwise the deadline
    // bounds this wait and an idle return is a deadline stop (never re-read from the clock: timers can fire early).
    const quietBound = held.length === 0 && received >= sent && WS_BUDGETS.replyQuietMs < remaining
    const outcome = await session.recv(quietBound ? WS_BUDGETS.replyQuietMs : remaining)
    if (outcome.kind === 'idle') {
      if (session.socketError) return failed(session.socketError.message)
      return quietBound ? { kind: 'full_quiet_window' } : { kind: 'deadline' }
    }
    if (outcome.kind === 'budget_exhausted') return failed(budgetFailure(log, outcome.exhausted))
    if (outcome.kind === 'session_failed') return failed(outcome.message)
    const message = outcome.message
    received += 1
    if (
      held.length > 0 &&
      message.opcode === 'text' &&
      graphqlWsFrameType(message.text) === 'connection_ack'
    ) {
      const queued = held
      held = []
      const sendFailure = await sendAll(queued)
      if (sendFailure) return failed(sendFailure)
    }
  }
  return { kind: 'frame_budget' }
}

/**
 * Default one-shot WebSocket wire: a scripted conversation over the live {@link BrokerWsSession} (pinned address,
 * configured egress proxy + mTLS, bounded `FrameLog`). Never rejects: dial, gate, protocol, and budget failures
 * settle as `error`.
 */
export const defaultWsTransport: WebsocketTransport = async (url, address, signal, options) => {
  const endsAt = Date.now() + options.timeoutMs
  let session: BrokerWsSession
  try {
    session = await BrokerWsSession.open(url, address, {
      session: {
        egress: options.egress,
        maxBufferedBytes: options.maxBytes,
        headers: options.headers,
        logicalHost: options.logicalHost,
        subprotocols: options.subprotocols,
        rejectUnauthorized: options.rejectUnauthorized,
        timeoutMs: options.timeoutMs,
        signal,
      },
      maxLoggedFrames: options.maxFrames * 2,
      live: options.live,
    })
  } catch (err) {
    return {
      connected: false,
      upgradeStatus: null,
      upgradeHeaders: {},
      upgradeHeaderLines: [],
      subprotocol: null,
      frames: [],
      truncatedFrames: 0,
      truncatedBytes: 0,
      captureTruncated: false,
      closeFrameReceived: false,
      closeCode: null,
      closeReason: null,
      error: signal.aborted ? wsAbortedMessage : errorMessage(err),
    }
  }
  const handshake = session.handshake
  const connected = handshake.verdict.kind === 'accepted'
  const onAbort = (): void => session.close()
  signal.addEventListener('abort', onAbort, { once: true })
  let error: string | null = null
  let stop: StreamCaptureStop = 'eof' // WC-W1-A: every non-`eof` stop (frame budget, deadline) is a cut
  try {
    if (connected) {
      const end = await runRawWsScript(session, options, endsAt, signal)
      if (end.kind === 'error') error = end.message
      else stop = await wsScriptStop(session, end, endsAt, signal)
    } else error = wsUpgradeErrorOf(handshake.verdict)
  } catch (err) {
    error = errorMessage(err)
  } finally {
    signal.removeEventListener('abort', onAbort)
    session.close()
  }
  const { reason } = session.closeInfo
  const reasonClipped = reason !== null && reason.length > WS_BUDGETS.closeReasonPreviewChars
  const accounting = session.accounting()
  return {
    connected,
    upgradeStatus: handshake.status || null,
    upgradeHeaders: handshake.headers,
    upgradeHeaderLines: handshake.headerLines,
    subprotocol: wsNegotiatedSubprotocolOf(handshake.verdict),
    frames: session.log.frames,
    ...accounting,
    captureTruncated: accounting.captureTruncated || reasonClipped || stop !== 'eof',
    closeFrameReceived: session.closeFrameReceived,
    closeCode: session.closeInfo.code,
    closeReason: reason?.slice(0, WS_BUDGETS.closeReasonPreviewChars) ?? null,
    error: signal.aborted ? (error ?? wsAbortedMessage) : error,
  }
}

/** WebSocket layer of `RequestBroker`. */
export abstract class BrokerWsBase extends BrokerWsCredentialBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signature derived from it.
  protected abstract acquireSlot(
    ...args: Parameters<RequestBroker['acquireSlot']>
  ): ReturnType<RequestBroker['acquireSlot']>

  async probeWebsocket(
    req: BrokerWebsocketSend,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerWebsocketResult> {
    // W2-A: EXCHANGE_PIPELINE -> HOP_PIPELINE (single hop) -> ws Transport -> PROJECTORS.
    const hooks = this.wsExchangeHooks(req, grant)
    return requireWebsocketResult(
      await this.runPipeline({ protocol: 'ws', websocket: req, grant, signal }, hooks, 0),
    )
  }

  /**
   * WS stage hooks (Section 3.2 `appliesTo` includes 'ws'): admission + vault headers before the
   * kill-switch binds, then one pinned hop whose kill-switch scope closes when the wire call returns.
   */
  private wsExchangeHooks(req: BrokerWebsocketSend, grant: Grant): ExchangeHooks {
    const tier = grant.tier ?? 1
    const personaHandle = req.persona ?? req.personaHandle
    // Every planned frame is admitted; the wire sends up to the frame budget and counts the rest (never silent).
    const sendMessages = req.sendMessages ?? []
    const gqlPlan = req.graphqlSubscription ?? null
    const gqlPlanValid =
      gqlPlan === null ||
      (isGraphqlWsDialect(gqlPlan.dialect) &&
        typeof gqlPlan.query === 'string' &&
        gqlPlan.query.trim().length > 0)
    const gqlFrames = gqlPlan && gqlPlanValid ? graphqlWsAdmissionFrames(gqlPlan) : []
    const subprotocols =
      gqlPlan && gqlPlanValid ? [graphqlWsSubprotocol(gqlPlan.dialect)] : (req.subprotocols ?? [])
    let decision!: ReturnType<RequestAdmissionEngine['admit']>,
      initialOrigin!: CanonicalOrigin,
      url!: URL,
      localLab!: boolean
    let vaultHeaders: Record<string, string> | undefined,
      credentials!: WsUpgradeCredentials,
      cleanHeaders!: Record<string, string>
    let effectiveOriginHeader!: string,
      maxFrames!: number,
      maxBytes!: number,
      timeoutMs!: number,
      started!: number
    let deadline!: AbortSignal,
      secrets!: NamedSecret[],
      targetClassOverride: TargetClass | undefined
    let wsTargetClass!: TargetClass,
      wsScopeRunKey!: string,
      admissionLane!: string,
      wsTelemetryRunId!: string | null
    let chosen!: PublicAddress, wsHeaders!: Record<string, string>, raw!: WebsocketWireResult
    let wsLive!: ReturnType<WsConversationCustody['begin']>
    const deny: (origin: string, reason: string, code?: string) => never = (
      origin,
      reason,
      code,
    ) => {
      const persona = personaHandle ? { persona: personaHandle } : {}
      const hop = { method: 'WS', path: req.pathAndQuery, ...persona }
      this.auditDenied(grant, origin, { reasonCode: 'broker_denied', reason, ...hop }, req.secrets)
      throw new BrokerDenied(reason, code)
    }
    const stages: ExchangeHooks['stages'] = {
      'request-admission': () => {
        if (!gqlPlanValid) deny(req.origin, 'Invalid GraphQL-over-WebSocket subscription plan.')
        if (subprotocols.some(protocol => !isValidWebsocketSubprotocol(protocol)))
          deny(req.origin, 'Invalid WebSocket subprotocol offer.')
        if (gqlFrames.some(message => hasDestructiveContent(message)))
          deny(req.origin, 'WebSocket subscription payload blocked by the destructive denylist.')
        decision = this.admissionEngine.admit(
          {
            kind: 'websocket',
            origin: req.origin,
            method: 'WS',
            pathAndQuery: req.pathAndQuery,
            headers: req.headers ?? undefined,
            personaHandle: personaHandle ?? null,
            wsSendMessages: [...sendMessages.map(admissionTextOf), ...gqlFrames],
            wsOriginHeader: req.originHeader,
            wsSubprotocols: subprotocols,
          },
          grant,
        )
        this.enforceAdmission(
          decision,
          { pathAndQuery: req.pathAndQuery, persona: personaHandle, secrets: req.secrets },
          grant,
        )

        initialOrigin = requireCanonicalOrigin(decision.normalizedOrigin)
        url = decision.parsedUrl
        localLab = Boolean(decision.localLab)
        // Untrusted caller headers are validated BEFORE host-owned persona credentials are merged
        // (mirrors the HTTP path): workers still cannot smuggle raw Authorization/Cookie.
        cleanHeaders = {
          ...(decision.normalizedHeaders ??
            canonicalizeCallerHeaders(req.headers, { allowSelfMintedBearer: false })),
        }
        vaultHeaders = personaHandle
          ? this.resolvePersonaHeadersForRequest(
              {
                method: 'WS' as HttpMethod,
                pathAndQuery: req.pathAndQuery,
                ...(req.personaHeaders != null ? { personaHeaders: req.personaHeaders } : {}),
                ...(req.secrets !== undefined ? { secrets: req.secrets } : {}),
              },
              grant,
              initialOrigin,
              personaHandle,
            )
          : undefined
        if (vaultHeaders) hostCredentialHeadersOf(vaultHeaders) // malformed: refused before any scope opens
        effectiveOriginHeader = req.originHeader ?? cleanHeaders.origin ?? initialOrigin
        if (hasFieldValueCtl(effectiveOriginHeader))
          deny(initialOrigin, 'Invalid WebSocket Origin header.')
        if (!originMatchesAttestation(effectiveOriginHeader, initialOrigin, req.originAttestation))
          deny(initialOrigin, 'WebSocket Origin header disagrees with its host attestation.')
        cleanHeaders.origin = effectiveOriginHeader

        const B = WS_BUDGETS
        maxFrames = Math.max(1, Math.min(req.maxFrames ?? B.defaultMaxFrames, B.maxFrames))
        maxBytes = Math.max(
          B.minBytes,
          Math.min(req.maxBytes ?? B.defaultMaxBytes, B.defaultMaxBytes),
        )
        timeoutMs = Math.max(
          B.minTimeoutMs,
          Math.min(req.timeoutMs ?? B.defaultTimeoutMs, B.maxTimeoutMs),
        )
        started = Date.now()
      },
      // WS binds its deadline and snapshots redaction secrets + target class once the scope is bound.
      'dns-pin': async ctx => {
        deadline = AbortSignal.any([
          boundSignal(ctx),
          AbortSignal.timeout(timeoutMs + WS_BUDGETS.deadlineGraceMs),
        ])
        wsScopeRunKey = this.resolveScopeRunKey(
          req.custody.kind === 'run' ? { runId: req.custody.runId } : undefined,
          grant,
        )
        secrets = wsRedactionSecrets(grant, req.secrets, this.getRegisteredSecrets(wsScopeRunKey))
        targetClassOverride = this.resolveTargetClassOverride(grant)
        wsTargetClass = classifyTargetClass(initialOrigin, {
          allowLocalLab: localLab,
          ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
        })
        wsTelemetryRunId = wsScopeRunKey === 'default' ? null : wsScopeRunKey
        const addresses = await this.resolveAndCheckAddresses(
          url.hostname,
          grant,
          deadline,
          initialOrigin,
          {
            method: 'WS',
            path: req.pathAndQuery,
            ...(personaHandle ? { persona: personaHandle } : {}),
            secrets: req.secrets,
          },
          localLab,
        )
        chosen = preferredPinnedAddress(addresses)
      },
      'credential-injection': async () => {
        credentials = await this.bindWsUpgradeCredentials(
          req,
          grant,
          url,
          personaHandle,
          vaultHeaders,
          deadline,
        )
        secrets.push(...credentials.secrets)
        wsHeaders = { ...cleanHeaders, ...Object.fromEntries(credentials.headers) }
      },
      'rate-limit-lease': async ctx => {
        const custody = wsRoundCustodyOf(req.custody)
        const judge = this.authCustody.liveEgress.judgeOf(wsScopeRunKey, custody.roundId)
        const { forkDial } = custody
        const dial = brokerDialOf({ url, address: chosen, forkDial })
        const planned = [...sendMessages, ...gqlFrames].map(message => {
          const { opcode, data } = outboundFrameOf(message)
          return { opcode, payload: data }
        })
        const admission = await admitBrokerWsHop(
          this.authCustody,
          judge,
          {
            ...{ runKey: wsScopeRunKey, personaHandle: personaHandle ?? null, custody },
            isolated: credentials.isolated,
            ...{ url, dial, planned, offeredSubprotocols: subprotocols, now: this.now() },
          },
          deadline,
        )
        if (admission.kind !== 'admitted')
          return deny(initialOrigin, admission.message, admission.code)
        // C47-MWPI: a WS session can mutate through frames, so it waits out a foreign exclusive prove/race hold
        // and counts as an in-flight origin mutation until its hop releases; a caller-held lease is re-entered.
        const hold = req.quiesceHold
        const leaseToken = hold ? hold.leaseToken : null
        const lane = quiesceLaneOf({ origin: initialOrigin, forkDial })
        const quiesceHop = (signal: AbortSignal, reason: string) =>
          this.enterOriginQuiesce({
            runKey: wsScopeRunKey,
            origins: [lane],
            mode: 'EXPLORE_MUTATION',
            mutating: true,
            leaseToken,
            workerId: hold ? hold.workerId : 'broker:ws',
            signal,
            event: {
              kind: 'broker.quiesce.ws_gated',
              targetClass: () => wsTargetClass,
              reason,
              storage: grant.storage,
            },
          })
        const quiesce = await quiesceHop(
          deadline,
          'WebSocket upgrade admitted at the origin quiesce barrier',
        )
        req.onQuiesceAdmitted?.() // before slot admission and the wire write (a conservative, earlier mark)
        admissionLane = this.forkAdmission.laneOf(wsScopeRunKey, {
          origin: initialOrigin,
          forkDial,
        })
        const releaseSlot = await this.admitWithinBudget(
          initialOrigin,
          admissionLane,
          boundSignal(ctx),
          deadline,
          () =>
            this.acquireSlot(
              initialOrigin,
              () => resolveGrantMaxRps(grant, tier === 3 ? 3 : defaultMaxRpsPerOrigin),
              deadline,
              false,
              undefined,
              localLab,
              wsScopeRunKey,
              {
                resolvedIp: chosen.address,
                targetClassOverride,
                storage: grant.storage,
                admissionBudgetMs: timeoutMs,
                lane: admissionLane,
              },
            ),
        ).catch((err: unknown) => {
          quiesce.release()
          throw err
        })
        const channel = openPersonaChannel(this.lineageRegistry, wsScopeRunKey, personaHandle) // DJ-RCP S2 CE-16
        const sentFrames = sendMessages.length + gqlFrames.length > 0
        ctx.hop.release = () => (releaseSlot(), quiesce.release(), channel.close(sentFrames)) // slot: session; quiesce: `101`
        const gate: WsMutationGate = {
          releaseUpgrade: () => quiesce.release(),
          enterFrame: async (frameSignal, { opcode, data }, negotiatedSubprotocol) => {
            const socket = { url, dial, negotiatedSubprotocol }
            await admitWsFrame(judge, socket, { opcode, payload: data }, frameSignal)
            return quiesceHop(
              frameSignal,
              'WebSocket client frame admitted at the origin quiesce barrier',
            )
          },
        }
        wsLive = this.wsConversationCustody.begin(
          this.options.storage ?? grant.storage,
          {
            runKey: wsScopeRunKey,
            url,
            outboundHeaders: wsHeaders,
            hostAddedHeaderNames: [...credentials.headers.keys()],
            vaultCookieNames: credentials.vaultCookieNames,
            jarCookieNames: credentials.jarCookieNames,
            personaHandle: personaHandle ?? null,
            session: credentials.session,
            authMutated: false,
            secrets,
          },
          `${initialOrigin}${redact(decision.normalizedPath, secrets)}`,
          () => this.now(),
        )
        deadline = AbortSignal.any([
          boundSignal(ctx),
          AbortSignal.timeout(timeoutMs + WS_BUDGETS.deadlineGraceMs),
        ]) // wire clock starts after admission
        ctx.hop.method = 'WS'
        ctx.hop.wire = {
          protocol: 'ws',
          url,
          address: chosen,
          admitted: admission.ticket,
          deadline,
          auditOrigin: initialOrigin,
          options: {
            headers: wsHeaders,
            subprotocols: req.subprotocols,
            sendMessages,
            maxFrames,
            maxBytes,
            timeoutMs,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            egress: {
              proxy: this.transportConfig.proxy ?? null,
              mtls: this.transportConfig.mtls ?? null,
            },
            live: { gate, timeline: wsLive },
            logicalHost: null,
          },
          graphqlWs: gqlPlan,
        }
      },
      'response-capture': ctx => {
        raw = websocketResponse(ctx)
        grant.audit('observed', initialOrigin, raw.upgradeStatus ?? undefined)
        if (raw.upgradeStatus !== null) {
          this.recordStatus(initialOrigin, raw.upgradeStatus, grant.audit, {
            runId: wsTelemetryRunId,
            targetClass: wsTargetClass,
            storage: grant.storage,
            lane: admissionLane,
          })
        }
      },
      'redaction-projection': ctx => {
        // Frames are bounded by the wire's frame log (`STREAM_CAPTURE_BUDGETS.ws`), never re-clipped here.
        // Re-snapshot: secrets registered for the run while the socket was open are redacted too (HTTP parity).
        const registered = [...this.getRegisteredSecrets(wsScopeRunKey), ...credentials.secrets]
        secrets = wsRedactionSecrets(grant, req.secrets, registered)
        const safeFrames: BrokerWebsocketFrame[] = raw.frames.map(frame => ({
          direction: frame.direction,
          opcode: frame.opcode,
          data: redact(wsFrameText(frame), secrets),
          bytes: frame.rawBytes.length,
          timestamp: frame.timestampMs,
        }))
        req.onRawWs?.({
          frames: raw.frames,
          upgradeHeaderLines: raw.upgradeHeaderLines,
          redactionSecrets: [...secrets],
        })
        const sentFrames = safeFrames.filter(f => f.direction === 'sent').length
        const receivedFrames = safeFrames.filter(f => f.direction === 'received').length
        const totalBytes = safeFrames.reduce((sum, f) => sum + f.bytes, 0)

        ctx.websocketResult = {
          origin: initialOrigin,
          // Connect query parameters can carry credentials: the recorded path is redacted like every header.
          pathAndQuery: redact(decision.normalizedPath, secrets),
          personaHandle: personaHandle ?? null,
          originHeader: redact(effectiveOriginHeader, secrets),
          requestHeaders: redactWsHeaders(normalizeHeaders(wsHeaders), secrets),
          connected: raw.connected,
          upgradeStatus: raw.upgradeStatus,
          upgradeHeaders: redactWsHeaders(normalizeHeaders(raw.upgradeHeaders), secrets),
          subprotocol: raw.subprotocol ? redact(raw.subprotocol, secrets) : null,
          sentFrames,
          receivedFrames,
          totalBytes,
          frames: safeFrames,
          closeFrameReceived: raw.closeFrameReceived,
          closeCode: raw.closeCode,
          closeReason: raw.closeReason ? redact(raw.closeReason, secrets) : null,
          error: raw.error ? redact(raw.error, secrets) : null,
          durationMs: Date.now() - started,
          graphqlWs: raw.graphqlWs ?? null,
          truncatedFrames: raw.truncatedFrames,
          truncatedBytes: raw.truncatedBytes,
          captureTruncated: raw.captureTruncated,
          originAttestation: req.originAttestation ?? null,
          credentialCustody: wsLive.settle({
            upgradeStatus: raw.upgradeStatus,
            upgradeHeaders: raw.upgradeHeaders,
            frames: raw.frames,
          }),
        }
      },
    }
    return { stages, onWireError: null, onHopLimit: null, onSettled: null }
  }
}
