/**
 * Request-broker WebSocket layer: the default RFC 6455 wire client and the WebSocket exchange hooks.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { defaultMaxRpsPerOrigin, type HttpMethod } from '../../../domain.ts'
import { personaSecrets } from '../custody/vault.ts'
import { type NamedSecret, redact, redactHeaders } from '../../redact.ts'
import { classifyTargetClass, type TargetClass } from '../../target-load-policy.ts'
import {
  hasDestructiveContent,
  isValidHttpToken,
  isValidWebsocketSubprotocol,
  RequestAdmissionEngine,
} from './request-admission.ts'
import { boundSignal, requireWebsocketResult, websocketResponse } from './pipeline.ts'
import type { ExchangeHooks, WebsocketWireResult } from './spi.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { canonicalizeCallerHeaders, preferredPinnedAddress } from './broker-helpers.ts'
import { BrokerHttpBase } from './broker-http.ts'
import { BrokerDenied, normalizeHeaders, type PublicAddress } from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'
import { FrameLog, WebSocketSession, type WsEgress } from './transport-websocket.ts'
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
  headers?: Record<string, string>
  persona?: string
  personaHandle?: string
  personaHeaders?: Record<string, string>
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
}

export interface BrokerWebsocketFrame {
  direction: 'sent' | 'received'
  opcode: 'text' | 'binary'
  data: string
  bytes: number
  timestamp: number
}

export interface BrokerWebsocketResult {
  origin: string
  pathAndQuery: string
  personaHandle: string | null
  originHeader: string | null
  /**
   * The upgrade request headers the broker put on the wire (canonicalized caller headers, pinned `Origin`, host-owned
   * persona credentials), redacted: the recorded request view, never the caller's planned header set.
   */
  requestHeaders: Record<string, string>
  connected: boolean
  upgradeStatus: number | null
  upgradeHeaders: Record<string, string>
  subprotocol: string | null
  sentFrames: number
  receivedFrames: number
  totalBytes: number
  frames: BrokerWebsocketFrame[]
  closeCode: number | null
  closeReason: string | null
  error: string | null
  durationMs: number
  /** Structured GraphQL-over-WS conversation summary; `null` for raw frame probes. */
  graphqlWs: GraphqlWsConversationSummary | null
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
  },
) => Promise<{
  connected: boolean
  upgradeStatus: number | null
  upgradeHeaders: Record<string, string>
  subprotocol: string | null
  frames: BrokerWebsocketFrame[]
  closeCode: number | null
  closeReason: string | null
  error: string | null
  /** Set only by the GraphQL-over-WS conversation (`runGraphqlWsExchange`). */
  graphqlWs?: GraphqlWsConversationSummary
}>

const defaultWsMaxFrames = 10
const hardWsMaxFrames = 25
const defaultWsMaxBytes = 64 * 1024
const defaultWsTimeoutMs = 10_000
const hardWsTimeoutMs = 20_000

/** Server-silence window that settles a raw probe once every sent message has drawn a reply. */
const wsReplyQuietMs = 800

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

/** Fail-closed budget report: the dropped frames/bytes are surfaced, never silently truncated. */
function budgetFailure(
  log: FrameLog,
  exhausted: 'frame_budget_exhausted' | 'byte_budget_exhausted',
) {
  const budget = exhausted === 'byte_budget_exhausted' ? 'byte' : 'frame'
  return `WebSocket ${budget} budget exhausted (${log.truncatedFrames} frame(s) / ${log.truncatedBytes} byte(s) not recorded).`
}

/**
 * Raw script over an accepted session: send `sendMessages` (a `connection_init` opener holds the rest until the
 * server's `connection_ack`), then read up to `maxFrames` complete messages. The caller `timeoutMs` bounds the
 * exchange; once every sent message has drawn a reply it settles after `wsReplyQuietMs` of server silence.
 * Returns the error message, or `null` on a clean settle.
 */
async function runRawWsScript(
  session: WebSocketSession,
  options: Parameters<WebsocketTransport>[3],
  log: FrameLog,
  endsAt: number,
  signal: AbortSignal,
): Promise<string | null> {
  let sent = 0
  let received = 0
  const sendAll = async (messages: readonly WsOutboundMessage[]): Promise<string | null> => {
    for (const message of messages) {
      const frame = outboundFrameOf(message)
      const exhausted = log.record('sent', frame, Date.now())
      if (exhausted) return budgetFailure(log, exhausted)
      if (frame.opcode === 'binary') await session.sendBinary(frame.data)
      else await session.sendText(frame.data.toString('utf8'))
      sent += 1
    }
    return null
  }
  const script = options.sendMessages.slice(0, options.maxFrames)
  const [first, ...rest] = script
  const opensWithInit = typeof first === 'string' && graphqlWsFrameType(first) === 'connection_init'
  let held = opensWithInit ? rest : []
  const openFailure = await sendAll(held.length > 0 && first !== undefined ? [first] : script)
  if (openFailure) return openFailure
  while (received < options.maxFrames) {
    const remaining = endsAt - Date.now()
    if (remaining <= 0 || signal.aborted) return null
    const settling = held.length === 0 && received >= sent
    const message = await session.nextMessage(
      settling ? Math.min(remaining, wsReplyQuietMs) : remaining,
    )
    if (!message) return session.socketError?.message ?? null
    const exhausted = log.record('received', message, message.timestamp)
    if (exhausted) return budgetFailure(log, exhausted)
    received += 1
    if (
      held.length > 0 &&
      message.opcode === 'text' &&
      graphqlWsFrameType(message.text) === 'connection_ack'
    ) {
      const queued = held
      held = []
      const sendFailure = await sendAll(queued)
      if (sendFailure) return sendFailure
    }
  }
  return null
}

/**
 * Default one-shot WebSocket wire: the shared `WebSocketSession` (pinned address, configured egress proxy +
 * mTLS) and `FrameLog`. Never rejects: dial, protocol, and budget failures settle as `error`.
 */
export const defaultWsTransport: WebsocketTransport = async (url, address, signal, options) => {
  const endsAt = Date.now() + options.timeoutMs
  let session: WebSocketSession
  try {
    session = await WebSocketSession.connect(url, address, {
      egress: options.egress,
      maxBufferedBytes: options.maxBytes,
      headers: options.headers,
      subprotocols: options.subprotocols,
      rejectUnauthorized: options.rejectUnauthorized,
      timeoutMs: options.timeoutMs,
      signal,
    })
  } catch (err) {
    return {
      connected: false,
      upgradeStatus: null,
      upgradeHeaders: {},
      subprotocol: null,
      frames: [],
      closeCode: null,
      closeReason: null,
      error: signal.aborted ? wsAbortedMessage : errorMessage(err),
    }
  }
  const handshake = session.handshake
  const log = new FrameLog(options.maxFrames * 2, options.maxBytes)
  const onAbort = (): void => session.close()
  signal.addEventListener('abort', onAbort, { once: true })
  let error: string | null = null
  try {
    if (handshake.accepted) error = await runRawWsScript(session, options, log, endsAt, signal)
    else if (handshake.status === 101)
      error = 'Invalid Sec-WebSocket-Accept header during handshake.'
  } catch (err) {
    error = errorMessage(err)
  } finally {
    signal.removeEventListener('abort', onAbort)
    session.close()
  }
  return {
    connected: handshake.accepted,
    upgradeStatus: handshake.status || null,
    upgradeHeaders: handshake.headers,
    subprotocol: handshake.subprotocol,
    frames: log.frames,
    closeCode: session.closeInfo.code,
    closeReason: session.closeInfo.reason?.slice(0, 256) ?? null,
    error: signal.aborted ? (error ?? wsAbortedMessage) : error,
  }
}

/**
 * Host-owned credential headers (vault persona frames) are not caller headers: they may carry
 * Authorization/Cookie, so they skip the forbidden-caller-header check, but they are still
 * canonicalized and wire-syntax validated (RFC 7230 token names, no CR/LF/NUL, no case dupes).
 */
function canonicalizeHostCredentialHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    const name = k.toLowerCase()
    if (
      !isValidHttpToken(k) ||
      /[\r\n\0]/.test(v) ||
      Object.prototype.hasOwnProperty.call(out, name)
    ) {
      throw new BrokerDenied('Invalid persona credential header.')
    }
    out[name] = v
  }
  return out
}

/** WebSocket layer of `RequestBroker`. */
export abstract class BrokerWsBase extends BrokerHttpBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signature derived from it.
  protected abstract acquireSlot(
    ...args: Parameters<RequestBroker['acquireSlot']>
  ): ReturnType<RequestBroker['acquireSlot']>

  async probeWebsocket(
    req: BrokerWebsocketRequest,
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
  private wsExchangeHooks(req: BrokerWebsocketRequest, grant: Grant): ExchangeHooks {
    const tier = grant.tier ?? 1
    const personaHandle = req.persona ?? req.personaHandle
    const sendMessages = (req.sendMessages ?? []).slice(0, hardWsMaxFrames)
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
      initialOrigin!: string,
      url!: URL,
      localLab!: boolean
    let resolvedPersonaHeaders: Record<string, string> | undefined,
      cleanHeaders!: Record<string, string>
    let effectiveOriginHeader!: string,
      maxFrames!: number,
      maxBytes!: number,
      timeoutMs!: number,
      started!: number
    let deadline!: AbortSignal,
      secrets!: NamedSecret[],
      targetClassOverride: TargetClass | undefined
    let wsTargetClass!: TargetClass, wsScopeRunKey!: string, wsTelemetryRunId!: string | null
    let chosen!: PublicAddress, wsHeaders!: Record<string, string>, raw!: WebsocketWireResult
    const stages: ExchangeHooks['stages'] = {
      'request-admission': () => {
        if (!gqlPlanValid) {
          const reason = 'Invalid GraphQL-over-WebSocket subscription plan.'
          const path = req.pathAndQuery
          const audit = {
            reasonCode: 'broker_denied' as const,
            reason,
            method: 'WS',
            path,
            ...(personaHandle ? { persona: personaHandle } : {}),
          }
          this.auditDenied(grant, req.origin, audit, req.secrets)
          throw new BrokerDenied(reason)
        }
        if (subprotocols.some(protocol => !isValidWebsocketSubprotocol(protocol))) {
          this.auditDenied(
            grant,
            req.origin,
            {
              reasonCode: 'broker_denied',
              reason: 'Invalid WebSocket subprotocol offer.',
              method: 'WS',
              path: req.pathAndQuery,
              ...(personaHandle ? { persona: personaHandle } : {}),
            },
            req.secrets,
          )
          throw new BrokerDenied('Invalid WebSocket subprotocol offer.')
        }
        if (gqlFrames.some(message => hasDestructiveContent(message))) {
          this.auditDenied(
            grant,
            req.origin,
            {
              reasonCode: 'broker_denied',
              reason: 'WebSocket subscription payload blocked by the destructive denylist.',
              method: 'WS',
              path: req.pathAndQuery,
              ...(personaHandle ? { persona: personaHandle } : {}),
            },
            req.secrets,
          )
          throw new BrokerDenied(
            'WebSocket subscription payload blocked by the destructive denylist.',
          )
        }
        decision = this.admissionEngine.admit(
          {
            kind: 'websocket',
            origin: req.origin,
            method: 'WS',
            pathAndQuery: req.pathAndQuery,
            headers: req.headers,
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

        initialOrigin = decision.normalizedOrigin
        url = decision.parsedUrl
        localLab = Boolean(decision.localLab)
        // Untrusted caller headers are validated BEFORE host-owned persona credentials are merged
        // (mirrors the HTTP path): workers still cannot smuggle raw Authorization/Cookie.
        cleanHeaders = {
          ...(decision.normalizedHeaders ??
            canonicalizeCallerHeaders(req.headers, { allowSelfMintedBearer: false })),
        }
        resolvedPersonaHeaders = personaHandle
          ? canonicalizeHostCredentialHeaders(
              this.resolvePersonaHeadersForRequest(
                {
                  method: 'WS' as HttpMethod,
                  pathAndQuery: req.pathAndQuery,
                  ...(req.personaHeaders !== undefined
                    ? { personaHeaders: req.personaHeaders }
                    : {}),
                  ...(req.secrets !== undefined ? { secrets: req.secrets } : {}),
                },
                grant,
                initialOrigin,
                personaHandle,
              ),
            )
          : undefined
        effectiveOriginHeader = req.originHeader ?? cleanHeaders.origin ?? initialOrigin
        if (/[\r\n\0]/.test(effectiveOriginHeader)) {
          this.auditDenied(
            grant,
            initialOrigin,
            {
              reasonCode: 'broker_denied',
              reason: 'Invalid WebSocket Origin header.',
              method: 'WS',
              path: req.pathAndQuery,
              ...(personaHandle ? { persona: personaHandle } : {}),
            },
            req.secrets,
          )
          throw new BrokerDenied('Invalid WebSocket Origin header.')
        }
        cleanHeaders.origin = effectiveOriginHeader

        maxFrames = Math.max(1, Math.min(req.maxFrames ?? defaultWsMaxFrames, hardWsMaxFrames))
        maxBytes = Math.max(1024, Math.min(req.maxBytes ?? defaultWsMaxBytes, defaultWsMaxBytes))
        timeoutMs = Math.max(500, Math.min(req.timeoutMs ?? defaultWsTimeoutMs, hardWsTimeoutMs))
        started = Date.now()
      },
      // WS binds its deadline and snapshots redaction secrets + target class once the scope is bound.
      'dns-pin': async ctx => {
        deadline = AbortSignal.any([boundSignal(ctx), AbortSignal.timeout(timeoutMs + 2_000)])
        secrets = [
          ...(grant.personas ? personaSecrets(grant.personas) : []),
          ...(grant.secrets ?? []),
          ...(req.secrets ?? []),
        ]
        targetClassOverride = this.resolveTargetClassOverride(grant)
        wsTargetClass = classifyTargetClass(initialOrigin, {
          allowLocalLab: localLab,
          ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
        })
        wsScopeRunKey = this.resolveScopeRunKey(undefined, grant)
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
      'credential-injection': () => {
        wsHeaders = { ...cleanHeaders, ...(resolvedPersonaHeaders ?? {}) }
      },
      'rate-limit-lease': async ctx => {
        // C47-MWPI: a WS session can mutate through frames, so it waits out a foreign exclusive prove/race hold
        // and counts as an in-flight origin mutation until its hop releases; a caller-held lease is re-entered.
        const hold = req.quiesceHold
        const quiesce = await this.enterOriginQuiesce({
          runKey: wsScopeRunKey,
          origins: [initialOrigin],
          mode: 'EXPLORE_MUTATION',
          mutating: true,
          leaseToken: hold ? hold.leaseToken : null,
          workerId: hold ? hold.workerId : 'broker:ws',
          signal: deadline,
          event: {
            kind: 'broker.quiesce.ws_gated',
            targetClass: () => wsTargetClass,
            reason: 'WebSocket upgrade admitted at the origin quiesce barrier',
            storage: grant.storage,
          },
        })
        req.onQuiesceAdmitted?.() // before slot admission and the wire write (a conservative, earlier mark)
        const releaseSlot = await this.admitWithinBudget(
          initialOrigin,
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
              },
            ),
        ).catch((err: unknown) => {
          quiesce.release()
          throw err
        })
        ctx.hop.release = () => (releaseSlot(), quiesce.release())
        deadline = AbortSignal.any([boundSignal(ctx), AbortSignal.timeout(timeoutMs + 2_000)]) // wire clock starts after admission
        ctx.hop.method = 'WS'
        ctx.hop.wire = {
          protocol: 'ws',
          url,
          address: chosen,
          deadline,
          auditOrigin: initialOrigin,
          options: {
            headers: wsHeaders,
            subprotocols: req.subprotocols,
            sendMessages: sendMessages.slice(0, maxFrames),
            maxFrames,
            maxBytes,
            timeoutMs,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            egress: {
              proxy: this.transportConfig.proxy ?? null,
              mtls: this.transportConfig.mtls ?? null,
            },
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
          })
        }
      },
      'redaction-projection': ctx => {
        const safeFrames: BrokerWebsocketFrame[] = raw.frames
          .slice(0, maxFrames * 2)
          .map(frame => ({
            ...frame,
            data: redact(frame.data, secrets).slice(0, 8192),
          }))
        const sentFrames = safeFrames.filter(f => f.direction === 'sent').length
        const receivedFrames = safeFrames.filter(f => f.direction === 'received').length
        const totalBytes = safeFrames.reduce((sum, f) => sum + f.bytes, 0)

        ctx.websocketResult = {
          origin: initialOrigin,
          // Connect query parameters can carry credentials: the recorded path is redacted like every header.
          pathAndQuery: redact(decision.normalizedPath, secrets),
          personaHandle: personaHandle ?? null,
          originHeader: redact(effectiveOriginHeader, secrets),
          requestHeaders: redactHeaders(normalizeHeaders(wsHeaders), secrets),
          connected: raw.connected,
          upgradeStatus: raw.upgradeStatus,
          upgradeHeaders: redactHeaders(normalizeHeaders(raw.upgradeHeaders), secrets),
          subprotocol: raw.subprotocol ? redact(raw.subprotocol, secrets) : null,
          sentFrames,
          receivedFrames,
          totalBytes,
          frames: safeFrames,
          closeCode: raw.closeCode,
          closeReason: raw.closeReason ? redact(raw.closeReason, secrets) : null,
          error: raw.error ? redact(raw.error, secrets) : null,
          durationMs: Date.now() - started,
          graphqlWs: raw.graphqlWs ?? null,
        }
      },
    }
    return { stages, onWireError: null, onHopLimit: null }
  }
}
