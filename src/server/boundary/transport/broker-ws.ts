/**
 * Request-broker WebSocket layer: the default RFC 6455 wire client and the WebSocket exchange hooks.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { createHash, randomBytes } from 'node:crypto'
import { isIP, connect as netConnect, type Socket as NetSocket } from 'node:net'
import { connect as tlsConnect, type TLSSocket } from 'node:tls'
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
import { BrokerRaceBase } from './broker-race.ts'
import {
  BrokerDenied,
  type BrokerQuiesceLease,
  normalizeHeaders,
  type PublicAddress,
} from './broker-types.ts'
import type { Grant } from './broker.ts'
import {
  type GraphqlWsConversationSummary,
  type GraphqlWsSubscriptionPlan,
  graphqlWsAdmissionFrames,
  graphqlWsSubprotocol,
  isGraphqlWsDialect,
} from './ws-broker.ts'

export interface BrokerWebsocketRequest {
  origin: string
  pathAndQuery: string
  originHeader?: string
  headers?: Record<string, string>
  persona?: string
  personaHandle?: string
  personaHeaders?: Record<string, string>
  subprotocols?: string[]
  sendMessages?: string[]
  maxFrames?: number
  maxBytes?: number
  timeoutMs?: number
  secrets?: readonly NamedSecret[]
  /**
   * Opt-in turn-aware session script. Requires `BrokerOptions.wsSessionEnabled`; when unset the
   * legacy single-shot probe path runs unchanged.
   */
  turns?: BrokerWebsocketTurn[]
  /**
   * GraphQL-over-WS subscription conversation (`ws-broker.ts`). The dialect subprotocol replaces any
   * caller offer; the init + subscribe frames pass the same admission as `sendMessages`.
   */
  graphqlSubscription?: GraphqlWsSubscriptionPlan
  /** Caller-held origin quiesce lease the upgrade re-enters (see `BrokerHttpRequest.quiesceLease`). */
  quiesceLease?: BrokerQuiesceLease
}

export interface BrokerWebsocketTurn {
  /** Text payload to send before awaiting server frames. */
  send?: string
  /** Number of complete server messages to await (continuations reassembled). Defaults to 1. */
  awaitMessages?: number
  timeoutMs?: number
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
    sendMessages: string[]
    maxFrames: number
    maxBytes: number
    timeoutMs: number
    rejectUnauthorized: boolean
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

const wsGuid = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

function encodeWsClientFrame(opcode: number, payload: Buffer): Buffer {
  const mask = randomBytes(4)
  const len = payload.length
  let header: Buffer
  if (len < 126) {
    header = Buffer.alloc(2)
    header[0] = 0x80 | (opcode & 0x0f)
    header[1] = 0x80 | len
  } else if (len < 65_536) {
    header = Buffer.alloc(4)
    header[0] = 0x80 | (opcode & 0x0f)
    header[1] = 0x80 | 126
    header.writeUInt16BE(len, 2)
  } else {
    header = Buffer.alloc(10)
    header[0] = 0x80 | (opcode & 0x0f)
    header[1] = 0x80 | 127
    header.writeBigUInt64BE(BigInt(len), 2)
  }
  const masked = Buffer.alloc(len)
  for (let i = 0; i < len; i += 1) {
    masked[i] = payload.readUInt8(i) ^ mask.readUInt8(i & 3)
  }
  return Buffer.concat([header, mask, masked])
}

/** GraphQL-over-WS message `type` of a JSON text frame (`connection_init` / `connection_ack` gating); else `null`. */
function graphqlWsFrameType(data: Buffer): string | null {
  try {
    const parsed: unknown = JSON.parse(data.toString('utf8'))
    const type =
      parsed !== null && typeof parsed === 'object' ? (parsed as { type?: unknown }).type : null
    return typeof type === 'string' ? type : null
  } catch {
    return null
  }
}

export function defaultWsTransport(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  options: {
    headers: Record<string, string>
    subprotocols?: string[] | undefined
    sendMessages: string[]
    maxFrames: number
    maxBytes: number
    timeoutMs: number
    rejectUnauthorized: boolean
  },
): Promise<{
  connected: boolean
  upgradeStatus: number | null
  upgradeHeaders: Record<string, string>
  subprotocol: string | null
  frames: BrokerWebsocketFrame[]
  closeCode: number | null
  closeReason: string | null
  error: string | null
}> {
  return new Promise(resolve => {
    const isSecure = url.protocol === 'https:'
    const port = url.port ? Number(url.port) : isSecure ? 443 : 80
    const wsKey = randomBytes(16).toString('base64')
    const expectedAccept = createHash('sha1')
      .update(wsKey + wsGuid)
      .digest('base64')

    const reqLines = [
      `GET ${url.pathname + url.search} HTTP/1.1`,
      `Host: ${url.host}`,
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${wsKey}`,
      'Sec-WebSocket-Version: 13',
      'User-Agent: Kovo/3 defensive websocket probe',
    ]
    if (options.subprotocols && options.subprotocols.length > 0) {
      reqLines.push(`Sec-WebSocket-Protocol: ${options.subprotocols.join(', ')}`)
    }
    for (const [k, v] of Object.entries(options.headers)) {
      if (
        /^(?:host|upgrade|connection|sec-websocket-key|sec-websocket-version|sec-websocket-protocol)$/i.test(
          k,
        )
      )
        continue
      reqLines.push(`${k}: ${v}`)
    }
    reqLines.push('', '')

    const frames: BrokerWebsocketFrame[] = []
    let upgradeDone = false
    let connected = false
    let upgradeStatus: number | null = null
    let upgradeHeaders: Record<string, string> = {}
    let subprotocol: string | null = null
    let closeCode: number | null = null
    let closeReason: string | null = null
    let errorMsg: string | null = null
    let receivedCount = 0
    let totalBytes = 0
    let buf: Buffer<ArrayBufferLike> = Buffer.alloc(0)
    let settled = false

    const socket: NetSocket | TLSSocket = isSecure
      ? tlsConnect({
          host: address.address,
          port,
          // SNI must be a DNS name: Node rejects IP-literal servernames (RFC 6066 §3).
          ...(isIP(url.hostname.replace(/^\[|\]$/g, '')) ? {} : { servername: url.hostname }),
          rejectUnauthorized: options.rejectUnauthorized,
        })
      : netConnect({
          host: address.address,
          port,
        })

    // The caller's `timeoutMs` bounds the whole exchange; it settles early once every sent message has drawn
    // at least one complete server message (a silent server is awaited up to the caller budget, never clamped).
    const idleTimer = setTimeout(() => {
      finish()
    }, options.timeoutMs)
    // Text/binary continuation reassembly (RFC 6455 §5.4): `fragOpcode` is the opener's opcode while FIN is unset.
    let fragOpcode: number | null = null
    let fragParts: Buffer[] = []
    // GraphQL-over-WS: frames queued after a `connection_init` are held until the server's `connection_ack`.
    let heldMessages: string[] = []
    let quietTimer: ReturnType<typeof setTimeout> | undefined
    let sentCount = 0

    const finish = () => {
      if (settled) return
      settled = true
      clearTimeout(idleTimer)
      clearTimeout(quietTimer)
      signal.removeEventListener('abort', onAbort)
      try {
        if (connected && !socket.destroyed) {
          socket.write(encodeWsClientFrame(0x8, Buffer.alloc(0)))
        }
      } catch {
        /* ignore */
      }
      socket.destroy()
      resolve({
        connected,
        upgradeStatus,
        upgradeHeaders,
        subprotocol,
        frames,
        closeCode,
        closeReason,
        error: errorMsg,
      })
    }

    const onAbort = () => {
      errorMsg = errorMsg ?? 'WebSocket probe aborted.'
      finish()
    }
    if (signal.aborted) {
      onAbort()
      return
    }
    signal.addEventListener('abort', onAbort, { once: true })

    const sendHandshake = () => {
      socket.write(reqLines.join('\r\n'))
    }

    if (isSecure) {
      socket.once('secureConnect', sendHandshake)
    } else {
      socket.once('connect', sendHandshake)
    }

    const processFrames = () => {
      while (buf.length >= 2) {
        const b0 = buf.readUInt8(0)
        const b1 = buf.readUInt8(1)
        const opcode = b0 & 0x0f
        const masked = (b1 & 0x80) !== 0
        let payloadLen = b1 & 0x7f
        let offset = 2
        if (payloadLen === 126) {
          if (buf.length < 4) return
          payloadLen = buf.readUInt16BE(2)
          offset = 4
        } else if (payloadLen === 127) {
          if (buf.length < 10) return
          const bigLen = buf.readBigUInt64BE(2)
          if (bigLen > BigInt(options.maxBytes)) {
            errorMsg = 'WebSocket frame exceeded byte limit.'
            finish()
            return
          }
          payloadLen = Number(bigLen)
          offset = 10
        }
        const maskBytes = masked ? 4 : 0
        if (buf.length < offset + maskBytes + payloadLen) return
        let payload = buf.subarray(offset + maskBytes, offset + maskBytes + payloadLen)
        if (masked) {
          const maskKey = buf.subarray(offset, offset + 4)
          const unmasked = Buffer.alloc(payloadLen)
          for (let i = 0; i < payloadLen; i += 1) {
            unmasked[i] = payload.readUInt8(i) ^ maskKey.readUInt8(i & 3)
          }
          payload = unmasked
        }
        buf = buf.subarray(offset + maskBytes + payloadLen)

        if (opcode === 0x8) {
          // Close frame
          if (payload.length >= 2) {
            closeCode = payload.readUInt16BE(0)
            closeReason = payload.subarray(2).toString('utf8').slice(0, 256)
          }
          finish()
          return
        }
        if (opcode === 0x9) {
          // Ping -> Pong
          try {
            socket.write(encodeWsClientFrame(0xa, payload.subarray(0, 125)))
          } catch {
            /* ignore */
          }
          continue
        }
        if (opcode === 0xa) continue // Pong
        if (opcode !== 0x1 && opcode !== 0x2 && opcode !== 0x0) continue
        if ((opcode === 0x0) === (fragOpcode === null)) {
          errorMsg = 'WebSocket continuation frame out of sequence.'
          finish()
          return
        }
        const remaining = options.maxBytes - totalBytes
        const slice =
          payload.length > remaining ? payload.subarray(0, Math.max(0, remaining)) : payload
        totalBytes += slice.length
        if (opcode !== 0x0) fragOpcode = opcode
        fragParts.push(Buffer.from(slice))
        const fin = (b0 & 0x80) !== 0
        if (fin) {
          const data = Buffer.concat(fragParts)
          const binary = fragOpcode === 0x2
          fragOpcode = null
          fragParts = []
          receivedCount += 1
          frames.push({
            direction: 'received',
            opcode: binary ? 'binary' : 'text',
            data: binary ? data.toString('base64') : data.toString('utf8'),
            bytes: data.length,
            timestamp: Date.now(),
          })
          if (!binary && heldMessages.length > 0 && graphqlWsFrameType(data) === 'connection_ack') {
            const held = heldMessages
            heldMessages = []
            sendAll(held)
          }
        }
        if (receivedCount >= options.maxFrames || totalBytes >= options.maxBytes) {
          finish()
          return
        }
        if (fin) armQuietSettle()
      }
    }

    // Once every sent message has drawn a reply, settle after `wsReplyQuietMs` of server silence (re-armed per
    // message): streams keep flowing up to the caller `timeoutMs`, and a slow first reply is awaited, never clipped.
    const armQuietSettle = () => {
      if (settled || heldMessages.length > 0 || receivedCount < sentCount) return
      clearTimeout(quietTimer)
      quietTimer = setTimeout(() => finish(), wsReplyQuietMs)
    }
    const sendAll = (messages: readonly string[]) => {
      for (const msg of messages) {
        if (sentCount >= options.maxFrames) break
        const payload = Buffer.from(msg, 'utf8')
        if (totalBytes + payload.length > options.maxBytes) break
        totalBytes += payload.length
        sentCount += 1
        socket.write(encodeWsClientFrame(0x1, payload))
        frames.push({
          direction: 'sent',
          opcode: 'text',
          data: msg,
          bytes: payload.length,
          timestamp: Date.now(),
        })
      }
    }

    socket.on('data', (chunk: Buffer) => {
      if (settled) return
      buf = Buffer.concat([buf, chunk])
      if (!upgradeDone) {
        const headerEnd = buf.indexOf('\r\n\r\n')
        if (headerEnd === -1) {
          if (buf.length > 32 * 1024) {
            errorMsg = 'WebSocket upgrade response headers exceeded 32 KiB.'
            finish()
          }
          return
        }
        upgradeDone = true
        const headerText = buf.subarray(0, headerEnd).toString('latin1')
        buf = buf.subarray(headerEnd + 4)
        const lines = headerText.split('\r\n')
        const statusLine = lines[0] ?? ''
        const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/i.exec(statusLine)
        upgradeStatus = statusMatch ? Number(statusMatch[1]) : null
        const parsedHeaders: Record<string, string> = {}
        for (const line of lines.slice(1)) {
          const colon = line.indexOf(':')
          if (colon <= 0) continue
          const k = line.slice(0, colon).trim().toLowerCase()
          const v = line.slice(colon + 1).trim()
          parsedHeaders[k] = parsedHeaders[k] ? `${parsedHeaders[k]}, ${v}` : v
        }
        upgradeHeaders = parsedHeaders
        subprotocol = parsedHeaders['sec-websocket-protocol'] ?? null

        if (upgradeStatus !== 101 || parsedHeaders['sec-websocket-accept'] !== expectedAccept) {
          connected = false
          if (upgradeStatus === 101) {
            errorMsg = 'Invalid Sec-WebSocket-Accept header during handshake.'
          }
          finish()
          return
        }

        connected = true
        // Send bounded client messages (up to maxFrames and maxBytes); a `connection_init` opener holds the
        // rest of the script until the server's `connection_ack` (GraphQL-over-WS handshake ordering).
        const [first, ...rest] = options.sendMessages
        const gated =
          first !== undefined && graphqlWsFrameType(Buffer.from(first)) === 'connection_init'
        heldMessages = gated ? rest : []
        sendAll(gated ? [first] : options.sendMessages)
        armQuietSettle()
      }

      if (connected) {
        processFrames()
      }
    })

    socket.once('error', err => {
      errorMsg = err.message
      finish()
    })
    socket.once('close', () => {
      finish()
    })
  })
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
export abstract class BrokerWsBase extends BrokerRaceBase {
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
    const turnMessages = [
      ...(req.turns ?? []).flatMap(turn => (turn.send === undefined ? [] : [turn.send])),
      ...(gqlPlan && gqlPlanValid ? graphqlWsAdmissionFrames(gqlPlan) : []),
    ]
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
              reason: 'Invalid WebSocket subprotocol offer.',
              method: 'WS',
              path: req.pathAndQuery,
              ...(personaHandle ? { persona: personaHandle } : {}),
            },
            req.secrets,
          )
          throw new BrokerDenied('Invalid WebSocket subprotocol offer.')
        }
        if (turnMessages.some(message => hasDestructiveContent(message))) {
          this.auditDenied(
            grant,
            req.origin,
            {
              reason: 'WebSocket turn payload blocked by the destructive denylist.',
              method: 'WS',
              path: req.pathAndQuery,
              ...(personaHandle ? { persona: personaHandle } : {}),
            },
            req.secrets,
          )
          throw new BrokerDenied('WebSocket turn payload blocked by the destructive denylist.')
        }
        decision = this.admissionEngine.admit(
          {
            kind: 'websocket',
            origin: req.origin,
            method: 'WS',
            pathAndQuery: req.pathAndQuery,
            headers: req.headers,
            personaHandle: personaHandle ?? null,
            wsSendMessages: [...sendMessages, ...turnMessages],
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
        // and counts as an in-flight origin mutation until its hop releases.
        const quiesce = await this.enterOriginQuiesce({
          runKey: wsScopeRunKey,
          origins: [initialOrigin],
          mode: 'EXPLORE_MUTATION',
          mutating: true,
          lease: req.quiesceLease ?? null,
          brokerWorkerId: 'broker:ws',
          signal: deadline,
          event: {
            kind: 'broker.quiesce.ws_gated',
            targetClass: () => wsTargetClass,
            reason: 'WebSocket upgrade admitted at the origin quiesce barrier',
            storage: grant.storage,
          },
        })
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
        const sessionMode = Boolean(req.turns?.length) && this.options.wsSessionEnabled === true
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
          },
          session: sessionMode ? { turns: req.turns ?? [] } : null,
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
          pathAndQuery: decision.normalizedPath,
          personaHandle: personaHandle ?? null,
          originHeader: redact(effectiveOriginHeader, secrets),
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
