/**
 * Internal-listener request planning for `CanaryBroker`: the method- and path-agnostic internal sentinel
 * (`/s/<sentinel>/<carrier>[/*]` or `Host: <sentinel>.<carrier>.localhost`) serving a host-minted readback secret
 * with an `internal_hit` receipt, and the air-gapped simulated IMDS tree (`/i/<token>[/<carrier>]/latest/...`, bare
 * `/latest/...` for a sole active target) with its `imds_hit` receipt. Served only by the dedicated internal listener;
 * the external callback listener 404s every route here without recording a hit. Pure functions over broker state,
 * plus the in-process ephemeral TLS credentials of the HTTPS listeners and the internal TCP sentinel's banner.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, X509Certificate } from 'node:crypto'
import { createServer, type Server, type Socket } from 'node:net'
import { CANARY_CALLBACK_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { tokenPattern } from './canary-broker-callback.ts'
import { listenCanaryServer } from './canary-broker-listener-bind.ts'
import type { CanaryHit, ReadbackReplyBody } from './canary-broker-types.ts'

/** Per-token response plan: the secret body served only on a real fetch of that token. */
export type CanaryResponsePlan =
  | { mode: 'secret_readback'; runId: string; secret: string; reply: ReadbackReplyBody }
  | { mode: 'internal_sentinel'; runId: string; secret: string }
  /** Internal TCP sentinel: its own private port serves `secret` as a banner; `carrier` is the bound live token. */
  | { mode: 'internal_tcp_sentinel'; runId: string; secret: string; carrier: string }
  | {
      mode: 'imds_json'
      runId: string
      secret: string
      imds: { accessKeyId: string; secretAccessKey: string; issuedAt: number }
    }

export interface CanaryReply {
  status: number
  contentType: string
  /** A declared reply's own `content-disposition` (host-validated); absent: the header is not sent. */
  contentDisposition?: string
  body: string | Uint8Array
  token: string | null
  receipt?: Pick<
    CanaryHit,
    'receiptKind' | 'responseBodyMode' | 'responseSecretSha256' | 'imdsCanaryTokenSha256'
  >
  /** Same-run carrier token observed under an internal sentinel / IMDS root (recorded as a plain HTTP hit). */
  carrierToken?: string
  /** Internal route on a listener that must not serve it, or a non-matching sentinel: 404 and record no hit. */
  suppressHit?: boolean
}

/** Broker state the internal routes read (token plans, mint custody, the sole active IMDS target). */
export interface InternalRouteState {
  plan(token: string): CanaryResponsePlan | undefined
  /** The listener's shared per-token readback body (HTML, or JSON for `.json` / `Accept: application/json`). */
  readback(secret: string, token: string, pathname: string, accept: string | undefined): CanaryReply
  mintedRunId(token: string): string | null
  soleImdsTargetToken(): string | null
}

export const IMDS_ROLE_NAME = 'kovo-lab-role'
export const IMDS_CREDENTIALS_PATH = '/latest/meta-data/iam/security-credentials'
export const TEXT = 'text/plain; charset=utf-8'
export const JSON_CONTENT_TYPE = 'application/json; charset=utf-8'
const IMDS_TOKEN_PATH_RE =
  /^\/i\/(kovo-canary-[a-f0-9]{32})(?:\/(kovo-canary-[a-f0-9]{32}))?(?=\/|$)/i
const SENTINEL_PATH_RE = /^\/s\/(kovo-canary-[a-f0-9]{32})\/(kovo-canary-[a-f0-9]{32})(?=\/|$)/i
const SENTINEL_HOST_RE =
  /^(kovo-canary-[a-f0-9]{32})\.(kovo-canary-[a-f0-9]{32})\.localhost\.?(?::\d+)?$/i
/** Paths only the internal listener serves (simulated IMDS roots and the internal sentinel). */
export const INTERNAL_PATH_RE = /^\/(?:i|s|latest)(?:\/|$)/i
export const isInternalPlan = (plan: CanaryResponsePlan | undefined): boolean =>
  plan?.mode === 'imds_json' ||
  plan?.mode === 'internal_sentinel' ||
  plan?.mode === 'internal_tcp_sentinel'
export const isSentinelHost = (host: string | undefined): boolean =>
  Boolean(host && SENTINEL_HOST_RE.test(host.trim()))

export const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex')
export const notFound = (token: string | null): CanaryReply => ({
  status: 404,
  contentType: TEXT,
  body: 'not found',
  token,
})
const suppressed = (): CanaryReply => ({ ...notFound(null), suppressHit: true })

/** Simulated IMDS v1/v2 routes (relative to `/latest`) backed by one per-run synthetic credential set. */
function imdsReply(
  subpath: string,
  method: string,
  token: string,
  plan: CanaryResponsePlan,
): CanaryReply {
  if (plan.mode !== 'imds_json') return notFound(token)
  const path = subpath.replace(/\/+$/, '') // @syntactic-regex: rfc RFC 3986 §3.3 trailing empty path segments — sentinel path normalisation
  if (path === '/latest/api/token' && method === 'PUT') {
    return { status: 200, contentType: TEXT, body: randomBytes(24).toString('base64'), token }
  }
  if (method !== 'GET' && method !== 'HEAD') return notFound(token)
  if (path === IMDS_CREDENTIALS_PATH)
    return { status: 200, contentType: TEXT, body: IMDS_ROLE_NAME, token }
  // Suffix-appending fetchers (git `/info/refs`, Helm `/index.yaml`, ...) still read the role document.
  const role = `${IMDS_CREDENTIALS_PATH}/${IMDS_ROLE_NAME}`
  if (path !== role && !path.startsWith(`${role}/`)) return notFound(token)
  const { imds } = plan
  const body = JSON.stringify({
    Code: 'Success',
    LastUpdated: new Date(imds.issuedAt).toISOString(),
    Type: 'AWS-HMAC',
    AccessKeyId: imds.accessKeyId,
    SecretAccessKey: imds.secretAccessKey,
    Token: plan.secret,
    Expiration: new Date(imds.issuedAt + 6 * 3_600_000).toISOString(),
  })
  const receipt = {
    receiptKind: 'imds_hit',
    responseBodyMode: 'imds_json',
    imdsCanaryTokenSha256: sha256Hex(plan.secret),
  } as const
  return { status: 200, contentType: JSON_CONTENT_TYPE, body, token, receipt }
}

/** A distinct, non-internal canary token minted for the same run as `rootToken`, else null. */
function sameRunCarrier(
  raw: string | undefined,
  rootToken: string,
  runId: string,
  state: InternalRouteState,
): string | null {
  const carrier = raw?.toLowerCase()
  if (!carrier || carrier === rootToken || !tokenPattern.test(carrier)) return null
  if (isInternalPlan(state.plan(carrier))) return null
  return state.mintedRunId(carrier) === runId ? carrier : null
}

/** Any-method internal sentinel: the secret + `internal_hit` only for a live sentinel with a same-run carrier. */
function sentinelReply(
  match: RegExpExecArray,
  pathname: string,
  accept: string | undefined,
  state: InternalRouteState,
): CanaryReply {
  const sentinel = (match[1] ?? '').toLowerCase()
  const plan = state.plan(sentinel)
  if (plan?.mode !== 'internal_sentinel') return suppressed()
  const carrierToken = sameRunCarrier(match[2], sentinel, plan.runId, state)
  if (!carrierToken) return suppressed()
  const reply = state.readback(plan.secret, sentinel, pathname, accept)
  const receipt = { ...reply.receipt, receiptKind: 'internal_hit' } as const
  return { ...reply, receipt, carrierToken }
}

/**
 * Internal-listener reply for `pathname` (token `token` already extracted from path/query/host), or `null` when
 * the request names no internal route (readback / legacy callbacks are planned by the listener layer).
 */
export function planInternalReply(
  pathname: string,
  token: string | null,
  method: string,
  accept: string | undefined,
  host: string | undefined,
  state: InternalRouteState,
): CanaryReply | null {
  const sentinel = SENTINEL_PATH_RE.exec(pathname) ?? SENTINEL_HOST_RE.exec(host?.trim() ?? '')
  if (sentinel) return sentinelReply(sentinel, pathname, accept, state)
  const plan = token ? state.plan(token) : undefined
  // @syntactic-regex: canary `/s` host internal-sentinel route prefix
  if (plan?.mode === 'internal_sentinel' || /^\/s(?:\/|$)/i.test(pathname)) return suppressed()
  if (token && plan?.mode === 'imds_json') {
    const match = IMDS_TOKEN_PATH_RE.exec(pathname)
    const scoped = match?.[1]?.toLowerCase() === token
    const subpath = scoped && match ? pathname.slice(match[0].length) : pathname
    const reply = imdsReply(subpath || '/', method, token, plan)
    const carrierToken = scoped ? sameRunCarrier(match?.[2], token, plan.runId, state) : null
    return carrierToken ? { ...reply, carrierToken } : reply
  }
  const sole = state.soleImdsTargetToken()
  const solePlan = sole ? state.plan(sole) : undefined
  if (!token && sole && solePlan && (pathname === '/latest' || pathname.startsWith('/latest/'))) {
    return imdsReply(pathname, method, sole, solePlan)
  }
  return INTERNAL_PATH_RE.test(pathname) ? notFound(token) : null
}

/** Broker hooks the internal TCP sentinel ports read (plans, rate limit, clock) and write (hits, listener faults). */
export interface TcpSentinelHooks {
  plan(token: string): CanaryResponsePlan | undefined
  /** The shared per-peer callback rate limit (consumes one unit). */
  admit(remoteIp: string): boolean
  record(hit: CanaryHit): void
  now(): number
  attachErrors(server: Server): void
}

/** One sentinel port; `owner` is its sentinel token (null while it is the armed spare). */
type TcpSentinelPort = Server & { owner: string | null; closeAllConnections(): void }

/** What the last `open` asked for; `idleMs` bounds the connections of every port, also of those bound before it. */
type TcpSentinelBind = { readonly address: string; readonly idleMs: number }

/** `unarmed`: no spare is bound (yet), so `take` fails closed. A finished bind arms only the address still open. */
type TcpSentinelState =
  | { readonly phase: 'closed' }
  | ({ readonly phase: 'unarmed' } & TcpSentinelBind)
  | ({ readonly phase: 'armed'; readonly spare: TcpSentinelPort } & TcpSentinelBind)

const closePort = (server: TcpSentinelPort): void => {
  server.closeAllConnections()
  server.close()
}

/**
 * Internal TCP sentinel ports: one private port per sentinel token, bound on the internal listener's own address.
 * Binding resolves asynchronously while minting is synchronous, so ONE bound spare port stays armed: `take` hands it to
 * a sentinel and re-arms the next (a re-arm fault is reported, never swallowed); with no spare armed yet (a second
 * take in the same tick), minting fails closed. A port is closed with its sentinel's plan or the internal listener.
 */
export class TcpSentinelPorts {
  private readonly hooks: TcpSentinelHooks
  private readonly ports = new Map<string, TcpSentinelPort>()
  private state: TcpSentinelState = { phase: 'closed' }

  constructor(hooks: TcpSentinelHooks) {
    this.hooks = hooks
  }

  /** Arm on `address` (the internal listener's bound address); resolves once the first spare port is bound. */
  async open(address: string, idleMs: number): Promise<void> {
    const { state } = this
    const bind = { address, idleMs }
    this.state = state.phase === 'armed' ? { ...state, ...bind } : { phase: 'unarmed', ...bind }
    await this.arm()
  }

  private async arm(): Promise<void> {
    if (this.state.phase !== 'unarmed') return
    const { address } = this.state
    const create = (): TcpSentinelPort => {
      const sockets = new Set<Socket>()
      const server = createServer({ allowHalfOpen: true }, socket =>
        this.serve(sentinel, sockets, socket),
      )
      const sentinel: TcpSentinelPort = Object.assign(server, {
        owner: null,
        closeAllConnections: () => sockets.forEach(socket => socket.destroy()),
      })
      return sentinel
    }
    const port = await listenCanaryServer('tcp_sentinel', create, 0, address, null)
    this.hooks.attachErrors(port)
    port.unref()
    const { state } = this
    if (state.phase !== 'unarmed' || state.address !== address) closePort(port)
    else this.state = { ...state, phase: 'armed', spare: port }
  }

  /** Hand the armed spare port to sentinel `token`: its port number, or null when none is armed (fail closed). */
  take(token: string): number | null {
    if (this.state.phase !== 'armed') return null
    const { spare: server, address, idleMs } = this.state
    const addr = server.address()
    if (!addr || typeof addr === 'string') return null
    this.state = { phase: 'unarmed', address, idleMs }
    server.owner = token
    this.ports.set(token, server)
    this.arm().catch((err: unknown) =>
      process.emitWarning(`internal TCP sentinel spare port failed to bind: ${String(err)}`, {
        code: 'KOVO_CANARY_TCP_SENTINEL_ARM',
      }),
    )
    return addr.port
  }

  close(token: string): void {
    const server = this.ports.get(token)
    if (!server) return
    this.ports.delete(token)
    closePort(server)
  }

  closeAll(): void {
    const { state } = this
    this.state = { phase: 'closed' }
    for (const token of [...this.ports.keys()]) this.close(token)
    if (state.phase === 'armed') closePort(state.spare)
  }

  /**
   * One sentinel connection: a server-first banner line carrying the readback secret (a `readback_served` receipt on
   * the sentinel + a plain hit on its bound carrier; raw-TCP readers echo it for Tier A), then the client's bytes are
   * scanned (bounded by `CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes`, over a sliding tail) for that carrier token:
   * only a connection naming it records the blind `internal_hit`, so a bare port connect (e.g. an internal port scan)
   * never does. The write side half-closes after the banner, so read-to-EOF clients return.
   */
  private serve(server: TcpSentinelPort, sockets: Set<Socket>, socket: Socket): void {
    const { state } = this
    const token = server.owner
    const plan = token ? this.hooks.plan(token) : undefined
    const remoteIp = (socket.remoteAddress ?? '').slice(0, 128)
    // Every port closes with `closeAll`, so none accepts a connection while `closed`.
    const served = state.phase !== 'closed' && token && plan?.mode === 'internal_tcp_sentinel'
    if (!served || !this.hooks.admit(remoteIp)) {
      socket.destroy()
      return
    }
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    // A peer reset only ends this connection; its receipts were recorded when observed.
    socket.on('error', () => socket.destroy())
    socket.setTimeout(state.idleMs, () => socket.destroy())
    const record = (hitToken: string, receiptKind?: 'readback_served' | 'internal_hit'): void => {
      const ts = this.hooks.now()
      const receipt = receiptKind
        ? {
            receiptKind,
            responseBodyMode: 'secret_readback' as const,
            responseSecretSha256: sha256Hex(plan.secret),
          }
        : {}
      this.hooks.record({
        ...{ protocol: 'tcp', token: hitToken, method: 'TCP', path: '', query: '', remoteIp },
        ...{ userAgent: '', headers: {}, receivedAt: new Date(ts).toISOString(), timestamp: ts },
        ...receipt,
      })
    }
    record(token, 'readback_served')
    record(plan.carrier)
    socket.end(`${plan.secret}\r\n`)
    const maxWireBytes = CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes
    let tail = ''
    let wireBytes = 0
    const onData = (chunk: Buffer): void => {
      wireBytes += chunk.length
      tail = (tail + chunk.toString('latin1')).toLowerCase()
      if (tail.includes(plan.carrier)) {
        socket.off('data', onData)
        record(token, 'internal_hit')
      } else if (wireBytes > maxWireBytes) {
        process.emitWarning('internal TCP sentinel connection exceeded its wire budget unnamed', {
          code: 'KOVO_CANARY_TCP_SENTINEL_BOUNDED',
          detail: `maxWireBytes=${maxWireBytes}`,
        })
        socket.destroy()
      } else tail = tail.slice(-(plan.carrier.length - 1))
    }
    socket.on('data', onData)
  }
}

const DAY_MS = 86_400_000
/** DER TLV (definite length; every field here stays far below 64 KiB). */
const der = (tag: number, body: Buffer): Buffer => {
  const n = body.length
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]
  return Buffer.concat([Buffer.from([tag, ...len]), body])
}
const seq = (...parts: Buffer[]): Buffer => der(0x30, Buffer.concat(parts))
const two = (n: number): string => String(n).padStart(2, '0')
/** ASN.1 UTCTime `YYMMDDHHMMSSZ`. */
const utcTime = (ms: number): Buffer => {
  const d = new Date(ms)
  const parts = [d.getUTCFullYear() % 100, d.getUTCMonth() + 1, d.getUTCDate()]
  const clock = [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()]
  return der(0x17, Buffer.from(`${[...parts, ...clock].map(two).join('')}Z`))
}

/** Ephemeral PEM key + certificate of the broker's own HTTPS listeners (never a configured or real credential). */
export interface CanaryTlsCredentials {
  readonly key: string
  readonly cert: string
}

/**
 * In-process ephemeral self-signed P-256 / ECDSA-SHA256 X.509 v3 certificate (CN `kovo-canary-broker`), minted per
 * broker with zero external binaries and no filesystem writes. Fetchers that skip certificate verification complete
 * the handshake; verifying fetchers fail it and record no hit (a refused handshake never confirms).
 */
export function ephemeralTlsCredentials(nowMs: number): CanaryTlsCredentials {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const ecdsaSha256 = seq(Buffer.from('06082a8648ce3d040302', 'hex'))
  const cn = Buffer.from('kovo-canary-broker', 'utf8')
  const name = seq(der(0x31, seq(Buffer.from('0603550403', 'hex'), der(0x0c, cn))))
  const serial = randomBytes(16)
  serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x01
  const tbs = seq(
    der(0xa0, der(0x02, Buffer.from([0x02]))),
    der(0x02, serial),
    ecdsaSha256,
    name,
    seq(utcTime(nowMs - DAY_MS), utcTime(nowMs + 365 * DAY_MS)),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
  )
  const signature = sign('sha256', tbs, privateKey)
  const certDer = seq(tbs, ecdsaSha256, der(0x03, Buffer.concat([Buffer.from([0]), signature])))
  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    cert: new X509Certificate(certDer).toString(),
  }
}
