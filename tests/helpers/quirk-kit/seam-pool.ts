/**
 * Reusable loopback seam pool for quirk-matrix shards (Council #47 Wave 0 S0-A).
 *
 * A shard pays the Store / `CanaryBroker` / listener startup ONCE; every cell still gets its own real in-process run
 * (`createInProcessExecutionSeam` / `runCell`), its own `RequestBroker` + persona custody ({@link SeamPool.cellServices}),
 * and its own `dispose()`.
 *
 *   - {@link PoolListenerMode} `tcp`: 16 (default) HTTP + RFC 6455 `upgrade` listeners on `127.0.0.1:0`;
 *     `in_process_only`: no listener at all (slots are unbound HTTP servers only the in-process adapter reaches, and
 *     every TCP-only call throws). A cell leases a free slot and the slot's
 *     active app is swapped atomically (one synchronous assignment); a request reaching an unbound slot is answered
 *     `503` + `x-kovo-seam-pool: unbound` and counted, never served by a previous cell's app.
 *   - `keepAliveTimeout = 0` + `Connection: close` on every response: no pooled client socket outlives its exchange,
 *     and `closeAllConnections()` + upgraded-socket teardown run at dispose.
 *   - An ephemeral lane (fresh port per call) for breaker / rotation quirks that need a listener to die mid-cell.
 *   - Isolated temp `KOVO_STATE_DIR` / `KOVO_DATA_DIR` and the loopback lab env (local lab target, inert model profile,
 *     no external canary), all held through the refcounted `holdEnv` until dispose, and (in `tcp` mode) one pre-started
 *     canary listener the cells see as caller-owned (`seam.in_process.canary_listener_external`). Each pool's data dir is
 *     its own, so a second pool opened while one is live throws instead of silently re-pointing the first one's env.
 *   - A zero-leak TCP handle gate over `process.getActiveResourcesInfo()`: `dispose()` drains it and rejects on a leak.
 *   - An in-process byte adapter ({@link PoolWire} `in_process`): a cell's `RequestBroker` reaches the SAME slot
 *     bindings through a real HTTP/1.1 codec on both ends of an in-memory `duplexPair()` (no socket, no port dial),
 *     read by the shared Layer-1 response readers (`readCappedResponseBody` / `rawHeaderCustody`), so text and binary
 *     bodies, raw header custody, and caps match the TCP lane byte for byte.
 *
 * Reachability is classified, never assumed: a cell whose fixture served nothing, answered from an unbound slot, threw,
 * or whose broker sends failed at the transport (recorded on the binding by {@link PoolBroker}) is an
 * `infrastructure_failure` — never a vacuous clean (`0 FP`) pass.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http'
import { join } from 'node:path'
import { duplexPair, type Duplex } from 'node:stream'
import { parseRawHeadersNullProto } from '../../../src/server/boundary/egress/gateway-headers.ts'
import {
  bindRawWirePath,
  rawHeaderCustody,
  rawWirePathOf,
  readCappedResponseBody,
} from '../../../src/server/boundary/egress/gateway-http1.ts'
import type { Transport } from '../../../src/server/boundary/transport/broker.ts'
import { isJsonDocumentBody } from '../../../src/server/boundary/transport/broker-exchange-wire-binding.ts'
import {
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
  type RawHttpResponse,
} from '../../../src/server/boundary/transport/broker-types.ts'
import { RunScope, type TeardownHost } from '../../../src/server/core/fx/run-scope.ts'
import { listenDisposable } from '../../../src/server/runtime/disposable-handles.ts'
import { getAppRuntime } from '../../../src/server/app-runtime.ts'
import type { InProcessServices } from '../../../src/server/app/in-process-execution-seam.ts'
import { PersonaAuthManager } from '../../../src/server/boundary/auth/persona-auth.ts'
import type { Store } from '../../../src/server/store.ts'
import { holdEnv } from '../env-hold.ts'
import { seedEnabledModelProfile } from '../seed-model-profile.ts'
import { openPrimedStore } from '../store-template.ts'
import { STORE_SCRATCH_ROOT } from '../store-scratch-root.ts'
import { SealedRunBroker } from '../sealed-run-broker.ts'
import { assertNever } from './types.ts'

/** One fixture app: an HTTP handler plus an optional RFC 6455 upgrade handler. */
export interface PoolApp {
  readonly request: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>
  readonly upgrade?: (req: IncomingMessage, socket: Duplex, head: Buffer) => void
}

/** Traffic one binding (lease or ephemeral lane) observed. */
export interface PoolTraffic {
  readonly served: number
  readonly upgrades: number
  readonly handlerErrors: number
  /** Broker sends to this binding's origin that failed on the wire (never an admission refusal or a caller abort). */
  readonly transportFailures: readonly string[]
}

export interface SeamPoolLease {
  readonly slot: number
  readonly origin: string
  readonly traffic: () => PoolTraffic
  /** Unbind the app (atomic) and free the slot for the next waiting cell. Idempotent. */
  readonly release: () => void
}

export interface EphemeralLane {
  readonly origin: string
  readonly traffic: () => PoolTraffic
  /** Close the listener (its port then refuses). Idempotent. */
  readonly close: () => Promise<void>
}

export type CellReachability =
  | { readonly kind: 'reached'; readonly served: number }
  | { readonly kind: 'infrastructure_failure'; readonly reason: string }

/**
 * How a cell's broker reaches its pooled fixture: `tcp` dials the slot's loopback listener; `in_process` hands the same
 * request bytes to the slot's server over an in-memory duplex (the twin-cell fast path: zero TCP handles).
 */
export type PoolWire = { readonly kind: 'tcp' } | { readonly kind: 'in_process' }

/**
 * What backs the pool's slots: `tcp` binds `slots` loopback listeners up front; `in_process_only` binds none (slots grow
 * on demand, only `cellServices({ kind: 'in_process' })` reaches them, and the canary listener stays down).
 */
export type PoolListenerMode =
  | { readonly kind: 'tcp'; readonly slots: number }
  | { readonly kind: 'in_process_only' }

/** `size` is shorthand for `{ kind: 'tcp', slots: size }`. */
export type SeamPoolOptions =
  | { readonly size?: number; readonly listenerMode?: never }
  | { readonly listenerMode: PoolListenerMode; readonly size?: never }

export interface SeamPool {
  readonly listenerMode: PoolListenerMode
  /** Slots opened so far (all of them up front in `tcp` mode). */
  readonly size: number
  readonly storage: Store
  readonly canaryBroker: InProcessServices['canaryBroker']
  readonly dataDir: string
  readonly stateDir: string
  /** Requests answered by an unbound slot since the pool started (a stale-origin cell). */
  readonly unboundHits: () => number
  lease(app: PoolApp): Promise<SeamPoolLease>
  ephemeral(app: PoolApp): Promise<EphemeralLane>
  /** Exchanges the in-process byte adapter carried since the pool started (never a TCP dial). */
  readonly inProcessExchanges: () => number
  /** Fresh per-cell `RequestBroker` (over `wire`) + persona custody over the shared Store / canary broker. */
  cellServices(wire: PoolWire): InProcessServices
  /** Close every handle, restore the env, and reject when a TCP handle outlives the pool. Idempotent. */
  dispose(): Promise<void>
}

interface Binding {
  readonly app: PoolApp
  served: number
  upgrades: number
  handlerErrors: number
  readonly transportFailures: string[]
}

const newBinding = (app: PoolApp): Binding => ({
  app,
  served: 0,
  upgrades: 0,
  handlerErrors: 0,
  transportFailures: [],
})

const trafficOf = (b: Binding): PoolTraffic => ({
  served: b.served,
  upgrades: b.upgrades,
  handlerErrors: b.handlerErrors,
  transportFailures: [...b.transportFailures],
})

/** A slot (or ephemeral lane) whose active binding is read per request (the atomic swap point). */
interface Listener {
  readonly origin: string
  /** The slot's HTTP server: the TCP listener and the in-process adapter feed the same request/upgrade handlers. */
  readonly server: Server
  active: Binding | null
}

/** A slot's HTTP server, not listening: requests and upgrades go to whatever `slot.active` holds when they arrive. */
function slotServer(slot: { readonly active: Binding | null }, onUnbound: () => void): Server {
  const server = createServer()
  server.on('request', (req: IncomingMessage, res: ServerResponse) => {
    res.setHeader('connection', 'close')
    const bound = slot.active
    if (!bound) {
      onUnbound()
      res.writeHead(503, { 'x-kovo-seam-pool': 'unbound' })
      res.end()
      return
    }
    bound.served += 1
    Promise.resolve()
      .then(() => bound.app.request(req, res))
      .catch((err: unknown) => {
        bound.handlerErrors += 1
        if (!res.headersSent) res.writeHead(500, { 'x-kovo-seam-pool': 'handler_error' })
        res.end(String(err))
      })
  })
  server.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const bound = slot.active
    if (!bound?.app.upgrade) {
      if (!bound) onUnbound()
      socket.end(
        'HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\n\r\n',
      )
      return
    }
    bound.upgrades += 1
    bound.app.upgrade(req, socket, head)
  })
  return server
}

/**
 * `listenDisposable` owns the socket lifecycle (`keepAliveTimeout = 0`, upgraded-socket + `closeAllConnections()`
 * teardown on `host` disposal); with `Connection: close` every exchange also ends its socket.
 */
async function startListener(
  host: TeardownHost,
  onUnbound: () => void,
): Promise<Listener & { close(): Promise<void> }> {
  const slot: { active: Binding | null } = { active: null }
  const server = slotServer(slot, onUnbound)
  const { origin, close } = await listenDisposable(host, server)
  return Object.assign(slot, { origin, server, close })
}

/** First port of the `in_process_only` slot origins: names for the in-process transport to route on, never dialed. */
const IN_PROCESS_ORIGIN_PORT_BASE = 40_000

function unboundSlot(index: number, onUnbound: () => void): Listener {
  const slot: { active: Binding | null } = { active: null }
  const origin = `http://127.0.0.1:${IN_PROCESS_ORIGIN_PORT_BASE + index}`
  return Object.assign(slot, { origin, server: slotServer(slot, onUnbound) })
}

/** The cell broker: a send that fails on the wire is recorded on the binding serving its origin, then rethrown. */
class PoolBroker extends SealedRunBroker {
  readonly #onTransportFailure: (origin: string, reason: string) => void

  constructor(
    options: ConstructorParameters<typeof SealedRunBroker>[0],
    onTransportFailure: (origin: string, reason: string) => void,
  ) {
    super(options)
    this.#onTransportFailure = onTransportFailure
  }

  protected override h1ExchangeHooks(
    ...args: Parameters<SealedRunBroker['h1ExchangeHooks']>
  ): ReturnType<SealedRunBroker['h1ExchangeHooks']> {
    const hooks = super.h1ExchangeHooks(...args)
    return {
      ...hooks,
      onWireError: (ctx, err) => {
        if (ctx.hop.url !== null && !ctx.request.signal.aborted)
          this.#onTransportFailure(ctx.hop.url.origin, `${ctx.hop.method ?? 'GET'} ${String(err)}`)
        hooks.onWireError?.(ctx, err)
      },
    }
  }
}

// ---- in-process byte adapter ------------------------------------------------------------------------------------------

/** The broker's default request header profile (`defaultTransport`), so both lanes put the same bytes on the wire. */
function wireHeaders(url: URL, headers: Record<string, string>, body: string | undefined) {
  const out: Record<string, string> = {
    Host: url.host,
    'Accept-Encoding': 'gzip, deflate, br',
    'User-Agent': 'Kovo/2 defensive evidence review',
    ...headers,
  }
  const hasContentType = Object.keys(out).some(name => name.toLowerCase() === 'content-type')
  if (!hasContentType && isJsonDocumentBody(body)) out['Content-Type'] = 'application/json'
  if (body !== undefined) out['Content-Length'] = String(Buffer.byteLength(body))
  return out
}

/**
 * One HTTP/1.1 exchange against `server` over an in-memory duplex: the client half is a real `http.request` codec
 * (`createConnection`, no agent, no socket), the server half a real `'connection'` on the slot's server. Fails closed on
 * abort, a premature close, or a codec error (never a synthesized response).
 */
function inProcessExchange(
  server: Server,
  url: URL,
  signal: AbortSignal,
  options: Parameters<Transport>[3],
): Promise<RawHttpResponse> {
  const method = options?.method ?? 'GET'
  const cap = Math.min(options?.maxBodyBytes ?? defaultMaxBodyBytes, hardMaxBodyBytes)
  const readBody = options?.readBody ?? false
  const wireUrl =
    options?.rawPath && rawWirePathOf(url) === undefined
      ? bindRawWirePath(new URL(url.href), options.rawPath)
      : url
  return new Promise<RawHttpResponse>((resolve, reject) => {
    const [client, served] = duplexPair()
    let done = false
    const fail = (err: unknown): void => {
      if (done) return
      done = true
      client.destroy()
      reject(err)
    }
    if (signal.aborted) return fail(signal.reason)
    server.emit('connection', served)
    const req = httpRequest(
      {
        createConnection: () => client,
        method,
        path: rawWirePathOf(wireUrl) ?? `${url.pathname}${url.search}`,
        headers: wireHeaders(url, options?.headers ?? {}, options?.body),
        signal,
      },
      res => {
        const headers = parseRawHeadersNullProto(res.rawHeaders)
        const custody = rawHeaderCustody(res.rawHeaders, headers)
        const status = res.statusCode ?? 0
        if (!readBody || method === 'HEAD') {
          done = true
          res.destroy()
          const empty = { body: '', bodyBytes: 0, bodyTruncated: false, rawBytes: Buffer.alloc(0) }
          return resolve({ status, headers, ...empty, ...custody })
        }
        readCappedResponseBody({
          wire: res,
          exchange: { method, status },
          headers,
          cap,
          wholeBodyMaxBytes: options?.wholeBodyMaxBytes ?? null,
          label: 'in-process HTTP/1.1 response',
          isDone: () => done,
          wireComplete: () => res.complete,
          cancelWire: () => res.destroy(),
          trailers: () => res.trailers,
          settle: read => {
            done = true
            resolve({ status, ...read, ...custody })
          },
          fail,
        })
      },
    )
    req.on('error', fail)
    if (options?.body !== undefined) req.write(options.body)
    req.end()
  })
}

/** Reachability of one cell's fixture: it must have served traffic with zero transport failures. */
export function classifyReachability(traffic: PoolTraffic): CellReachability {
  if (traffic.transportFailures.length > 0)
    return {
      kind: 'infrastructure_failure',
      reason: `transport: ${traffic.transportFailures.slice(0, 3).join('; ')}`,
    }
  if (traffic.handlerErrors > 0)
    return {
      kind: 'infrastructure_failure',
      reason: `fixture handler threw ${traffic.handlerErrors}x`,
    }
  if (traffic.served + traffic.upgrades === 0)
    return { kind: 'infrastructure_failure', reason: 'fixture served no request' }
  return { kind: 'reached', served: traffic.served + traffic.upgrades }
}

/** The loopback lab env every pool's cells run under, held until `dispose()`. */
const LAB_ENV = {
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_SCA_TRIVY: 'off',
  // Pool fixtures are in-process listeners no container publishes. The lab engine admits only a local Unix socket, so
  // this endpoint refuses each run's loopback DB discovery before it launches the engine CLI (one `ps` child per cell).
  DOCKER_HOST: 'tcp://127.0.0.1:1',
  KOVO_CANARY_PUBLIC_URL: undefined,
  KOVO_CANARY_BASE_URL: undefined,
  KOVO_CANARY_PORT: undefined,
  KOVO_CANARY_DNS_HOST: undefined,
  KOVO_CANARY_DNS_PORT: undefined,
} as const

const DEFAULT_TCP_SLOTS = 16

export async function createSeamPool(opts: SeamPoolOptions = {}): Promise<SeamPool> {
  const listenerMode: PoolListenerMode = opts.listenerMode ?? {
    kind: 'tcp',
    slots: opts.size ?? DEFAULT_TCP_SLOTS,
  }
  const baseline = tcpHandleCounts()
  // LIFO teardown, every step runs even when an earlier one throws: listeners, canary, runtime, store, TCP drain, env.
  const scope = new RunScope()
  try {
    return await openSeamPool(scope, listenerMode, baseline)
  } catch (err) {
    await scope.dispose()
    throw err
  }
}

async function openSeamPool(
  scope: RunScope,
  listenerMode: PoolListenerMode,
  baseline: ReadonlyMap<string, number>,
): Promise<SeamPool> {
  const root = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-seam-pool-'))
  scope.defer(() => rmSync(root, { recursive: true, force: true }))
  const dataDir = join(root, 'data')
  const stateDir = join(root, 'state')
  scope.use(holdEnv({ ...LAB_ENV, KOVO_DATA_DIR: dataDir, KOVO_STATE_DIR: stateDir }))
  scope.defer(async () => {
    const leaks = await settledTcpHandleLeaks(baseline)
    if (Object.keys(leaks).length > 0)
      throw new Error(`seam pool: TCP handles outlived dispose(): ${JSON.stringify(leaks)}`)
  })
  const storage = openPrimedStore(dataDir)
  scope.defer(() => storage.close())
  const runtime = getAppRuntime({ dataDir, store: storage })
  scope.defer(async () => void (await runtime.dispose()))
  let unbound = 0
  let inProcess = 0
  const onUnbound = () => void (unbound += 1)
  const listeners: Listener[] = []
  const free: number[] = []
  const waiters: ((slot: number) => void)[] = []
  await seedEnabledModelProfile(storage)
  switch (listenerMode.kind) {
    case 'tcp':
      scope.defer(() => runtime.canaryBroker.stopListener())
      await runtime.canaryBroker.startListener({})
      for (let i = 0; i < listenerMode.slots; i += 1) {
        listeners.push(await startListener(scope, onUnbound))
        free.push(i)
      }
      break
    case 'in_process_only':
      break
    default:
      assertNever(listenerMode)
  }
  /** A free slot; none left: `tcp` waits for a release, `in_process_only` opens another (no handle is spent). */
  const takeSlot = async (): Promise<number> => {
    const slot = free.shift()
    if (slot !== undefined) return slot
    if (listenerMode.kind === 'tcp') return await new Promise<number>(r => waiters.push(r))
    return listeners.push(unboundSlot(listeners.length, onUnbound)) - 1
  }
  /** The last binding each origin served: a failed send may arrive after its lease or lane is gone. */
  const bindingByOrigin = new Map<string, Binding>()
  const bindSlot = (slot: Listener, app: PoolApp): Binding => {
    const binding = newBinding(app)
    slot.active = binding
    bindingByOrigin.set(slot.origin, binding)
    return binding
  }
  /** Routes a broker hop to the slot serving its origin; an origin outside the pool fails closed (never dialed). */
  const inProcessTransport: Transport = async (url, _address, signal, options) => {
    const listener = listeners.find(l => l.origin === url.origin)
    if (!listener) throw new Error(`seam pool: in-process hop to an origin outside the pool`)
    inProcess += 1
    return inProcessExchange(listener.server, url, signal, options)
  }
  const releaseSlot = (slot: number): void => {
    const next = waiters.shift()
    if (next) next(slot)
    else free.push(slot)
  }
  return {
    listenerMode,
    get size() {
      return listeners.length
    },
    storage,
    canaryBroker: runtime.canaryBroker,
    dataDir,
    stateDir,
    unboundHits: () => unbound,
    async lease(app) {
      if (scope.disposed) throw new Error('seam pool disposed')
      const slot = await takeSlot()
      const listener = listeners[slot]!
      const binding = bindSlot(listener, app)
      let released = false
      return {
        slot,
        origin: listener.origin,
        traffic: () => trafficOf(binding),
        release: () => {
          if (released) return
          released = true
          if (listener.active === binding) listener.active = null
          releaseSlot(slot)
        },
      }
    },
    async ephemeral(app) {
      if (scope.disposed) throw new Error('seam pool disposed')
      if (listenerMode.kind !== 'tcp')
        throw new Error(`seam pool: an ephemeral lane needs a tcp pool (${listenerMode.kind})`)
      const lane = await startListener(scope, onUnbound)
      const binding = bindSlot(lane, app)
      let closing: Promise<void> | null = null
      return {
        origin: lane.origin,
        traffic: () => trafficOf(binding),
        close: () =>
          (closing ??= lane.close().finally(() => {
            lane.active = null
          })),
      }
    },
    inProcessExchanges: () => inProcess,
    cellServices(wire) {
      if (wire.kind === 'tcp' && listenerMode.kind !== 'tcp')
        throw new Error(`seam pool: a tcp cell needs a tcp pool (${listenerMode.kind})`)
      const broker = new PoolBroker(
        {
          storage,
          canaryBroker: runtime.canaryBroker,
          resolve: async () => [{ address: '127.0.0.1', family: 4 }],
          ...(wire.kind === 'in_process' ? { transport: inProcessTransport } : {}),
        },
        (origin, reason) => void bindingByOrigin.get(origin)?.transportFailures.push(reason),
      )
      return {
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: runtime.canaryBroker,
      }
    },
    dispose: () => scope.dispose(),
  }
}

/** Live TCP handle counts by resource name (`TCPServerWrap`, `TCPSocketWrap`, ...). */
export function tcpHandleCounts(): ReadonlyMap<string, number> {
  const counts = new Map<string, number>()
  for (const r of process.getActiveResourcesInfo())
    if (r.startsWith('TCP')) counts.set(r, (counts.get(r) ?? 0) + 1)
  return counts
}

/** TCP handle names whose live count rose above `baseline`, with the delta. */
export function tcpHandleLeaks(baseline: ReadonlyMap<string, number>): Record<string, number> {
  const leaks: Record<string, number> = {}
  for (const [name, n] of tcpHandleCounts()) {
    const delta = n - (baseline.get(name) ?? 0)
    if (delta > 0) leaks[name] = delta
  }
  return leaks
}

/** Wait (bounded) for socket closes to settle, then return any remaining TCP handle leak over `baseline`. */
export async function settledTcpHandleLeaks(
  baseline: ReadonlyMap<string, number>,
  settleMs = 1000,
): Promise<Record<string, number>> {
  const deadline = Date.now() + settleMs
  let leaks = tcpHandleLeaks(baseline)
  while (Object.keys(leaks).length > 0 && Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 10))
    leaks = tcpHandleLeaks(baseline)
  }
  return leaks
}
