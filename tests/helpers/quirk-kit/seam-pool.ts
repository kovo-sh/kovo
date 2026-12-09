/**
 * Reusable loopback seam pool for quirk-matrix shards (Council #47 Wave 0 S0-A).
 *
 * A shard pays the Store / `CanaryBroker` / listener startup ONCE; every cell still gets its own real in-process run
 * (`createInProcessExecutionSeam` / `runCell`), its own `RequestBroker` + persona custody ({@link SeamPool.cellServices}),
 * and its own `dispose()`.
 *
 *   - 16 (default) HTTP + RFC 6455 `upgrade` listeners on `127.0.0.1:0`. A cell leases a free slot and the slot's
 *     active app is swapped atomically (one synchronous assignment); a request reaching an unbound slot is answered
 *     `503` + `x-kovo-seam-pool: unbound` and counted, never served by a previous cell's app.
 *   - `keepAliveTimeout = 0` + `Connection: close` on every response: no pooled client socket outlives its exchange,
 *     and `closeAllConnections()` + upgraded-socket teardown run at dispose.
 *   - An ephemeral lane (fresh port per call) for breaker / rotation quirks that need a listener to die mid-cell.
 *   - Isolated temp `KOVO_STATE_DIR` / `KOVO_DATA_DIR` (restored at dispose) and one pre-started canary listener the
 *     cells see as caller-owned (`seam.in_process.canary_listener_external`).
 *   - A zero-leak TCP handle gate over `process.getActiveResourcesInfo()`.
 *
 * Reachability is classified, never assumed: a cell whose fixture served nothing, answered from an unbound slot, or
 * whose sends failed at the transport is an `infrastructure_failure` — never a vacuous clean (`0 FP`) pass.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Duplex } from 'node:stream'
import { getAppRuntime } from '../../../src/server/app-runtime.ts'
import type { InProcessServices } from '../../../src/server/app/in-process-execution-seam.ts'
import { PersonaAuthManager } from '../../../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../../../src/server/boundary/transport/broker.ts'
import { Store } from '../../../src/server/store.ts'
import { seedEnabledModelProfile } from '../seed-model-profile.ts'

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

export interface SeamPool {
  readonly size: number
  readonly storage: Store
  readonly canaryBroker: InProcessServices['canaryBroker']
  readonly dataDir: string
  readonly stateDir: string
  /** Requests answered by an unbound slot since the pool started (a stale-origin cell). */
  readonly unboundHits: () => number
  lease(app: PoolApp): Promise<SeamPoolLease>
  ephemeral(app: PoolApp): Promise<EphemeralLane>
  /** Fresh per-cell `RequestBroker` + persona custody over the shared Store / canary broker. */
  cellServices(): InProcessServices
  dispose(): Promise<void>
}

interface Binding {
  readonly app: PoolApp
  served: number
  upgrades: number
  handlerErrors: number
}

const trafficOf = (b: Binding): PoolTraffic => ({
  served: b.served,
  upgrades: b.upgrades,
  handlerErrors: b.handlerErrors,
})

/** A loopback listener whose active binding is read per request (the atomic swap point). */
interface Listener {
  readonly server: Server
  readonly origin: string
  readonly upgraded: Set<Duplex>
  active: Binding | null
  close(): Promise<void>
}

async function startListener(onUnbound: () => void): Promise<Listener> {
  const upgraded = new Set<Duplex>()
  const server = createServer()
  const listener: Listener = {
    server,
    origin: '',
    upgraded,
    active: null,
    close: async () => {
      for (const s of upgraded) s.destroy()
      upgraded.clear()
      server.closeAllConnections()
      if (server.listening) await new Promise<void>(r => server.close(() => r()))
    },
  }
  // With `Connection: close` every exchange ends its socket; the 0 keep-alive window is never entered.
  server.keepAliveTimeout = 0
  server.on('request', (req: IncomingMessage, res: ServerResponse) => {
    res.setHeader('connection', 'close')
    const bound = listener.active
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
    upgraded.add(socket)
    socket.once('close', () => upgraded.delete(socket))
    const bound = listener.active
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
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return Object.assign(listener, { origin })
}

/** Reachability of one cell's fixture: it must have served traffic with zero transport failures. */
export function classifyReachability(
  traffic: PoolTraffic,
  transportFailures: readonly string[],
): CellReachability {
  if (transportFailures.length > 0)
    return {
      kind: 'infrastructure_failure',
      reason: `transport: ${transportFailures.slice(0, 3).join('; ')}`,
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

const ENV_KEYS = ['KOVO_STATE_DIR', 'KOVO_DATA_DIR'] as const

export async function createSeamPool(opts: { readonly size?: number } = {}): Promise<SeamPool> {
  const size = opts.size ?? 16
  const root = mkdtempSync(join(tmpdir(), 'kovo-seam-pool-'))
  const dataDir = join(root, 'data')
  const stateDir = join(root, 'state')
  const savedEnv = new Map(ENV_KEYS.map(k => [k, process.env[k]] as const))
  process.env.KOVO_DATA_DIR = dataDir
  process.env.KOVO_STATE_DIR = stateDir
  const storage = new Store(dataDir)
  const runtime = getAppRuntime({ dataDir, store: storage })
  let unbound = 0
  const listeners: Listener[] = []
  const lanes = new Set<Listener>()
  const free: number[] = []
  const waiters: ((slot: number) => void)[] = []
  let disposed = false
  const dispose = async (): Promise<void> => {
    if (disposed) return
    disposed = true
    await Promise.all([...listeners, ...lanes].map(l => l.close()))
    await runtime.canaryBroker.stopListener()
    await runtime.dispose()
    storage.close()
    for (const [k, v] of savedEnv) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
    rmSync(root, { recursive: true, force: true })
  }
  try {
    await seedEnabledModelProfile(storage)
    await runtime.canaryBroker.startListener({})
    for (let i = 0; i < size; i += 1) {
      listeners.push(await startListener(() => void (unbound += 1)))
      free.push(i)
    }
  } catch (err) {
    await dispose()
    throw err
  }
  const releaseSlot = (slot: number): void => {
    const next = waiters.shift()
    if (next) next(slot)
    else free.push(slot)
  }
  return {
    size,
    storage,
    canaryBroker: runtime.canaryBroker,
    dataDir,
    stateDir,
    unboundHits: () => unbound,
    async lease(app) {
      if (disposed) throw new Error('seam pool disposed')
      const slot = free.shift() ?? (await new Promise<number>(r => waiters.push(r)))
      const listener = listeners[slot]!
      const binding: Binding = { app, served: 0, upgrades: 0, handlerErrors: 0 }
      listener.active = binding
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
      if (disposed) throw new Error('seam pool disposed')
      const lane = await startListener(() => void (unbound += 1))
      const binding: Binding = { app, served: 0, upgrades: 0, handlerErrors: 0 }
      lane.active = binding
      lanes.add(lane)
      let closing: Promise<void> | null = null
      return {
        origin: lane.origin,
        traffic: () => trafficOf(binding),
        close: () =>
          (closing ??= lane.close().finally(() => {
            lane.active = null
            lanes.delete(lane)
          })),
      }
    },
    cellServices: () => ({
      broker: new RequestBroker({
        storage,
        canaryBroker: runtime.canaryBroker,
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      }),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: runtime.canaryBroker,
    }),
    dispose,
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
