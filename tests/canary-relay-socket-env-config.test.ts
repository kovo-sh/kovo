/**
 * `KOVO_CANARY_RELAY_SOCKET` config → run lifecycle → canary broker (< 5s loopback, no Docker / LLM).
 *
 *   config: unset / empty is `null`; a set value must be an absolute, normalized, NUL-free path within AF_UNIX
 *     `sun_path` whose parent directory exists, else `readCanaryRelayConfig()` throws naming the key (fail closed).
 *   positive twin: `start()` with only the relay socket configured passes `{ enableDns, relaySocketPath }` to
 *     `canaryBroker.startListener`, and a callback over that socket is durably admitted as `af_unix_relay`.
 *   negative twin (0 FP): a TCP `127.0.0.1` callback on the same broker is still refused `source_not_allowlisted`.
 *   invalid value: `start()` rejects before binding anything or starting the scheduler; a live foreign holder of the
 *     path fails the local-lab bind.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CanaryListenerOptions } from '../src/server/boundary/transport/canary-broker-types.ts'
import { readCanaryRelayConfig } from '../src/server/core/config/index.ts'
import type { ExecutionContext } from '../src/server/orchestration/execution-contract.ts'
import { startExecution } from '../src/server/orchestration/execution-run-lifecycle.ts'
// Composition-root load (as in production): `store.ts` registers the OOB relay module that `start()` binds.
import type { Store } from '../src/server/store.ts'
import '../src/server/store.ts'
import { AF_UNIX_RELAY_SOURCE } from '../src/server/storage/oob-relay-ip.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const KEY = 'KOVO_CANARY_RELAY_SOCKET'
const RUN_ID = 'run-relay-socket-env'
const CLEARED_KEYS = [
  KEY,
  'KOVO_ALLOW_LOCAL_LAB',
  'KOVO_CANARY_HOST',
  'KOVO_CANARY_ADVERTISE_HOST',
  'KOVO_CANARY_PUBLIC_URL',
  'KOVO_CANARY_BASE_URL',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_DNS_HOST',
  'KOVO_CANARY_DNS_PORT',
  'KOVO_CANARY_DNS_DOMAIN',
] as const
for (const key of CLEARED_KEYS) delete process.env[key]
afterEach(() => {
  for (const key of CLEARED_KEYS) delete process.env[key]
})

function scratchDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-relay-env-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function get(target: { socketPath: string } | { port: number }, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(
      { ...('port' in target ? { host: '127.0.0.1', port: target.port } : target), path },
      res => {
        res.resume()
        res.on('end', () => resolve(res.statusCode ?? 0))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

interface LifecycleHarness {
  readonly lifecycle: { start(): Promise<void> }
  readonly broker: CanaryBroker
  readonly listenerCalls: CanaryListenerOptions[]
  /** The scheduler subscribed to the store's wake signal. */
  readonly schedulerStarted: () => boolean
}

/**
 * The real `startExecution(ctx)` over a real broker and store. `held`: `safetyTimer` is pre-set, so no scheduler timers
 * run; `free`: nothing but the start itself keeps the scheduler from starting.
 */
function lifecycleHarness(
  t: TestContext,
  scheduler: 'held' | 'free' = 'held',
): LifecycleHarness & { readonly store: Store } {
  const { store } = realRunStore(fn => t.after(fn), { runs: [RUN_ID], expectNoCanary: true })
  const broker = new CanaryBroker({
    storage: store,
  })
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const listenerCalls: CanaryListenerOptions[] = []
  const startListener = broker.startListener.bind(broker)
  broker.startListener = (options: CanaryListenerOptions = {}) => {
    listenerCalls.push(options)
    return startListener(options)
  }
  // Only the members `startExecution` reads before the (pre-empted) scheduler start; canary env keys are cleared.
  const ctx = {
    storage: store,
    canaryBroker: broker,
    releaseRejectionGuard: () => {},
    ...(scheduler === 'held' ? { safetyTimer: { sentinel: 'scheduler-not-under-test' } } : {}),
    startup: null,
    stopped: false,
  } as unknown as ExecutionContext
  const lifecycle = { start: () => startExecution(ctx) }
  return { store, lifecycle, broker, listenerCalls, schedulerStarted: () => ctx.unsubWake != null }
}

describe('KOVO_CANARY_RELAY_SOCKET config', () => {
  it('is null when unset or empty and passes a valid absolute path through', t => {
    assert.equal(readCanaryRelayConfig({}).relaySocketPath, null)
    assert.equal(readCanaryRelayConfig({ [KEY]: '' }).relaySocketPath, null)
    const socketPath = join(scratchDir(t), 'relay.sock')
    assert.equal(readCanaryRelayConfig({ [KEY]: socketPath }).relaySocketPath, socketPath)
  })

  it('fails closed on relative, NUL, unnormalized, oversized, and parentless values', t => {
    const dir = scratchDir(t)
    const file = join(dir, 'not-a-dir')
    writeFileSync(file, '')
    const invalid: Array<[string, RegExp]> = [
      ['relay.sock', /absolute path/],
      ['./relay.sock', /absolute path/],
      [`${dir}/relay\0.sock`, /NUL byte/],
      [`${dir}/../relay.sock`, /normalized/],
      [`${dir}//relay.sock`, /normalized/],
      [`${dir}/relay.sock/`, /normalized/],
      [`/${'a'.repeat(120)}.sock`, /sun_path/],
      [join(dir, 'missing', 'relay.sock'), /parent directory .* is not accessible \(ENOENT\)/],
      [join(file, 'relay.sock'), /not (accessible|a directory)/],
    ]
    for (const [value, reason] of invalid) {
      assert.throws(
        () => readCanaryRelayConfig({ [KEY]: value }),
        (err: unknown) =>
          err instanceof Error &&
          err.message.startsWith(`${KEY} is invalid:`) &&
          reason.test(err.message),
        JSON.stringify(value),
      )
    }
  })
})

describe('startExecution() relay socket wiring', () => {
  it('binds the attested AF_UNIX relay from config while TCP 127.0.0.1 stays source_not_allowlisted', async t => {
    const socketPath = join(scratchDir(t), 'relay.sock')
    process.env[KEY] = socketPath
    const { store, lifecycle, broker, listenerCalls } = lifecycleHarness(t)

    await lifecycle.start()
    assert.deepEqual(listenerCalls, [{ enableDns: false, relaySocketPath: socketPath }])

    const relayed = broker.mintCanary(RUN_ID, 'relay-ssrf')
    const stored = () => store.boundaryRows.findCanary(relayed.token, RUN_ID)
    assert.equal(stored()?.triggered, false, 'the minted canary is stored with its run')
    assert.equal(await get({ socketPath }, `/c/${relayed.token}`), 200)
    const durable = broker.oob.callbacksForToken(relayed.token)
    assert.equal(durable.length, 1, 'durable ingest admits the attested relay callback')
    assert.equal(durable[0]?.sourceIp, AF_UNIX_RELAY_SOURCE)
    assert.equal(stored()?.triggered, true, 'the relayed callback marks the stored canary')
    assert.equal(
      broker.checkCanary(relayed.token, { runId: RUN_ID }).hits[0]?.remoteIp,
      AF_UNIX_RELAY_SOURCE,
    )

    const tcp = broker.mintCanary(RUN_ID, 'tcp-ssrf')
    const port = broker.listenerInfo().port ?? 0
    assert.ok(port > 0, 'the TCP listener is bound alongside the relay socket')
    assert.equal(await get({ port }, `/c/${tcp.token}`), 200)
    assert.equal(
      broker.oob.callbacksForToken(tcp.token).length,
      0,
      'TCP loopback never reaches durable ingest',
    )
    const direct = broker.oob.recordCallback({
      token: tcp.token,
      sourceIp: '127.0.0.1',
      path: `/c/${tcp.token}`,
    })
    assert.equal(direct.accepted, false)
    if (!direct.accepted) assert.equal(direct.rejection.reason, 'source_not_allowlisted')
  })

  it('rejects an invalid value before binding anything or starting the scheduler', async t => {
    process.env[KEY] = 'relative/relay.sock'
    const { lifecycle, listenerCalls, schedulerStarted } = lifecycleHarness(t, 'free')
    await assert.rejects(
      lifecycle.start(),
      new RegExp(`^Error: ${KEY} is invalid: it must be an absolute path`),
    )
    await assert.rejects(
      lifecycle.start(),
      /absolute path/,
      'start() stays failed closed (idempotent)',
    )
    assert.deepEqual(listenerCalls, [])
    assert.equal(schedulerStarted(), false)
  })

  it('fails the local-lab bind when a live foreign listener holds the relay path', async t => {
    const socketPath = join(scratchDir(t), 'relay.sock')
    const holder = createServer()
    holder.listen(socketPath)
    await once(holder, 'listening')
    t.after(() => {
      holder.closeAllConnections()
      return new Promise<void>(resolve => holder.close(() => resolve()))
    })
    process.env[KEY] = socketPath
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const { lifecycle, listenerCalls } = lifecycleHarness(t)
    await assert.rejects(
      lifecycle.start(),
      /local-lab OOB canary listener failed to bind: .*held by another live listener/,
    )
    assert.deepEqual(listenerCalls, [])
  })
})
