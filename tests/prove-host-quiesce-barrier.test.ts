/**
 * C47-MWPI W1-S3a (Rung-1, < 5s): `CodingProveHost` rounds hold `OriginQuiesceBarrier` leases (the deleted
 * route-family RW lock has no successor path).
 *
 * - Concurrent proof rounds on one origin serialize: each round's first hop acquires an `EXCLUSIVE_PROVE` lease, every
 *   hop carries it as `RuntimeHttpRequest.leaseToken`, and the hosted adapter re-enters it on the wire.
 * - A round that times out with its own write still in flight retires it as an uncertain epoch on release, so the next
 *   exclusive drain is not wedged behind it and its window reports `uncertainEpoch`.
 * - Explore hops carry no lease token (the transport admits them on its own per-hop lease).
 * - `src/` holds no `route-family-lock` module or reference.
 */
import { type HostRuntime, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../src/server/run-safety-budgets.ts'
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  barrierQuiescePort,
  enterBarrierLikeTransport,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:9'
const WORKER = 'test:prove'
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

function hostOver(
  barrier: OriginQuiesceBarrier,
  send: (req: RuntimeHttpRequest, signal: AbortSignal) => Promise<void>,
  runtime: HostRuntime = liveHostRuntime,
) {
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runtime,
    runId: 'w1s3a',
    targetOrigin: ORIGIN,
    personas: [],
    originQuiesce: barrierQuiescePort(barrier, WORKER),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (_persona, req, signal) => {
      const leave = await enterBarrierLikeTransport(barrier, req, signal, WORKER)
      try {
        await send(req, signal)
      } finally {
        leave()
      }
      return { status: 200, headers: {}, body: '{}' }
    },
  })
  return { host, counters }
}

/** True when no tag reappears after the sequence moved on to another one (each round's hops are contiguous). */
const contiguous = (tags: readonly string[]): boolean => {
  const closed = new Set<string>()
  for (let i = 1; i < tags.length; i += 1) {
    if (tags[i] === tags[i - 1]) continue
    closed.add(tags[i - 1]!)
    if (closed.has(tags[i]!)) return false
  }
  return true
}

const WRITE_SCRIPT = (tag: string) => `
  for (let i = 0; i < 3; i += 1) {
    await kovo.user('anonymous').fetch('/api/items', { method: 'POST', json: { i }, headers: { 'x-tag': '${tag}' + kovo.round } })
  }
`

describe('W1-S3a prove rounds hold origin quiesce barrier leases', () => {
  test('concurrent proof rounds on one origin serialize behind exclusive leases', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('serialize')
    const tags: string[] = []
    const tokens = new Map<string, string>()
    const { host, counters } = hostOver(barrier, async req => {
      const tag = req.headers?.['x-tag']
      if (tag === undefined) return
      assert.ok(req.leaseToken, 'every proof hop carries its round lease token')
      assert.equal(valueOf(barrier.snapshotLease(req.leaseToken)).holdsExclusive, true)
      assert.equal(tokens.get(tag) ?? req.leaseToken, req.leaseToken, 'one lease per round')
      tokens.set(tag, req.leaseToken)
      tags.push(tag)
      await new Promise(resolve => setTimeout(resolve, 10))
    })
    const started = Date.now()
    await Promise.all(
      ['A', 'B'].map(tag =>
        host.runProofScript({
          oracle: 'tenancy_canary',
          timeoutMs: 2_000,
          script: WRITE_SCRIPT(tag),
        }),
      ),
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'serialized-write-rounds',
      ms: Date.now() - started,
      budgetMs: 4_000,
    })
    assert.ok(new Set(tags).size >= 2, `both scripts reached the wire: ${tags.join(',')}`)
    assert.ok(contiguous(tags), `rounds interleaved: ${tags.join(',')}`)
    const requested = counters.get('coding_prove.quiesce.lease_requested') ?? 0
    assert.ok(requested >= 2)
    assert.equal(counters.get('coding_prove.quiesce.lease_released'), requested)
    assert.equal(counters.get('coding_prove.quiesce.uncertain_epoch'), undefined)
  })

  test('a timed-out round retires its in-flight write as an uncertain epoch on release', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 2_000 }).forRun(
      'timeout',
    )
    const hung = Promise.withResolvers<void>()
    const inFlight = Promise.withResolvers<void>()
    const runtime = virtualHostRuntime()
    const send = async (req: RuntimeHttpRequest): Promise<void> => {
      if (new URL(req.url).pathname !== '/api/hang') return
      inFlight.resolve()
      // The wire write ignores the round abort: it outlives the round's drain grace.
      await hung.promise
    }
    const { host, counters } = hostOver(barrier, send, runtime)
    const round = host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 60,
      script: `await kovo.user('anonymous').fetch('/api/hang', { method: 'POST', json: {} })`,
    })
    await inFlight.promise
    // The round budget past the http_wait credit, then each drain grace the write ignores.
    await runtime.advance(60 + ORIGIN_QUIESCE_HOLD_MAX_MS)
    let ended = false
    void round.finally(() => (ended = true))
    while (!ended) await runtime.advance(10)
    const out = await round
    assert.equal(out.reasonCode, 'sandbox_timeout')
    assert.equal(counters.get('coding_prove.quiesce.lease_released'), 1)
    assert.equal(counters.get('coding_prove.quiesce.uncertain_retirements'), 1)
    assert.equal(counters.get('coding_prove.quiesce.uncertain_epoch'), 1)

    // The retired write no longer blocks the next exclusive drain; the new window is tainted (fail closed).
    const started = Date.now()
    const next = await barrier.acquireExclusiveLease({
      origin: ORIGIN,
      workerId: 'w-next',
      signal: AbortSignal.timeout(1_500),
    })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'drain-after-timed-out-write',
      ms: Date.now() - started,
      budgetMs: 500,
    })
    assert.equal(valueOf(barrier.snapshotLease(next)).uncertainEpoch, true)
    barrier.releaseLease(next)
    hung.resolve()
  })

  test('retireUncertainEpoch is a no-op for a drained lease', () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('clean')
    const token = barrier.openLease({ origin: ORIGIN, workerId: WORKER })
    assert.equal(valueOf(barrier.retireUncertainEpoch(token)), 0)
    assert.equal(valueOf(barrier.releaseLease(token)).uncertainEpoch, false)
  })

  test('explore hops carry no lease token and acquire nothing', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('explore')
    const leases: Array<string | undefined> = []
    const { host, counters } = hostOver(barrier, async req => void leases.push(req.leaseToken))
    await host.runExploreScript({
      script: `await kovo.user('anonymous').fetch('/api/items', { method: 'POST', json: {} })`,
    })
    assert.deepEqual(leases, [undefined])
    assert.equal(counters.get('coding_prove.quiesce.lease_requested'), undefined)
  })
})

describe('W1-S3a static guard', () => {
  test('src/ holds no route-family-lock module or reference', () => {
    const root = join(import.meta.dirname, '..', 'src')
    assert.equal(existsSync(join(root, 'server/verify/coding-prove/route-family-lock.ts')), false)
    const hits: string[] = []
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name)
        if (entry.isDirectory()) walk(path)
        else if (/route-family-lock|RouteFamilyRwLock/.test(readFileSync(path, 'utf8')))
          hits.push(path)
      }
    }
    walk(root)
    assert.deepEqual(hits, [])
  })
})
