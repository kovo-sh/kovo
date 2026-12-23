/**
 * Deterministic simulation of whole multi-worker scans (`sim-scan.ts`: the real store, broker, engine, prove host and
 * confirmation kernel in virtual time). Each case is the scan-level form of a race or outage that wall-clock suites can
 * only sample: a stop gate tripping mid-proof, provider and target rate limits, a wall-clock jump, and the clean twin of
 * the same schedule. The last cases prove the harness itself catches what it claims to.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { resourceDelta } from '../../scripts/lib/resource-delta.mts'
import type { FaultPlan } from '../../scripts/lib/synth-llm/types.ts'
import type { SimProfile } from './sim-provider.ts'
import type { SimRuntime } from './sim-runtime.ts'
import { COLLECTIONS, type SimScan, type SimScanOptions, simulateScan } from './sim-scan.ts'

const steady = (id: string): SimProfile => ({ id, fault: () => undefined })

const RETRY_AFTER_MS = 7_000
const RATE_LIMITED: FaultPlan = {
  http: { kind: 'http_429', retryAfter: 'numeric', seconds: RETRY_AFTER_MS / 1000 },
}
/** Rate limited on its first request only. */
const limitedOnce = (id: string): SimProfile => ({
  id,
  fault: n => (n === 1 ? RATE_LIMITED : undefined),
})

/** An unhurried run of the vulnerable twin on one steady profile. */
const UNHURRIED: SimScanOptions = {
  seed: 3,
  twin: 'vulnerable',
  profiles: [steady('p1')],
  budgetUsd: 5,
  maxDurationMs: 600_000,
}

const measured: SimScan[] = []

/** Run one scan and hold it to the invariants every simulated scan owes, whatever its schedule. */
async function scan(options: SimScanOptions): Promise<SimScan> {
  const s = await simulateScan(options)
  measured.push(s)
  s.runtime.assertClean()
  const count = (name: string): number => s.counters[name] ?? 0
  assert.equal(s.confirmedRows.length, count('kernel.confirmed'), 'SQLite rows = kernel verdicts')
  assert.equal(
    s.confirmedPersisted,
    count('kernel.confirmed'),
    'persisted metric = kernel verdicts',
  )
  assert.equal(count('finding.persist_failed'), 0)
  assert.equal(count('coding_prove.rejected.host_promise_hooks_active'), 0)
  assert.equal(count('coding_prove.rejected.sandbox_timeout'), 0)
  assert.ok(s.probesSent > 0, 'the scan reached the target')
  return s
}

/** Everything a seed decides; ids minted by the store and the kernel are random by design and absent here. */
const scheduleOf = (s: SimScan) => ({
  timers: s.runtime.trace(),
  target: s.targetRequests,
  model: s.modelRequests,
  events: s.events.map(e => `${e.atMs} ${e.kind}`),
  confirmed: s.confirmedRows,
  stopReason: s.stopReason,
})

const at = (s: SimScan, kind: string): number[] =>
  s.events.filter(e => e.kind === kind).map(e => e.atMs)

const only = <T>(items: readonly T[], what: string): T => {
  assert.equal(items.length, 1, `exactly one ${what}`)
  return items[0]!
}

/** When the engine's stop gate tripped. */
const tripOf = (s: SimScan): number =>
  only(
    s.events.filter(e => e.detail['trigger'] === 'stop_gate'),
    'stop-gate trip',
  ).atMs

describe('TP-1: the stop gate trips while three workers prove', () => {
  /** At this seed the budget runs out while worker 2 waits on the last response of its second round. */
  const spent: SimScanOptions = { ...UNHURRIED, seed: 22, budgetUsd: 0.17 }

  test('a spent budget lets the round on the wire settle, and its finding is durable', async () => {
    const s = await scan(spent)
    assert.equal(s.stopReason, 'usd_budget')
    const trip = tripOf(s)
    const landed = at(s, 'finding.verified')
    assert.equal(landed.length, 2)
    assert.ok(landed[0]! < trip && trip < landed[1]!, `one finding lands after the trip: ${landed}`)
    assert.equal(s.confirmedRows.length, 2)
    // The late finding's proof was already on the wire: it began (its first create) and sent its decisive read before
    // the trip, and nothing was admitted to the target afterwards.
    const late = only(
      s.events.filter(
        e =>
          e.kind === 'v9.option7.verify_result' &&
          e.detail['verified'] === true &&
          e.atMs === landed[1],
      ),
      'confirmed verdict after the trip',
    )
    const path = String(late.detail['targetPath'])
    const sentAt = (route: string): number => {
      const sent = s.targetRequests.find(r => r.route === route)
      assert.ok(sent !== undefined, `${route} reached the target`)
      return sent.atMs
    }
    const started = sentAt(`POST ${path.slice(0, path.lastIndexOf('/'))}`)
    const decisive = sentAt(`GET ${path}`)
    assert.ok(started < decisive && decisive < trip, `${started} < ${decisive} < ${trip}`)
    assert.ok(s.targetRequests.every(r => r.atMs < trip))
  })

  test('one seed replays one schedule; another seed is another schedule', async () => {
    const [first, again] = [await scan(spent), await scan(spent)]
    assert.deepEqual(scheduleOf(again), scheduleOf(first))
    const other = await scan({ ...spent, seed: 23 })
    assert.notDeepEqual(other.runtime.trace(), first.runtime.trace())
  })

  test('the run deadline ends the scan as a deadline, wherever it falls', async () => {
    for (const [seed, maxDurationMs] of [
      [1, 15_500], // mid-proof, with the Root's own model request timing out on the same tick
      [6, 23_000], // two findings already durable, the third proof in flight
    ] as const) {
      const s = await scan({ ...UNHURRIED, seed, maxDurationMs })
      assert.equal(s.stopReason, 'deadline', `seed ${seed}`)
      assert.ok(at(s, 'finding.verified').every(landed => landed <= tripOf(s)))
    }
  })
})

describe('TP-2: rate limits and clock jumps in virtual time', () => {
  test('a lone profile waits out exactly its Retry-After', async () => {
    const s = await scan({ ...UNHURRIED, profiles: [limitedOnce('p1')] })
    const wait = only(
      s.events.filter(e => e.kind === 'v9.option7.provider_retry_after'),
      'Retry-After wait',
    )
    assert.equal(wait.detail['waitMs'], RETRY_AFTER_MS)
    assert.equal(s.modelRequests[1]?.atMs, wait.atMs + RETRY_AFTER_MS)
    assert.equal(s.confirmedRows.length, COLLECTIONS.length)
  })

  test('with a second profile the turn fails over at once and stays there while the first cools', async () => {
    const s = await scan({ ...UNHURRIED, profiles: [limitedOnce('p1'), steady('p2')] })
    const [refused, ...rest] = s.modelRequests
    assert.equal(refused?.profileId, 'p1')
    assert.equal(only(at(s, 'v9.option7.provider_failover'), 'failover'), rest[0]?.atMs)
    assert.ok(rest.every(r => r.profileId === 'p2'))
    assert.equal(s.confirmedRows.length, COLLECTIONS.length)
  })

  test('a target 429 holds the route back for its Retry-After', async () => {
    const route = `GET ${COLLECTIONS[0]}`
    let limitedAtMs: number | null = null
    const s = await scan({
      ...UNHURRIED,
      onTargetRequest: (request, runtime) => {
        if (request.route !== route || limitedAtMs !== null) return undefined
        limitedAtMs = runtime.monotonicNow()
        return { status: 429, headers: { 'retry-after': '3' } }
      },
    })
    const next = s.targetRequests.filter(r => r.route === route)[1]
    assert.ok(limitedAtMs !== null && next !== undefined)
    assert.ok(next.atMs - limitedAtMs >= 3_000, `resent after ${next.atMs - limitedAtMs}ms`)
  })

  test('a wall-clock jump longer than a proof round expires no round', async () => {
    let jumped = false
    const s = await scan({
      ...UNHURRIED,
      onTargetRequest: (request, runtime) => {
        if (!jumped && request.route.startsWith('POST ')) {
          jumped = true
          runtime.jumpWall(120_000)
        }
        return undefined
      },
    })
    assert.ok(jumped)
    assert.equal(s.confirmedRows.length, COLLECTIONS.length)
  })
})

describe('CT-3: the hardened twin under the same schedule', () => {
  test('no finding, and every proof is refused by the kernel for the denied probe', async () => {
    const chaos = { ...UNHURRIED, profiles: [limitedOnce('p1'), steady('p2')] }
    const [vulnerable, hardened] = [await scan(chaos), await scan({ ...chaos, twin: 'hardened' })]
    assert.equal(vulnerable.confirmedRows.length, COLLECTIONS.length, 'the schedule can confirm')
    assert.deepEqual(hardened.confirmedRows, [])
    assert.equal(
      hardened.counters['kernel.rejected.probe_not_ok_or_empty_data'],
      COLLECTIONS.length,
    )
  })
})

describe('CT-4: the harness catches what it claims to', () => {
  /** A scan whose first target request runs `plant` once. */
  const planted = (plant: (runtime: SimRuntime) => void): Promise<SimScan> => {
    let done = false
    return simulateScan({
      ...UNHURRIED,
      onTargetRequest: (_request, runtime) => {
        if (!done) plant(runtime)
        done = true
        return undefined
      },
    })
  }

  test('an undisposed deadline is a leak', async () => {
    const s = await planted(runtime => void runtime.deadline(3_600_000))
    assert.deepEqual(s.runtime.leaks(), { timers: 1, deadlines: 1 })
    assert.throws(() => s.runtime.assertClean(), /inv:no_leak.*deadline=1/)
  })

  test('a raw setTimeout is foreign async', async () => {
    let raw: NodeJS.Timeout | undefined
    const s = await planted(() => void (raw = setTimeout(() => {}, 60_000)))
    clearTimeout(raw)
    assert.throws(() => s.runtime.assertClean(), /sim:foreign_async/)
  })

  test('an unplanted scan leaves nothing behind', async () => {
    const before = process.getActiveResourcesInfo()
    await scan(UNHURRIED)
    assert.deepEqual(resourceDelta(before, process.getActiveResourcesInfo()), [])
  })
})

test('throughput of the measured scans', (t: TestContext) => {
  const mean = (of: (s: SimScan) => number): number =>
    measured.reduce((sum, s) => sum + of(s), 0) / measured.length
  const realMs = mean(s => s.elapsedRealMs)
  const perCore = 60_000 / realMs
  t.diagnostic(
    `${measured.length} scans: ${realMs.toFixed(0)}ms real for ${mean(s => s.elapsedVirtualMs).toFixed(0)}ms virtual ` +
      `per scan; ${perCore.toFixed(0)} scans/min on one core, ${(perCore * 16).toFixed(0)} projected on 16`,
  )
})
