/**
 * Deterministic simulation of whole multi-worker scans (`sim-scan.ts`: the real store, broker, engine, prove host and
 * confirmation kernel in virtual time). Each case is the scan-level form of a race or outage that wall-clock suites can
 * only sample: a stop gate tripping mid-proof, provider and target rate limits, a wall-clock jump, and the clean twin of
 * the same schedule. The last cases prove the harness itself catches what it claims to, and that a failing toy world
 * shrinks to a `ksim2_` token which replays that world or is refused; `dst-vertical-slice-ksim2.test.ts` does the same
 * over whole scans.
 */
import assert from 'node:assert/strict'
import { open, stat } from 'node:fs/promises'
import { describe, test, type TestContext } from 'node:test'
import { resourceDelta } from '../../scripts/lib/resource-delta.mts'
import OpenAI from 'openai'
import type { FaultPlan } from '../../scripts/lib/synth-llm/types.ts'
import { runSettleGraceMs } from '../../src/server/core/budgets/run-safety-budgets-deadline.ts'
import type { SimProfile } from './sim-provider.ts'
import { createSimRuntime, type SimRuntime } from './sim-runtime.ts'
import {
  assertSound,
  COLLECTIONS,
  type SimScan,
  type SimScanOptions,
  simulateScan,
} from './sim-scan.ts'
import {
  check,
  type ChoiceOverride,
  crc32c,
  decodeAnyReplayToken,
  decodeReplayTokenV2,
  encodeReplayToken,
  encodeReplayTokenV2,
  ReplayTokenError,
  runStatefulSim,
  type SimIdentity,
  simIdentityOf,
  type SimReport,
  type SimTrace,
  type StatefulModel,
} from './stateful-sim.ts'

const steady = (id: string): SimProfile => ({ id, fault: () => undefined })

const RETRY_AFTER_MS = 7_000
const RATE_LIMITED: FaultPlan = {
  http: { kind: 'http_429', retryAfter: 'numeric', seconds: RETRY_AFTER_MS / 1000 },
}
/** Rate limited on its first `times` requests only. */
const limited = (id: string, times: number): SimProfile => ({
  id,
  fault: n => (n <= times ? RATE_LIMITED : undefined),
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
  assertSound(s)
  return s
}

/** One scan of `options`, run by the first case that asks for it and shared with later cases that only read it. */
const sharedScan = (options: SimScanOptions): (() => Promise<SimScan>) => {
  let run: Promise<SimScan> | undefined
  return () => (run ??= scan(options))
}

/** The first profile is rate limited once and the second is steady. */
const FAILOVER: SimScanOptions = { ...UNHURRIED, profiles: [limited('p1', 2), steady('p2')] }
const failoverScan = sharedScan(FAILOVER)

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

describe('the budget or the deadline ends a scan while three workers prove', () => {
  /**
   * The first reply needs its whole output ceiling set aside ($0.256). Later ones get the ceiling that what is left pays for,
   * down to the length of a reply ($0.02): the thirteenth is the last that fits.
   */
  const spent: SimScanOptions = { ...UNHURRIED, seed: 17, budgetUsd: 0.27 }
  const spentScan = sharedScan(spent)
  const otherScan = sharedScan({ ...spent, seed: 1 })

  test('a spent budget lets the round on the wire settle, and its finding is durable', async () => {
    const s = await spentScan()
    assert.equal(s.stopReason, 'usd_budget')
    const trip = tripOf(s)
    const lastReplyAsked = Math.max(...s.modelRequests.map(r => r.atMs))
    const landed = at(s, 'finding.verified')
    assert.ok(landed.at(-1)! > lastReplyAsked, `a finding lands after the last reply: ${landed}`)
    assert.ok(landed.at(-1)! <= trip, 'the scan ends once the proofs on the wire settled')
    assert.equal(s.confirmedRows.length, landed.length)
  })

  test('a scan that reaches its budget ends complete below it, says so, and cuts no proof short', async () => {
    for (const s of [await spentScan(), await otherScan()]) {
      assert.equal(s.persisted.runStatus, 'complete')
      assert.deepEqual(at(s, 'run.budget_paused'), [])
      const stopped = only(at(s, 'run.main_part_stopped_at_budget'), 'stop of the main part')
      assert.ok(stopped >= tripOf(s))
      const { detail } = s.persisted.events.find(e => e.kind === 'run.main_part_stopped_at_budget')!
      assert.equal(Number(detail['spentUsd']).toFixed(2), '0.26')
      assert.ok(Number(detail['spentUsd']) + Number(detail['reservedUsd']) <= spent.budgetUsd)
      const begun = new Set(
        s.targetRequests.filter(r => r.route.startsWith('POST ')).map(r => r.route),
      )
      assert.ok(begun.size > 1)
      assert.equal(s.confirmedRows.length, begun.size, 'every proof that began was finished')
    }
  })

  test('a budget that does not pay for the first call ends the scan with what it would have needed', async () => {
    const s = await simulateScan({ ...spent, budgetUsd: 0.2 })
    assert.equal(s.modelRequests.length, 0)
    const endOf = ({ persisted }: SimScan): string =>
      persisted.events.find(e => e.kind === 'run.main_part_stopped_at_budget')!.message
    const message = endOf(s)
    assert.match(message, /\$0\.00 of \$0\.20 spent\) before anything was judged or reported\./)
    assert.match(message, /budget of \$0\.20 is too small for \S+: a scan needs about \$0\.\d\d /)
    assert.match(endOf(await spentScan()), /The rest is kept to judge what it found\.$/)
  })

  test('one seed replays one schedule; another seed is another schedule', async () => {
    // `again` is always a fresh run, so the comparison is between two independent scans.
    const [first, again] = [await spentScan(), await scan(spent)]
    assert.deepEqual(scheduleOf(again), scheduleOf(first))
    const other = await otherScan()
    assert.notDeepEqual(other.runtime.trace(), first.runtime.trace())
  })

  test('the run deadline ends the scan as a deadline, wherever it falls', async () => {
    // A hard abort never cancels a request already on the wire (its write must stay on the record), so the expired
    // grace of the first case is sampled where the drain sees that last hop end.
    for (const { seed, maxDurationMs, afterTrip } of [
      { seed: 1, maxDurationMs: 7_800, afterTrip: 'grace_expired' }, // mid-proof, too far from its end to settle
      { seed: 6, maxDurationMs: 9_600, afterTrip: 'lands' }, // two findings durable, the third proof in flight
    ] as const) {
      const s = await scan({ ...UNHURRIED, seed, maxDurationMs })
      assert.equal(s.stopReason, 'deadline', `seed ${seed}`)
      const trip = tripOf(s)
      const landed = at(s, 'finding.verified')
      const graceEnd = trip + runSettleGraceMs(maxDurationMs)
      assert.ok(
        landed.every(ms => ms <= graceEnd),
        `seed ${seed}: ${landed} within ${graceEnd}`,
      )
      assert.equal(landed.filter(ms => ms > trip).length, afterTrip === 'lands' ? 1 : 0)
      const expired = s.counters['coding_swarm.deadline_settle.grace_expired']
      assert.equal(expired, afterTrip === 'grace_expired' ? 1 : undefined, `seed ${seed}`)
    }
  })
})

describe('TP-2: rate limits and clock jumps in virtual time', () => {
  test('a lone profile waits out exactly its Retry-After', async () => {
    const s = await scan({ ...UNHURRIED, profiles: [limited('p1', 1)] })
    const wait = only(
      s.events.filter(e => e.kind === 'v9.option7.provider_retry_after'),
      'Retry-After wait',
    )
    assert.equal(wait.detail['waitMs'], RETRY_AFTER_MS)
    assert.equal(s.modelRequests[1]?.atMs, wait.atMs + RETRY_AFTER_MS)
    assert.equal(s.confirmedRows.length, COLLECTIONS.length)
  })

  test('with a second profile the turn retries once, fails over and stays there while the first cools', async () => {
    const s = await failoverScan()
    const [refused, retried, ...rest] = s.modelRequests
    assert.deepEqual([refused?.profileId, retried?.profileId], ['p1', 'p1'])
    const wait = only(at(s, 'v9.option7.provider_peak_load_retry'), 'retry wait')
    assert.equal(retried?.atMs, wait + RETRY_AFTER_MS)
    assert.equal(only(at(s, 'v9.option7.provider_failover'), 'failover'), rest[0]?.atMs)
    assert.ok(rest.every(r => r.profileId === 'p2'))
    assert.equal(s.confirmedRows.length, COLLECTIONS.length)
  })

  test('a target 429 holds the route back for its Retry-After', async () => {
    const route = `GET ${COLLECTIONS[0]}/`
    let limitedAtMs: number | null = null
    const s = await scan({
      ...UNHURRIED,
      onTargetRequest: (request, runtime) => {
        if (!request.route.startsWith(route) || limitedAtMs !== null) return undefined
        limitedAtMs = runtime.monotonicNow()
        return { status: 429, headers: { 'retry-after': '3' } }
      },
    })
    const next = s.targetRequests.filter(r => r.route.startsWith(route))[1]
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
    const vulnerable = await failoverScan()
    const hardened = await scan({ ...FAILOVER, twin: 'hardened' })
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

  test('a file call settles before the next event-loop turn, and one that cannot is refused', async () => {
    const first = await createSimRuntime(1).run(() =>
      Promise.race([
        new Promise(resolve => setImmediate(resolve, 'turn')),
        stat('.').then(() => 'file'),
      ]),
    )
    assert.equal(first, 'file')
    const opened = createSimRuntime(1).run(() => open('.'))
    await assert.rejects(opened, /sim:foreign_async.*open/)
  })

  test('a host slower than the request window times out no model request', async () => {
    const client = new OpenAI({
      ...{
        apiKey: 'sk-sim',
        baseURL: 'https://models.kovo-sim.example',
        maxRetries: 0,
        timeout: 1,
      },
      fetch: async (_url, init) => {
        const slowUntil = performance.now() + 20
        while (performance.now() < slowUntil) await new Promise(resolve => setImmediate(resolve))
        init?.signal?.throwIfAborted()
        return Response.json({ data: [] })
      },
    })
    assert.equal((await client.get('/models').asResponse()).status, 200)
  })

  test('an unplanted scan leaves nothing behind', async () => {
    const before = process.getActiveResourcesInfo()
    await scan(UNHURRIED)
    assert.deepEqual(resourceDelta(before, process.getActiveResourcesInfo()), [])
  })
})

/** A world of keyed choices with a planted bug: it fails once `latency\0…\0slow >= 3` meets `fault.x`. */
interface ToyWorld {
  readonly draw: (key: string, seeded: number) => number
  readonly drawn: Map<string, number>
}
const SLOW = 'latency\0a\x001\x000\0slow'
const FAULT = 'latency\0a\x001\x000\0fault.x'
const NOISE = Array.from({ length: 6 }, (_, i) => `target\0b\0${i}\x000\0latency`)

const toyModel = (config: unknown = { app: 'toy', limit: 3 }): StatefulModel<ToyWorld> => ({
  name: 'toy-world',
  worldConfig: config,
  actions: [
    { name: 'idle', run: () => {} },
    {
      name: 'request',
      run: ({ draw }) => {
        for (const key of NOISE) draw(key, 5)
        const slow = draw(SLOW, 9)
        const fault = draw(FAULT, 1)
        check(!(slow >= 3 && fault === 1), 'inv:planted_slow_fault', () => `slow=${slow}`)
      },
    },
  ],
  setup: replay => {
    const drawn = new Map<string, number>()
    const draw = (key: string, seeded: number): number => {
      const value = replay === undefined ? seeded : Math.min(replay.forced.get(key) ?? 0, 9)
      drawn.set(key, value)
      return value
    }
    return { draw, drawn }
  },
  teardown: () => {},
  invariants: () => {},
  overridesOf: ({ drawn }) =>
    [...drawn].filter(([, v]) => v !== 0).map(([key, value]) => ({ key, value })),
})

const SEARCH = { seed: 7n, trials: 20, stepsPerTrial: 6 } as const

const identityOf = <W>(model: StatefulModel<W>): SimIdentity => {
  const id = simIdentityOf(model)
  assert.ok(id !== null)
  return id
}

function assertFailed(report: SimReport): asserts report is Extract<SimReport, { kind: 'failed' }> {
  assert.equal(report.kind, 'failed')
}

describe('ksim2: one token replays the steps and the world', () => {
  const id = identityOf(toyModel())
  const trace: SimTrace = {
    seed: 0xffff_ffff_ffff_ffffn,
    steps: [{ actionId: 3, choices: [0, 300], schedulePicks: [2] }],
    // Canonical order is by key bytes: U+FF5E sorts before U+1F600 in UTF-8, after it in UTF-16.
    overrides: [
      { key: 'latency\0a', value: 1 },
      { key: 'latency\0\uff5e', value: 0xffff_ffff },
      { key: 'latency\0\u{1f600}', value: 128 },
    ],
  }
  const token = encodeReplayTokenV2(trace, id)
  /** `token` with its body rewritten behind a freshly valid CRC-32C. */
  const reCrc = (mutate: (body: Buffer) => Buffer): string => {
    const body = mutate(Buffer.from(token.slice('ksim2_'.length), 'base64url').subarray(0, -4))
    const crc = Buffer.alloc(4)
    crc.writeUInt32BE(crc32c(body))
    return `ksim2_${Buffer.concat([body, crc]).toString('base64url')}`
  }
  /** A body holding no steps and exactly `overrides`, in the given order. */
  const withOverrides = (overrides: readonly (readonly [Buffer, number])[]): string =>
    reCrc(body =>
      Buffer.concat([
        body.subarray(0, 29),
        Buffer.from([0, overrides.length]),
        ...overrides.flatMap(([key, value]) => [
          Buffer.from([key.length]),
          key,
          Buffer.from([value]),
        ]),
      ]),
    )

  test('round-trips, and encodes overrides in one canonical order', () => {
    assert.match(token, /^ksim2_[A-Za-z0-9_-]+$/)
    assert.deepEqual(decodeReplayTokenV2(token, id), trace)
    const shuffled = { ...trace, overrides: [...trace.overrides!].reverse() }
    assert.equal(encodeReplayTokenV2(shuffled, id), token)
    assert.deepEqual(decodeAnyReplayToken(token, id), trace)
  })

  test('the identity covers the model, its actions and the config, not key order', () => {
    const { modelIdHash, worldConfigHash } = id
    const reordered = identityOf(toyModel({ limit: 3, app: 'toy' }))
    assert.deepEqual(reordered, id)
    const renamed = identityOf({ ...toyModel(), name: 'other' })
    assert.notDeepEqual(renamed.modelIdHash, modelIdHash)
    const fewerActions = identityOf({ ...toyModel(), actions: toyModel().actions.slice(1) })
    assert.notDeepEqual(fewerActions.modelIdHash, modelIdHash)
    assert.notDeepEqual(identityOf(toyModel({ limit: 4 })).worldConfigHash, worldConfigHash)
    for (const lossy of [new Map([[1, 2]]), { at: NaN }, { fn: () => 0 }, { missing: undefined }])
      assert.throws(() => simIdentityOf(toyModel(lossy)), TypeError)
    const { worldConfig: _, ...undeclared } = toyModel()
    assert.throws(() => simIdentityOf(undeclared), /overridesOf but no worldConfig/)
  })

  test('refuses another model, another config and the wrong token version', () => {
    const other = Buffer.alloc(8)
    assert.throws(() => decodeReplayTokenV2(token, { ...id, modelIdHash: other }), /model hash/)
    assert.throws(
      () => decodeReplayTokenV2(token, { ...id, worldConfigHash: other }),
      /config hash/,
    )
    const v1 = encodeReplayToken({ seed: 1n, steps: [] })
    assert.throws(() => decodeAnyReplayToken(v1, id), ReplayTokenError)
    assert.throws(() => decodeAnyReplayToken(token, null), /no worldConfig/)
    assert.deepEqual(decodeAnyReplayToken(v1, null), { seed: 1n, steps: [] })
    assert.throws(() => encodeReplayToken(trace), /cannot carry choice overrides/)
  })

  test('refuses corrupted and non-canonical tokens', () => {
    const [a, b] = [Buffer.from('a'), Buffer.from('b')]
    assert.equal(
      decodeReplayTokenV2(
        reCrc(body => body),
        id,
      ).steps.length,
      1,
    )
    const decoded = decodeReplayTokenV2(
      withOverrides([
        [a, 1],
        [b, 1],
      ]),
      id,
    )
    assert.equal(decoded.overrides?.length, 2)
    const flipped = `${token.slice(0, 40)}${token[40] === 'A' ? 'B' : 'A'}${token.slice(41)}`
    const order = /canonical order/
    for (const [bad, why] of [
      [flipped, /CRC-32C/],
      [token.slice(0, -3), ReplayTokenError],
      [token.replace('ksim2_', 'ksim1_'), /prefix/],
      [
        withOverrides([
          [b, 1],
          [a, 1],
        ]),
        order,
      ],
      [
        withOverrides([
          [a, 1],
          [a, 1],
        ]),
        order,
      ],
      [withOverrides([[a, 0]]), /value 0/],
      [withOverrides([[Buffer.from([0xc3, 0x28]), 1]]), /not UTF-8/],
      [reCrc(body => Buffer.concat([body, Buffer.from([0])])), /trailing/],
      [reCrc(body => body.subarray(0, -1)), /truncated/],
      // An overlong zero for the override count.
      [
        reCrc(body => Buffer.concat([body.subarray(0, 29), Buffer.from([0, 0x80, 0])])),
        /canonical/,
      ],
    ] as const)
      assert.throws(() => decodeReplayTokenV2(bad, id), why)
    const encode = (overrides: ChoiceOverride[]) => () =>
      encodeReplayTokenV2({ ...trace, overrides }, id)
    assert.throws(encode([{ key: 'a', value: 0 }]), RangeError)
    assert.throws(encode([{ key: '\ud800', value: 1 }]), RangeError)
    assert.throws(
      encode([
        { key: 'a', value: 1 },
        { key: 'a', value: 2 },
      ]),
      /duplicate/,
    )
  })

  test('steps and overrides shrink together, and the token replays the shrunk world', async () => {
    const report = await runStatefulSim(toyModel(), { ...SEARCH, replay: null })
    assertFailed(report)
    assert.deepEqual(report.trace.steps, [{ actionId: 1, choices: [], schedulePicks: [] }])
    assert.deepEqual(report.trace.overrides, [
      { key: FAULT, value: 1 },
      { key: SLOW, value: 3 },
    ])
    const again = await runStatefulSim(toyModel(), { ...SEARCH, replay: report.token })
    assertFailed(again)
    assert.deepEqual([again.origin, again.token], [report.origin, report.token])
  })

  test('a token whose override the world no longer draws is refused, passing or failing', async () => {
    const steps = [{ actionId: 1, choices: [], schedulePicks: [] }]
    const replay = (overrides: ChoiceOverride[]) =>
      runStatefulSim(toyModel(), {
        ...SEARCH,
        replay: encodeReplayTokenV2({ seed: 1n, steps, overrides }, id),
      })
    const stale = { message: /^sim:stale_override/ }
    const failing = [
      { key: SLOW, value: 3 },
      { key: FAULT, value: 1 },
    ]
    assert.equal((await replay(failing)).kind, 'failed')
    assert.equal((await replay([{ key: SLOW, value: 3 }])).kind, 'passed')
    await assert.rejects(replay([...failing, { key: 'latency\0gone', value: 1 }]), stale)
    await assert.rejects(replay([{ key: 'latency\0gone', value: 1 }]), stale)
    // Drawn, but clamped to its bound.
    await assert.rejects(replay([{ key: SLOW, value: 10 }]), stale)
  })
})

test('throughput of the measured scans', (t: TestContext) => {
  const [cold, ...warm] = measured
  assert.ok(cold !== undefined && warm.length > 0)
  const mean = (of: (s: SimScan) => number): number =>
    warm.reduce((sum, s) => sum + of(s), 0) / warm.length
  const realMs = mean(s => s.elapsedRealMs)
  const perCore = 60_000 / realMs
  t.diagnostic(`cold scan (first in the process): ${cold.elapsedRealMs.toFixed(0)}ms real`)
  t.diagnostic(
    `${warm.length} warm scans: ${realMs.toFixed(0)}ms real for ${mean(s => s.elapsedVirtualMs).toFixed(0)}ms virtual ` +
      `per scan; ${perCore.toFixed(0)} scans/min on one core, ${(perCore * 16).toFixed(0)} projected on 16`,
  )
  const turns = mean(s => s.runtime.stats().turns)
  t.diagnostic(
    `per warm scan: ${mean(s => s.runtime.stats().settles).toFixed(0)} settles, ${turns.toFixed(0)} turns ` +
      `(${mean(s => s.runtime.stats().busyTurns).toFixed(0)} busy, ` +
      `${mean(s => s.runtime.stats().idleTailTurns).toFixed(0)} idle tail), ` +
      `${mean(s => s.runtime.stats().settleRealMs).toFixed(0)}ms inside settle`,
  )
})
