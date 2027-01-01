/**
 * Tests-only machines take the slow test files of a merge gate (tests-only-work.mts, gate-shard-balance.mts
 * `leftForMachines`): on a fake clock (helpers/fake-clock-gate.ts), then in a real gate over a scripted ssh
 * (helpers/mac-gate-rig.ts).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import { createBatchDispatch } from '../scripts/lib/gate-batch-dispatch.mts'
import {
  fewestShards,
  type HeldMachines,
  planDynamicShards,
  predictedWallMs,
} from '../scripts/lib/gate-shard-balance.mts'
import { paysNow } from '../scripts/lib/tests-only-work.mts'
import { type FakeGate, fakeClockGate } from './helpers/fake-clock-gate.ts'
import { type GateNodeScript, macGateRig } from './helpers/mac-gate-rig.ts'
import {
  LINUX,
  MAC,
  MAC_PROBE,
  type NodeScript,
  PRIMARY,
  ranOn,
} from './helpers/tests-only-fanout-rig.ts'

const sum = (files: readonly string[], seconds: ReadonlyMap<string, number>) =>
  files.reduce((s, f) => s + (seconds.get(f) ?? 0), 0)

describe('the longest work that pays', () => {
  const LONG = 'tests/long.test.ts'
  const SHORT = 'tests/short.test.ts'
  const seconds = (f: string) => (f === LONG ? 40 : f === SHORT ? 2 : 1)
  const msOf = (f: string) => seconds(f) * 1000
  /** `rest` one-second files stand before a short and a long one; two pool shards and the machine have 4 slots each. */
  const queue = (rest: number) =>
    createBatchDispatch(
      [],
      [Array.from({ length: rest }, (_, i) => `tests/r${i}.test.ts`), [SHORT], [LONG]],
      async () => true,
    )
  const take = (d: ReturnType<typeof queue>, may = (_: string) => true, held: string[] = []) => {
    const now = { queued: d.pending(), pool: [4, 4], own: 4, others: [], msOf }
    return d.takeLongest(may, paysNow(now, held), msOf)
  }

  test('early in the gate: the longest file, wherever it is queued', () => {
    assert.deepEqual(take(queue(1200)), [LONG])
  })

  test('near the end: the long file is refused, a short one is given, then nothing', () => {
    // 60 s of work is left: the long file fits once, not twice.
    const d = queue(720)
    const got = take(d) ?? []
    assert.ok(got.length > 0 && !got.includes(LONG))
    assert.equal(got[0], SHORT)
    assert.ok(d.pending().flat().includes(LONG), 'it stays queued for a pool shard')
    const last = createBatchDispatch([], [['tests/r0.test.ts'], [SHORT]], async () => true)
    assert.equal(take(last), null)
  })

  test('a file it may not run is passed over', () => {
    assert.equal(take(queue(1200), f => f !== LONG)?.[0], SHORT)
  })

  test('after a long file it gets only what leaves time for the second run of that file', () => {
    assert.equal(take(queue(0), f => f === SHORT)?.[0], SHORT, 'a pool shard needs 40 s anyway')
    assert.equal(
      take(queue(0), f => f === SHORT, [LONG]),
      null,
    )
  })

  test('no pool shard pulls: nothing', () => {
    const d = queue(1200)
    const now = { queued: d.pending(), pool: [], own: 4, others: [], msOf }
    assert.equal(
      d.takeLongest(() => true, paysNow(now, []), msOf),
      null,
    )
  })
})

describe('a gate on a fake clock', () => {
  /** 20 slow files, 60 middling and 1600 short ones; every tenth needs a pool node. */
  const seconds = new Map(
    Array.from({ length: 1680 }, (_, i): [string, number] => [
      `tests/s${i}.test.ts`,
      i < 20 ? 20 + i : i < 80 ? 6 + (i % 10) : 0.5 + (i % 7) / 4,
    ]),
  )
  const may = (f: string) => !/0\.test\.ts$/.test(f)
  const gate = (o: Partial<FakeGate>) => {
    const g = fakeClockGate({ seconds, pool: [4, 4, 4], machines: [4, 4], may, ...o })
    assert.deepEqual(
      [...g.onPool, ...g.onMachines].sort(),
      [...seconds.keys()].sort(),
      'exact cover',
    )
    assert.equal(g.queued, 0)
    assert.ok(g.onMachines.every(may))
    return g
  }
  const alone = gate({ machines: [] })
  const slow = [...seconds.keys()].filter(f => may(f) && (seconds.get(f) ?? 0) >= 20)
  const longest = Math.max(...seconds.values())

  test('held machines start with the slowest files they may run, and the gate gets shorter', () => {
    const g = gate({})
    const heads = g.plan.heads.flatMap(h => h.files)
    assert.ok(
      slow.every(f => !heads.includes(f)),
      'no slow file they may run is fixed to a pool shard',
    )
    const slowest = slow.toSorted((a, b) => (seconds.get(b) ?? 0) - (seconds.get(a) ?? 0))
    assert.equal(g.given[0]?.[0], slowest[0])
    assert.ok(g.seconds < alone.seconds)
    assert.ok(sum(g.onMachines, seconds) > sum([...seconds.keys()], seconds) / 4)
  })

  test('they were held for the plan and never run anything: the gate is as long as without them', () => {
    const g = gate({ stayAway: true })
    assert.ok(Math.abs(g.seconds - alone.seconds) < alone.seconds / 20, `${g.seconds}`)
  })

  test('a machine leaves its slow files open: the gate is no longer than without machines', () => {
    const g = gate({ leavesOpen: f => slow.includes(f) })
    assert.ok(slow.every(f => g.onPool.includes(f)))
    assert.ok(g.seconds <= alone.seconds, `${g.seconds} > ${alone.seconds}`)
  })

  test('the machines are lost with slow files open: the pool runs them, once each', () => {
    const g = gate({ lostAt: 30 })
    assert.deepEqual(g.onMachines, [])
    // They were at the head of the queue again 30 s into the gate.
    assert.ok(g.seconds <= alone.seconds + longest, `${g.seconds} > ${alone.seconds}`)
  })

  test('no machine is free: the plan is the one of a pool alone', () => {
    const { heads, batches } = alone.plan
    assert.deepEqual(gate({ machines: [] }).plan, alone.plan)
    assert.ok(slow.some(f => heads.some(h => h.files.includes(f))))
    assert.ok(batches.length > 0)
  })
})

describe('fewer pool shards beside machines', () => {
  const seed = new URL('../scripts/fast-test-timings.json', import.meta.url)
  const { files: recorded } = JSON.parse(readFileSync(seed, 'utf8')) as {
    files: Record<string, number>
  }
  const timings = new Map(Object.entries(recorded))
  const files = [...timings.keys()]
  const seconds = new Map(files.map(f => [f, (timings.get(f) ?? 0) / 1000]))
  const may = (f: string) => !f.startsWith('tests/ui/')
  const work = { files, timings, poolMs: 0 }
  /** Measured: a pool shard runs 12 minutes of standard test time per minute, a machine 9. */
  const pool = [12, 12, 12, 12]
  const held = (n: number): HeldMachines => ({
    capacities: Array.from({ length: n }, () => 9),
    may,
  })
  const alone = predictedWallMs(work, pool, null)
  const aloneRun = fakeClockGate({ seconds, pool, machines: [], may }).seconds

  test('the recorded times of this repository: the more machines, the fewer shards, and never a longer gate', t => {
    t.diagnostic(
      `machines=0 shards=${pool.length} predicted_s=${Math.round(alone / 1000)} replayed_s=${Math.round(aloneRun)}`,
    )
    const parts = [2, 4, 7].map(n => {
      const fewest = fewestShards(work, pool, held(n))
      const left = pool.slice(0, fewest)
      const wall = predictedWallMs(work, left, held(n))
      const machines = held(n).capacities
      const g = fakeClockGate({ seconds, pool: left, machines, may, backAfter: 40 })
      t.diagnostic(
        `machines=${n} shards=${fewest} predicted_s=${Math.round(wall / 1000)} replayed_s=${Math.round(g.seconds)}`,
      )
      assert.ok(wall <= alone)
      assert.ok(g.seconds <= aloneRun * 1.05, `${n}: ${g.seconds} > ${aloneRun}`)
      assert.deepEqual([...g.onPool, ...g.onMachines].sort(), [...files].sort(), 'exact cover')
      if (fewest > 1) assert.ok(predictedWallMs(work, pool.slice(0, fewest - 1), held(n)) > alone)
      return fewest
    })
    assert.deepEqual(
      parts,
      parts.toSorted((a, b) => b - a),
    )
    assert.ok(parts.at(-1)! < pool.length)
  })

  test('work they may not run keeps its pool shards', () => {
    assert.equal(fewestShards(work, pool, { ...held(7), may: () => false }), pool.length)
    const allMs = files.reduce((ms, f) => ms + (timings.get(f) ?? 0), 0)
    assert.ok(fewestShards({ ...work, poolMs: 3 * allMs }, pool, held(7)) > 2)
  })

  test('no machine: the plan never changes', () => {
    const ms = [9, 8, 7, 6, 5, 4, 3, 2, 1, 1, 1, 1]
    const f = (i: number) => `tests/p${i}.test.ts`
    const plan = planDynamicShards(
      ms.map((_, i) => f(i)),
      [2, 1],
      new Map(ms.map((s, i) => [f(i), s * 1000])),
      1000,
    )
    const lists = (...is: number[][]) => is.map(l => l.map(f))
    const [one, two] = lists([0, 2], [1])
    assert.deepEqual(plan, {
      heads: [
        { files: one, expectedMs: 17_000 },
        { files: two, expectedMs: 8_000 },
      ],
      batches: lists([3], [4], [5], [6], [7], [10, 11], [8, 9]),
      preloadMs: 1000,
    })
  })
})

describe('one more machine never asks for more pool shards', () => {
  const may = () => true
  const held = (capacities: readonly number[]): HeldMachines => ({ capacities, may })
  const pool = [22, 20, 18, 16]
  const macs = [10, 10, 10, 10, 10, 12, 12]
  const workOf = (secs: readonly number[], poolMs = 0) => {
    const timings = new Map(secs.map((s, i) => [`tests/w${i}.test.ts`, s * 1000]))
    return { files: [...timings.keys()], timings, poolMs }
  }
  const times = (n: number, each: number) => Array.from({ length: n }, () => each)
  /** `slow`, then equal short files up to `n` files of `total` seconds. */
  const shape = (n: number, total: number, slow: readonly number[]) => {
    const rest = n - slow.length
    return workOf([...slow, ...times(rest, (total - slow.reduce((a, b) => a + b, 0)) / rest)])
  }
  /** Files just short enough for a machine beside four of them are too long beside five. */
  const gates = {
    515: shape(515, 3864, [89, ...times(50, 34), ...times(20, 17)]),
    394: shape(394, 1678, [52, ...times(42, 25.9), ...times(6, 7.3), ...times(33, 6)]),
  }

  for (const [name, work] of Object.entries(gates))
    test(`a small gate of ${name} files: 4, 5 and 7 machines`, t => {
      const seen = [4, 5, 7].map(n => {
        const beside = held(macs.slice(0, n))
        const shards = fewestShards(work, pool, beside)
        const wall = predictedWallMs(work, pool.slice(0, 1), beside)
        const seconds = new Map([...work.timings].map(([f, ms]) => [f, ms / 1000]))
        const machines = beside.capacities
        const g = fakeClockGate({ seconds, pool: pool.slice(0, shards), machines, may })
        t.diagnostic(
          `machines=${n} shards=${shards} one_shard_s=${(wall / 1000).toFixed(1)} replayed_s=${g.seconds.toFixed(1)}`,
        )
        return { shards, wall }
      })
      assert.deepEqual(
        seen.map(s => s.shards),
        [1, 1, 1],
      )
      assert.ok(seen.every((s, i) => i === 0 || s.wall <= (seen[i - 1]?.wall ?? 0)))
    })

  test('a larger machine beside a smaller one: the smaller one alone stays a choice', () => {
    // 107 equal files may run on a machine of 10 cores beside 22, and on none of 12.
    const work = workOf(times(107, 10))
    const one = predictedWallMs(work, [22], held([10]))
    assert.ok(one < predictedWallMs(work, [22], null))
    assert.ok(one < predictedWallMs(work, [22], held([12])))
    assert.equal(predictedWallMs(work, [22], held([10, 12])), one)
  })

  test('generated gates: a machine more never raises the wall time nor the shards', () => {
    let seed = 1
    const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647
    let helped = 0
    for (let i = 0; i < 48; i++) {
      const longest = 10 + 80 * random()
      const skew = 1 + 5 * random()
      const secs = Array.from(
        { length: 60 + Math.floor(700 * random()) },
        () => 0.3 + longest * random() ** skew,
      )
      const work = workOf(secs, i % 3 === 0 ? 200_000 * random() : 0)
      const order = macs.toSorted(() => random() - 0.5)
      const alone = predictedWallMs(work, pool, null)
      let wall = pool.map((_, k) => predictedWallMs(work, pool.slice(0, k + 1), null))
      assert.deepEqual(
        pool.map((_, k) => predictedWallMs(work, pool.slice(0, k + 1), held([]))),
        wall,
      )
      let shards = pool.length
      for (let n = 1; n <= order.length; n++) {
        const beside = held(order.slice(0, n))
        const next = pool.map((_, k) => predictedWallMs(work, pool.slice(0, k + 1), beside))
        // The same cores added in another order may differ in the last bit.
        for (const [k, ms] of next.entries())
          assert.ok(ms <= (wall[k] ?? 0) * (1 + 1e-12), `gate ${i}, ${n} machines, ${k + 1} shards`)
        const fewest = fewestShards(work, pool, beside)
        assert.ok(fewest <= shards, `gate ${i}: ${fewest} > ${shards} shards beside ${n}`)
        if (fewest < shards) helped++
        wall = next
        shards = fewest
      }
      assert.ok((wall.at(-1) ?? Infinity) <= alone)
    }
    assert.ok(helped > 0)
  })

  test('no machine: the longest file, or all work over all cores', () => {
    const work = workOf([...times(100, 10), 30], 52_000)
    assert.equal(predictedWallMs(work, [20, 10], null), 1_082_000 / 30)
    assert.equal(predictedWallMs(work, [40, 10], null), 30_000)
  })
})

describe('a real gate that plans itself', { concurrency: 4 }, () => {
  const files = Array.from({ length: 120 }, (_, i) => `tests/g${i}.test.ts`)
  const SLOW = files.slice(40, 44)
  const seconds = Object.fromEntries(files.map(f => [f, SLOW.includes(f) ? 12 : 10]))
  const CORES_8 = '0.00 0.00 8 67108864 67108864 1 1 1 0'
  const PROBES = { [PRIMARY]: CORES_8, [LINUX]: CORES_8 }
  const rigOf = (t: TestContext, o: Parameters<typeof macGateRig>[1] = {}) =>
    macGateRig(t, { ...o, files, probes: { ...PROBES, ...o.probes } })
  const run = async (
    rig: ReturnType<typeof macGateRig>,
    script: Readonly<Record<string, NodeScript | GateNodeScript>> = {},
  ) => {
    const g = await rig.gate(script, { heads: [], batches: [files], ownPlan: true, seconds })
    assert.deepEqual([g.r.ok, g.r.unavailable], [true, false], `${g.log}\n${g.stderr}`)
    assert.ok(g.planned)
    const runs = [...g.log.matchAll(/^MAC_PROVEN node=\S+ files=(\S+)$/gm)]
    const proven = runs.flatMap(([, list = '']) => list.split(','))
    const macs = proven.filter(f => f !== '-')
    const pool = [...ranOn(g.runs, PRIMARY), ...ranOn(g.runs, LINUX)]
    assert.deepEqual([...macs, ...pool].sort(), [...files].sort(), 'exact cover')
    const heads = Object.values(g.planned.lists).flat()
    return { ...g, macs, pool, heads, plan: g.planned }
  }
  const after = (when: GateNodeScript['pullAfter']) => ({
    [PRIMARY]: { pullAfter: when },
    [LINUX]: { pullAfter: when },
  })

  test('the slow files are left at the front of the queue, and the machine starts with them', async t => {
    const g = await run(rigOf(t), after('mac-started'))
    assert.ok(SLOW.every(f => !g.heads.includes(f)))
    assert.deepEqual(g.plan.batches[0]?.slice(0, SLOW.length).sort(), [...SLOW].sort())
    assert.ok(SLOW.every(f => g.macs.includes(f)))
  })

  const TWO = { moreMacs: ['rig-mac-2'] }

  test('the machines are leased when the gate is planned, and it gives the pool node back that they replace', async t => {
    const g = await run(rigOf(t, TWO), after('mac-started'))
    assert.match(g.stderr, /TESTS_ONLY_PLAN nodes=rig-mac(-2)?,rig-mac(-2)? shards=1\/2 /)
    assert.deepEqual(Object.keys(g.plan.lists), ['1/1'])
    const nodes = new Set(g.runs.filter(r => r.kind === 'gate').map(r => r.node))
    assert.equal(nodes.size, 1, 'one pool node ran for this gate')
    assert.deepEqual(
      g.plan.leased.filter(n => n.startsWith(MAC)),
      [MAC, 'rig-mac-2'],
    )
  })

  test('all of them are lost in the middle: the one pool shard left runs everything', async t => {
    const die = { die: true }
    const g = await run(rigOf(t, TWO), { ...after('mac-gone'), [MAC]: die, 'rig-mac-2': die })
    assert.deepEqual(Object.keys(g.plan.lists), ['1/1'])
    assert.deepEqual(g.macs, [])
    assert.deepEqual([...g.pool].sort(), [...files].sort())
  })

  test('it dies with them open, or fails one: a pool node runs them', async t => {
    const died = rigOf(t)
    const g = await run(died, { ...after('mac-gone'), [MAC]: { die: true } })
    assert.deepEqual(g.macs, [])
    assert.ok(SLOW.every(f => g.pool.includes(f)))
    assert.deepEqual(died.record(), [])

    const red = rigOf(t)
    const [bad = ''] = SLOW
    const f = await run(red, { ...after('mac-gone'), [MAC]: { fail: [bad] } })
    assert.ok(f.pool.includes(bad))
    assert.deepEqual(
      red.record().map(r => [r.file, r.why]),
      [[bad, 'failed']],
    )
  })

  test('none registered, offline, or all busy: the same heads and the same queue', async t => {
    const without = rigOf(t)
    const { nodes } = JSON.parse(String(without.env.KOVO_COMPUTE_POOL)) as {
      nodes: { name: string }[]
    }
    without.env.KOVO_COMPUTE_POOL = JSON.stringify({ nodes: nodes.filter(n => n.name !== MAC) })
    const today = await run(without)
    assert.ok(
      SLOW.every(f => today.heads.includes(f)),
      'the slowest files are heads',
    )
    // Idle cores, but no memory for one more test shard.
    const full = MAC_PROBE.replace('13631488', '1048576')
    for (const probe of [null, full]) {
      const g = await run(rigOf(t, { probes: { [MAC]: probe } }))
      assert.deepEqual(g.plan, today.plan)
      assert.deepEqual(g.macs, [])
    }
  })
})
