/**
 * Tests-only machines take the slow test files of a merge gate (tests-only-work.mts, gate-shard-balance.mts
 * `leftForMachines`): on a fake clock (helpers/fake-clock-gate.ts), then in a real gate over a scripted ssh
 * (helpers/mac-gate-rig.ts).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { createBatchDispatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { requestSelection } from '../scripts/lib/merge-batch-shard-request.mts'
import { type GateSelection, gateSelectionOf } from '../scripts/lib/remote-sharded-gate.mts'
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

  test('free machines start with the slowest files they may run, and the gate gets shorter', () => {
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

  test('they were free for the plan and never come: the gate is as long as without them', () => {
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
    const proven = /^MAC_PROVEN node=\S+ files=(\S+)$/m.exec(g.log)?.[1]?.split(',') ?? []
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

test('a kernel gate: the answer about its tests survives the trip from the planning node and a residual list', () => {
  const [a = '', b = '', outside = ''] = ['a', 'b', 'c'].map(n => `tests/${n}.test.ts`)
  const plan = {
    ...{ kind: 'selected', lane: 'graph', reason: 'r', files: [a, b], total: 9 },
    buildConsumers: [],
  }
  const kernelClear = { kind: 'read', files: [a] }
  const clearIn = (s: GateSelection) => (s.kind === 'selected' ? s.kernelClear : null)
  const got = gateSelectionOf(JSON.parse(JSON.stringify({ ...plan, kernelClear })))
  assert.deepEqual(clearIn(got), kernelClear)
  // A file the plan did not select is not in the answer, so it stays on Linux.
  const residual = requestSelection(got, { kind: 'residual', files: [a, outside] })
  assert.deepEqual(clearIn(residual), kernelClear)
  for (const bad of [undefined, { kind: 'read', files: [1] }, 'none'])
    assert.equal(clearIn(gateSelectionOf({ ...plan, kernelClear: bad }))?.kind, 'unread')
})
