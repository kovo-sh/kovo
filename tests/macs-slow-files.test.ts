// @isolated: runs scripts in this process (helpers/scripts-in-test-process.ts replaces globals)
/**
 * Tests-only machines take the slow test files of a merge gate (tests-only-work.mts, gate-shard-balance.mts
 * `besideMachines`): on a fake clock (helpers/fake-clock-gate.ts), then in a real gate over a scripted ssh
 * (helpers/mac-gate-rig.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { openGateBatchSource, type PoolTiming } from '../scripts/lib/fast-test-file-stream.mts'
import {
  BATCH_WAIT_MS,
  batchHoldPath,
  createBatchDispatch,
  deliverGateBatch,
  LOCAL_SHARD_HOST,
} from '../scripts/lib/gate-batch-dispatch.mts'
import {
  fewestShards,
  type HeldMachines,
  planDynamicShards,
  predictedWallMs,
} from '../scripts/lib/gate-shard-balance.mts'
import {
  judgeQueue,
  type MachineRest,
  type PoolTurn,
  type QueueNow,
  soonerOnPool,
} from '../scripts/lib/tests-only-work.mts'
import { type FakeGate, fakeClockGate } from './helpers/fake-clock-gate.ts'
import { holdMachine } from './helpers/held-machine.ts'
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
    return takeBeside(d, 2, may, held)
  }
  const takeBeside = (
    d: ReturnType<typeof queue>,
    shards: number,
    may: (f: string) => boolean,
    held: string[],
  ) => {
    const me = { slots: 4, heldMs: Math.max(0, ...held.map(msOf)) }
    const pool = Array.from({ length: shards }, () => ({ slots: 4, clockMs: 0 }))
    const shared = {
      queued: d.pending(),
      pool,
      machines: [me],
      coming: [],
      may,
      msOf,
      leaveUntilMs: null,
    }
    const now = judgeQueue(shared)
    return d.takeLongest(may, files => now.pays(me, files), msOf)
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
    assert.equal(
      takeBeside(queue(1200), 0, () => true, []),
      null,
    )
  })
})

describe('what a pool shard gets beside machines', () => {
  const files = Array.from({ length: 400 }, (_, i) => `tests/p${i}.test.ts`)
  const [BARRED = '', ...REST] = files
  /** 400 files of one second; a pool shard of 4 slots at the start of a gate that would take 100 s alone. */
  const at = (over: Partial<QueueNow> = {}): QueueNow => ({
    queued: [REST, [BARRED]],
    pool: [{ slots: 4, clockMs: 0 }],
    machines: [{ slots: 8, heldMs: 0 }],
    coming: [],
    may: f => f !== BARRED,
    msOf: () => 1000,
    leaveUntilMs: 100_000,
    ...over,
  })
  const turn = (over: Partial<QueueNow> = {}) => judgeQueue(at(over)).poolTurn()
  const left = { queued: [REST] }

  test('what the machines may not run comes first, then it waits', () => {
    assert.deepEqual(turn(), { kind: 'these', files: [BARRED] })
    assert.deepEqual(turn(left), { kind: 'wait' })
  })

  test('no machine takes work, or the gate was not planned beside any: the next batch', () => {
    assert.deepEqual(turn({ machines: [] }), { kind: 'next' })
    assert.deepEqual(turn({ leaveUntilMs: null }), { kind: 'next' })
  })

  test('too few machines for the rest: it takes its part, what they may not run first', () => {
    const few = { machines: [{ slots: 3, heldMs: 0 }] }
    assert.deepEqual(turn(few), { kind: 'these', files: [BARRED] })
    assert.deepEqual(turn({ ...few, ...left }), { kind: 'next' })
    assert.deepEqual(turn({ leaveUntilMs: 0 }), { kind: 'these', files: [BARRED] })
    assert.deepEqual(turn({ leaveUntilMs: 0, ...left }), { kind: 'next' })
  })

  test('the time it waited counts: a machine that hangs does not hold it for ever', () => {
    const waited = (clockMs: number) => turn({ ...left, pool: [{ slots: 4, clockMs }] })
    assert.deepEqual(waited(40_000), { kind: 'wait' })
    assert.deepEqual(waited(60_000), { kind: 'next' })
  })

  const later = (inMs: number, over: Partial<QueueNow> = {}) =>
    at({ machines: [], coming: [{ slots: 8, inMs }], ...over })

  test('a machine is due late: only what it can finish in time, and once more the longest, is left to it', () => {
    // 20 s are left for it, one of them for a second run: 19 s on 8 slots.
    const now = judgeQueue(later(80_000))
    assert.equal(now.left.size, 19 * 8)
    assert.deepEqual(now.poolTurn(), { kind: 'these', files: [BARRED] })
    const next = judgeQueue(later(80_000, left)).poolTurn()
    assert.ok(next.kind === 'these' && next.files.every(f => !now.left.has(f)))
    assert.equal(next.files.length, REST.length - 19 * 8)
    assert.equal(judgeQueue(later(99_000)).left.size, 0)
    assert.deepEqual(judgeQueue(later(99_000, left)).poolTurn(), { kind: 'next' })
  })

  test('only its part is queued: the pool waits while it could still do that alone in time, no longer', () => {
    const part = { queued: [REST.slice(0, 100)] }
    const turnAt = (clockMs: number) =>
      judgeQueue(later(10_000, { ...part, pool: [{ slots: 4, clockMs }] })).poolTurn()
    assert.deepEqual(turnAt(75_000), { kind: 'wait' })
    assert.deepEqual(turnAt(75_001), { kind: 'next' })
  })

  test('the rest is too short for a machine that is due: it would decline it, so the pool does not wait', () => {
    const short = (n: number) => judgeQueue(later(0, { queued: [REST.slice(0, n)] })).poolTurn()
    assert.deepEqual(short(18), { kind: 'wait' })
    assert.deepEqual(short(17), { kind: 'next' })
  })

  test('near the end it takes what every machine declines', () => {
    const last = REST.slice(0, 8)
    assert.deepEqual(turn({ queued: [last] }), { kind: 'next' })
    // The rest takes 50 s on the machine: no file of 30 s can run twice in that time.
    const [LONG = ''] = REST
    const msOf = (f: string) => (f === LONG ? 30_000 : 1000)
    assert.deepEqual(turn({ ...left, msOf }), { kind: 'these', files: [LONG] })
  })
})

describe('which machines are cancelled once no pool shard runs', () => {
  const files = Array.from({ length: 100 }, (_, i) => `tests/c${i}.test.ts`)
  /** 100 files of one second: 10 s on the machine's 10 slots, 5 s on a pool node of 20. */
  const at = (done: number, over: Partial<MachineRest> = {}): MachineRest => ({
    ...{ slots: 10, handed: files, finished: new Set(files.slice(0, done)) },
    ...{ dueInMs: (100 - done) * 100, cancelled: false, ...over },
  })
  const cancelled = (machines: readonly MachineRest[], free = [20]) =>
    soonerOnPool(machines, free, () => 1000).map(m => machines.indexOf(m))

  test('one that is nearly done stays, one that just started goes', () => {
    assert.deepEqual(cancelled([at(99), at(0), at(50)]), [1])
    assert.deepEqual(cancelled([at(0)], [10]), [], 'a pool node that is no faster gets nothing')
  })

  test('the pool node has to run what it already got first', () => {
    assert.deepEqual(cancelled([at(0), at(10)]), [0])
    assert.deepEqual(cancelled([at(0), at(10)], [20, 20]), [0, 1])
    assert.deepEqual(cancelled([at(99, { cancelled: true }), at(0)]), [])
  })

  test('a late one gets as long again as it is late, then it goes', () => {
    const late = (done: number, ms: number) => cancelled([at(done, { dueInMs: -ms })])
    assert.deepEqual(late(100, 4000), [], 'only its receipt is missing')
    assert.deepEqual(late(100, 5001), [0])
    assert.deepEqual(late(99, 5001), [0])
    assert.deepEqual(late(0, 1), [0], 'most of its files are open')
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

describe('pool shards leave the machines what these may run', () => {
  /** 2000 files; every tenth needs a pool node. */
  const seconds = new Map(
    Array.from({ length: 2000 }, (_, i): [string, number] => [
      `tests/v${i}.test.ts`,
      i < 30 ? 10 + (i % 15) : 1 + (i % 5) / 2,
    ]),
  )
  const may = (f: string) => !/0\.test\.ts$/.test(f)
  const planned = [12, 12, 12, 12]
  const timings = new Map([...seconds].map(([f, s]) => [f, s * 1000]))
  const work = { files: [...seconds.keys()], timings, poolMs: 0 }
  const alone = fakeClockGate({ seconds, pool: planned, machines: [], may }).seconds
  const gate = (n: number, o: Partial<FakeGate> = {}) => {
    const machines = Array.from({ length: n }, () => 9)
    const shards = fewestShards(work, planned, { capacities: machines, coming: [], may })
    const pool = planned.slice(0, shards)
    const g = fakeClockGate({ seconds, pool, planned, machines, may, ...o })
    assert.deepEqual(
      [...g.onPool, ...g.onMachines].sort(),
      [...seconds.keys()].sort(),
      'every file once',
    )
    assert.equal(g.queued, 0)
    return { ...g, shards, theirs: g.onPool.filter(may) }
  }
  const allowed = sum([...seconds.keys()].filter(may), seconds)

  test('seven machines: the pool shard runs what they may not, and what they decline at the end', () => {
    const g = gate(7)
    assert.equal(g.shards, 1)
    assert.ok(g.plan.heads.every(h => h.files.every(f => !may(f))))
    // A pool shard may take a declined file only in the last part of the gate: two runs of the longest file there.
    assert.ok(sum(g.theirs, seconds) < 2 * 24 * 12, `${sum(g.theirs, seconds)}`)
    assert.ok(sum(g.theirs, seconds) < allowed / 10)
    assert.ok(g.seconds <= alone * 1.05, `${g.seconds} > ${alone}`)
  })

  test('one machine: the pool shards share the queue, and the gate is no longer than without it', () => {
    const g = gate(1)
    assert.ok(sum(g.theirs, seconds) > allowed / 2)
    assert.ok(g.seconds <= alone * 1.05, `${g.seconds} > ${alone}`)
    const held = { capacities: [9], coming: [], may }
    assert.ok(
      predictedWallMs(work, planned.slice(0, g.shards), held) <=
        predictedWallMs(work, planned, null),
    )
  })

  test('all machines lost half-way: the pool shard takes the rest at once', () => {
    const lostAt = 25
    const g = gate(7, { lostAt })
    assert.deepEqual(g.onMachines, [])
    // From then on its 12 slots never idle, but for the last files.
    const all = sum(g.onPool, seconds)
    assert.ok(g.seconds <= lostAt + all / 12 + 24, `${g.seconds}`)
  })

  test('a file left open late runs again on the pool', () => {
    const late = (f: string) => f === 'tests/v1999.test.ts'
    const g = gate(7, { leavesOpen: late })
    assert.ok(g.onPool.some(late))
    assert.ok(!g.onMachines.some(late))
  })

  test('the machines hang: the pool shard waits no longer than the gate would have taken alone', () => {
    const g = gate(7, { hangAt: 20 })
    assert.ok(g.onMachines.length < seconds.size / 2)
    assert.ok(g.seconds <= alone + sum([...seconds.keys()], seconds) / 12 + 24, `${g.seconds}`)
  })
})

describe('a second gate, and another one holds all machines', () => {
  const seconds = new Map(
    Array.from({ length: 2000 }, (_, i): [string, number] => [
      `tests/n${i}.test.ts`,
      i < 30 ? 10 + (i % 15) : 1 + (i % 5) / 2,
    ]),
  )
  const may = (f: string) => !/0\.test\.ts$/.test(f)
  const planned = [12, 12, 12, 12]
  const files = [...seconds.keys()]
  const timings = new Map([...seconds].map(([f, s]) => [f, s * 1000]))
  const work = { files, timings, poolMs: 0 }
  const alone = fakeClockGate({ seconds, pool: planned, machines: [], may })
  const longest = Math.max(...seconds.values())
  const coming = (n: number, at: number, comes: number | null) =>
    Array.from({ length: n }, () => ({ slots: 9, at, comes }))
  const gate = (later: ReturnType<typeof coming>) => {
    const held = {
      ...{ capacities: [], may },
      coming: later.map(c => ({ slots: c.slots, inMs: c.at * 1000 })),
    }
    const pool = planned.slice(0, fewestShards(work, planned, held))
    const g = fakeClockGate({ seconds, pool, planned, machines: [], coming: later, may })
    assert.deepEqual([...g.onPool, ...g.onMachines].sort(), files.toSorted(), 'every file once')
    const heads = g.plan.heads.flatMap(h => h.files)
    return { ...g, theirs: sum(g.onPool.filter(may), seconds), heads: sum(heads, seconds) }
  }
  const third = alone.seconds / 3
  /** They come as well, but nobody said so. */
  const unsaid = gate(coming(7, Infinity, third))

  test('they are due in a third of its time: it starts with less, they do most, and it ends no later than alone', () => {
    const g = gate(coming(7, third, third))
    assert.ok(g.heads < unsaid.heads * 0.6, `${g.heads} ${unsaid.heads}`)
    assert.ok(g.theirs < unsaid.theirs * 0.7, `${g.theirs} ${unsaid.theirs}`)
    assert.ok(g.seconds <= alone.seconds, `${g.seconds} > ${alone.seconds}`)
  })

  test('they never come: the pool takes the files, and it ends no later than alone plus its longest file', () => {
    for (const n of [1, 2, 4, 7])
      for (const part of [0, 1 / 3, 0.5, 0.8]) {
        const g = gate(coming(n, alone.seconds * part, null))
        assert.deepEqual(g.onMachines, [])
        assert.ok(g.seconds <= alone.seconds + longest, `${n} ${part}: ${g.seconds}`)
      }
  })

  test('they come later than published: they take less, and it ends no later than that either', () => {
    const late = gate(coming(7, third, third * 2))
    assert.ok(late.onMachines.length > 0)
    assert.ok(late.theirs > gate(coming(7, third, third)).theirs)
    assert.ok(late.seconds <= alone.seconds + longest, `${late.seconds}`)
  })

  test('no time, or one after its end: the plan of a pool alone', () => {
    assert.deepEqual(unsaid.plan, alone.plan)
    assert.deepEqual(gate(coming(7, alone.seconds * 2, null)).plan, alone.plan)
  })

  test('one that comes never counts for more than one that is held, and replaces a shard only if the gate can do without', () => {
    const inMs = (n: number, ms: number) => ({
      ...{ capacities: [], may },
      coming: Array.from({ length: n }, () => ({ slots: 9, inMs: ms })),
    })
    const held = { capacities: Array.from({ length: 7 }, () => 9), coming: [], may }
    for (const k of [1, 2, 4]) {
      const wall = (beside: HeldMachines | null) =>
        predictedWallMs(work, planned.slice(0, k), beside)
      assert.equal(wall(inMs(7, 0)), wall(held))
      const walls = [0, 10_000, 30_000, 60_000, 1e9].map(ms => wall(inMs(7, ms)))
      assert.deepEqual(
        walls,
        walls.toSorted((a, b) => a - b),
      )
      assert.equal(walls.at(-1), wall(null))
    }
    assert.equal(fewestShards(work, planned, held), 1)
    for (const ms of [0, 10_000, 30_000]) {
      const shards = fewestShards(work, planned, inMs(7, ms))
      const without = predictedWallMs(work, planned.slice(0, shards), null)
      assert.ok(without <= predictedWallMs(work, planned, null) + longest * 1000)
    }
  })
})

describe('a pool shard that waits', () => {
  const rig = (t: TestContext, batches: string[][]) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-wait-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const shard = { token: 'w-1', logPath: join(dir, 'log'), host: LOCAL_SHARD_HOST }
    const inbox = join(dir, '.kovo/gate-batches/w-1')
    mkdirSync(inbox, { recursive: true })
    const d = createBatchDispatch([shard], batches, deliverGateBatch)
    const want = (n: number) =>
      appendFileSync(shard.logPath, `[gate-batch] WANT w-1 ${n} ${inbox}\n`)
    const got = (n: number) => {
      const path = join(inbox, String(n))
      return existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n') : null
    }
    return { d, want, got, inbox, shard, root: dir }
  }
  const [A, B, C] = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'] as const

  test('it is told to wait once, gets files when the rule has some, and END once the queue is empty', async t => {
    const { d, want, got, inbox } = rig(t, [[A, B], [C]])
    let turn: PoolTurn = { kind: 'wait' }
    d.handOutBy(() => turn)
    want(1)
    await d.poll()
    await d.poll()
    assert.equal(got(1), null)
    assert.ok(existsSync(batchHoldPath(join(inbox, '1'))))
    assert.ok(d.withheld() && !d.ledgers[0]?.ended)
    assert.equal(d.attach({ token: 'w-2', logPath: '', host: '' }), null, 'nobody else joins')
    turn = { kind: 'these', files: [B] }
    await d.poll()
    assert.deepEqual(got(1), [B])
    assert.deepEqual(d.pending(), [[A], [C]])
    assert.equal(d.sideBatches(), 1, 'a batch in two parts is one batch more')
    assert.ok(d.waitedMs(0) > 0)

    turn = { kind: 'wait' }
    want(2)
    await d.poll()
    d.takeLongest(
      () => true,
      () => true,
      () => 1,
    )
    d.takeLongest(
      () => true,
      () => true,
      () => 1,
    )
    await d.poll()
    assert.deepEqual(got(2), ['END'])
    assert.ok(d.ledgers[0]?.ended)
    assert.deepEqual(
      d.ledgers[0]?.deliveries.map(x => x.n),
      [1, 2],
    )
  })

  for (const what of ['files', 'END'] as const)
    test(`told to wait, then the delivery of ${what} fails: it is cancelled at once`, async t => {
      const { d, want, inbox } = rig(t, [[A]])
      let turn: PoolTurn = { kind: 'wait' }
      d.handOutBy(() => turn)
      want(1)
      assert.deepEqual(await d.poll(), [])
      rmSync(inbox, { recursive: true })
      if (what === 'files') turn = { kind: 'next' }
      else d.drain()
      assert.deepEqual(await d.poll(), [0])
      assert.equal(d.ledgers[0]?.lost?.kind, 'delivery_failed')
      assert.deepEqual(await d.poll(), [], 'once')
    })

  const runner = async (t: TestContext, waitMs: number | null) => {
    const r = rig(t, [[A]])
    const source = await openGateBatchSource({
      ...{ token: 'w-1', head: [], headFiles: 0, root: r.root, env: {}, waitMs },
      plan: files => files.map(f => ({ files: [f], expectedMs: 1, affected: false })),
      write: line => {
        if (existsSync(r.root)) appendFileSync(r.shard.logPath, `${line}\n`) // gone once the test is over
      },
      hostSlots: () => null,
    })
    let closed = false
    const close = () => {
      if (!closed) source.close(true, {} as PoolTiming)
      closed = true
    }
    t.after(close)
    return { ...r, source, close, log: () => readFileSync(r.shard.logPath, 'utf8') }
  }

  test('a test failed while it was told to wait: it says END, gets nothing and is not cancelled', async t => {
    const { d, source, close, inbox, log } = await runner(t, null)
    let turn: PoolTurn = { kind: 'wait' }
    d.handOutBy(() => turn)
    const next = source.next()
    await d.poll()
    close()
    assert.equal(await next, null)
    assert.ok(!existsSync(inbox))
    assert.match(log(), /^\[gate-batch\] END w-1 1 t=\d+$/m)
    turn = { kind: 'next' }
    assert.deepEqual(await d.poll(), [])
    assert.equal(d.ledgers[0]?.lost, null)
    assert.deepEqual(d.pending(), [[A]], 'its siblings get the batch')
  })

  test('that END is read only after the delivery failed: it is not cancelled either', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-gate-closing-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const shard = { token: 'w-1', logPath: join(dir, 'log'), host: 'h1' }
    const say = (l: string) => appendFileSync(shard.logPath, `[gate-batch] ${l}\n`)
    const d = createBatchDispatch([shard], [[A]], async (_s, _inbox, _n, files) => {
      if (files?.length === 0) return true
      say('END w-1 1 t=9')
      return false
    })
    let turn: PoolTurn = { kind: 'wait' }
    d.handOutBy(() => turn)
    say('WANT w-1 1 /w/.kovo/gate-batches/w-1')
    await d.poll()
    turn = { kind: 'next' }
    assert.deepEqual(await d.poll(), [])
    assert.equal(d.ledgers[0]?.lost?.kind, 'delivery_failed')
  })

  test('told to wait, then no more sign of life: it gives up after its wait limit', async t => {
    const { d, source, log } = await runner(t, 100)
    d.handOutBy(() => ({ kind: 'wait' }))
    const next = source.next()
    await d.poll()
    const late = delay(5000, 'still waiting', { ref: false })
    await assert.rejects(Promise.race([next, late]), /no batch 1 within 100ms/)
    assert.match(log(), /^\[gate-batch\] STARVED w-1 1 t=\d+$/m)
    assert.deepEqual(await d.poll(), [0])
  })

  test('a live coordinator holds it for longer than its wait limit, then it gets its files', async t => {
    const { d, source, log } = await runner(t, null)
    let turn: PoolTurn = { kind: 'wait' }
    d.handOutBy(() => turn)
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'] })
    t.mock.method(performance, 'now', () => Date.now())
    const next = source.next()
    const step = async () => {
      assert.deepEqual(await d.poll(), [])
      t.mock.timers.tick(BATCH_WAIT_MS / 40)
      await new Promise(res => setImmediate(res))
    }
    while (Date.now() < 3 * BATCH_WAIT_MS) await step()
    assert.doesNotMatch(log(), /STARVED/)
    turn = { kind: 'next' }
    await step()
    assert.deepEqual((await next)?.units[0]?.files, [A])
    assert.ok(d.waitedMs(0) >= 3 * BATCH_WAIT_MS, 'one wait, however often it was told')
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
    coming: [],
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
      const g = fakeClockGate({ seconds, pool: left, planned: pool, machines, may, backAfter: 40 })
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
  const held = (capacities: readonly number[]): HeldMachines => ({ capacities, coming: [], may })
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
        const g = fakeClockGate({
          seconds,
          pool: pool.slice(0, shards),
          planned: pool,
          machines,
          may,
        })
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
    times: Readonly<Record<string, number>> = seconds,
  ) => {
    const plan = { heads: [], batches: [files], ownPlan: true, seconds: times }
    const g = await rig.gate(script, plan)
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

  const holds = (g: { runs: readonly { kind: string; node: string }[] }) =>
    g.runs.filter(r => r.kind === 'batch' && !r.node.startsWith(MAC))
  /** More cores than the pool has, and every file is short: the pool shard leaves all of them to these. */
  const THREE = { moreMacs: ['rig-mac-2', 'rig-mac-3'] }
  const short = Object.fromEntries(files.map(f => [f, 1]))

  test('the pool shard asks at once: it waits, and the machines run the queue', async t => {
    const g = await run(rigOf(t, THREE), {}, short)
    t.diagnostic(`pool=${g.pool.length} heads=${g.heads.length} batches=${holds(g).length}`)
    assert.equal(g.heads.length, 1, 'a shard needs a head, and these may run everything')
    assert.ok(g.macs.length > g.pool.length)
  })

  test('the machines die while the pool shard waits: it runs everything, once', async t => {
    const die = { die: true }
    const all = { [MAC]: die, 'rig-mac-2': die, 'rig-mac-3': die }
    const g = await run(rigOf(t, THREE), all, short)
    assert.equal(g.heads.length, 1)
    assert.deepEqual(g.macs, [])
    assert.ok(holds(g).length > 0, 'it got batches after its wait')
    assert.doesNotMatch(g.log, /SHARD_GATE_OPEN_FILES/, 'the shard that waited took them')
  })

  for (const [what, macs] of [
    ['files', { die: true, ownProcess: true }],
    ['END', { ownProcess: true }],
  ] as const)
    test(`the pool shard waits and the delivery of ${what} fails: no verdict at once, and the next gate runs every file once`, async t => {
      const rig = rigOf(t, THREE)
      const lose = { loseInbox: true, ownProcess: true } as const
      const script = {
        ...{ [PRIMARY]: lose, [LINUX]: lose },
        ...{ [MAC]: macs, 'rig-mac-2': macs, 'rig-mac-3': macs },
      }
      const plan = { heads: [], batches: [files], ownPlan: true, seconds: short }
      const g = await rig.gate(script, plan)
      assert.deepEqual(
        [g.result?.ok, g.result?.unavailable],
        [false, true],
        `${g.log}\n${g.stderr}`,
      )
      assert.match(
        g.log,
        /INCONCLUSIVE \(\w+\): shard 1\/1 @ \S+: delivery of batch 1 to \S+ failed/,
      )
      assert.doesNotMatch(g.log, /gave up waiting/)
      await run(rig, {}, short)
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

  /** What another gate's entry on the board says of the three machines. */
  const publish = (rig: ReturnType<typeof macGateRig>, text: (at: number) => string) => {
    const board = join(rig.dir, 'pool-tests-only-gates')
    mkdirSync(board)
    writeFileSync(join(board, 'other.json'), text(Date.now() + 25_000))
  }
  const NAMES = [MAC, ...THREE.moreMacs]
  const entry = (pid: number) => (at: number) =>
    JSON.stringify({
      ...{ owner: 'other', pid, job: 'merge-gate', priority: 'normal', since: 1, nodes: [] },
      frees: NAMES.map(node => ({ node, slots: 10, at })),
    })
  const gone = { probes: Object.fromEntries(NAMES.map(n => [n, null])) }

  test('another gate holds all of them and says when they are free: it plans with them, and they take their part', async t => {
    const rig = rigOf(t, THREE)
    const giveBack = NAMES.map(n => holdMachine(rig.env, n))
    publish(rig, entry(process.pid))
    const gate = run(rig, after('mac-started'))
    while (!existsSync(join(rig.dir, 'gate-1.log.plan.json'))) {
      assert.ok(!t.signal.aborted)
      await Promise.race([delay(20), gate])
    }
    // The entry stays, as of a gate that hangs: near the end nobody waits for what no machine would take any more.
    for (const back of giveBack) back()
    const g = await gate
    assert.match(g.stderr, /TESTS_ONLY_PLAN nodes=- shards=\d\/2 coming_s=\d+,\d+,\d+ /)
    assert.ok(g.macs.length > 0)
  })

  test('the time is of a dead process, unreadable or missing: the plan of a pool alone; they never come: it is green', async t => {
    const today = await run(rigOf(t, { ...THREE, ...gone }))
    const dead = spawnSync(process.execPath, ['-e', '']).pid
    const texts = [
      entry(dead),
      () => '{"owner":"oth',
      (at: number) => entry(process.pid)(at).replaceAll('"at":', '"when":'),
    ]
    for (const text of texts) {
      const rig = rigOf(t, { ...THREE, ...gone })
      publish(rig, text)
      const g = await run(rig)
      assert.deepEqual(g.plan, today.plan)
      assert.doesNotMatch(g.stderr, /TESTS_ONLY_PLAN/)
    }
    const rig = rigOf(t, { ...THREE, ...gone })
    publish(rig, entry(process.pid))
    const g = await run(rig)
    assert.match(g.stderr, /TESTS_ONLY_PLAN nodes=- .* coming_s=/)
    assert.ok(g.heads.length < today.heads.length)
    assert.deepEqual(g.macs, [])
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

describe('no pool shard runs any more, and a machine still does', { concurrency: 4 }, () => {
  const files = Array.from({ length: 64 }, (_, i) => `tests/e${i}.test.ts`)
  const [A = '', B = '', HUGE = '', ...REST] = files
  /** `HUGE` is too long for a machine, and leaves the time for it to take all the others. */
  const plan = (each: number, last: number) => ({
    heads: [[A], [B]],
    batches: [[HUGE], REST],
    seconds: Object.fromEntries(
      files.map(f => [f, f === HUGE ? 10_000 : f === REST.at(-1) ? last : each]),
    ),
  })
  const ENDED = [`${PRIMARY}:gate`, `${LINUX}:gate`]
  const run = async (t: TestContext, mac: NodeScript, times: ReturnType<typeof plan>) => {
    const started = { pullAfter: 'mac-started' } as const
    const script = { [PRIMARY]: started, [LINUX]: started, [MAC]: mac }
    const g = await macGateRig(t, { files }).gate(script, times)
    assert.deepEqual([g.r.ok, g.r.unavailable], [true, false], `${g.log}\n${g.stderr}`)
    const list = /^MAC_PROVEN node=\S+ files=(\S+)$/m.exec(g.log)?.[1] ?? '-'
    const proven = list === '-' ? [] : list.split(',')
    const onPool = [...ranOn(g.runs, PRIMARY), ...ranOn(g.runs, LINUX)]
    assert.deepEqual([...proven, ...onPool].sort(), [...files].sort(), 'exact cover')
    return { ...g, proven }
  }

  test('one short file is left: it is not cancelled, and nothing runs twice', async t => {
    const g = await run(t, { holdLastFor: ENDED }, plan(8, 1))
    assert.deepEqual([...g.proven].sort(), [...REST].sort())
    assert.doesNotMatch(g.stderr, /TESTS_ONLY_STOPPED/)
    assert.doesNotMatch(g.log, /SHARD_GATE_OPEN_FILES/)
  })

  test('it has just started a long batch: the files move to the pool', async t => {
    const g = await run(t, { holdFor: 'nobody:gate', ownProcess: true }, plan(60, 60))
    assert.deepEqual(g.proven, [])
    assert.match(g.stderr, /TESTS_ONLY_STOPPED node=rig-mac /)
    assert.match(g.log, new RegExp(`SHARD_GATE_OPEN_FILES .* files=${REST.length}$`, 'm'))
  })

  test('it hangs in its last file: it is cancelled, and the pool runs its files', async t => {
    const g = await run(t, { holdLastFor: ['nobody:gate'], ownProcess: true }, plan(0.5, 0.5))
    assert.deepEqual(g.proven, [])
    assert.equal(g.stderr.match(/TESTS_ONLY_STOPPED/g)?.length, 1)
  })
})
