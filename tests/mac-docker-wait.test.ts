/**
 * The wait of a group of Docker suites for a Mac (scripts/lib/mac-docker-wait.mts): the real scheduler pick, boards, lease
 * ledger and ledger watch, in a directory of the test. Stand-ins: the probe of the Macs, and the clock. Whole lanes and
 * their suites: mac-docker-group.test.ts.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { MAC_GROUP_WAIT_MS, macForGroup, type WaitClock } from '../scripts/lib/mac-docker-wait.mts'
import { type DockerLane, LANE_PRIORITY } from '../scripts/lib/merge-docker-suite.mts'
import {
  newJobWait,
  openCriticalWait,
  priorityBoard,
} from '../scripts/lib/pool-critical-waiter.mts'
import {
  readLeaseSnapshot,
  releasePlacementLease,
  transactPlacement,
} from '../scripts/lib/pool-leases.mjs'
import { withPlacementLane } from '../scripts/lib/pool-scheduler-priority.mts'
import { joinShardLine, shardLineBoard } from '../scripts/lib/pre-enqueue-shard-line.mts'
import { preEnqueuePoolLibs } from '../scripts/lib/pre-enqueue-shard-run.mts'
import { openMachineWake } from '../scripts/lib/tests-only-wake.mts'

type Lib = Parameters<typeof macForGroup>[0]['lib']
type Row = Parameters<typeof macForGroup>[0]['rows'][number]
const real = (await preEnqueuePoolLibs()) as Lib & {
  pickWithLeases(nodes: Row[], o: object, at: object): ReturnType<Lib['pickWithLeases']>
}

const JOB = 'pre-enqueue-check'
const POLL_MS = 15_000
const GB = 1024 * 1024
const mac = (name: string, more: object = {}): Row =>
  ({
    ...{ name, host: name, local: false, interactive: false, online: true, testsOnly: true },
    ...{ os: 'darwin', nproc: 32, memTotalKb: 64 * GB, memAvailKb: 60 * GB, load1: 0, load5: 0 },
    ...{ diskAvailGb: 200, ...more },
  }) as unknown as Row

/** A clock that only `advance` moves. */
function handClock() {
  let now = 0
  const sleeps = new Set<{ readonly at: number; readonly wake: () => void }>()
  const clock: WaitClock = {
    now: () => now,
    sleep: (ms, over) =>
      new Promise(resolve => {
        const s = { at: now + ms, wake: () => void (sleeps.delete(s), resolve()) }
        sleeps.add(s)
        if (over.aborted) s.wake()
        else over.addEventListener('abort', s.wake, { once: true })
      }),
  }
  const advance = (ms: number) => {
    now += ms
    for (const s of [...sleeps]) if (s.at <= now) s.wake()
  }
  return { clock, advance, sleeping: () => sleeps.size }
}

/** A pool of `macs`, its ledger, and groups that ask for one; `macs` may change while they wait. */
function pool(t: TestContext, macs: Row[]) {
  const dir = mkdtempSync(join(tmpdir(), 'mac-wait-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'), KOVO_POOL_EVENTS_OFF: '1' }
  const leases = () => readLeaseSnapshot({ env }).leases
  const take = (node: string): string => {
    const { lease } = transactPlacement({
      ...{ env, jobKind: JOB, select: () => ({ action: 'place', node }) },
      lease: () => ({
        ...{ jobKind: JOB, caller: 'test', pid: process.pid, ttlMs: 600_000 },
        ...{ cores: 1, ramGb: 1, containers: 0 },
      }),
    })
    assert.ok(lease)
    return lease.id
  }
  const giveBack = (id: string) => assert.ok(releasePlacementLease(id, { env }))
  const lineOf = (lane: DockerLane) =>
    joinShardLine(shardLineBoard(env), withPlacementLane(env, LANE_PRIORITY[lane]), assert.fail)
  /** `pid`: the live process the group runs as. */
  const group = (lane: DockerLane, pid = process.pid) => {
    const time = handClock()
    const stop = new AbortController()
    let looks = 0
    const lib = {
      ...real,
      probePool: async () => {
        looks++
        return { nodes: [...macs] }
      },
      pickWithLeases: (nodes: Row[], o: object) =>
        real.pickWithLeases(nodes, { ...o, leasePid: pid }, { env }),
      openCriticalWait: (job: string) => openCriticalWait(job, pid, { env }),
    } as unknown as Lib
    const got = macForGroup({
      ...{ lib, lane, rows: [...macs], line: lineOf(lane), pollMs: POLL_MS, stop: stop.signal },
      ...{
        clock: time.clock,
        wake: openMachineWake({ nodes: macs.map(m => m.name), env, say: assert.fail }),
      },
    })
    /** It looked `n` times and now sleeps. */
    const sleeps = (n: number) => until(t, () => looks === n && time.sleeping() === 1)
    return { got, stop, sleeps, advance: time.advance, looks: () => looks }
  }
  const nobodyWaits = () =>
    assert.deepEqual([...priorityBoard(env).list(), ...shardLineBoard(env).list()], [])
  return { env, leases, take, giveBack, group, lineOf, nobodyWaits }
}
async function until(t: TestContext, holds: () => boolean): Promise<void> {
  while (!holds()) await delay(5, undefined, { signal: t.signal })
}

describe('a group of Docker suites waits for a Mac', () => {
  test('a free Mac is taken at the first look, without a wait', async t => {
    const p = pool(t, [mac('m1')])
    const got = await p.group('pre-queue').got
    assert.ok(got.kind === 'mac')
    assert.deepEqual([got.pick.node, got.waitedSec], ['m1', 0])
    assert.deepEqual(
      p.leases().map(l => l.id),
      [got.pick.leaseId],
    )
    p.nobodyWaits()
  })

  test('a Mac that is given back during the wait is taken at once, not at the next poll', async t => {
    const p = pool(t, [mac('m1'), mac('m2')])
    const held = [p.take('m1'), p.take('m2')]
    const g = p.group('pre-queue')
    await g.sleeps(1)
    assert.equal(p.leases().length, 2, 'a waiting group holds no lease')
    g.advance(9_000)
    p.giveBack(held[1]!)
    const got = await g.got
    assert.ok(got.kind === 'mac')
    assert.deepEqual([got.pick.node, got.waitedSec, g.looks()], ['m2', 9, 2])
    p.nobodyWaits()
  })

  test('a Mac whose own CI ends is found by the poll', async t => {
    const macs = [mac('m1', { online: false, offlineReason: 'ci_busy' })]
    const p = pool(t, macs)
    const g = p.group('landing')
    await g.sleeps(1)
    macs[0] = mac('m1')
    g.advance(POLL_MS)
    const got = await g.got
    assert.deepEqual([got.kind, got.waitedSec], ['mac', POLL_MS / 1000])
  })

  for (const lane of ['landing', 'pre-queue'] as const)
    test(`none given back: the wait of a ${lane} ends after its MAC_GROUP_WAIT_MS, without a lease`, async t => {
      const p = pool(t, [mac('m1')])
      const held = p.take('m1')
      const g = p.group(lane)
      const polls = MAC_GROUP_WAIT_MS[lane] / POLL_MS
      for (let n = 1; n <= polls; n++) {
        await g.sleeps(n)
        g.advance(POLL_MS)
      }
      const waitedSec = MAC_GROUP_WAIT_MS[lane] / 1000
      assert.deepEqual(await g.got, { kind: 'none', why: 'none was given back in time', waitedSec })
      assert.deepEqual(
        p.leases().map(l => l.id),
        [held],
      )
      p.nobodyWaits()
    })

  test('a pre-queue check still waits when a landing would have given up', async t => {
    assert.ok(MAC_GROUP_WAIT_MS.landing < MAC_GROUP_WAIT_MS['pre-queue'])
    const p = pool(t, [mac('m1')])
    const held = p.take('m1')
    const g = p.group('pre-queue')
    await g.sleeps(1)
    g.advance(MAC_GROUP_WAIT_MS.landing)
    await g.sleeps(2)
    p.giveBack(held)
    assert.equal((await g.got).kind, 'mac')
  })

  test('a stop ends the wait at once, and a stop during a look leases nothing', async t => {
    const p = pool(t, [mac('m1')])
    const held = p.take('m1')
    const g = p.group('landing')
    await g.sleeps(1)
    g.stop.abort()
    assert.deepEqual(await g.got, { kind: 'stopped', waitedSec: 0 })
    assert.equal(g.looks(), 1)
    p.nobodyWaits()
    p.giveBack(held)
    const looking = p.group('landing') // its first probe is under way
    looking.stop.abort()
    assert.equal((await looking.got).kind, 'stopped')
    assert.deepEqual(p.leases(), [])
  })

  for (const [what, gone] of [
    ['offline', { online: false }],
    ['draining', { state: 'draining' }],
  ] as const)
    test(`every Mac is ${what}: no wait; one busy Mac beside it is waited for`, async t => {
      const p = pool(t, [mac('m1', gone)])
      const g = p.group('landing')
      const why = 'none of them can take it soon'
      assert.deepEqual(await g.got, { kind: 'none', why, waitedSec: 0 })
      assert.equal(g.looks(), 1)
      p.nobodyWaits()
      const two = pool(t, [mac('m1', gone), mac('m2')])
      const held = two.take('m2')
      const waits = two.group('landing')
      await waits.sleeps(1)
      two.giveBack(held)
      const got = await waits.got
      assert.ok(got.kind === 'mac')
      assert.equal(got.pick.node, 'm2')
    })

  test('a landing gets the released Mac before a pre-queue check that has waited longer', async t => {
    const p = pool(t, [mac('m1')])
    const held = p.take('m1')
    const check = p.group('pre-queue')
    await check.sleeps(1)
    const landing = p.group('landing', process.ppid)
    await landing.sleeps(1)
    // Nor does a test shard of a pre-queue check take it, by headroom or by the floor: both leave it to the line.
    assert.deepEqual(joinShardLine(shardLineBoard(p.env), p.env, assert.fail).open([mac('m1')]), [])
    // The pre-queue group is the first to look after the release, and leaves the Mac.
    p.giveBack(held)
    const early = real.pickWithLeases(
      [mac('m1')],
      {
        ...{ job: JOB, minHeadroom: real.SHARD_GATE_MIN_HEADROOM, leasePid: process.pid },
        ...{ wait: newJobWait(JOB, false), priority: LANE_PRIORITY['pre-queue'], alone: true },
      },
      { env: p.env },
    )
    assert.equal(early.lease, null)
    const got = await landing.got
    assert.ok(got.kind === 'mac')
    assert.deepEqual(
      p.leases().map(l => l.id),
      [got.pick.leaseId],
    )
    // The check still waits, and has the Mac after the landing.
    await until(t, () => check.looks() >= 2)
    p.giveBack(got.pick.leaseId)
    assert.equal((await check.got).kind, 'mac')
    p.nobodyWaits()
  })
})
