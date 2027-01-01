/**
 * Pre-enqueue on the merge gate's shard engine (pre-enqueue-shard-run.mts), pure and in-process:
 *   - floor picks after the headroom pass refuses: every placement is a `pre-enqueue-check` transaction with
 *     `trackGateDemand: false` (never a merge-gate demand record), it waits while a merge-gate demand is fresh and
 *     never lands on a node holding a merge-gate lease;
 *   - the streamed run: a late joiner attaches while the tail queue would widen and steals tail batches from a slow
 *     shard; heads + finished batches stay an exact cover of the selection;
 *   - one look at the pool takes every free node the queue pays for, tests-only machines first;
 *   - a tests-only machine that is given back ends the wait for the next look (tests-only-wake.mts), once.
 */
import assert from 'node:assert/strict'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'

import type { DeliverBatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { newJobWait } from '../scripts/lib/pool-critical-waiter.mts'
import {
  freeNodeMarks,
  releasePlacementLease,
  transactPlacement,
} from '../scripts/lib/pool-leases.mjs'
import { lateProbe as looksOf } from '../scripts/lib/pre-enqueue-mac-places.mts'
import { memoryBoard } from '../scripts/lib/pool-scheduler-priority.mts'
import { joinShardLine } from '../scripts/lib/pre-enqueue-shard-line.mts'
import {
  placePreEnqueuePeers,
  runStreamedShards,
  type StreamShard,
  streamToken,
} from '../scripts/lib/pre-enqueue-shard-run.mts'
import { openMachineWake } from '../scripts/lib/tests-only-wake.mts'

type Lib = Parameters<typeof placePreEnqueuePeers>[0]
type Row = Parameters<typeof placePreEnqueuePeers>[1][number]
type Tx = {
  jobKind: string
  trackGateDemand: boolean
  select: (state: object) => { action: string; node?: string }
}

const rows = [
  { name: 'n1', host: 'h1', online: true },
  { name: 'n2', host: 'h2', online: true },
] as unknown as Row[]

/** A shard line no other check stands in. */
const line = joinShardLine(memoryBoard(), {}, () => {})

function fakeLib(
  state: { gateDemand: unknown; leases: { node: string; jobKind: string }[] },
  pool: readonly Row[] = rows,
) {
  const txs: Tx[] = []
  let leases = 0
  const lib = {
    SHARD_GATE_MIN_HEADROOM: 0.25,
    JOB_PROFILES: { 'pre-enqueue-check': { cores: 8, ramGb: 20, containers: 0 } },
    probePool: async () => ({ nodes: pool }),
    roleAdmittedNodes: (nodes: Row[]) => nodes,
    // The headroom pass refuses every node (busy pool): only floor picks can place.
    pickWithLeases: () => ({ decision: { action: 'wait', reason: 'headroom' }, lease: null }),
    openCriticalWait: () => () => {},
    shardFloorStragglerCheck: (n: { name: string }) => ({
      node: n.name,
      containers: null,
      cpuPsi: null,
      verdict: 'clean',
    }),
    shardForeignLoadCheck: (n: { name: string }) => ({
      node: n.name,
      foreignCores: null,
      withShardPerCore: null,
      verdict: 'unknown',
    }),
    withContainerReservations: (nodes: Row[]) => nodes,
    selectCheckFloorNode: (nodes: { name: string; host: string }[]) =>
      nodes.length
        ? {
            action: 'place',
            node: nodes[0].name,
            host: nodes[0].host,
            effectiveFreeRatio: 0.1,
            headroom: { usableCores: 16 },
          }
        : { action: 'wait', reason: 'no floor node' },
    leaseTtlMs: () => 60_000,
    parsePickDecision: (text: string) => JSON.parse(text),
    transactPlacement: (tx: Tx) => {
      txs.push(tx)
      const decision = tx.select({ ...state, inflightByNode: {}, lastPlacedAt: {} })
      return decision.action === 'place'
        ? { decision, lease: { id: `L${++leases}` } }
        : { decision, lease: null }
    },
  } as unknown as Lib
  return { lib, txs }
}

test('floor picks never emit merge-gate demand and avoid merge-gate lease holders', async () => {
  const { lib, txs } = fakeLib({
    gateDemand: null,
    leases: [{ node: 'n1', jobKind: 'merge-gate' }],
  })
  const placed = await placePreEnqueuePeers(
    lib,
    rows,
    [],
    1,
    line,
    () => undefined,
    newJobWait('pre-enqueue-check', false),
  )
  assert.deepEqual(
    placed.picks.map(p => [p.node, p.leaseId]),
    [['n2', 'L1']],
  )
  assert.ok(txs.length > 0)
  for (const tx of txs) {
    assert.equal(tx.jobKind, 'pre-enqueue-check')
    assert.equal(tx.trackGateDemand, false)
  }
  assert.equal(placed.unplaced, 1, 'the unpicked peer is a late-join slot')
})

test('a fresh merge-gate demand makes the floor pick wait: no lease, every peer left to late join', async () => {
  const { lib, txs } = fakeLib({ gateDemand: { at: 1 }, leases: [] })
  const lines: string[] = []
  const placed = await placePreEnqueuePeers(
    lib,
    rows,
    [],
    2,
    line,
    l => lines.push(l),
    newJobWait('pre-enqueue-check', false),
  )
  assert.deepEqual(placed.picks, [])
  assert.equal(placed.unplaced, 2)
  assert.equal(txs.length, 1)
  assert.equal(txs[0].trackGateDemand, false)
  assert.match(lines.join('\n'), /floor pick: none/)
})

type Late = NonNullable<Parameters<typeof runStreamedShards>[0]['late']>

/** A pool without tests-only machines: only the timer ends a wait. */
const NO_WAKE = openMachineWake({ nodes: [], env: {}, say: () => {} })

/** The real stream engine over in-process shards: shard 1 runs `tests[0]` for `holdMs`, every other file is one batch. */
async function stream(
  tests: readonly string[],
  holdMs: number,
  late: Omit<Late, 'pollMs' | 'done' | 'wake'> & Partial<Pick<Late, 'pollMs' | 'wake'>>,
) {
  const dir = mkdtempSync(join(tmpdir(), 'pe-stream-'))
  try {
    const inbox = new Map<string, (files: readonly string[] | null) => void>()
    const delivered = new Map<string, readonly string[] | null>()
    const deliver: DeliverBatch = async (s, _inbox, n, files) => {
      const key = `${s.token}/${n}`
      const waiting = inbox.get(key)
      if (waiting) waiting(files)
      else delivered.set(key, files)
      return true
    }
    const next = (token: string, n: number) =>
      new Promise<readonly string[] | null>(resolveP => {
        const key = `${token}/${n}`
        if (delivered.has(key)) resolveP(delivered.get(key) ?? null)
        else inbox.set(key, resolveP)
      })
    /** A shard runs its head for `headMs`, then pulls batches (WANT / DONE in its log) until END. */
    const launch = (s: StreamShard, headMs: number) => {
      const done = (async () => {
        await delay(headMs)
        for (let n = 1; ; n++) {
          const box = `/wt/.kovo/gate-batches/${s.token}`
          appendFileSync(s.logPath, `[gate-batch] WANT ${s.token} ${n} ${box}\n`)
          const files = await next(s.token, n)
          if (files === null) return 0
          await delay(5)
          appendFileSync(s.logPath, `[gate-batch] DONE ${s.token} ${n}\n`)
        }
      })()
      return { done, cancel: () => undefined }
    }
    let stoppedWaiting = 0
    const lines: string[] = []
    const shard1: StreamShard = {
      node: { node: 'n0', host: 'h0' },
      leaseId: null,
      head: [tests[0]],
      token: streamToken('g1', 1),
      logPath: join(dir, 'shard-1.log'),
      checks: true,
    }
    const out = await runStreamedShards({
      gate: 'g1',
      shards: [shard1],
      batches: tests.slice(1).map(t => [t]),
      late: { pollMs: 5, wake: NO_WAKE, ...late, done: () => void (stoppedWaiting += 1) },
      primary: null,
      dir,
      signal: new AbortController().signal,
      deliver,
      launch: s => launch(s, s.checks ? holdMs : 5),
      refused: () => false,
      secondRun: () => null,
      verdict: (_s, status, attests) => {
        assert.equal(status, 0)
        return conclusive({
          ok: true,
          tsc: 'skipped:shard',
          ran: [...attests],
          elapsedMs: 1,
          selected: attests.length,
          deferredBuild: 0,
          selection: 'stream',
        })
      },
      say: l => lines.push(l),
    })
    assert.equal(stoppedWaiting, 1, 'the check leaves the shard line once no probe will run')
    assert.deepEqual(out.pending, [])
    const ran = out.settled.map(s =>
      s.result.kind === 'conclusive' && s.result.value.ok ? (s.result.value.ran ?? []) : [],
    )
    assert.deepEqual(
      ran.flat().sort(),
      [...tests].sort(),
      'heads + finished batches cover the selection once',
    )
    return { out, ran, lines }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
const files = (n: number) => Array.from({ length: n }, (_, i) => `t/${String.fromCharCode(97 + i)}`)

test('a late joiner attaches and steals tail batches from a slow shard; the cover stays exact', async () => {
  const probes: string[][] = []
  const { out, ran, lines } = await stream(files(6), 250, {
    slots: 1,
    probe: async held => {
      probes.push([...held])
      return [{ node: { node: 'n1', host: 'h1' }, leaseId: 'L9' }]
    },
    release: () => assert.fail('the joiner was attached, never released'),
  })
  assert.equal(out.joined, 1)
  assert.deepEqual(probes[0], ['n0'], 'the probe excludes the held nodes')
  assert.match(lines.join('\n'), /PRE_ENQUEUE_LATE_JOIN shard=2@n1/)
  assert.ok(ran[1].length > ran[0].length, `the joiner stole the tail: ${JSON.stringify(ran)}`)
})

/** Online rows of ordinary workers and of tests-only machines. */
const machines = (workers: readonly string[], macs: readonly string[]) =>
  [
    ...workers.map(name => ({ name, host: name, online: true })),
    ...macs.map(name => ({ name, host: name, online: true, testsOnly: true })),
  ] as unknown as Row[]
const look = (pool: readonly Row[], held: readonly string[], limit: number, own = line) =>
  placePreEnqueuePeers(
    fakeLib({ gateDemand: null, leases: [] }, pool).lib,
    pool,
    held,
    limit,
    own,
    () => undefined,
    newJobWait('pre-enqueue-check', false),
  )
/** `placePreEnqueuePeers` as the late-join probe of a stream. */
const lateProbe =
  (pool: readonly Row[], limits: number[]) =>
  async (held: readonly string[], limit: number) => {
    limits.push(limit)
    const { picks } = await look(pool, held, limit)
    return picks.map(p => ({ node: { node: p.node, host: p.host }, leaseId: p.leaseId }))
  }
/** Longer than the test may take: a second look, or a wait before the first one, never ends. */
const NEVER_MS = 2 ** 31 - 1

test('one look, at once: every free tests-only machine joins with files of its own', async () => {
  const macs = ['m1', 'm2', 'm3']
  const limits: number[] = []
  const { out, ran } = await stream(files(12), 100, {
    slots: 3,
    pollMs: NEVER_MS,
    probe: lateProbe(machines([], macs), limits),
    release: () => assert.fail('every machine was attached'),
  })
  assert.deepEqual(limits, [3])
  assert.deepEqual(
    out.settled.map(s => s.shard.node.node),
    ['n0', ...macs],
  )
  assert.ok(
    ran.every(r => r.length > 0),
    JSON.stringify(ran),
  )
})

test('more free machines than batches: none joins without files, and the surplus is released', async () => {
  const macs = ['m1', 'm2', 'm3', 'm4', 'm5', 'm6']
  const limits: number[] = []
  const released: string[] = []
  const { out, ran } = await stream(files(4), 50, {
    slots: macs.length,
    pollMs: NEVER_MS,
    // The pool gives every machine it has, as when the queue shrinks while it is looked at.
    probe: (held, limit) => {
      limits.push(limit)
      return lateProbe(machines([], macs), [])(held, macs.length)
    },
    release: id => void released.push(id),
  })
  assert.ok(limits[0] >= 1 && limits[0] <= 3, `asked for no more than the batches: ${limits}`)
  assert.equal(out.joined, limits[0])
  assert.equal(released.length, macs.length - out.joined)
  const used = out.settled.map(s => s.shard.leaseId)
  assert.ok(!released.some(id => used.includes(id)))
  assert.ok(
    ran.every(r => r.length > 0),
    JSON.stringify(ran),
  )
})

test('a tests-only machine is taken before an ordinary worker in the same look', async () => {
  const pool = machines(['w1', 'w2'], ['m1', 'm2'])
  const names = async (limit: number) => (await look(pool, [], limit)).picks.map(p => p.node)
  assert.deepEqual(await names(1), ['m1'])
  assert.deepEqual(await names(3), ['m1', 'm2', 'w1'])
  const { out } = await stream(files(12), 100, {
    slots: 1,
    probe: lateProbe(machines(['w1'], ['m1']), []),
    release: () => assert.fail('the joiner was attached'),
  })
  assert.equal(out.settled[1].shard.node.node, 'm1')
})

test('a look for several machines leaves those an older check waits for', async () => {
  const board = memoryBoard()
  const older = joinShardLine(board, {}, () => {})
  await delay(2) // a later join time
  const younger = joinShardLine(board, {}, () => {})
  older.wait(['m1', 'm3'])
  const pool = machines(['w1'], ['m1', 'm2', 'm3'])
  const first = await look(pool, [], 4, younger)
  assert.deepEqual(
    first.picks.map(p => p.node),
    ['m2', 'w1'],
  )
  const taken = first.picks.map(p => p.node)
  const mine = await look(pool, taken, 2, older)
  assert.deepEqual(
    mine.picks.map(p => p.node),
    ['m1', 'm3'],
  )
})

/** A lease ledger of its own, and machines that are taken and given back in it. */
function ledgerOf(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'pe-wake-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, 'leases.json')
  const env = { KOVO_POOL_LEASES_PATH: path, KOVO_POOL_EVENTS_OFF: '1' }
  /** No two bookings of a machine fall into one millisecond. */
  let now = Date.now()
  const take = (node: string) => {
    const { lease } = transactPlacement({
      env,
      now: ++now,
      jobKind: 'pre-enqueue-check',
      select: () => ({ action: 'place', node }),
      lease: () => ({
        ...{ jobKind: 'pre-enqueue-check', caller: 'test', pid: process.pid, ttlMs: 600_000 },
        ...{ cores: 1, ramGb: 1, containers: 0 },
      }),
    })
    assert.ok(lease)
    return lease.id
  }
  const giveBack = (id: string) => assert.ok(releasePlacementLease(id, { env }))
  const said: string[] = []
  const wakeFor = (nodes: readonly string[]) => {
    const wake = openMachineWake({ nodes, env, say: l => void said.push(l) })
    t.after(() => wake.close())
    return wake
  }
  return { dir, path, env, take, giveBack, said, wakeFor }
}
/** A timer that ends when it is told to. */
const handTimer = () => Promise.withResolvers<void>()

test('a machine is given back while two checks wait on a long timer: the older one has it at once', async t => {
  const pool = ledgerOf(t)
  const lease = pool.take('m1')
  const board = memoryBoard()
  const older = joinShardLine(board, {}, () => {})
  await delay(2) // a later join time
  const younger = joinShardLine(board, {}, () => {})
  const rowsNow = machines([], ['m1'])
  const took: string[] = []
  const looks = { older: 0, younger: 0 }
  const check = (who: 'older' | 'younger', own: typeof line) =>
    stream(files(12), 1_000, {
      slots: 1,
      pollMs: NEVER_MS,
      wake: pool.wakeFor(['m1']),
      probe: async (held, limit) => {
        looks[who]++
        own.wait(['m1'])
        // Both have looked in vain, and stand in line.
        if (looks.older === 1 && looks.younger === 1 && took.length === 0 && looks[who] === 1)
          setImmediate(() => pool.giveBack(lease))
        if (freeNodeMarks(['m1'], { env: pool.env }).length === 0) return []
        const { picks } = await look(rowsNow, held, limit, own)
        if (!picks.length) return []
        took.push(who)
        return [{ node: { node: 'm1', host: 'm1' }, leaseId: pool.take('m1') }]
      },
      release: () => assert.fail('the joiner was attached'),
    })
  const [first, second] = await Promise.all([check('older', older), check('younger', younger)])
  assert.deepEqual(took, ['older'])
  assert.deepEqual([first.out.joined, second.out.joined], [1, 0])
})

test('a look for a machine that was given back asks no other node, and keeps the place in line for them', async () => {
  const board = memoryBoard()
  const own = joinShardLine(board, {}, () => {})
  const pool = machines(['w1', 'w2'], ['m1'])
  const { lib } = fakeLib({ gateDemand: { at: 1 }, leases: [] }, pool) // nothing can be placed
  const asked: string[][] = []
  const probe = looksOf({
    lib: {
      ...lib,
      probePool: async ({ nodes }: { nodes: Row[] }) => {
        asked.push(nodes.map(n => n.name))
        return { nodes }
      },
    } as unknown as Lib,
    line: own,
    pending: new Set(),
    open: () => pool,
    wait: newJobWait('pre-enqueue-check', false),
    say: () => undefined,
  })
  const posted = () => board.list().flatMap(w => [...w.nodes].sort())
  assert.deepEqual(await probe([], 3, 'every'), [])
  assert.deepEqual(posted(), ['m1', 'w1', 'w2'])
  assert.deepEqual(await probe([], 3, 'machines'), [])
  assert.deepEqual(asked, [['w1', 'w2', 'm1'], ['m1']])
  assert.deepEqual(posted(), ['m1', 'w1', 'w2'])
})

test('a free machine that refused the waiter wakes it again only after its next lease', async t => {
  const pool = ledgerOf(t)
  const lease = pool.take('m1')
  const wake = pool.wakeFor(['m1', 'm2'])
  const timer = handTimer()
  wake.looks() // m2 is free, and refuses
  const first = wake.wait(timer.promise)
  pool.giveBack(lease)
  assert.equal(await first, 'free')

  // It refuses too. Neither another node nor a machine that is taken is news; the end of that lease is.
  let woke = false
  const second = wake.wait(timer.promise).finally(() => void (woke = true))
  const watched = pool.wakeFor(['w1'])
  const worker = pool.take('w1')
  watched.looks()
  const seen = watched.wait(timer.promise)
  const again = pool.take('m2')
  pool.giveBack(worker)
  assert.equal(await seen, 'free', 'the changes so far were heard')
  assert.equal(woke, false)
  pool.giveBack(again)
  assert.equal(await second, 'free')

  const third = wake.wait(timer.promise)
  timer.resolve()
  assert.equal(await third, 'due')
  assert.deepEqual(pool.said, [])
})

test('a machine given back during a look, or taken and given back between two, ends the next wait at once', async t => {
  const pool = ledgerOf(t)
  const wake = pool.wakeFor(['m1'])
  const never = handTimer().promise
  const lease = pool.take('m1')
  wake.looks()
  pool.giveBack(lease)
  assert.equal(await wake.wait(never), 'free')
  pool.giveBack(pool.take('m1'))
  assert.equal(await wake.wait(never), 'free')
  pool.giveBack(pool.take('m1'))
  assert.equal(await wake.wait(Promise.resolve()), 'due', 'a timer that has ended goes first')
})

test('a ledger that cannot be read, is damaged or has no directory: the timer ends the wait, and it is said once', async t => {
  for (const breakIt of ['unreadable', 'damaged', 'absent'] as const) {
    const pool = ledgerOf(t)
    if (breakIt === 'unreadable') mkdirSync(pool.path)
    if (breakIt === 'damaged') writeFileSync(pool.path, '{"leases":[')
    if (breakIt === 'absent') rmSync(pool.dir, { recursive: true })
    const wake = pool.wakeFor(['m1'])
    wake.looks()
    for (let round = 0; round < 3; round++) {
      const timer = handTimer()
      const wait = wake.wait(timer.promise)
      timer.resolve()
      assert.equal(await wait, 'due', breakIt)
    }
    assert.equal(pool.said.length, 1, breakIt)
    assert.match(pool.said[0] ?? '', /^TESTS_ONLY_WAKE_UNAVAILABLE /)
  }
})
