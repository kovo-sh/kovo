/**
 * CPU-MELTDOWN a: while the gate pool is busy the train runs one gate at a time (lib/merge-train-pool-busy.mts read by
 * lib/merge-train-speculative.mts). Tickets that arrive during a gate join the next batch; a critical ticket, a ticket
 * the running batch left behind, and a pool with room start a second gate at once, as before.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  createPoolBusy,
  gatePoolFreeShare,
  type PoolLoad,
  type ProbedGateNode,
} from '../scripts/lib/merge-train-pool-busy.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'

type Ticket = { readonly name: string; readonly priority?: 'critical' }
const claimOf = ({ name, priority }: Ticket): QueueClaim => ({
  branch: `agents/${name}`,
  sha: name.repeat(40),
  ...(priority ? { priority } : {}),
})

interface Scenario {
  readonly load: PoolLoad['kind']
  readonly queued: readonly Ticket[]
  /** Tickets that arrive once the first head's gate runs. */
  readonly arriving?: readonly Ticket[]
  /** Tickets the first claim takes (default: every ready one, as later claims do). */
  readonly firstClaim?: number
  /** Where the first head pass lingers until a second gate started or enough polls passed. */
  readonly linger?: 'in_gate' | 'after_gate'
}

async function train(t: TestContext, s: Scenario) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pool-busy-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const queue = s.queued.map(claimOf)
  const heads: string[][] = []
  const beside: string[][] = [] // batches whose gate started while the first head pass ran
  const logs: string[] = []
  let main = 'm0'
  let claims = 0
  let polls = 0
  const linger = async () => {
    const from = polls
    while (beside.length === 0 && polls < from + 20) await delay(1)
  }
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      heads.push(branches)
      const firstPass = heads.length === 1
      const inner: Gate = async () => {
        if (firstPass) queue.push(...(s.arriving ?? []).map(claimOf))
        if (firstPass && s.linger !== 'after_gate') await linger()
        return { ok: true }
      }
      const base = main
      const tipSha = `tip-${branches.join('+')}`
      const r = await (deps.wrapGate as (g: Gate) => Gate)(inner)({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      assert.equal(r.ok, true)
      if (firstPass && s.linger === 'after_gate') await linger()
      main = tipSha
      return {
        base: 'main',
        baseSha: base,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 0,
        results: branches.map(branch => ({ branch, status: 'MERGED' })),
        merged: branches,
        failed: [],
      } satisfies BatchSummary
    },
    gate: async req => {
      beside.push([...req.branches])
      return { ok: true }
    },
    selectMember: async () => ({ kind: 'unavailable', reason: 'rig' }),
    buildTip: (_repo, onSha, branches) => ({
      tip: `${onSha}+${branches.map(b => b.name).join('+')}`,
      included: branches,
    }),
    revParse: () => main,
    treeOf: (_repo, sha) => `tree:${sha}`,
    queue: {
      dequeueReadyBatch: o => {
        if (o.criticalOnly) return []
        return queue.splice(0, claims++ === 0 ? (s.firstClaim ?? queue.length) : queue.length)
      },
      claimableTickets: () => queue,
      criticalClaimable: (_f, scope) =>
        scope === 'any' && queue.some(c => c.priority === 'critical'),
      passRate: lane => ({ lane, p: 0.95, samples: 10 }),
      releaseClaims: released => void queue.unshift(...released),
      applyBatchResults: done => ({
        landed: done.map(c => c.branch),
        requeued: [],
        failed: [],
        stale: [],
      }),
    },
    redLockPath: join(stateDir, 'main-red.lock'),
    poolBusy: { read: async () => ({ kind: s.load, free: s.load === 'busy' ? 0.1 : 0.6 }) },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: async ms => {
      polls++
      await delay(ms)
    },
    log: line => void logs.push(line),
  }
  await runSpeculativeBatches({ repo: stateDir, base: 'main' }, {}, {}, io)
  return { heads, beside, deferrals: logs.filter(l => l.includes('reason=pool_busy')) }
}

test('busy pool: tickets that arrive during a gate wait for it and land as one batch', async t => {
  const r = await train(t, {
    load: 'busy',
    queued: [{ name: 'a' }],
    arriving: [{ name: 'b' }, { name: 'c' }, { name: 'd' }],
  })
  assert.deepEqual(r.beside, [])
  assert.deepEqual(r.heads, [['agents/a'], ['agents/b', 'agents/c', 'agents/d']])
  assert.deepEqual(r.deferrals, [
    'SPECULATIVE_DEFER reason=pool_busy waiting=3 free=0.10 gate=2 on=tip-agents/a',
  ])
})

test('a pool with room: the next batch gates beside the running one', async t => {
  const r = await train(t, { load: 'room', queued: [{ name: 'a' }], arriving: [{ name: 'b' }] })
  assert.deepEqual(r.beside, [['agents/b']])
  assert.deepEqual(r.deferrals, [])
})

test('busy pool: a critical ticket starts beside the running gate', async t => {
  const r = await train(t, {
    load: 'busy',
    queued: [{ name: 'a' }],
    arriving: [{ name: 'b', priority: 'critical' }],
  })
  assert.deepEqual(r.beside, [['agents/b']])
})

test('busy pool: a ticket the running batch left behind never waits for a second gate', async t => {
  const r = await train(t, {
    load: 'busy',
    queued: [{ name: 'a' }, { name: 'b' }],
    firstClaim: 1,
  })
  assert.deepEqual(r.beside, [['agents/b']])
  assert.deepEqual(r.deferrals, [])
})

test('busy pool: once the running gate passed, the next batch starts without waiting for the landing', async t => {
  const r = await train(t, {
    load: 'busy',
    queued: [{ name: 'a' }],
    arriving: [{ name: 'b' }],
    linger: 'after_gate',
  })
  assert.deepEqual(r.beside, [['agents/b']])
})

/** A 32-core gate node (27.2 usable) at `load1`. */
const node = (load1: number, over: Partial<ProbedGateNode> = {}): ProbedGateNode => ({
  name: 'kovo-worker-1',
  local: false,
  interactive: false,
  online: true,
  nproc: 32,
  load1,
  memTotalKb: 96 * 1024 * 1024,
  memAvailKb: 80 * 1024 * 1024,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  diskAvailGb: 1000,
  heavyProcs: { total: 0 },
  pressure: { cpu: { peak: 0 } },
  ...over,
})

test('the free share counts only nodes a merge gate could take, weighted by cores', () => {
  assert.equal(gatePoolFreeShare([node(0)]), 1)
  assert.equal(gatePoolFreeShare([node(13.6), node(27.2)]), 0.25)
  assert.equal(gatePoolFreeShare([node(0, { gateDisabled: true }), node(40)]), 0)
  assert.equal(
    gatePoolFreeShare([node(0, { pressure: { cpu: { peak: 70 } } })])?.toFixed(2),
    '0.30',
  )
  assert.equal(gatePoolFreeShare([node(0, { online: false })]), null)
})

test('a flapping load does not flip the state, and an unreadable pool keeps the last one', async () => {
  let nodes: readonly ProbedGateNode[] | null = []
  let at = 0
  const pool = createPoolBusy({
    probe: async () => nodes ?? Promise.reject(new Error('ssh down')),
    now: () => at,
  })
  const readAt = async (free: number | null) => {
    nodes = free === null ? null : [node(27.2 * (1 - free))]
    at += 5000
    return (await pool.read()).kind
  }
  const seen: string[] = []
  // Between the two bars (0.22 / 0.30) the last state stands, whichever it was.
  for (const free of [0.25, 0.28, 0.24, 0.2, 0.25, 0.29, 0.21, null, 0.29, 0.31, 0.25, null])
    seen.push(await readAt(free))
  assert.deepEqual(seen, [
    ...Array<string>(3).fill('room'),
    ...Array<string>(6).fill('busy'),
    ...Array<string>(3).fill('room'),
  ])
})

test('readings within one kernel load sample share a probe', async () => {
  let probes = 0
  let at = 0
  const pool = createPoolBusy({
    probe: async () => {
      probes++
      return [node(0)]
    },
    now: () => at,
  })
  for (at of [0, 1000, 4999]) await pool.read()
  assert.equal(probes, 1)
  at = 5000
  await pool.read()
  assert.equal(probes, 2)
})
