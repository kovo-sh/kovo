/**
 * QA 558fcd95b (P2): a speculative cycle holds the consumer flock across back-to-back head passes, so a waiting
 * `--fast-lane` (fast-lane-wait.json) must be honoured at every in-cycle claim point, not only at drainRollingTrain's
 * cycle boundary: the speculative claim (`SPECULATIVE_YIELD_FAST_LANE`) and the pipeline continue (`PIPELINE_END
 * reason=fast_lane_wait`). Each yield leaves the next ticket queued for the cycle after the fast lane. A speculation
 * already gated on the main its head just landed lands first when it passed (the fast lane waited for that gate
 * anyway); a red one is released (`SPECULATIVE_DISCARD reason=fast_lane_wait`), never split under the wait.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { clearFastLaneWait, writeFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'

interface Rig {
  readonly logs: string[]
  readonly queue: QueueClaim[]
  readonly heads: string[][]
  readonly specGates: string[][]
  readonly run: () => ReturnType<typeof runSpeculativeBatches>
  /** A merge-train fix lands: this process now runs replaced code. */
  readonly replaceCode: () => void
}

/**
 * A continuous pipeline over tickets `a`, `b`: every head lands; `duringHead` runs inside each head pass after its
 * gate started (a fast lane arrives then). `p` is every lane's first-try pass rate (0: never speculate).
 */
function rig(
  t: TestContext,
  p: number,
  duringHead: (r: { stateDir: string; specGates: string[][] }) => Promise<void>,
  specOk = true,
  tickets: readonly string[] = ['a', 'b'],
): Rig {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-spec-fast-lane-'))
  t.after(() => {
    clearFastLaneWait(stateDir)
    rmSync(stateDir, { recursive: true, force: true })
  })
  const logs: string[] = []
  const queue: QueueClaim[] = tickets.map(b => ({
    branch: `agents/${b}`,
    sha: `${b}`.repeat(40),
  }))
  const heads: string[][] = []
  const specGates: string[][] = []
  let main = 'm0'
  let replaced = false
  const code = () =>
    replaced ? ({ stale: true, old: 'old', new: 'new' } as const) : ({ stale: false } as const)
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      heads.push(branches)
      const inner: Gate = async () => ({ ok: true })
      const gate = (deps.wrapGate as (g: Gate) => Gate)(inner)
      const base = main
      const tipSha = `tip-${branches.join('+')}`
      const r = gate({
        baseSha: base,
        tipSha,
        label: 'head',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      await duringHead({ stateDir, specGates })
      assert.equal((await r).ok, true)
      main = tipSha
      return {
        base: 'main',
        baseSha: base,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 0,
        results: branches.map(branch => ({ branch, status: 'merged' })),
        merged: branches,
        failed: [],
      } satisfies BatchSummary
    },
    gate: async req => {
      specGates.push([...req.branches])
      await delay(5) // still gating when the head lands and the fast lane is seen
      return { ok: specOk }
    },
    selectMember: async () => ({ kind: 'unavailable', reason: 'single-member rig' }),
    buildTip: (_repo, onSha, branches) => ({
      tip: `${onSha}+${branches.map(b => b.name).join('+')}`,
      included: branches,
    }),
    revParse: () => main,
    treeOf: (_repo, sha) => `tree:${sha}`,
    queue: {
      dequeueReadyBatch: () => queue.splice(0, 1),
      claimableTickets: () => queue,
      fitsNextBatch: () => queue.length <= 1, // one ticket per claim
      criticalClaimable: () => false,
      batchPassRate: () => ({ p, samples: 10 }),
      releaseClaims: claims => void queue.unshift(...claims),
      applyBatchResults: claims => ({
        landed: claims.map(c => c.branch),
        requeued: [],
        failed: [],
        stale: [],
      }),
    },
    redLockPath: join(stateDir, 'main-red.lock'),
    codeFreshness: { check: code },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: ms => delay(ms),
    log: line => void logs.push(line),
  }
  return {
    logs,
    queue,
    heads,
    specGates,
    replaceCode: () => void (replaced = true),
    run: () => runSpeculativeBatches({ repo: stateDir, base: 'main' }, {}, {}, io),
  }
}

const announce = (stateDir: string) =>
  writeFastLaneWait(stateDir, {
    since: new Date().toISOString(),
    branches: ['agents/fast'],
    holderPid: process.pid,
  })
const has = (logs: readonly string[], prefix: string) => logs.some(l => l.startsWith(prefix))

test('control: with no fast lane waiting the pipeline continues to the next head in the same cycle', async t => {
  const r = rig(t, 0, async () => {})
  await r.run()
  assert.deepEqual(r.heads, [['agents/a'], ['agents/b']])
  assert.ok(has(r.logs, 'PIPELINE_CONTINUE gate=2'), r.logs.join('\n'))
})

test('a fast lane arriving during a head pass gets its turn before the next PIPELINE_CONTINUE', async t => {
  const r = rig(t, 0, async ({ stateDir }) => announce(stateDir))
  const out = await r.run()
  assert.deepEqual(r.heads, [['agents/a']], 'no second head claimed while the fast lane waits')
  assert.ok(
    has(r.logs, `PIPELINE_END reason=fast_lane_wait gate=2 pid=${process.pid}`),
    r.logs.join('\n'),
  )
  assert.ok(!has(r.logs, 'PIPELINE_CONTINUE'), r.logs.join('\n'))
  assert.deepEqual(
    r.queue.map(c => c.branch),
    ['agents/b'],
  )
  assert.deepEqual(out?.merged, ['agents/a'])
})

test('a waiting fast lane stops the speculative claim beside the head gate', async t => {
  const r = rig(t, 1, async ({ stateDir }) => {
    announce(stateDir)
    await delay(30) // many speculation polls while the head gate runs
  })
  await r.run()
  assert.deepEqual(r.specGates, [], 'no speculative candidate gated')
  assert.ok(has(r.logs, 'SPECULATIVE_YIELD_FAST_LANE gate=2 on=tip-agents/a'), r.logs.join('\n'))
  assert.deepEqual(r.heads, [['agents/a']])
  assert.deepEqual(
    r.queue.map(c => c.branch),
    ['agents/b'],
  )
})

test('merge-train code replaced during a head pass ends the pipeline before the next claim', async t => {
  const r: Rig = rig(t, 0, async () => r.replaceCode())
  const out = await r.run()
  assert.deepEqual(r.heads, [['agents/a']], 'the head it holds still lands')
  assert.deepEqual(out?.merged, ['agents/a'])
  assert.ok(has(r.logs, 'PIPELINE_END reason=code_stale gate=2 old=old new=new'), r.logs.join('\n'))
  assert.deepEqual(
    r.queue.map(c => c.branch),
    ['agents/b'],
    'left to the restarted consumer',
  )
})

test('replaced merge-train code starts no speculative gate beside the head', async t => {
  const r: Rig = rig(t, 1, async () => {
    r.replaceCode()
    await delay(30) // many speculation polls while the head gate runs
  })
  await r.run()
  assert.deepEqual(r.specGates, [])
  assert.ok(has(r.logs, 'SPECULATIVE_YIELD_CODE_STALE gate=2'), r.logs.join('\n'))
  assert.deepEqual(r.heads, [['agents/a']])
})

/** A fast lane arrives while the candidate for `b`, stacked on `a`, is gating. */
const whileGating = async (r: { stateDir: string; specGates: string[][] }) => {
  while (!r.specGates.length) await delay(1)
  announce(r.stateDir)
}

test('a fast lane arriving while a candidate gates waits for its pass, then goes before anything new', async t => {
  const r = rig(t, 1, whileGating, true, ['a', 'b', 'c'])
  const out = await r.run()
  assert.deepEqual(r.specGates, [['agents/b']], 'the passed candidate is never gated again')
  assert.deepEqual(r.heads, [['agents/a'], ['agents/b']], 'it lands as the next head')
  assert.deepEqual(out?.merged, ['agents/a', 'agents/b'])
  assert.ok(!has(r.logs, 'SPECULATIVE_DISCARD'), r.logs.join('\n'))
  assert.ok(has(r.logs, 'PIPELINE_END reason=fast_lane_wait'), r.logs.join('\n'))
  assert.deepEqual(
    r.queue.map(c => c.branch),
    ['agents/c'],
    'nothing new is claimed while the fast lane waits',
  )
})

test('a red candidate is released for the fast lane, never split while it waits', async t => {
  const r = rig(t, 1, whileGating, false)
  await r.run()
  assert.ok(has(r.logs, 'SPECULATIVE_DISCARD reason=fast_lane_wait gate=2'), r.logs.join('\n'))
  assert.deepEqual(r.heads, [['agents/a']])
  assert.deepEqual(
    r.queue.map(c => c.branch),
    ['agents/b'],
    'its claim went back to the queue',
  )
})
