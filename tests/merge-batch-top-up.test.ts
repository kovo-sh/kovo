/**
 * Top-up of a red batch's retest, train side (merge-train-speculative.mts `topUp` port, merge-train-queue.mjs `joins`):
 *   - waiting tickets join the kept members up to the batch size, settle with the head and count as no batch of their
 *     own in the measured batch pass rate;
 *   - a critical ticket, another kernel class, gate lane or Docker side, a re-armed failure and a member of this cycle never join;
 *   - a candidate stacked on the red tip is released first, so its tickets join instead of waiting for its dead gate;
 *   - a later retest tops up again, into the same batch;
 *   - a waiting fast lane does not stop it (the retest runs anyway), but no further batch starts in this cycle;
 *   - a critical member's retest, a red main, a dry run and a full batch take nothing.
 * Also the pool reading that decides whether a blamed branch gates beside the retest (merge-train-pool-busy.mts).
 * Hermetic: temp queue dir, the real queue lib, a fake head pass that asks its `topUp` port; no git, pool or network.
 * The batch side (preflight, one gate, a red retest splitting) is in merge-batch-smart-triage.test.ts.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import type { TopUp } from '../scripts/lib/merge-batch-top-up.mts'
import { batchPassRate } from '../scripts/lib/merge-train-batch-size.mts'
import { clearFastLaneWait, writeFastLaneWait } from '../scripts/lib/merge-train-fast-lane-wait.mts'
import {
  createPoolBusy,
  gatePoolFreeShare,
  type ProbedGateNode,
} from '../scripts/lib/merge-train-pool-busy.mts'
import {
  runSpeculativeBatches,
  type BatchSummary,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// The untyped queue module (its .d.mts declares the public surface only).
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}

const SIZE = 8
const FAST_LANE = {
  since: '2026-12-26T13:59:00.000Z',
  branches: ['agents/docs'],
  holderPid: process.pid,
}
type Extra = Record<string, unknown>
type Entry = { branch: string; state: string; claimedAt: string; joinedBatch?: string }

interface Scenario {
  readonly head: readonly string[]
  /** Queued once the head batch is claimed. */
  readonly waiting: Readonly<Record<string, Extra>>
  readonly headExtra?: Extra
  /** Fields of the culprit alone. */
  readonly culpritExtra?: Extra
  /** Let a candidate stack on the head's tip before the head's gate goes red. */
  readonly stacked?: boolean
  readonly redMain?: boolean
  /** The first retest names its last member as a second culprit. */
  readonly secondCulprit?: boolean
  readonly dryRun?: boolean
  /** An operator fast lane starts waiting while the head's first gate runs. */
  readonly fastLane?: boolean
}

/** One red head pass whose last member is the culprit; it asks `topUp` for two retests, then lands the rest + whoever joined. */
async function redHead(t: TestContext, sc: Scenario) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-top-up-')))
  t.after(() => {
    clearFastLaneWait(dir)
    rmSync(dir, { recursive: true, force: true })
  })
  const file = join(dir, 'merge-train-queue.json')
  const start = Date.now() - 60_000
  let n = 0
  const ticket = (branch: string, extra: Extra) => {
    const enqueuedAt = new Date(start + n * 1000).toISOString()
    n += 1
    return {
      branch,
      sha: n.toString(16).padStart(40, 'd'),
      priority: 'high',
      nonKernel: true,
      preEnqueue: { kind: 'verified' },
      state: 'queued',
      attempts: 0,
      infraFaults: 0,
      enqueuedAt,
      updatedAt: enqueuedAt,
      ...extra,
    }
  }
  const write = (entries: unknown[]) =>
    writeFileSync(
      file,
      JSON.stringify({
        schema: q.readQueue(join(dir, 'absent.json')).schema,
        batchSize: SIZE,
        entries,
      }),
    )
  const extraOf = (b: string) =>
    (b === sc.head.at(-1) ? sc.culpritExtra : undefined) ?? sc.headExtra
  write(sc.head.map(b => ticket(b, extraOf(b) ?? {})))
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const redLockPath = join(dir, 'main-red.lock')
  const logs: string[] = []
  const asks: (readonly string[] | null)[] = []
  const passes: string[][] = []
  let specGates = 0
  let main = 'm0'
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const claimed = opts.branches as string[]
      const first = passes.push(claimed) === 1
      const inner: Gate = async () => {
        while (first && sc.stacked && specGates === 0) await delay(1)
        if (first && sc.fastLane) writeFastLaneWait(dir, FAST_LANE)
        return { ok: !first }
      }
      if (first)
        write([
          ...q.readQueue(file).entries,
          ...Object.entries(sc.waiting).map(([b, x]) => ticket(b, x)),
        ])
      const r = await (deps.wrapGate as (g: Gate) => Gate)(inner)({
        baseSha: main,
        tipSha: `${main}+${claimed.join('+')}`,
        label: 'head',
        hint: 'any',
        branches: claimed,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      const kept = r.ok ? claimed : claimed.slice(0, -1)
      const landed = [...kept]
      const second: string[] = []
      if (!r.ok) {
        if (sc.redMain) writeFileSync(redLockPath, '{}')
        for (let i = 0; i < 2; i++) {
          const joined = await (deps.topUp as TopUp)(landed)
          asks.push(joined && joined.branches)
          if (joined) landed.push(...joined.branches)
          if (i === 0 && sc.secondCulprit) second.push(...landed.splice(-1))
        }
      }
      main = `${main}+${landed.join('+')}`
      const culprits = [...claimed.filter(b => !kept.includes(b)), ...second]
      return {
        base: 'main',
        baseSha: main,
        gateCalls: 1,
        landings: 1,
        elapsedMs: 0,
        results: [
          ...landed.map(branch => ({ branch, status: 'MERGED', sha: main, outcome: 'pass' })),
          ...culprits.map(branch => ({ branch, status: 'GATE_FAILED', outcome: 'violation' })),
        ],
        merged: landed,
        failed: culprits,
      } satisfies BatchSummary
    },
    gate: async () => {
      specGates += 1
      return { ok: true }
    },
    selectMember: async () => ({ kind: 'unavailable', reason: 'loopback rig' }),
    buildTip: (_repo, onSha, branches) => ({
      tip: `${onSha}+${branches.map(b => b.name).join('+')}`,
      included: branches,
    }),
    revParse: () => main,
    treeOf: (_repo, s) => `tree:${s}`,
    queue: {
      dequeueReadyBatch: o =>
        q.dequeueReadyBatch({ ...o, file, env, soloSlots: SIZE }) as QueueClaim[],
      claimableTickets: () => q.claimableTickets(file),
      // `stacked` takes the waiting tickets as overflow: ones that fit the next batch never gate beside the head.
      fitsNextBatch: o => !sc.stacked && q.fitsNextBatch({ ...o, file, env, soloSlots: SIZE }),
      criticalClaimable: (_f, scope) => q.criticalClaimable(file, scope),
      batchPassRate: () => ({ p: sc.stacked ? 0.9 : 0.1, samples: 10 }),
      releaseClaims: claims => q.releaseClaims(claims, { file }),
      applyBatchResults: (claims, results, o) =>
        q.applyBatchResults(claims, results, { ...o, file }),
    },
    redLockPath,
    codeFreshness: { check: () => ({ stale: false }) },
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: ms => delay(ms),
    log: line => void logs.push(line),
  }
  const o = { repo: dir, base: 'main', ...(sc.dryRun ? { dryRun: true } : {}) }
  await runSpeculativeBatches(o, {}, { file }, io)
  const entries = q.readQueue(file).entries as Entry[]
  const entry = (b: string) => entries.find(e => e.branch === b)!
  return { asks, passes, logs, entry, entries, text: logs.join('\n') }
}

test('waiting tickets join up to the batch size, land with the head, and are no batch of their own', async t => {
  const waiting = Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`w${i + 1}`, {}]))
  const r = await redHead(t, { head: ['a', 'b', 'c', 'bad'], waiting })
  // 8 minus the three kept members: five join, two gate as the next head.
  assert.deepEqual(r.asks, [['w1', 'w2', 'w3', 'w4', 'w5'], null], r.text)
  assert.deepEqual(r.passes, [
    ['a', 'b', 'c', 'bad'],
    ['w6', 'w7'],
  ])
  assert.ok(r.logs.includes('TOP_UP gate=1 kept=a,b,c joined=w1,w2,w3,w4,w5'), r.text)
  for (const b of ['a', 'w1', 'w5', 'w7']) assert.equal(r.entry(b).state, 'landed', b)
  assert.equal(r.entry('bad').state, 'failed')
  assert.equal(r.entry('w1').joinedBatch, r.entry('a').claimedAt)
  assert.equal(r.entry('w6').joinedBatch, undefined)
  // One red batch and one green one: the joined five never read as a third, green batch.
  assert.deepEqual(batchPassRate(r.entries as never, Date.now()), { p: 0.5, samples: 2 })
})

test('a second retest tops up again, still as the same batch', async t => {
  const waiting = Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`w${i + 1}`, {}]))
  const r = await redHead(t, { head: ['a', 'b', 'c', 'bad'], waiting, secondCulprit: true })
  assert.deepEqual(r.asks, [['w1', 'w2', 'w3', 'w4', 'w5'], ['w6']], r.text)
  assert.deepEqual(r.passes, [['a', 'b', 'c', 'bad']])
  assert.equal(r.entry('w5').state, 'failed')
  for (const b of ['a', 'w4', 'w6']) assert.equal(r.entry(b).state, 'landed', b)
  assert.equal(r.entry('w6').joinedBatch, r.entry('a').claimedAt)
  assert.deepEqual(batchPassRate(r.entries as never, Date.now()), { p: 0, samples: 1 })
})

test('only tickets the claim would have grouped with the kept members join', async t => {
  const r = await redHead(t, {
    head: ['a', 'bad'],
    waiting: {
      crit: { priority: 'critical', criticalReason: 'main-red' },
      kernel: { nonKernel: false },
      full: { gateLane: 'full' },
      docker: { needsDocker: true },
      rearmed: {
        requeues: ['e', 'f'].map(prevSha => ({
          cause: { kind: 'repair' },
          prevState: 'failed',
          prevStatus: 'GATE_FAILED',
          prevSha,
        })),
      },
      fits: {},
    },
    headExtra: { gateLane: 'scoped', needsDocker: false },
  })
  assert.deepEqual(r.asks[0], ['fits'], r.text)
})

test('a candidate stacked on the red tip is released at once and its tickets join', async t => {
  const r = await redHead(t, { head: ['a', 'bad'], waiting: { w1: {}, w2: {} }, stacked: true })
  assert.match(r.text, /SPECULATIVE_DISCARD reason=head_gate_red gate=2 .*branches=w1/)
  assert.deepEqual([...r.asks[0]!].sort(), ['w1', 'w2'], r.text)
  assert.deepEqual(r.passes, [['a', 'bad']], 'nothing is left to gate after the head')
})

test('a red Docker head discards the candidate of the other side once; it gates next, on its own', async t => {
  const r = await redHead(t, {
    head: ['a', 'bad'],
    headExtra: { needsDocker: true },
    waiting: { w1: { needsDocker: false }, w2: { needsDocker: true }, w3: { needsDocker: false } },
    stacked: true,
  })
  assert.deepEqual(r.text.match(/SPECULATIVE_DISCARD .*/g)?.length, 1, r.text)
  assert.match(r.text, /SPECULATIVE_DISCARD reason=head_gate_red gate=2 .*branches=w1,w3/)
  assert.deepEqual(r.asks[0], ['w2'], 'only the Docker side joins the retest')
  assert.deepEqual(r.passes, [
    ['a', 'bad'],
    ['w1', 'w3'],
  ])
})

test('waiting tickets join the retest while a fast lane waits; it goes next, before any new batch', async t => {
  const waiting = Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`w${i + 1}`, {}]))
  const r = await redHead(t, { head: ['a', 'b', 'c', 'bad'], waiting, fastLane: true })
  assert.deepEqual(r.asks, [['w1', 'w2', 'w3', 'w4', 'w5'], null], r.text)
  assert.deepEqual(r.passes, [['a', 'b', 'c', 'bad']], r.text)
  assert.match(r.text, /PIPELINE_END reason=fast_lane_wait gate=2 /)
  assert.deepEqual([r.entry('w5').state, r.entry('w6').state], ['landed', 'queued'])
})

for (const [label, sc] of [
  ['a critical member', { headExtra: { priority: 'critical' } }],
  ['a critical culprit', { culpritExtra: { priority: 'critical' } }],
  ['a red main', { redMain: true }],
  ['a dry run', { dryRun: true }],
] as const)
  test(`${label}: nothing joins the retest`, async t => {
    const r = await redHead(t, { head: ['a', 'bad'], waiting: { w1: {} }, ...sc })
    assert.deepEqual(r.asks, [null, null], r.text)
    assert.ok(!r.text.includes('TOP_UP gate='), r.text)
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
