/**
 * Top-up of a red batch's retest, train side (merge-train-speculative.mts `topUp` port, merge-train-queue.mjs `joins`):
 *   - waiting tickets join the kept members up to the batch size, settle with the head and count as no batch of their
 *     own in the measured batch pass rate;
 *   - a critical ticket, another kernel class, a re-armed failure and a member of this cycle never join;
 *   - a candidate stacked on the red tip is released first, so its tickets join instead of waiting for its dead gate;
 *   - a later retest tops up again, into the same batch;
 *   - a critical member's retest, a red main, a dry run and a full batch take nothing.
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
import { POOL_HAS_ROOM } from '../scripts/lib/merge-train-pool-busy.mts'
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
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)

const SIZE = 8
type Extra = Record<string, unknown>
type Entry = { branch: string; state: string; claimedAt: string; joinedBatch?: string }

interface Scenario {
  readonly head: readonly string[]
  /** Queued once the head batch is claimed. */
  readonly waiting: Readonly<Record<string, Extra>>
  readonly headExtra?: Extra
  /** Let a candidate stack on the head's tip before the head's gate goes red. */
  readonly stacked?: boolean
  readonly redMain?: boolean
  /** The first retest names its last member as a second culprit. */
  readonly secondCulprit?: boolean
  readonly dryRun?: boolean
}

/** One red head pass whose last member is the culprit; it asks `topUp` for two retests, then lands the rest + whoever joined. */
async function redHead(t: TestContext, sc: Scenario) {
  const dir = seedThisHostTrainRecord(mkdtempSync(join(tmpdir(), 'kovo-top-up-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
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
  write(sc.head.map(b => ticket(b, sc.headExtra ?? {})))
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
      criticalClaimable: (_f, scope) => q.criticalClaimable(file, scope),
      batchPassRate: () => ({ p: sc.stacked ? 0.9 : 0.1, samples: 10 }),
      releaseClaims: claims => q.releaseClaims(claims, { file }),
      applyBatchResults: (claims, results, o) =>
        q.applyBatchResults(claims, results, { ...o, file }),
    },
    poolBusy: POOL_HAS_ROOM,
    redLockPath,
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
      rearmed: {
        requeues: [
          {
            cause: { kind: 'repair' },
            prevState: 'failed',
            prevStatus: 'GATE_FAILED',
            prevSha: 'f',
          },
        ],
      },
      fits: {},
    },
    headExtra: { gateLane: 'scoped' },
  })
  assert.deepEqual(r.asks[0], ['fits'], r.text)
})

test('a candidate stacked on the red tip is released at once and its tickets join', async t => {
  const r = await redHead(t, { head: ['a', 'bad'], waiting: { w1: {}, w2: {} }, stacked: true })
  assert.match(r.text, /SPECULATIVE_DISCARD reason=head_gate_red gate=2 .*branches=w1/)
  assert.deepEqual([...r.asks[0]!].sort(), ['w1', 'w2'], r.text)
  assert.deepEqual(r.passes, [['a', 'bad']], 'nothing is left to gate after the head')
})

for (const [label, sc] of [
  ['a critical member', { headExtra: { priority: 'critical' } }],
  ['a red main', { redMain: true }],
  ['a dry run', { dryRun: true }],
] as const)
  test(`${label}: nothing joins the retest`, async t => {
    const r = await redHead(t, { head: ['a', 'bad'], waiting: { w1: {} }, ...sc })
    assert.deepEqual(r.asks, [null, null], r.text)
    assert.ok(!r.text.includes('TOP_UP gate='), r.text)
  })
