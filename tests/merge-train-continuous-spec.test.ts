/**
 * Continuous speculation (scripts/lib/merge-train-speculative.mts): a speculation stays open until the head pass has
 * SETTLED (gate, post-gate checks, landing), not only while its first gate runs; a red head gate stops it; and a head
 * pass that leaves no reusable speculation claims the next head in the same cycle (`PIPELINE_CONTINUE`) instead of
 * ending the pipeline, except for a branch already gated in this cycle (`PIPELINE_END reason=branch_in_cycle`).
 * Hermetic: in-memory queue, gates and landings the test releases; no repo, network or worker-gate.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  runSpeculativeBatches,
  type GateResult,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

const ticket = (
  branch: string,
  sha = Buffer.from(branch).toString('hex').padEnd(40, '0').slice(0, 40),
) => ({
  branch,
  sha,
})

function held<T = void>() {
  let release!: (v: T) => void
  const released = new Promise<T>(r => (release = r))
  return { release, released }
}

/**
 * In-memory train. Pass 0's gate waits for `headGate` (its verdict), then its landing waits for `landing`; every
 * later pass gates and lands at once. Speculative gates settle at once with `{ ok: true }` (+ `checks` if given).
 */
function harness(o: { specChecks?: () => Promise<unknown> } = {}) {
  const queue: QueueClaim[] = []
  const logs: string[] = []
  const specGates: string[][] = []
  const passes: string[][] = []
  const headGate = held<GateResult>()
  const landing = held()
  let headGated!: () => void
  const gated = new Promise<void>(r => (headGated = r))
  let main = 'f'.repeat(40)
  let n = 0
  let pass = 0
  const tips = new Map<string, string>()
  /** Deterministic tips (merge-batch.mjs buildTip pins commit dates): same base + branches -> same SHA. */
  const tipOf = (base: string, branches: readonly string[]) => {
    const key = `${base}+${branches.join(',')}`
    if (!tips.has(key)) tips.set(key, (++n).toString(16).padStart(40, '0'))
    return tips.get(key)!
  }
  const io: SpeculativeIo = {
    runMergeBatch: async (opts, deps) => {
      const branches = opts.branches as string[]
      const wrap = deps.wrapGate as (g: SpeculativeIo['gate']) => SpeculativeIo['gate']
      const first = pass++ === 0
      passes.push(branches)
      const tip = tipOf(main, branches)
      const r = await wrap(async () => (first ? headGate.released : { ok: true }))({
        baseSha: main,
        tipSha: tip,
        label: 'pass',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      if (first) {
        headGated()
        await landing.released // post-gate checks + publish of the head
      }
      const ok = !!r.ok
      if (ok) main = r.gatedTip ?? tip
      const results = branches.map(branch => ({ branch, status: ok ? 'MERGED' : 'GATE_FAILED' }))
      return {
        base: 'main',
        baseSha: main,
        gateCalls: 1,
        landings: ok ? 1 : 0,
        elapsedMs: 1,
        results,
        merged: ok ? branches : [],
        failed: ok ? [] : branches,
      }
    },
    gate: async req => {
      specGates.push([...req.branches])
      return o.specChecks ? { ok: true, checks: o.specChecks() } : { ok: true }
    },
    buildTip: (_repo, base, branches) => ({
      tip: tipOf(
        base,
        branches.map(b => b.name),
      ),
      included: branches,
    }),
    revParse: () => main,
    treeOf: (_repo, s) => `tree-${s}`,
    queue: {
      dequeueReadyBatch: () => queue.splice(0, queue.length),
      claimableCount: () => queue.length,
      criticalClaimable: () => false,
      passRate: lane => ({ lane, p: null, samples: 0 }),
      releaseClaims: claims => void queue.push(...claims),
      applyBatchResults: (_claims, results) => ({
        landed: results.filter(r => r.status === 'MERGED').map(r => r.branch),
        requeued: [],
        failed: results.filter(r => r.status !== 'MERGED').map(r => r.branch),
        stale: [],
      }),
    },
    redLockPath: join(mkdtempSync(join(tmpdir(), 'kovo-continuous-spec-')), 'main-red.lock'),
    recordCriticalLane: () => {},
    pollMs: 2,
    log: line => void logs.push(line),
  }
  roots.push(join(io.redLockPath, '..'))
  const run = () => runSpeculativeBatches({ repo: '/nonexistent', base: 'main' }, {}, {}, io)
  return { queue, logs, specGates, passes, headGate, landing, gated, run }
}

const pause = (ms: number) => new Promise(r => setTimeout(r, ms))
async function waitFor(what: string, ok: () => boolean, logs: readonly string[]) {
  const end = Date.now() + 3000
  while (!ok()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}\n${logs.join('\n')}`)
    await pause(2)
  }
}

test('a ticket arriving while the green head is still landing gates speculatively and is reused', async () => {
  const h = harness()
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  h.headGate.release({ ok: true })
  await h.gated // the head gate passed; its landing is still in flight
  h.queue.push(ticket('agents/late'))
  await waitFor('speculative gate', () => h.specGates.length === 1, h.logs)
  assert.deepEqual(h.specGates, [['agents/late']])
  h.landing.release()
  const s = await run
  assert.deepEqual(s?.merged, ['agents/head', 'agents/late'])
  assert.ok(
    h.logs.some(l => /^SPECULATIVE_REUSE gate=2 /.test(l)),
    h.logs.join('\n'),
  )
  assert.ok(!h.logs.some(l => /SPECULATIVE_DISCARD|PIPELINE_CONTINUE/.test(l)), h.logs.join('\n'))
})

test('a red head gate stops speculation; the ticket gates as the next head of the same cycle', async () => {
  const h = harness()
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  h.headGate.release({ ok: false })
  await h.gated
  h.queue.push(ticket('agents/late'))
  await pause(20) // many speculation polls while the red head bisects / settles
  assert.deepEqual(h.specGates, [], 'no candidate stacked behind a red head gate')
  h.landing.release()
  const s = await run
  assert.deepEqual(s?.failed, ['agents/head'])
  assert.deepEqual(s?.merged, ['agents/late'])
  assert.ok(
    h.logs.some(l => /^PIPELINE_CONTINUE gate=2 on=f{40} branches=agents\/late$/.test(l)),
    h.logs.join('\n'),
  )
})

test('a branch already gated in this cycle ends the pipeline: its claim is released for the next cycle', async () => {
  const h = harness()
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  h.headGate.release({ ok: false })
  await h.gated
  h.queue.push(ticket('agents/head', 'e'.repeat(40))) // re-enqueued at a new head while its old head is in this cycle
  h.landing.release()
  const s = await run
  assert.deepEqual(s?.failed, ['agents/head'])
  assert.deepEqual(s?.merged, [])
  assert.ok(
    h.logs.includes('PIPELINE_END reason=branch_in_cycle:agents/head gate=2 branches=agents/head'),
    h.logs.join('\n'),
  )
  assert.deepEqual(h.queue, [ticket('agents/head', 'e'.repeat(40))])
  assert.equal(h.passes.length, 1)
})

test('a discarded speculation is drained with the tip checks started beside its gate', async () => {
  const checks = held()
  let drained = false
  const h = harness({ specChecks: () => checks.released.then(() => void (drained = true)) })
  h.queue.push(ticket('agents/head'))
  const run = h.run()
  await pause(5)
  h.queue.push(ticket('agents/late'))
  await waitFor('speculative gate', () => h.specGates.length === 1, h.logs)
  h.headGate.release({ ok: false }) // the head never lands: the speculation on its candidate is discarded
  h.landing.release()
  let settled = false
  void run.then(() => (settled = true))
  await pause(20)
  assert.equal(settled, false, 'the cycle waits for the discarded candidate checks')
  checks.release()
  const s = await run
  assert.ok(drained)
  assert.ok(
    h.logs.some(l => /^SPECULATIVE_DISCARD reason=head_not_landed gate=2 /.test(l)),
    h.logs.join('\n'),
  )
  assert.deepEqual(s?.merged, ['agents/late'])
})
