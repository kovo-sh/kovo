/**
 * Kernel-only merge-train batches (GATE-KERNEL-LANE a): a non-critical claim is homogeneous (a kernel-led claim
 * carries no non-kernel ticket and vice versa; merge-train-priority.mts `composeClaim`), each class samples and sizes
 * by its own pass-rate lane (`kernel` | `rest`), and a failed kernel batch lowers only the `kernel` lane's adaptive N
 * (merge-train-batch-size.mts). A true P0 claim and its piggybacked riders keep their mixed order and the `critical`
 * lane. Hermetic: pure helpers plus a temp queue file driven through the real queue and a separate consumer process.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  NON_KERNEL_SWEEP_LIMIT,
  composeClaim,
  selectPriorityBatch,
} from '../scripts/lib/merge-train-priority.mts'
import {
  firstTryPassRate,
  passRateLane,
  recordBatchOutcome,
  sizeReadyBatch,
} from '../scripts/lib/merge-train-batch-size.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)

const NOW = Date.parse('2026-12-17T08:30:00.000Z')
const MIN = 60_000
const AGING = { boostMs: 0, nowMs: NOW }
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, '0')

/** A queued ticket `i` (older for smaller i) of class `kind`. */
const ticket = (i: number, kind: 'kernel' | 'fast', priority = 'normal') => ({
  branch: `agents/${kind}-${priority}-${i}`,
  sha: sha(i + 1),
  stream: `${kind}-${i}`,
  priority,
  nonKernel: kind === 'fast',
  state: 'queued',
  attempts: 0,
  enqueuedAt: iso(30 * MIN - i * 1000),
  updatedAt: iso(30 * MIN - i * 1000),
  status: null,
  failure: null,
})
/** A first-claim gate verdict settled 5 minutes before NOW. */
const settled = (i: number, kind: 'kernel' | 'fast', status: 'MERGED' | 'GATE_FAILED') => ({
  ...ticket(100 + i, kind),
  state: status === 'MERGED' ? 'landed' : 'failed',
  status,
  attempts: 1,
  updatedAt: iso(5 * MIN),
})
const mixed = [ticket(0, 'kernel'), ticket(1, 'fast'), ticket(2, 'kernel'), ticket(3, 'fast')]

function queueFile(t: TestContext, entries: object[], extra: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kernel-lane-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const body = { schema: q.QUEUE_SCHEMA, updatedAt: null, entries, ...extra }
  writeFileSync(file, `${JSON.stringify(body)}\n`)
  return file
}
const saved = (file: string) => JSON.parse(readFileSync(file, 'utf8'))

/** Run `fn` with merge-train-queue stderr captured. */
function captured<T>(fn: () => T): { value: T; stderr: string } {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}
type Claim = { branch: string; sha: string; priority: string; nonKernel: boolean }
const claim = (file: string) =>
  captured(() => q.dequeueReadyBatch({ file, now: () => NOW, soloSlots: 8 }) as Claim[])

describe('kernel-only merge-train claims', () => {
  test('mixed ready set: a starvation-guard (kernel-led) claim carries no non-kernel ticket', t => {
    const sel = selectPriorityBatch(mixed, null, Infinity, AGING, null)
    const c = composeClaim(sel, { nonKernel: NON_KERNEL_SWEEP_LIMIT, full: 0 })
    assert.deepEqual(
      c.tickets.map(e => e.branch),
      [mixed[0].branch, mixed[2].branch],
    )
    assert.equal(c.lane, 'kernel')

    const file = queueFile(t, mixed, { consecutiveNonKernelSweeps: NON_KERNEL_SWEEP_LIMIT })
    const { value, stderr } = claim(file)
    assert.ok(value.length > 0 && value.every(e => e.nonKernel === false), JSON.stringify(value))
    assert.match(stderr, /BATCH_SIZE lane=kernel p=none samples=0 n=2 /)
    assert.equal(saved(file).consecutiveNonKernelSweeps, 0, 'the kernel claim resets the guard')
    assert.deepEqual(
      claim(file).value.map(e => e.branch),
      [mixed[1].branch, mixed[3].branch],
      'the non-kernel tickets take the next claim on their own',
    )
  })

  test('mixed ready set: a non-kernel-led claim carries no kernel ticket, riders included', () => {
    const sel = selectPriorityBatch(mixed, null, Infinity, AGING, null)
    const c = composeClaim(sel, { nonKernel: 0, full: 0 })
    assert.deepEqual(
      c.tickets.map(e => e.branch),
      [mixed[1].branch, mixed[3].branch],
    )
    assert.equal(c.lane, 'rest')
    // A drum-style selection whose piggybacked riders mix both classes keeps only the lead class's riders.
    const riders = [ticket(5, 'kernel', 'high'), ticket(6, 'fast', 'high')]
    const lead = [ticket(4, 'fast', 'high')]
    const drum = {
      kind: 'drum' as const,
      lane: 'drum' as const,
      drumId: 'd1',
      picked: [...lead, ...riders],
      piggybacked: riders,
    }
    const fast = composeClaim(drum, { nonKernel: 0, full: 0 })
    assert.deepEqual(
      fast.tickets.map(e => e.branch),
      [lead[0].branch, riders[1].branch],
    )
    assert.equal(fast.lane, 'rest')
    const kernelDrum = { ...drum, picked: [ticket(7, 'kernel', 'high'), ...riders] }
    const k = composeClaim(kernelDrum, { nonKernel: 0, full: 0 })
    assert.deepEqual(
      k.tickets.map(e => e.branch),
      [kernelDrum.picked[0].branch, riders[0].branch],
    )
    assert.equal(k.lane, 'kernel')
  })

  test('kernel and non-kernel verdicts sample separate pass-rate lanes', () => {
    const entries = [
      settled(0, 'kernel', 'GATE_FAILED'),
      settled(1, 'kernel', 'MERGED'),
      settled(2, 'fast', 'MERGED'),
    ]
    assert.equal(passRateLane(entries[0]), 'kernel')
    assert.equal(passRateLane({ priority: 'normal' }), 'kernel', 'legacy unclassified = kernel')
    assert.equal(passRateLane(entries[2]), 'rest')
    assert.equal(passRateLane({ priority: 'critical', nonKernel: true }), 'critical')
    assert.deepEqual(firstTryPassRate(entries, NOW, 'kernel'), {
      lane: 'kernel',
      p: 0.5,
      samples: 2,
    })
    assert.deepEqual(firstTryPassRate(entries, NOW, 'rest'), { lane: 'rest', p: 1, samples: 1 })
    const qu = { entries, batchSize: 8, kernelBatchSize: 2 }
    const k = sizeReadyBatch(qu, 8, NOW, 'kernel')
    assert.deepEqual(
      [k.adaptive, k.passRate, k.n],
      [2, 3, 2],
      'kernel p = 0.5 -> ejection-aware bound 3',
    )
    const r = sizeReadyBatch(qu, 8, NOW, 'rest')
    assert.deepEqual([r.adaptive, r.passRate, r.n], [8, null, 8])
  })

  test('a failed kernel batch lowers only the kernel lane; a non-kernel pass raises only the rest lane', t => {
    const qu: Record<string, unknown> = { batchSize: 8, kernelBatchSize: 8, batchCeiling: 16 }
    const kernel = [
      { branch: 'agents/k1', nonKernel: false },
      { branch: 'agents/k2', nonKernel: false },
    ]
    const red = [
      { branch: 'agents/k1', status: 'GATE_FAILED', sha: sha(1) },
      { branch: 'agents/k2', status: 'GATE_FAILED', sha: sha(2) },
    ]
    assert.equal(
      recordBatchOutcome(qu, kernel, red),
      'BATCH_ADAPT outcome=split adaptive=8->4 lane=kernel cause=gate',
    )
    assert.deepEqual([qu.kernelBatchSize, qu.batchSize], [4, 8])
    const fast = [{ branch: 'agents/n1', nonKernel: true }]
    const green = [{ branch: 'agents/n1', status: 'MERGED', sha: sha(3) }]
    assert.equal(
      recordBatchOutcome(qu, fast, green),
      'BATCH_ADAPT outcome=passed_first_try adaptive=8->16 lane=rest',
    )
    assert.deepEqual([qu.kernelBatchSize, qu.batchSize], [4, 16])

    // Through the real queue: claim the kernel-led batch, settle it red, and only `kernelBatchSize` moves.
    const file = queueFile(t, mixed, {
      consecutiveNonKernelSweeps: NON_KERNEL_SWEEP_LIMIT,
      batchSize: 8,
    })
    const claimed = claim(file).value
    const rows = claimed.map(c => ({ branch: c.branch, status: 'GATE_FAILED', sha: c.sha }))
    const settledOut = captured(() =>
      q.applyBatchResults(claimed, rows, { file, mainSha: sha(0xabc) }),
    )
    assert.match(
      settledOut.stderr,
      /BATCH_ADAPT outcome=split adaptive=8->4 lane=kernel cause=gate/,
    )
    assert.deepEqual([saved(file).kernelBatchSize, saved(file).batchSize], [4, 8])
  })

  test('a critical claim is unchanged: mixed riders in plain order, the critical lane, no lane resize', () => {
    const ready = [
      ticket(0, 'fast', 'critical'),
      ticket(1, 'kernel', 'high'),
      ticket(2, 'fast', 'high'),
      ticket(3, 'kernel', 'normal'),
    ]
    const sel = selectPriorityBatch(ready, null, Infinity, AGING, null)
    for (const sweeps of [0, NON_KERNEL_SWEEP_LIMIT]) {
      const c = composeClaim(sel, { nonKernel: sweeps, full: 0 })
      assert.deepEqual(c.tickets, sel.picked)
      assert.deepEqual(
        c.tickets.map(e => e.branch),
        [ready[0].branch, ready[1].branch, ready[2].branch],
      )
      assert.equal(c.lane, 'critical')
    }
    const qu: Record<string, unknown> = { batchSize: 8, kernelBatchSize: 8, batchCeiling: 16 }
    const solo = [{ branch: ready[0].branch, priority: 'critical', nonKernel: true }]
    const row = [{ branch: ready[0].branch, status: 'GATE_FAILED', sha: sha(1) }]
    assert.equal(recordBatchOutcome(qu, solo, row), null, 'a solo P0 never resizes a lane')
    const withRiders = [...solo, { branch: ready[1].branch, priority: 'high', nonKernel: false }]
    assert.match(String(recordBatchOutcome(qu, withRiders, row)), /lane=rest cause=single_red$/)
    assert.deepEqual(
      [qu.kernelBatchSize, qu.batchSize],
      [8, 4],
      'P0 + riders: the pre-kernel-lane N',
    )
  })

  test('real process: a separate consumer sizes a kernel-led claim from the kernel lane only', t => {
    const file = queueFile(
      t,
      [
        settled(0, 'kernel', 'GATE_FAILED'),
        settled(1, 'kernel', 'MERGED'),
        settled(3, 'kernel', 'GATE_FAILED'),
        settled(4, 'kernel', 'GATE_FAILED'),
        ...Array.from({ length: 6 }, (_, i) => settled(10 + i, 'fast', 'MERGED')),
        ...mixed,
      ],
      { consecutiveNonKernelSweeps: NON_KERNEL_SWEEP_LIMIT },
    )
    const r = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const lib = await import(${JSON.stringify(pathToFileURL(LIB).href)})
console.log(JSON.stringify(lib.dequeueReadyBatch({ file: ${JSON.stringify(file)}, now: () => ${NOW}, soloSlots: 8 }).map(e => e.branch)))`,
      ],
      { encoding: 'utf8', env: { ...process.env, NODE_TEST_CONTEXT: '' } },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout), [mixed[0].branch], 'kernel p = 0.25 -> one ticket')
    assert.match(
      r.stderr,
      /^merge-train-queue: BATCH_SIZE lane=kernel p=0\.25 samples=4 n=1 adaptive=8 passRate=1 /m,
    )
  })
})
