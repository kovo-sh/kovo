/**
 * Pass-rate-sized merge-train batches (scripts/lib/merge-train-batch-size.mts, wired into merge-train-queue.mjs
 * `dequeueReadyBatch`): the pass-rate bound is the largest N whose all-pass chance p^N is >= 1/2, with p the
 * rolling-hour first-try pass rate measured from settled queue tickets; p = 1 / no history adds no bound (the
 * adaptive N alone, see merge-train-adaptive-batch.test.ts), and a ready critical ticket keeps the single-ticket
 * lane. Hermetic temp queue files + injected clock.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  PASS_RATE_WINDOW_MS,
  batchSizeForPassRate,
  firstTryPassRate,
  formatBatchSizeLine,
  sizeReadyBatch,
} from '../scripts/lib/merge-train-batch-size.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = await import(pathToFileURL(LIB).href)

const NOW = Date.parse('2026-12-10T08:30:00.000Z')
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, '0')
const MIN = 60_000

/** A settled ticket from the history: first-claim (attempts 1) gate verdict `status`, `msAgo` before NOW. */
const settled = (i: number, status: string, msAgo = 5 * MIN, attempts = 1) => ({
  branch: `agents/hist-${i}`,
  sha: sha(1000 + i),
  stream: `hist-${i}`,
  priority: 'normal',
  state: status === 'MERGED' || status === 'PASS' || status === 'NOOP' ? 'landed' : 'failed',
  status,
  attempts,
  enqueuedAt: iso(msAgo + MIN),
  updatedAt: iso(msAgo),
})
const queued = (i: number, priority = 'normal') => ({
  branch: `agents/q-${String(i).padStart(2, '0')}`,
  sha: sha(i + 1),
  stream: `q-${i}`,
  priority,
  state: 'queued',
  attempts: 0,
  enqueuedAt: iso(30 * MIN - i * 1000),
  updatedAt: iso(30 * MIN - i * 1000),
  status: null,
})

function queueFile(t: TestContext, entries: object[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-batch-size-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  writeFileSync(file, `${JSON.stringify({ schema: q.QUEUE_SCHEMA, updatedAt: null, entries })}\n`)
  return file
}

/** dequeueReadyBatch with stderr captured (BATCH_SIZE telemetry). */
function dequeue(file: string, opts: Record<string, unknown> = {}) {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const claims = q.dequeueReadyBatch({ file, now: () => NOW, soloSlots: 4, ...opts }) as {
      branch: string
    }[]
    return { branches: claims.map(c => c.branch), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

const history = (pass: number, fail: number) => [
  ...Array.from({ length: pass }, (_, i) => settled(i, 'MERGED')),
  ...Array.from({ length: fail }, (_, i) => settled(pass + i, 'GATE_FAILED')),
]

describe('pass-rate-sized merge-train batches', () => {
  test('N = max(1, floor(ln 0.5 / ln p)); p = 1 or no history adds no bound (never the queue depth)', () => {
    assert.equal(batchSizeForPassRate(0.9), 6)
    assert.equal(batchSizeForPassRate(0.95), 13)
    assert.equal(batchSizeForPassRate(0.5), 1)
    assert.equal(batchSizeForPassRate(0.3), 1)
    assert.equal(batchSizeForPassRate(0), 1)
    assert.equal(batchSizeForPassRate(1), null)
    assert.equal(batchSizeForPassRate(null), null)
    for (const p of [0.6, 0.8, 0.9, 0.97]) {
      const n = batchSizeForPassRate(p) ?? 0
      assert.ok(
        p ** n >= 0.5 && p ** (n + 1) < 0.5,
        `p=${p}: N=${n} is the largest batch with p^N >= 0.5`,
      )
    }
  })

  test('first-try pass rate samples only first-claim gate verdicts inside the rolling hour', () => {
    const entries = [
      ...history(9, 1),
      settled(20, 'GATE_FAILED', PASS_RATE_WINDOW_MS + MIN), // outside the window
      settled(21, 'GATE_FAILED', 5 * MIN, 2), // second claim: not first-try
      settled(22, 'MAIN_RED'), // not a verdict on the ticket
      settled(23, 'CONFLICT_DEFERRED'),
      settled(24, 'NOOP'),
      settled(25, 'GATE_FAILED', -MIN), // clock skew: settled "in the future"
      queued(1),
    ]
    assert.deepEqual(firstTryPassRate(entries, NOW), { p: 0.9, samples: 10 })
    assert.deepEqual(firstTryPassRate([queued(1)], NOW), { p: null, samples: 0 })
    assert.deepEqual(sizeReadyBatch({ entries }, 4, NOW), {
      p: 0.9,
      samples: 10,
      slots: 4,
      ceiling: 8,
      adaptive: 8,
      passRate: 6,
      n: 6,
    })
    const none = sizeReadyBatch({ entries: [] }, 4, NOW)
    assert.equal(
      formatBatchSizeLine(none, 8, 72),
      'BATCH_SIZE n=8 adaptive=8 passRate=none queued=72 ceiling=8 slots=4',
    )
  })

  test('dequeueReadyBatch claims N = 6 of 18 at p = 0.9 and logs BATCH_SIZE', t => {
    const file = queueFile(t, [
      ...history(9, 1),
      ...Array.from({ length: 18 }, (_, i) => queued(i)),
    ])
    const { branches, stderr } = dequeue(file)
    assert.deepEqual(
      branches,
      Array.from({ length: 6 }, (_, i) => queued(i).branch),
      'oldest six',
    )
    assert.match(
      stderr,
      /^merge-train-queue: BATCH_SIZE n=6 adaptive=8 passRate=6 queued=18 ceiling=8 slots=4$/m,
    )
    // An explicit caller max still bounds the claim.
    const next = dequeue(file, { max: 2 })
    assert.equal(next.branches.length, 2)
  })

  test('p = 1 and an empty history both claim the adaptive N, never the whole queue depth', t => {
    const all = Array.from({ length: 18 }, (_, i) => queued(i))
    for (const hist of [history(12, 0), []]) {
      const { branches, stderr } = dequeue(queueFile(t, [...hist, ...all]))
      assert.equal(branches.length, 8)
      assert.match(stderr, /BATCH_SIZE n=8 adaptive=8 passRate=none queued=18 ceiling=8 slots=4$/m)
    }
  })

  test('a ready critical ticket keeps the single-ticket lane whatever p says', t => {
    const file = queueFile(t, [
      ...history(10, 0),
      ...Array.from({ length: 5 }, (_, i) => queued(i)),
      queued(9, 'critical'),
    ])
    assert.deepEqual(dequeue(file).branches, [queued(9).branch])
    assert.equal(dequeue(file).branches.length, 5, 'the normal lane then claims its batch')
  })

  test('real process: a separate consumer process sizes its claim from the queue file history', t => {
    const file = queueFile(t, [...history(9, 1), ...Array.from({ length: 8 }, (_, i) => queued(i))])
    const r = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `const lib = await import(${JSON.stringify(pathToFileURL(LIB).href)})
console.log(JSON.stringify(lib.dequeueReadyBatch({ file: ${JSON.stringify(file)}, now: () => ${NOW}, soloSlots: 4 }).map(e => e.branch)))`,
      ],
      { encoding: 'utf8', env: { ...process.env, NODE_TEST_CONTEXT: '' } },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout).length, 6)
    assert.match(
      r.stderr,
      /^merge-train-queue: BATCH_SIZE n=6 adaptive=8 passRate=6 queued=8 ceiling=8 slots=4$/m,
    )
  })
})
