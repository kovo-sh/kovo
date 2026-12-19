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
const settled = (
  i: number,
  status: string,
  msAgo = 5 * MIN,
  attempts = 1,
  priority = 'normal',
) => ({
  branch: `agents/hist-${priority}-${i}`,
  sha: sha(1000 + i),
  stream: `hist-${i}`,
  priority,
  state: status === 'MERGED' || status === 'PASS' || status === 'NOOP' ? 'landed' : 'failed',
  status,
  attempts,
  enqueuedAt: iso(msAgo + MIN),
  updatedAt: iso(msAgo),
  failure: null,
  nonKernel: true,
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
  failure: null,
  nonKernel: true,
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

const history = (pass: number, fail: number, priority = 'normal') => [
  ...Array.from({ length: pass }, (_, i) => settled(i, 'MERGED', 5 * MIN, 1, priority)),
  ...Array.from({ length: fail }, (_, i) => settled(pass + i, 'GATE_FAILED', 5 * MIN, 1, priority)),
]

describe('pass-rate-sized merge-train batches', () => {
  test('N maximises landed per gate run under owner ejection; p = 1 or no history adds no bound', () => {
    assert.equal(batchSizeForPassRate(0.9, 8), 6)
    assert.equal(batchSizeForPassRate(0.95, 32), 9)
    assert.equal(batchSizeForPassRate(0.95, 4), 4, 'searched only up to the ceiling')
    assert.equal(batchSizeForPassRate(0.5, 8), 3)
    assert.equal(batchSizeForPassRate(0.3, 32), 1)
    assert.equal(batchSizeForPassRate(0, 8), 1)
    assert.equal(batchSizeForPassRate(1, 8), null)
    assert.equal(batchSizeForPassRate(null, 8), null)
    assert.throws(() => batchSizeForPassRate(0.8, 0), /illegal batch ceiling/)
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
    assert.deepEqual(firstTryPassRate(entries, NOW, 'rest'), { lane: 'rest', p: 0.9, samples: 10 })
    assert.deepEqual(firstTryPassRate([queued(1)], NOW, 'rest'), {
      lane: 'rest',
      p: null,
      samples: 0,
    })
    assert.deepEqual(sizeReadyBatch({ entries }, 4, NOW, 'rest'), {
      lane: 'rest',
      p: 0.9,
      samples: 10,
      slots: 4,
      ceiling: 8,
      adaptive: 8,
      passRate: 6,
      band: null,
      n: 6,
    })
    const none = sizeReadyBatch({ entries: [] }, 4, NOW, 'rest')
    assert.equal(
      formatBatchSizeLine(none, 8, 72),
      'BATCH_SIZE lane=rest p=none samples=0 n=8 adaptive=8 passRate=none queued=72 ceiling=8 slots=4 band=none',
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
      /^merge-train-queue: BATCH_SIZE lane=rest p=0.90 samples=10 n=6 adaptive=8 passRate=6 queued=18 ceiling=8 slots=4 band=none$/m,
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
      assert.match(
        stderr,
        /BATCH_SIZE lane=rest .* n=8 adaptive=8 passRate=none queued=18 ceiling=8 slots=4 band=none$/m,
      )
    }
  })

  test('a ready critical ticket takes the claim whatever p says; the oldest normals fill its spare slots', t => {
    const file = queueFile(t, [
      ...history(10, 0),
      ...Array.from({ length: 5 }, (_, i) => queued(i)),
      queued(9, 'critical'),
    ])
    assert.deepEqual(
      dequeue(file).branches,
      [9, 0, 1, 2, 3, 4].map(i => queued(i).branch),
    )
    assert.deepEqual(dequeue(file).branches, [], 'no normal ticket waits behind the critical claim')
  })

  test('per-lane p: critical samples at p = 0.25 bound a critical claim to 1; normal p = 1 keeps normal batches large', t => {
    const file = queueFile(t, [
      ...history(1, 3, 'critical'),
      ...history(12, 0),
      ...Array.from({ length: 3 }, (_, i) => queued(i, 'critical')),
      ...Array.from({ length: 10 }, (_, i) => queued(10 + i)),
    ])
    const crit = dequeue(file)
    assert.deepEqual(crit.branches, [queued(0).branch], 'critical p = 0.25 -> one ticket per gate')
    assert.match(
      crit.stderr,
      /^merge-train-queue: BATCH_SIZE lane=critical p=0\.25 samples=4 n=1 adaptive=8 passRate=1 queued=13 /m,
    )
    for (const i of [1, 2])
      assert.deepEqual(dequeue(file).branches, [queued(i).branch], 'criticals go first, solo')
    const normal = dequeue(file)
    assert.equal(normal.branches.length, 8, 'normal p = 1 adds no bound: the adaptive N')
    assert.match(
      normal.stderr,
      /BATCH_SIZE lane=rest p=1\.00 samples=12 n=8 adaptive=8 passRate=none /m,
    )
  })

  test('a repaired re-enqueue (new sha after GATE_FAILED) samples as a failure, not a first-try pass', t => {
    const file = queueFile(t, [queued(0, 'critical')]) // settles stamp the real clock: no NOW-relative history
    const [first] = q.dequeueReadyBatch({ file, now: () => NOW, soloSlots: 4 }) as {
      branch: string
      sha: string
    }[]
    const gate = {
      branch: first.branch,
      status: 'GATE_FAILED',
      sha: first.sha,
      logPath: '/dev/null',
    }
    q.applyBatchResults([first], [gate], { file, mainSha: sha(7) })
    const rate = () => firstTryPassRate(q.readQueue(file).entries, Date.now(), 'critical')
    assert.deepEqual(rate(), { lane: 'critical', p: 0, samples: 1 })
    // The repair lands on a new head (attempts reset to 0): still the branch's failed first try.
    q.enqueueBranch(
      { branch: first.branch, sha: sha(99), priority: 'critical', criticalReason: 'merge-infra' },
      { file },
    )
    assert.equal(
      q.readQueue(file).entries.at(-1).failure.sha,
      first.sha,
      'the earlier head failure is kept',
    )
    const [repaired] = q.dequeueReadyBatch({ file, soloSlots: 4 }) as {
      branch: string
      sha: string
    }[]
    assert.equal(repaired.sha, sha(99))
    const merged = { branch: repaired.branch, status: 'MERGED', sha: sha(98) }
    q.applyBatchResults([repaired], [merged], { file, mainSha: sha(7) })
    const landed = q.readQueue(file).entries.at(-1)
    assert.equal(landed.state, 'landed')
    assert.equal(landed.attempts, 1)
    assert.deepEqual(rate(), { lane: 'critical', p: 0, samples: 1 }, 'not a first-try pass sample')
    // A landed branch re-used for new work starts clean.
    q.enqueueBranch(
      { branch: first.branch, sha: sha(97), priority: 'critical', criticalReason: 'merge-infra' },
      { file },
    )
    assert.equal(q.readQueue(file).entries.at(-1).failure, null)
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
      /^merge-train-queue: BATCH_SIZE lane=rest p=0.90 samples=10 n=6 adaptive=8 passRate=6 queued=8 ceiling=8 slots=4 band=none$/m,
    )
  })
})
