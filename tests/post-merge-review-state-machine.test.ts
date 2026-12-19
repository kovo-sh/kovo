/**
 * The one post-merge review state machine (post-merge-review-state.mts) and its serialized terminal writer
 * (post-merge-review-writer.mts). QA bug-hunt 10845539f: every reader folded the ledger its own way, so a
 * `review_skipped` after `review_started` was `pending` to `foldLedger` but closed to the orphan scan (the range
 * stayed pending forever), and settle / skip were not serialized.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { scanLedger } from '../scripts/check-post-merge-review.mts'
import {
  type LedgerRecord,
  appendLedger,
  findOrphanedReviews,
  foldLedger,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { foldReviewStates, settledVerdict } from '../scripts/lib/post-merge-review-state.mts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RID = 'kernel-r305-state-machine-0123456789ab'
const range = {
  reviewId: RID,
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  landed: ['c'.repeat(40)],
}
const started = (ts: string): LedgerRecord => ({
  kind: 'review_started',
  ...range,
  ts,
  backstopSec: 60,
})
const errored = (ts: string, gateFailures: string[] = []): LedgerRecord => ({
  ...{ kind: 'review_error', ...range, ts, reason: 'redblue status=exhausted exit=1' },
  ...{ errorClass: 'review_failed', gateFailures },
})
const skipped = (ts: string): LedgerRecord => ({
  kind: 'review_skipped',
  ...range,
  reason: 'range_settled',
  ts,
})
const done = (ts: string, verdict = 'R305_REJECTED'): LedgerRecord => ({
  ...{ kind: 'review_done', ...range, ts, verdict, findings: 1, openP0: 1, tier: 'opus' },
})
const at = (records: LedgerRecord[]) => foldReviewStates(records).get(RID)!.attempt

test('every transition of one review id: started -> settled | skipped | errored | orphaned, restart -> started', () => {
  assert.equal(at([started('t1')]).kind, 'started')
  const settledA = at([started('t1'), done('t2', 'R305_APPROVED')])
  assert.deepEqual(settledA.kind === 'settled' && [settledA.verdict, settledA.startedAt], [
    'approved',
    't1',
  ])
  const settledR = at([started('t1'), done('t2')])
  assert.deepEqual(settledR.kind === 'settled' && settledR.verdict, 'rejected')
  assert.equal(at([started('t1'), skipped('t2')]).kind, 'skipped')
  assert.equal(at([started('t1'), errored('t2')]).kind, 'errored')
  const orphan: LedgerRecord = {
    ...{ kind: 'review_error', ...range, ts: 't2', reason: 'orphaned: no outcome within 60s' },
    ...{ errorClass: 'review_orphaned', gateFailures: [] },
  }
  assert.equal(at([started('t1'), orphan]).kind, 'orphaned')
  // A restart after ANY outcome is a new attempt in flight.
  for (const outcome of [done('t2'), skipped('t2'), errored('t2'), orphan])
    assert.equal(at([started('t1'), outcome, started('t3')]).kind, 'started')
  // A skip-only id is coverage (merge-batch intentional skip), never a review state.
  assert.equal(foldReviewStates([skipped('t1')]).has(RID), false)
  // A skip after a verdict (no start) keeps the verdict.
  assert.equal(at([started('t1'), done('t2'), skipped('t3')]).kind, 'settled')
})

test('an errored attempt hands its approval-gate failures to the next attempt', () => {
  const gates = ['no reviewer commit carries the git trailer Reviewed-by: claude-opus-5-5 x-fp']
  const next = at([started('t1'), errored('t2', gates), started('t3')])
  assert.deepEqual(next.kind === 'started' && next.priorGateFailures, gates)
  // A clean outcome in between clears them.
  const clean = at([started('t1'), errored('t2', gates), started('t3'), done('t4'), started('t5')])
  assert.deepEqual(clean.kind === 'started' && clean.priorGateFailures, [])
})

test('a legacy review_error (no gateFailures) reads back as [] at the parse boundary', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-state-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'post-merge-reviews.jsonl')
  const legacy = {
    kind: 'review_error',
    ...range,
    ts: 't2',
    reason: 'x',
    errorClass: 'review_failed',
  }
  writeFileSync(file, `${JSON.stringify(started('t1'))}\n${JSON.stringify(legacy)}\n`)
  const { records, malformed } = readLedger(file)
  assert.equal(malformed, 0)
  const a = at(records)
  assert.deepEqual(a.kind === 'errored' && a.gateFailures, [])
})

test('skip after start is terminal everywhere: not pending, not orphaned, not blocking', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-state-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'post-merge-reviews.jsonl')
  const startedAt = '2026-12-17T04:23:00.000Z'
  appendLedger(file, [started(startedAt), skipped('2026-12-17T04:23:01.000Z')])
  const { records } = readLedger(file)
  assert.equal(foldLedger(records).reviews.find(r => r.reviewId === RID)?.state, 'skipped')
  assert.deepEqual(
    findOrphanedReviews(records, Date.parse(startedAt) + 86_400_000, () => null),
    [],
  )
  const scan = scanLedger(file)
  assert.deepEqual([scan.ok, scan.pending.length, scan.reviewErrors.length], [true, 0, 0])
  // A start with no outcome IS orphaned past its backstop, through the same fold.
  appendLedger(file, [started('2026-12-17T04:30:00.000Z')])
  const orphaned = findOrphanedReviews(
    readLedger(file).records,
    Date.parse(startedAt) + 86_400_000,
    () => null,
  )
  assert.deepEqual(
    orphaned.map(r => [r.reviewId, r.errorClass]),
    [[RID, 'review_orphaned']],
  )
})

/** One real writer process: waits for `go`, then commits `settle` or `skip` for the attempt through the writer. */
const WRITER = (ledger: string, go: string, what: 'settle' | 'skip') => `
import { existsSync } from 'node:fs'
const { commitTerminal } = await import(${JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib/post-merge-review-writer.mts')).href)})
const { settledVerdict } = await import(${JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib/post-merge-review-state.mts')).href)})
const range = ${JSON.stringify(range)}
while (!existsSync(${JSON.stringify(go)})) await new Promise(r => setTimeout(r, 1))
const r = commitTerminal(${JSON.stringify(ledger)}, { reviewId: range.reviewId, startedAt: 't1' }, state => {
  const ts = new Date().toISOString()
  if (${JSON.stringify(what)} === 'skip' || settledVerdict(state, range))
    return { rows: [{ kind: 'review_skipped', ...range, reason: 'range_settled', ts }], value: 'skipped' }
  return { rows: [
    { kind: 'review_done', ...range, ts, verdict: 'R305_REJECTED', findings: 0, openP0: 0, tier: 'opus' },
    { kind: 'findings_filed', reviewId: range.reviewId, base: range.base, head: range.head, ids: [], ts },
  ], value: 'settled' }
})
process.stdout.write(r.kind === 'committed' ? r.value : r.kind)
`

function runWriter(t: TestContext, src: string): Promise<SpawnAsyncResult> {
  return spawnAsync(t, process.execPath, ['--input-type=module', '-e', src], {
    cwd: ROOT,
    signal: t.signal,
  })
}

test('real processes: a concurrent settle and skip of one attempt land exactly one terminal row', async t => {
  for (let round = 0; round < 3; round += 1) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-writer-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const ledger = join(dir, 'post-merge-reviews.jsonl')
    const go = join(dir, 'go')
    appendLedger(ledger, [started('t1')])
    const runs = [
      runWriter(t, WRITER(ledger, go, 'settle')),
      runWriter(t, WRITER(ledger, go, 'skip')),
    ]
    await new Promise(r => setTimeout(r, 150))
    writeFileSync(go, '1')
    const [settle, skip] = await Promise.all(runs)
    assert.equal(settle!.status, 0, settle!.stderr)
    assert.equal(skip!.status, 0, skip!.stderr)
    const outcomes = [settle!.stdout, skip!.stdout].sort()
    assert.ok(
      outcomes.includes('already_terminal'),
      `exactly one writer wins: ${outcomes.join(',')}`,
    )
    const rows = readLedger(ledger).records
    const terminal = rows.filter(r => r.kind === 'review_done' || r.kind === 'review_skipped')
    assert.equal(terminal.length, 1, JSON.stringify(rows))
    assert.equal(
      rows.filter(r => r.kind === 'findings_filed').length,
      terminal[0]!.kind === 'review_done' ? 1 : 0,
    )
    assert.equal(existsSync(`${ledger}.writer-${RID}.lock`), false, 'the writer lock is released')
    assert.notEqual(
      settledVerdict(foldReviewStates(rows).get(RID), range) === null,
      terminal[0]!.kind === 'review_done',
    )
  }
})
