/**
 * A coord-backlog `r305-pm-*` row (filed when an async kernel review rejects) closes once every post-merge finding it
 * references is settled in post-merge-reviews.jsonl, and never before. Real CLIs, real stores in a temp state dir.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { addItem, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { closeLandedFixes } from '../scripts/lib/post-merge-p0-dispatch.mts'
import {
  type FindingRecord,
  type LedgerRecord,
  appendLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { reconcileSettledPmrBacklogItems } from '../scripts/lib/pmr-backlog-reconcile.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TS = '2026-01-01T00:00:00.000Z'
const NOW = '2026-01-02T00:00:00.000Z'
const SHA = 'c'.repeat(40)
const RID = 'kernel-r305-demo'
const ITEM = 'r305-pm-0123456789abcdef'
const [P0_A, P0_B] = [`${RID}-p0-aaaaaaaaaa`, `${RID}-p0-bbbbbbbbbb`]

const finding = (
  id: string,
  status: FindingRecord['status'] = 'open',
  over: Partial<FindingRecord> = {},
): FindingRecord => ({
  ...{ kind: 'finding', id, reviewId: RID, severity: 'P0', ruleId: 'R3-05', status, ts: TS },
  ...{ file: 'src/a.ts', line: 1, edge: null, proof: 'p', branch: null, blame: 'b' },
  ...{ landed: [SHA], base: 'a'.repeat(40), head: 'b'.repeat(40) },
  ...over,
})
const close = (id: string): LedgerRecord => ({
  ...{ kind: 'close', id, by: 'd'.repeat(40), verdict: { kind: 'fix' }, ts: TS },
})

function fixture(
  t: TestContext,
  records: readonly LedgerRecord[],
  id = ITEM,
  named = [P0_A, P0_B],
) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-backlog-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const backlogPath = join(dir, 'coord-backlog.jsonl')
  const pmrLedgerPath = join(dir, 'post-merge-reviews.jsonl')
  const { items } = addItem(
    [],
    {
      ...{ id, source: 'kernel-post-merge-review', track: 'systemic', files: ['src/a.ts'] },
      ...{ priority: 'p0', urgency: 'interrupt', ref: `post-merge-reviews:${RID}@${SHA}` },
      summary: `Fix-forward: review r305-demo REJECTED (${named.length} P0: ${named.join(', ')}). Fix on main.`,
    },
    TS,
  )
  writeFileSync(backlogPath, items.map(i => `${JSON.stringify(i)}\n`).join(''))
  appendLedger(pmrLedgerPath, records)
  const paths = { backlogPath, pmrLedgerPath }
  return {
    ...{ dir, ...paths },
    reconcile: () => reconcileSettledPmrBacklogItems(paths, NOW),
    status: () => readBacklog(backlogPath)[0]?.status,
    run: (script: string, ...args: string[]) =>
      spawnSync(process.execPath, [join(ROOT, script), ...args], {
        cwd: ROOT,
        encoding: 'utf8',
        env: { ...process.env, HOME: dir, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir },
      }),
  }
}

test('all findings closed or overridden: the row is done, and a re-run writes nothing', t => {
  const f = fixture(t, [finding(P0_A), finding(P0_B, 'overridden'), close(P0_A)])
  assert.deepEqual(f.reconcile(), { kind: 'reconciled', closed: [ITEM] })
  assert.equal(f.status(), 'done')
  const after = readFileSync(f.backlogPath, 'utf8')
  assert.deepEqual(f.reconcile(), { kind: 'reconciled', closed: [] })
  assert.equal(readFileSync(f.backlogPath, 'utf8'), after)
})

const STILL_OPEN: Record<string, readonly LedgerRecord[]> = {
  'one finding still open': [finding(P0_A), finding(P0_B), close(P0_A)],
  'a named id the ledger does not hold': [finding(P0_A), close(P0_A)],
  'an unnamed open finding of the same review': [
    ...[finding(P0_A), finding(P0_B), close(P0_A), close(P0_B)],
    finding(`${RID}-p0-cccccccccc`),
  ],
  'an open finding of another review on the same commit': [
    ...[finding(P0_A), finding(P0_B), close(P0_A), close(P0_B)],
    finding('kernel-r305-other-p0-cccccccccc', 'open', { reviewId: 'kernel-r305-other' }),
  ],
  'a review attempt in flight': [
    ...[finding(P0_A), finding(P0_B), close(P0_A), close(P0_B)],
    {
      ...{ kind: 'review_started', reviewId: RID, base: 'a', head: 'b', landed: [SHA], ts: TS },
      ...{ backstopSec: 60, reviewer: null },
    },
  ],
}
for (const [name, records] of Object.entries(STILL_OPEN))
  test(`the row stays open: ${name}`, t => {
    const f = fixture(t, records)
    assert.deepEqual(f.reconcile(), { kind: 'reconciled', closed: [] })
    assert.equal(f.status(), 'open')
  })

test('a row outside r305-pm-* is untouched even when its findings are settled', t => {
  const f = fixture(t, [finding(P0_A, 'overridden')], 'r305-p1-0123456789abcdef', [P0_A])
  assert.deepEqual(f.reconcile(), { kind: 'reconciled', closed: [] })
  assert.equal(f.status(), 'open')
})

test('a missing or partly unparsable ledger closes nothing', t => {
  const f = fixture(t, [finding(P0_A, 'overridden'), finding(P0_B, 'overridden')])
  appendFileSync(f.pmrLedgerPath, '{torn\n')
  assert.equal(f.reconcile().kind, 'skipped')
  rmSync(f.pmrLedgerPath)
  assert.equal(f.reconcile().kind, 'skipped')
  assert.equal(f.status(), 'open')
})

test('check-post-merge-review --close closes the row with its last finding', t => {
  const f = fixture(t, [finding(P0_A), finding(P0_B)])
  for (const [id, want] of [
    [P0_A, 'open'],
    [P0_B, 'done'],
  ] as const) {
    const r = f.run('scripts/check-post-merge-review.mts', '--close', id, '--by', headSha())
    assert.equal(r.status, 0, r.stderr)
    assert.equal(f.status(), want)
  }
})

test('check-post-merge-review --fail-on-open reconciles without changing its verdict', t => {
  const f = fixture(t, [
    ...[finding(P0_A, 'overridden'), finding(P0_B, 'overridden')],
    finding('pmr-0123456789ab', 'open', { reviewId: 'rv-x', ruleId: 'R6', landed: ['agents/x'] }),
  ])
  const r = f.run('scripts/check-post-merge-review.mts', '--fail-on-open', '--json')
  assert.equal(r.status, 1, r.stderr)
  assert.equal(JSON.parse(r.stdout).openP0Count, 1)
  assert.equal(f.status(), 'done')
})

test('coord-backlog reconcile-pmr closes settled rows and fails on a missing ledger', t => {
  const f = fixture(t, [finding(P0_A, 'overridden'), finding(P0_B, 'overridden')])
  const missing = join(f.dir, 'absent.jsonl')
  assert.equal(f.run('scripts/coord-backlog.mts', 'reconcile-pmr', '--ledger', missing).status, 1)
  assert.equal(f.status(), 'open')
  const r = f.run('scripts/coord-backlog.mts', 'reconcile-pmr', '--json')
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(JSON.parse(r.stdout), { kind: 'reconciled', closed: [ITEM] })
  assert.equal(f.status(), 'done')
})

test('a landed fix-forward (closeLandedFixes) closes the row', t => {
  const f = fixture(t, [finding(P0_A)], ITEM, [P0_A])
  const head = headSha()
  const branches = [{ name: `agents/fix-p0-${P0_A}`, sha: head }]
  const range = { repo: ROOT, baseSha: head, headSha: head, branches, stateDir: f.dir }
  assert.deepEqual(
    closeLandedFixes(range, () => {}).map(c => c.id),
    [P0_A],
  )
  assert.equal(f.status(), 'done')
})

function headSha(): string {
  const r = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}
