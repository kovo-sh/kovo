/**
 * QA 54c1b619a (P1): the 8-Rule post-merge review child (post-merge-review.mts `runPostMergeReview`) appended its
 * findings / review_done / review_error rows with a bare `appendLedger`. Once the orphan scan marked its attempt
 * orphaned and a replay restarted the id (a fresh `review_started`), the late OLD child settled the NEW attempt.
 * Every terminal row now goes through the one serialized writer (`commitTerminal`) as the child's own attempt: a
 * superseded child appends nothing and logs one POST_MERGE_REVIEW_DROPPED line. Clean twin: an attempt nobody
 * superseded (and a manual run with no start) still lands its outcome.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type LedgerRecord,
  appendLedger,
  ledgerPath,
  readLedger,
  reviewIdFor,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { foldReviewStates } from '../scripts/lib/post-merge-review-state.mts'
import { type ReviewOutcome, runPostMergeReview } from '../scripts/lib/post-merge-review.mts'
import { REVIEW_HOST_UNIT } from '../scripts/lib/reviewer-spawn.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PMR = join(ROOT, 'scripts', 'lib', 'post-merge-review.mts')
const BASE = 'a'.repeat(40)
const HEAD = 'b'.repeat(40)
const RID = reviewIdFor(BASE, HEAD)
const T1 = '2026-12-17T00:00:00.000Z'
const T3 = '2026-12-17T01:00:00.000Z'
const ctx = { reviewId: RID, base: BASE, head: HEAD, landed: ['agents/x'] }
const started = (ts: string): LedgerRecord => ({
  kind: 'review_started',
  ...ctx,
  ts,
  backstopSec: 60,
})
const orphaned: LedgerRecord = {
  ...{ kind: 'review_error', ...ctx, ts: '2026-12-17T00:30:00.000Z' },
  ...{ reason: 'orphaned: no outcome within 60s', errorClass: 'review_orphaned', gateFailures: [] },
}
// A pre-fix late child would also start a fix-forward worker for its P0: never spawn one from a test.
process.env.KOVO_POST_MERGE_P0_AUTODISPATCH = '0'
const P0 = { severity: 'P0', ruleId: 'R1', file: 'src/x.ts', line: 3, proof: 'hollow export' }

const tmp = (t: TestContext, prefix: string) => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The orphan scan marks the child's attempt (T1) orphaned, then a replay restarts the id (T3). */
const supersede = (stateDir: string) => appendLedger(ledgerPath(stateDir), [orphaned, started(T3)])

async function runChild(
  t: TestContext,
  o: { seed: LedgerRecord[]; outcome: ReviewOutcome; supersede: boolean },
) {
  const stateDir = tmp(t, 'kovo-pmr-superseded-')
  appendLedger(ledgerPath(stateDir), o.seed)
  const said: string[] = []
  const out = await runPostMergeReview(
    {
      ...{ repo: stateDir, baseSha: BASE, headSha: HEAD, stateDir },
      ...{ branches: [{ name: 'agents/x', sha: HEAD }], queueFile: join(stateDir, 'q.json') },
    },
    {
      review: async () => {
        if (o.supersede) supersede(stateDir)
        return o.outcome
      },
      say: m => said.push(m),
    },
  )
  const records = readLedger(ledgerPath(stateDir)).records
  return { out, records, said, state: foldReviewStates(records).get(RID) }
}

describe('a superseded rule review child never settles the newer attempt', () => {
  test('a late BLOCK verdict: no finding, no review_done, one dropped line', async t => {
    const outcome = { verdict: 'BLOCK', findings: [P0] }
    const r = await runChild(t, { seed: [started(T1)], outcome, supersede: true })
    assert.deepEqual(r.out.records, [])
    assert.deepEqual(
      r.records.map(x => x.kind),
      ['review_started', 'review_error', 'review_started'],
    )
    assert.equal(r.state?.attempt.kind, 'started')
    assert.equal(r.state?.attempt.startedAt, T3, 'the newer attempt is still in flight')
    const dropped = r.said.filter(l => l.startsWith('POST_MERGE_REVIEW_DROPPED'))
    assert.equal(dropped.length, 1, r.said.join('\n'))
    assert.match(dropped[0]!, new RegExp(`id=${RID} attempt superseded by the one started ${T3}`))
    assert.ok(!r.said.some(l => l.startsWith('POST_MERGE_P0 ')), 'no P0 announced')
  })

  test('a late review error: no review_error lands on the newer attempt', async t => {
    const outcome = { verdict: 'DEGRADED_ASYNC', reason: 'reviewer exited 4' }
    const r = await runChild(t, { seed: [started(T1)], outcome, supersede: true })
    assert.deepEqual(r.out.records, [])
    assert.equal(r.records.at(-1)?.kind, 'review_started')
    assert.equal(r.state?.attempt.startedAt, T3)
    assert.equal(r.said.filter(l => l.startsWith('POST_MERGE_REVIEW_DROPPED')).length, 1)
    assert.ok(!r.said.some(l => l.startsWith('POST_MERGE_REVIEW_ERROR')))
  })

  test('clean twin: the attempt nobody superseded settles; a manual run (no start) settles too', async t => {
    const own = await runChild(t, {
      seed: [started(T1)],
      outcome: { verdict: 'PASS' },
      supersede: false,
    })
    assert.deepEqual(
      own.out.records.map(x => x.kind),
      ['review_done'],
    )
    assert.deepEqual([own.state?.attempt.kind, own.state?.attempt.startedAt], ['settled', T1])
    const manual = await runChild(t, { seed: [], outcome: { verdict: 'PASS' }, supersede: false })
    assert.equal(manual.state?.attempt.kind, 'settled')
    assert.ok(![...own.said, ...manual.said].some(l => l.startsWith('POST_MERGE_REVIEW_DROPPED')))
  })
})

/**
 * Real process: `post-merge-review.mts run` reads its attempt (T1) at start; its reviewer-env probe
 * (`systemctl --user show <unit>`, a PATH shim) first supersedes it, then reports the unit not loaded, so the child
 * fails closed with a review_error that must NOT land on the newer attempt.
 */
function realChild(t: TestContext, o: { supersede: boolean }) {
  const stateDir = tmp(t, 'kovo-pmr-superseded-real-')
  const shim = tmp(t, 'kovo-pmr-superseded-shim-')
  const ledgerFile = ledgerPath(stateDir)
  appendLedger(ledgerFile, [started(T1)])
  mkdirSync(join(stateDir, 'merge-logs'), { recursive: true })
  const rows = [orphaned, started(T3)].map(r => `${JSON.stringify(r)}\n`).join('')
  writeFileSync(join(shim, 'rows.jsonl'), rows)
  writeFileSync(
    join(shim, 'systemctl'),
    [
      '#!/bin/sh',
      o.supersede ? `cat '${join(shim, 'rows.jsonl')}' >> '${ledgerFile}'` : ':',
      `printf 'LoadState=not-found\\nEnvironment=\\n'`,
      '',
    ].join('\n'),
    { mode: 0o755 },
  )
  const r = spawnSync(
    process.execPath,
    [
      PMR,
      'run',
      ...['--repo', stateDir, '--base', BASE, '--head', HEAD, '--state-dir', stateDir],
      ...['--queue-file', join(stateDir, 'q.json'), '--branch', `agents/x=${HEAD}`],
    ],
    {
      cwd: stateDir,
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        ...process.env,
        PATH: `${shim}${delimiter}${process.env.PATH}`,
        KOVO_POOL_OFF: '1',
        KOVO_TMPDIR: tmp(t, 'kovo-pmr-superseded-tmpdir-'),
      },
    },
  )
  const records = readLedger(ledgerFile).records
  return { r, records, state: foldReviewStates(records).get(RID) }
}

describe('real review child (post-merge-review.mts run)', () => {
  test('superseded mid-review: exits 0, appends nothing, says so once', t => {
    const { r, records, state } = realChild(t, { supersede: true })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.deepEqual(
      records.map(x => x.kind),
      ['review_started', 'review_error', 'review_started'],
    )
    assert.deepEqual([state?.attempt.kind, state?.attempt.startedAt], ['started', T3])
    const dropped = r.stdout.split('\n').filter(l => l.startsWith('POST_MERGE_REVIEW_DROPPED'))
    assert.equal(dropped.length, 1, r.stdout)
    assert.match(
      dropped[0]!,
      new RegExp(`superseded by the one started ${T3}.*${REVIEW_HOST_UNIT}`),
    )
  })

  test('clean twin: not superseded, the child ledgers its own review_error', t => {
    const { r, records, state } = realChild(t, { supersede: false })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.deepEqual(
      records.map(x => x.kind),
      ['review_started', 'review_error'],
    )
    assert.deepEqual([state?.attempt.kind, state?.attempt.startedAt], ['errored', T1])
  })
})
