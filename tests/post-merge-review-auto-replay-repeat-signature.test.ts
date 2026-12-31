/**
 * QA 87a1d9a08 item 3: auto-replay stops on a repeated failure signature. Two consecutive replay attempts of one
 * range that fail the same way ledger ONE `review_replay_stopped` row + ONE POST_MERGE_REVIEW_REPLAY_STOPPED line and
 * never replay a third time; the range is listed as needing an owner (`--list-open`, merge-queue `--status`). A
 * different signature keeps replaying; an outage-window pass (and an outage-typed replay error) spends nothing.
 */
import assert from 'node:assert/strict'
import { spawnSync, type spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { findReviewGaps } from '../scripts/lib/merge-queue-silent-failures.mts'
import { autoReplayErroredReviews } from '../scripts/lib/post-merge-review-auto-replay.mts'
import {
  type LedgerRecord,
  type ReviewErrorClass,
  appendLedger,
  ledgerPath,
  readLedger,
  reviewIdFor,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { recordOutage } from '../scripts/lib/review-proxy-outage.mts'

const BASE = 'a'.repeat(40)
const HEAD = 'b'.repeat(40)
const ID = reviewIdFor(BASE, HEAD)
const NOW = Date.parse('2026-12-19T12:00:00.000Z')
const OUTAGE =
  'reviewer_outage: every reviewer route is out of quota or unavailable (local: http=503)'

type Outcome = { errorClass: ReviewErrorClass; reason: string }

/** A landing attempt plus one replay attempt per further outcome, each `review_started` + `review_error`. */
function ledgerOf(dir: string, attempts: readonly Outcome[]): void {
  const range = { reviewId: ID, base: BASE, head: HEAD, landed: ['agents/x'] }
  const rows: LedgerRecord[] = attempts.flatMap((o, i) => {
    const at = (s: number) => new Date(NOW - 3_600_000 + i * 60_000 + s * 1000).toISOString()
    return [
      { kind: 'review_started', ...range, ts: at(0), backstopSec: 60, reviewer: null },
      { kind: 'review_error', ...range, ts: at(1), ...o, gateFailures: [] },
    ]
  })
  appendLedger(ledgerPath(dir), rows)
}

function pass(t: TestContext, attempts: readonly Outcome[]) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-replay-repeat-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  ledgerOf(dir, attempts)
  const said: string[] = []
  const spawned: string[][] = []
  const spawnChild = ((cmd: string, args: string[]) => {
    spawned.push([cmd, ...args])
    return Object.assign(new EventEmitter(), { unref: () => {}, pid: 1 })
  }) as unknown as typeof spawn
  const run = () =>
    autoReplayErroredReviews(
      { repo: dir, stateDir: dir, trainQueue: join(dir, 'train-queue.json') },
      {
        ...{ trigger: 'landing', env: { ...process.env, KOVO_GATE_STATE_DIR: dir }, nowMs: NOW },
        ...{ backstopSec: 60, preflight: () => ({ kind: 'ready' }), spawnChild },
        say: (m: string) => void said.push(m),
        scopeProbe: {
          env: {},
          run: () => ({ status: 1, stdout: '', stderr: '' }),
          platform: 'darwin',
        },
      },
    )
  const rows = (kind: LedgerRecord['kind']) =>
    readLedger(ledgerPath(dir)).records.filter(r => r.kind === kind)
  return { dir, said, spawned, run, rows }
}

const landing: Outcome = { errorClass: 'transport_failed', reason: 'systemd-run exit 1' }
const crash: Outcome = { errorClass: 'review_orphaned', reason: 'orphaned: no outcome within 60s' }

test('same signature twice: one terminal line + row, no third replay, listed as needing an owner', async t => {
  const f = pass(t, [landing, crash, crash])
  assert.deepEqual(await f.run(), { kind: 'idle' })
  assert.deepEqual(await f.run(), { kind: 'idle' }, 'the next trigger stays stopped')
  assert.equal(f.spawned.length, 0, 'no third replay')
  const stopLines = f.said.filter(l => l.startsWith('POST_MERGE_REVIEW_REPLAY_STOPPED '))
  assert.equal(stopLines.length, 1, f.said.join('\n'))
  assert.match(stopLines[0]!, new RegExp(`id=${ID} .*needs_owner`))
  assert.equal(f.rows('review_replay_stopped').length, 1)
  assert.equal(f.rows('review_started').length, 3, 'no replay claim was ledgered')

  writeFileSync(join(f.dir, 'coord-backlog.jsonl'), '')
  const cli = (...a: string[]) =>
    spawnSync(
      process.execPath,
      ['scripts/check-post-merge-review.mts', ...a, '--state-dir', f.dir],
      {
        encoding: 'utf8',
        env: { ...process.env, KOVO_STATE_DIR: f.dir, KOVO_GATE_STATE_DIR: f.dir },
      },
    )
  const list = cli('--list-open')
  assert.equal(list.status, 0, list.stderr)
  assert.match(
    list.stdout,
    new RegExp(`^REPLAY_STOPPED ${ID} auto_replay=stopped needs_owner`, 'm'),
  )
  const gate = cli('--fail-on-open', '--json')
  assert.equal(gate.status, 1, 'a stopped range still blocks --fail-on-open')
  const scan = JSON.parse(gate.stdout) as { replayStopped: Array<{ reviewId: string }> }
  assert.deepEqual(
    scan.replayStopped.map(s => s.reviewId),
    [ID],
  )

  const status = findReviewGaps({ stateDir: f.dir, nowMs: NOW, entries: [] } as never)
  assert.deepEqual(
    status.replayStopped.map(s => s.reviewId),
    [ID],
    'merge-queue --status lists the stopped range',
  )
})

test('a different signature keeps replaying', async t => {
  const f = pass(t, [landing, crash, landing])
  const r = await f.run()
  assert.deepEqual(r, { kind: 'replayed', reviewIds: [ID] })
  assert.equal(f.spawned.length, 1)
  assert.equal(f.rows('review_replay_stopped').length, 0)
})

test('the landing attempt is not a replay: one failed replay with the landing signature replays again', async t => {
  const f = pass(t, [crash, crash])
  assert.equal((await f.run()).kind, 'replayed')
})

test('an outage window records no attempt, and outage-typed replay errors spend nothing', async t => {
  const outage: Outcome = { errorClass: 'transport_failed', reason: OUTAGE }
  const f = pass(t, [crash, crash, outage, outage])
  recordOutage(f.dir, 'reviewer', OUTAGE, NOW)
  const r = await f.run()
  assert.equal(r.kind, 'outage')
  assert.equal(f.rows('review_started').length, 4, 'no attempt recorded in the outage window')
  assert.equal(f.rows('review_replay_stopped').length, 0)
  assert.equal(f.spawned.length, 0)

  const g = pass(t, [landing, crash, outage, outage])
  assert.deepEqual(
    await g.run(),
    { kind: 'replayed', reviewIds: [ID] },
    'outage errors never repeat a signature',
  )
  assert.equal(g.rows('review_replay_stopped').length, 0)
})
