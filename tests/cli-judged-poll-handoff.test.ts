/**
 * `kovo scan --timeout-sec` vs a started Tier 2 Judged pass (live Flash P0-2: Phase 1 ran to ~880s of 900s, the
 * Judged pass started, and the CLI poll sent `stop` at 900s, aborting it ~21s in with 5/6 leads unsettled).
 *
 * In-process over a real `Store`: the real `policy.tier2_judged.*` events are recorded on a real run row and read
 * back through `Store.eventsAfter` by `createTier2PollDeadline`, exactly as the CLI poll loop wires it
 * (`readEventsAfter: id => storage.eventsAfter(runId, id)`). No clock or engine stub: the pass deadlines are absolute.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  createTier2PollDeadline,
  POLLER_REVIEW_EXTENDED_EVENT,
} from '../scripts/lib/tier2-poll-deadline.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { TIER2_JUDGED_WALL_DEFAULTS } from '../src/server/run-safety-budgets.ts'
import type { Store } from '../src/server/store.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const { closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS

/** A real store holding one CLI-shaped run; `stopAt` is the CLI poll's live stop deadline for it. */
function scanRun(
  t: TestContext,
  deadlineAt: number,
): { storage: Store; runId: string; stopAt: () => number } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-tier2-handoff-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = openPrimedStore(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'CLI Scan (tier2)',
    seeds: ['https://app-a.example'],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Tier 2 Judged poll handoff',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: 1,
    budgetRequests: 10,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  const stopAt = createTier2PollDeadline({
    deadlineAt,
    readEventsAfter: id => storage.eventsAfter(runId, id),
    onExtended: stopAt =>
      storage.event(runId, POLLER_REVIEW_EXTENDED_EVENT, 'extended', { stopAt }),
  })
  return { storage, runId, stopAt }
}

test('scan CLI poll: a started Tier 2 Judged pass extends the hard stop until it ends, then settles', t => {
  const deadlineAt = Date.now()
  const { storage, runId, stopAt } = scanRun(t, deadlineAt)

  // not_started: no pass recorded (Phase 1 still running), so the hard stop stops the run on schedule.
  storage.event(runId, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  assert.equal(stopAt(), deadlineAt)

  // judging: the pass deadline lies past the hard stop, so the poll waits for it plus the close grace.
  const judgedDeadlineMs = deadlineAt + 3_000
  storage.event(runId, TIER2_JUDGED_EVENT.started, 'Tier 2 Judged pass started.', {
    deadlineMs: judgedDeadlineMs,
    maxWallMs: 3_000,
    leads: 1,
  })
  assert.equal(stopAt(), judgedDeadlineMs + closeGraceMs)
  assert.equal(stopAt(), judgedDeadlineMs + closeGraceMs, 'an idle re-read keeps the phase')
  // Reported once, however often the poller asks.
  assert.deepEqual(
    storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === POLLER_REVIEW_EXTENDED_EVENT)
      .map(e => e.detail['stopAt']),
    [judgedDeadlineMs + closeGraceMs],
  )

  // ended: the settle event's recorded time + the close grace (the close tail settles the run right after).
  storage.event(runId, TIER2_JUDGED_EVENT.settled, 'Tier 2 Judged pass settled.', { judged: 1 })
  const settled = storage.eventsAfter(runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  assert.ok(settled)
  assert.equal(stopAt(), Math.max(deadlineAt, settled.createdAt + closeGraceMs))
  assert.ok(stopAt() > deadlineAt, 'the settled pass is never stopped at the bare hard stop')
})

test('scan CLI poll: a malformed pass deadline or an end without a start grants no extension', t => {
  const deadlineAt = Date.now()
  const malformed = scanRun(t, deadlineAt)
  for (const deadlineMs of ['soon', Number.POSITIVE_INFINITY, null]) {
    malformed.storage.event(
      malformed.runId,
      TIER2_JUDGED_EVENT.started,
      'Tier 2 Judged pass started.',
      {
        deadlineMs,
      },
    )
    assert.equal(malformed.stopAt(), deadlineAt, `deadlineMs=${String(deadlineMs)} fails closed`)
  }

  const orphan = scanRun(t, deadlineAt)
  orphan.storage.event(orphan.runId, TIER2_JUDGED_EVENT.failed, 'Tier 2 Judged bind failed.', {})
  orphan.storage.event(orphan.runId, TIER2_JUDGED_EVENT.settled, 'Tier 2 Judged pass settled.', {})
  assert.equal(orphan.stopAt(), deadlineAt, 'an end without a start never opens a window')
})
