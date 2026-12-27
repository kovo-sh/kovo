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
import {
  TIER2_JUDGED_EVENT,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import {
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import type { Store } from '../src/server/store.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close } from './helpers/post-loop-close.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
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

  // Phase 1 still running: the hard stop stops the run on schedule.
  assert.equal(stopAt(), deadlineAt)

  // Phase 1 ended: the close may take longer than the drain reserve before the pass can start, and is waited for.
  storage.event(runId, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  const closingStopAt = deadlineAt + TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs
  assert.equal(stopAt(), closingStopAt)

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
    [closingStopAt],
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

test('scan CLI poll: a failed engine run is waited for too, and an ended close gives the window back', t => {
  const deadlineAt = Date.now()
  const ceilingAt = deadlineAt + TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs
  const ended = [
    TIER2_JUDGED_EVENT.skipped, // nothing to review
    TIER2_JUDGED_EVENT.failed, // the attorney could not be bound
  ]
  for (const kind of ended) {
    const { storage, runId, stopAt } = scanRun(t, deadlineAt)
    storage.event(runId, 'v9.option7.failed', 'failed', {})
    assert.equal(stopAt(), ceilingAt)
    storage.event(runId, kind, 'no pass', {})
    const end = storage.eventsAfter(runId, 0).find(e => e.kind === kind)
    assert.equal(stopAt(), Math.max(deadlineAt, end!.createdAt + closeGraceMs), kind)
  }

  const closed = scanRun(t, deadlineAt)
  closed.storage.event(closed.runId, 'v9.option7.completed', 'completed', {})
  assert.equal(closed.stopAt(), ceilingAt)
  closed.storage.event(closed.runId, 'seam.session.closed', 'closed', {})
  assert.equal(closed.stopAt(), deadlineAt, 'a session that closed without a pass keeps no window')

  const malformed = scanRun(t, deadlineAt)
  malformed.storage.event(malformed.runId, 'v9.option7.completed', 'completed', {})
  malformed.storage.event(malformed.runId, TIER2_JUDGED_EVENT.started, 'started', {
    deadlineMs: 'soon',
  })
  assert.equal(malformed.stopAt(), deadlineAt, 'a malformed pass deadline fails closed')
})

test('scan CLI poll: a pass begun late by a slow close keeps its whole wall', () => {
  const deadlineAt = 1_000_000
  const startedAt = deadlineAt + 42_000
  const { maxWallMs } = TIER2_JUDGED_WALL_HARD_CEILINGS
  const events = [
    { id: 1, kind: 'v9.option7.completed', detail: {}, createdAt: deadlineAt - 15_000 },
    {
      id: 2,
      kind: TIER2_JUDGED_EVENT.started,
      detail: { deadlineMs: startedAt + maxWallMs },
      createdAt: startedAt,
    },
  ]
  const stopAt = createTier2PollDeadline({
    deadlineAt,
    readEventsAfter: id => events.filter(e => e.id > id),
    onExtended: () => undefined,
  })
  assert.equal(stopAt(), startedAt + maxWallMs + closeGraceMs)
})

/** A real close whose reviewer spends $0.25 per argued case, then ends as `fault` says. */
async function endsOf(
  t: TestContext,
  fault: 'none' | 'lead' | 'wall' | 'teardown' | 'after_bind' | 'bind',
) {
  const s = await closeScan(t)
  s.seal(stripped())
  let spent = 0
  const binder: Tier2AttorneyBinder = () => {
    if (fault === 'bind') throw new TypeError('no reviewer')
    return {
      kind: 'bound',
      get model(): string {
        if (fault !== 'after_bind') return 'scripted'
        spent = 0.25
        throw new RangeError('fault between the bind and the pass')
      },
      port: {
        spanClaims: SCRIPTED_SPAN_CLAIMS,
        argue: () => {
          spent += 0.25
          if (fault === 'lead') return Promise.reject(new Error('provider fault'))
          if (fault === 'wall') return new Promise(() => undefined)
          return Promise.resolve({ kind: 'no_verdict', detail: 'scripted abstain' })
        },
      },
      spendUsd: () => spent,
      close: async () => {
        if (fault === 'teardown') throw new Error('container is stuck')
      },
    }
  }
  await close(s, binder, fault === 'wall' ? { wallMs: 200 } : {})
  return s.storage
    .eventsAfter(s.runId, 0)
    .filter(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    .map(e => [e.kind, e.detail['errorName'] ?? null, e.detail['spendUsd']])
}

test('every end event of a real pass persists what its reviewer spent', async t => {
  const { settled, failed } = TIER2_JUDGED_EVENT
  assert.deepEqual(await endsOf(t, 'none'), [[settled, null, 0.25]])
  assert.deepEqual(await endsOf(t, 'lead'), [[failed, 'Tier2JudgedLeadFault', 0.25]])
  assert.deepEqual(await endsOf(t, 'wall'), [[failed, 'Tier2JudgedWallBudgetExhausted', 0.25]])
  assert.deepEqual(await endsOf(t, 'teardown'), [
    [settled, null, 0.25],
    [failed, 'Error', 0.25],
  ])
  assert.deepEqual(await endsOf(t, 'after_bind'), [[failed, 'RangeError', 0.25]])
  assert.deepEqual(await endsOf(t, 'bind'), [[failed, 'TypeError', 0]])
})
