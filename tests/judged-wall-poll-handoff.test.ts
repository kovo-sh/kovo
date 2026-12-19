/**
 * Tier 2 Judged wall-clock handoff (< 1s, $0).
 *
 * Phase 1 spends the run's whole wall; the Judged pass then runs on its own registered wall
 * (`resolveTier2JudgedWallMs`) and records its deadline on `policy.tier2_judged.started`. The outer pollers (CLI
 * `--timeout-sec` loop, realistic-bench `waitForTerminal`) share `createTier2PollDeadline`, so they never send `stop`
 * seconds into a started pass, yet still stop a wedged one once its bounded deadline passes.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { waitForTerminal } from '../scripts/benchmark-realistic-cell-support.ts'
import { createTier2PollDeadline } from '../scripts/lib/tier2-poll-deadline.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import {
  resolveTier2JudgedWallMs,
  TIER2_JUDGED_WALL_DEFAULTS,
  TIER2_JUDGED_WALL_HARD_CEILINGS,
} from '../src/server/run-safety-budgets.ts'
import type { Store } from '../src/server/store.ts'

const GRACE = TIER2_JUDGED_WALL_DEFAULTS.closeGraceMs
const DEADLINE_AT = 1_000_000

describe('resolveTier2JudgedWallMs', () => {
  test('proportional, floored, never above the run wall or the hard ceiling', () => {
    assert.equal(resolveTier2JudgedWallMs(120_000), 120_000) // floor 180s, but never past the run wall
    assert.equal(resolveTier2JudgedWallMs(810_000), 283_500) // `--timeout-sec 900` -> engine wall 810s
    assert.equal(resolveTier2JudgedWallMs(900_000), 315_000)
    assert.equal(resolveTier2JudgedWallMs(3_600_000), 1_260_000)
    assert.equal(resolveTier2JudgedWallMs(86_400_000), TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs)
    assert.equal(
      resolveTier2JudgedWallMs(Number.POSITIVE_INFINITY),
      TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs,
    )
    let prev = 0
    for (let runWall = 0; runWall <= 10_000_000; runWall += 7_919) {
      const wall = resolveTier2JudgedWallMs(runWall)
      assert.ok(wall >= prev && wall <= runWall, `monotonic and inside the run wall at ${runWall}`)
      prev = wall
    }
  })
})

type Row = { id: number; kind: string; detail: Record<string, unknown>; createdAt: number }

/** A growing event log read the way `Store.eventsAfter(runId, after)` pages it. */
function eventLog() {
  const rows: Row[] = []
  return {
    push: (kind: string, createdAt: number, detail: Record<string, unknown> = {}) =>
      rows.push({ id: rows.length + 1, kind, detail, createdAt }),
    readEventsAfter: (after: number) => rows.filter(r => r.id > after).slice(0, 2),
  }
}

describe('createTier2PollDeadline', () => {
  test('no started pass: stop at deadlineAt (zero extra wait when no lead was admitted)', () => {
    const log = eventLog()
    const stopAt = createTier2PollDeadline({
      deadlineAt: DEADLINE_AT,
      readEventsAfter: log.readEventsAfter,
    })
    assert.equal(stopAt(), DEADLINE_AT)
    log.push('v9.option7.completed', DEADLINE_AT - 5)
    log.push('policy.tier2_judged.skipped', DEADLINE_AT - 4, { reason: 'no_open_leads' })
    // A bind failure records `failed` without `started`: no window opens.
    log.push('policy.tier2_judged.failed', DEADLINE_AT - 3, { errorName: 'Error' })
    assert.equal(stopAt(), DEADLINE_AT)
  })

  test('started, not ended: wait to the pass deadline + grace; then stop a wedged pass', () => {
    const log = eventLog()
    const stopAt = createTier2PollDeadline({
      deadlineAt: DEADLINE_AT,
      readEventsAfter: log.readEventsAfter,
    })
    for (let i = 0; i < 5; i++) log.push('seam.noise', DEADLINE_AT - 100 + i) // pages past the reader's page size
    const judgedDeadlineMs = DEADLINE_AT + 283_500
    log.push('policy.tier2_judged.started', DEADLINE_AT - 20_000, {
      deadlineMs: judgedDeadlineMs,
      maxWallMs: 283_500,
    })
    assert.equal(stopAt(), judgedDeadlineMs + GRACE)
    assert.ok(stopAt() > DEADLINE_AT, 'never aborts the pass at deadlineAt')
  })

  test('settled or failed: stop at most one grace after the end, never waiting for the pass deadline', () => {
    for (const end of ['policy.tier2_judged.settled', 'policy.tier2_judged.failed']) {
      const log = eventLog()
      const stopAt = createTier2PollDeadline({
        deadlineAt: DEADLINE_AT,
        readEventsAfter: log.readEventsAfter,
      })
      log.push('policy.tier2_judged.started', DEADLINE_AT - 10_000, {
        deadlineMs: DEADLINE_AT + 600_000,
      })
      log.push(end, DEADLINE_AT + 30_000)
      assert.equal(stopAt(), DEADLINE_AT + 30_000 + GRACE, end)
      // A teardown fault recorded after the end never reopens the window.
      log.push('policy.tier2_judged.failed', DEADLINE_AT + 31_000)
      assert.equal(stopAt(), DEADLINE_AT + 30_000 + GRACE, end)
    }
    const early = eventLog()
    const stopAt = createTier2PollDeadline({
      deadlineAt: DEADLINE_AT,
      readEventsAfter: early.readEventsAfter,
    })
    early.push('policy.tier2_judged.started', DEADLINE_AT - 200_000, {
      deadlineMs: DEADLINE_AT + 100_000,
    })
    early.push('policy.tier2_judged.settled', DEADLINE_AT - 100_000)
    assert.equal(stopAt(), DEADLINE_AT, 'a pass that ended early never moves the stop')
  })

  test('bounded: a malformed or runaway deadline never extends past the registered ceiling', () => {
    const bad = eventLog()
    const badStop = createTier2PollDeadline({
      deadlineAt: DEADLINE_AT,
      readEventsAfter: bad.readEventsAfter,
    })
    bad.push('policy.tier2_judged.started', DEADLINE_AT - 1, { deadlineMs: 'soon' })
    assert.equal(badStop(), DEADLINE_AT, 'no usable deadline: fail closed, stop at deadlineAt')
    const runaway = eventLog()
    const stopAt = createTier2PollDeadline({
      deadlineAt: DEADLINE_AT,
      readEventsAfter: runaway.readEventsAfter,
    })
    runaway.push('policy.tier2_judged.started', DEADLINE_AT - 1, {
      deadlineMs: Number.MAX_SAFE_INTEGER,
    })
    assert.equal(stopAt(), DEADLINE_AT + TIER2_JUDGED_WALL_HARD_CEILINGS.maxWallMs + GRACE)
  })
})

describe('waitForTerminal (realistic bench poller)', () => {
  test('a pass started before deadlineAt settles the run past it, without a stop command', async () => {
    const log = eventLog()
    const commands: string[] = []
    let status = 'running'
    const storage = {
      run: () => ({ status, phase: 'threat_model', phase0CompletedAt: null }),
      eventsAfter: (_runId: string, after: number) => log.readEventsAfter(after),
      command: (c: { action: string }) => {
        commands.push(c.action)
        status = 'stopped'
      },
    } as unknown as Store
    const now = Date.now()
    log.push('policy.tier2_judged.started', now, { deadlineMs: now + 2_000 })
    setTimeout(() => {
      log.push('policy.tier2_judged.settled', Date.now())
      status = 'complete'
    }, 400)
    const wait = await waitForTerminal({ storage, runId: 'run-1', deadlineAt: now + 50 })
    assert.deepEqual(commands, [])
    assert.deepEqual(wait, { timedOut: false, status: 'complete', phase: 'threat_model' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'settled-before-judged-deadline',
      ms: Date.now() - now,
      budgetMs: 2_000,
    })
  })
})
