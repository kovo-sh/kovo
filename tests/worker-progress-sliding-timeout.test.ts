/**
 * Progress-aware sliding worker deadline (KILL-RETRIES-AND-TRAIN-CHURN c): an explicit run-batch job deadline
 * (`--job-timeout-sec 3000`) slides to 75m and then 90m only on fresh commits shown by the job log's PROGRESS
 * heartbeats, never past the registered 90m ceiling; a 0-commit worker is killed at 50m exactly as before.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { WORKER_PROGRESS_DEADLINE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-worker-progress.ts'
import { DEADLINE_CHECKPOINT_LEAD_MS } from '../scripts/lib/dispatch-safeguards.mts'
import {
  PROGRESS_DECISION_LEAD_MS,
  armProgressAwareDeadline,
  progressExtensionVerdict,
  type ProgressDeadlineJob,
  type ProgressHeartbeat,
} from '../scripts/lib/worker-progress-deadline.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const rescueUrl = pathToFileURL(
  join(ROOT, 'scripts', 'lib', 'kovo-dispatch-timeout-rescue.mjs'),
).href
const { formatProgressLine, parseProgressHeartbeats } = await import(rescueUrl)

const MIN = 60_000
const BASE_SEC = 3000

/** One heartbeat per minute from `fromMin` to `toMin` inclusive, at HEAD `head` with `commits`. */
function beats(fromMin: number, toMin: number, head: string, commits: number): ProgressHeartbeat[] {
  const out: ProgressHeartbeat[] = []
  for (let m = fromMin; m <= toMin; m++) out.push({ elapsedMs: m * MIN, head, commits })
  return out
}

test('the decision lands before the worker pre-deadline checkpoint; ceilings are 75m / 90m', () => {
  assert.ok(PROGRESS_DECISION_LEAD_MS > DEADLINE_CHECKPOINT_LEAD_MS)
  const { extendStepMs, absoluteCapMs } = WORKER_PROGRESS_DEADLINE_BUDGETS
  assert.equal(BASE_SEC * 1000 + extendStepMs, 75 * MIN)
  assert.equal(absoluteCapMs, 90 * MIN)
})

test('PROGRESS heartbeats round-trip through formatProgressLine', () => {
  const text = [
    formatProgressLine({ elapsedMs: 42_000, head: 'a'.repeat(40), commits: 0, dirty: false }),
    'claude: unrelated output\n',
    formatProgressLine({
      elapsedMs: 75 * MIN + 3000,
      head: 'b'.repeat(40),
      commits: 2,
      dirty: true,
    }),
    formatProgressLine({ elapsedMs: 76 * MIN, head: null, commits: null, dirty: null }),
  ].join('')
  assert.deepEqual(parseProgressHeartbeats(text), [
    { elapsedMs: 42_000, head: 'aaaaaaaa', commits: 0 },
    { elapsedMs: 75 * MIN + 3000, head: 'bbbbbbbb', commits: 2 },
  ])
})

test('verdict: only fresh commits on a live log extend; ambiguity keeps the deadline', () => {
  const nowMs = 1_000_000_000
  const live = {
    capMs: BASE_SEC * 1000,
    lastExtendedCommits: null,
    lastOutputMs: nowMs - 30_000,
    nowMs,
  }
  const idle = beats(1, 47, 'aaaaaaaa', 0)
  assert.deepEqual(progressExtensionVerdict({ ...live, heartbeats: idle }), {
    extend: false,
    reason: 'no_commits',
  })
  assert.deepEqual(progressExtensionVerdict({ ...live, heartbeats: [] }), {
    extend: false,
    reason: 'no_progress_evidence',
  })
  const fresh = [...beats(1, 39, 'aaaaaaaa', 0), ...beats(40, 47, 'bbbbbbbb', 1)]
  assert.deepEqual(progressExtensionVerdict({ ...live, heartbeats: fresh }), {
    extend: true,
    capMs: 75 * MIN,
    commits: 1,
  })
  const stale = [...beats(1, 10, 'aaaaaaaa', 0), ...beats(11, 47, 'bbbbbbbb', 1)]
  assert.deepEqual(progressExtensionVerdict({ ...live, heartbeats: stale }), {
    extend: false,
    reason: 'commit_not_recent',
  })
  // The HEAD move predates the readable tail: never guessed recent.
  assert.deepEqual(
    progressExtensionVerdict({ ...live, heartbeats: beats(40, 47, 'bbbbbbbb', 1) }),
    {
      extend: false,
      reason: 'commit_not_recent',
    },
  )
  const silent = { ...live, lastOutputMs: nowMs - 21 * MIN }
  assert.deepEqual(progressExtensionVerdict({ ...silent, heartbeats: fresh }), {
    extend: false,
    reason: 'output_stale',
  })
  const again = { ...live, capMs: 75 * MIN, lastExtendedCommits: 1 }
  assert.deepEqual(progressExtensionVerdict({ ...again, heartbeats: fresh }), {
    extend: false,
    reason: 'no_new_commits',
  })
  const more = [...fresh, ...beats(48, 59, 'bbbbbbbb', 1), ...beats(60, 72, 'cccccccc', 2)]
  assert.deepEqual(progressExtensionVerdict({ ...again, heartbeats: more }), {
    extend: true,
    capMs: 90 * MIN,
    commits: 2,
  })
  const capped = { ...live, capMs: 90 * MIN, lastExtendedCommits: 2 }
  const evenMore = [...more, ...beats(73, 87, 'dddddddd', 3)]
  assert.deepEqual(progressExtensionVerdict({ ...capped, heartbeats: evenMore }), {
    extend: false,
    reason: 'at_absolute_cap',
  })
})

interface Harness {
  readonly job: ProgressDeadlineJob
  readonly said: string[]
  fired: () => number
  setHeartbeats: (hb: readonly ProgressHeartbeat[]) => void
}

function arm(t: TestContext): Harness {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 })
  const job: ProgressDeadlineJob = { name: 'w1', startedAt: 0, logPath: '/log', state: 'running' }
  const said: string[] = []
  let heartbeats: readonly ProgressHeartbeat[] = []
  let fired = 0
  armProgressAwareDeadline(job, {
    timeoutSec: BASE_SEC,
    io: { readHeartbeats: () => heartbeats, say: l => said.push(l) },
    lastOutputMs: () => Date.now() - 30_000,
    onExpire: () => fired++,
    now: () => Date.now(),
  })
  return {
    job,
    said,
    fired: () => fired,
    setHeartbeats: hb => {
      heartbeats = hb
    },
  }
}

test('0 commits at the 50m checkpoint: killed at exactly 3000s, never extended', t => {
  const h = arm(t)
  h.setHeartbeats(beats(1, 47, 'aaaaaaaa', 0))
  t.mock.timers.tick(BASE_SEC * 1000 - 1)
  assert.equal(h.fired(), 0)
  t.mock.timers.tick(1)
  assert.equal(h.fired(), 1)
  assert.equal(h.job.timeoutReason, `TIMEOUT after ${BASE_SEC}s`)
  assert.deepEqual(h.said, [])
})

test('a recent commit at 50m slides to 75m; no further commit -> killed at 75m', t => {
  const h = arm(t)
  h.setHeartbeats([...beats(1, 39, 'aaaaaaaa', 0), ...beats(40, 47, 'bbbbbbbb', 1)])
  t.mock.timers.tick(BASE_SEC * 1000)
  assert.equal(h.fired(), 0, 'not killed at 50m')
  assert.deepEqual(h.said, ['WORKER_TIMEOUT_EXTENDED job=w1 commits=1 new_cap_sec=4500'])
  t.mock.timers.tick(25 * MIN - 1)
  assert.equal(h.fired(), 0)
  t.mock.timers.tick(1)
  assert.equal(h.fired(), 1)
  assert.equal(h.job.timeoutReason, 'TIMEOUT after 4500s (extended from 3000s)')
})

test('commits keep landing: 75m then 90m, never past the absolute 90m ceiling', t => {
  const h = arm(t)
  const hb = [...beats(1, 39, 'aaaaaaaa', 0), ...beats(40, 47, 'bbbbbbbb', 1)]
  h.setHeartbeats(hb)
  t.mock.timers.tick(48 * MIN)
  hb.push(...beats(48, 59, 'bbbbbbbb', 1), ...beats(60, 72, 'cccccccc', 2))
  t.mock.timers.tick(27 * MIN)
  assert.equal(h.fired(), 0)
  hb.push(...beats(73, 89, 'dddddddd', 3))
  t.mock.timers.tick(15 * MIN - 1)
  assert.equal(h.fired(), 0)
  t.mock.timers.tick(1)
  assert.equal(h.fired(), 1, 'killed at 90m despite a fresh commit')
  assert.equal(h.job.timeoutReason, 'TIMEOUT after 5400s (extended from 3000s)')
  assert.deepEqual(h.said, [
    'WORKER_TIMEOUT_EXTENDED job=w1 commits=1 new_cap_sec=4500',
    'WORKER_TIMEOUT_EXTENDED job=w1 commits=2 new_cap_sec=5400',
  ])
})

test('run-batch end to end: a 0-commit job under --job-timeout-sec is killed (124), never extended', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sliding-deadline-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const beat = '[dispatch-worker] PROGRESS elapsed=1s head=aaaaaaaa commits=0 dirty=0'
  const r = spawnSync(
    process.execPath,
    [
      join(ROOT, 'scripts', 'run-batch.mjs'),
      '--pool',
      'off',
      '--job-timeout-sec',
      '1',
      '--log-dir',
      join(dir, 'logs'),
      '--job',
      `w1=printf '%s\\n' '${beat}'; exec sleep 30`,
    ],
    {
      cwd: dir,
      encoding: 'utf8',
      timeout: 15_000,
      env: { ...process.env, KOVO_STATE_DIR: join(dir, 'state'), KOVO_POOL_OFF: '1', CI: '' },
    },
  )
  const out = `${r.stdout}\n${r.stderr}`
  assert.equal(r.status, 124, out)
  assert.ok(out.includes('TIMEOUT after 1s'), out)
  assert.ok(!out.includes('WORKER_TIMEOUT_EXTENDED'), out)
  const logs = readdirSync(join(dir, 'logs'))
  assert.ok(
    logs.some(f => readFileSync(join(dir, 'logs', f), 'utf8').includes(beat)),
    out,
  )
})
