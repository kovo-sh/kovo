/**
 * DEVEX-FRICTION-FIX b: a pre-enqueue `fast-test` FAIL whose every failing file is a pure wall-cap timeout (zero
 * assertion failures) and whose isolated retry found the pool saturated is a `load-flake`: the head's FAIL row
 * becomes an inconclusive merge-gate deferral instead of an AUTO_REPAIR session. Any assertion evidence, a case that
 * failed before the kill, or a retry that ran and failed keeps the normal repair route.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  type FlakeRerunResult,
  preEnqueueFlakeRecheck,
} from '../scripts/lib/kovo-dispatch-auto-merge.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueStanding,
  recordFlakeRecheckOutcome,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'

const FILE = 'tests/slow-table.test.ts'
const WALL_CAP_KILL = `  FAIL ${FILE} (1 unlisted / 0 cases, 60064ms) — <timeout> — TIMEOUT (>55s)`
const ASSERTION_FAIL = `  FAIL ${FILE} (1 unlisted / 1 cases, 3100ms) — renders big table — AssertionError [ERR_ASSERTION]: 3 !== 4`
const KILLED_AFTER_FAIL = `TEST_TIMEOUT ${FILE}: suite still running at the 55s wall cap (killed); 1 case(s) failed before the kill: keeps ids`

const failed = (detail: string): PreEnqueueResult => ({
  ok: false,
  reason: 'fast-test',
  detail,
  failedFiles: [FILE],
  firstError: detail.split('\n')[0]!,
  elapsedMs: 60_000,
  selected: 1,
  deferredBuild: 0,
  selection: 'scoped: 1 file(s)',
})

const recheck = (detail: string, retry: FlakeRerunResult) => {
  const lines: string[] = []
  const verdict = preEnqueueFlakeRecheck('feat', failed(detail), {
    touched: () => ['src/server/app-a.ts'],
    rerun: () => retry,
    say: line => void lines.push(line),
  })
  return { verdict, lines }
}

const saturated: FlakeRerunResult = { kind: 'no_capacity', detail: 'pick: pool_saturated' }

test('a 55s wall-cap kill with zero assertion failures and a saturated pool is a load flake', () => {
  const { verdict, lines } = recheck(WALL_CAP_KILL, saturated)
  assert.equal(verdict.kind, 'load-flake')
  assert.deepEqual(verdict.kind === 'load-flake' ? verdict.files : null, [FILE])
  assert.ok(lines.some(l => l.includes('result=load-flake')))
})

test('real assertion failures keep the normal repair route', () => {
  assert.equal(recheck(ASSERTION_FAIL, saturated).verdict.kind, 'capacity-timeout')
  assert.equal(
    recheck(`${WALL_CAP_KILL}\n${KILLED_AFTER_FAIL}`, saturated).verdict.kind,
    'capacity-timeout',
  )
  // Assertion evidence anywhere in the log disqualifies every timeout beside it.
  assert.equal(
    recheck(
      `${WALL_CAP_KILL}\n    AssertionError [ERR_ASSERTION]: Expected values to be strictly equal`,
      saturated,
    ).verdict.kind,
    'capacity-timeout',
  )
  // The isolated retry ran and failed: a code verdict, never a load flake.
  const ran = recheck(WALL_CAP_KILL, {
    kind: 'failed',
    detail: 'exit=1 not ok 1 - renders big table',
  })
  assert.equal(ran.verdict.kind, 'still-failing')
  assert.equal(recheck(WALL_CAP_KILL, { kind: 'passed' }).verdict.kind, 'recovered')
})

test('the load flake replaces exactly its own FAIL row with an inconclusive deferral (ticket gates solo)', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pre-enqueue-load-flake-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const head = { branch: 'agents/feat', sha: 'c'.repeat(40) }
  const final = {
    kind: 'inconclusive' as const,
    diagnostic: 'timeout pre-enqueue wall-cap load flake',
  }
  assert.deepEqual(recordFlakeRecheckOutcome(dir, head, { files: [FILE] }, final), {
    kind: 'not-ledgered',
    why: 'no-full-check-verdict',
  })
  recordPreEnqueueVerdict(dir, {
    ...head,
    result: failed(WALL_CAP_KILL),
    askedAt: new Date().toISOString(),
  })
  assert.equal(preEnqueueStanding(dir, head.branch, head.sha).kind, 'refused')
  const other = recordFlakeRecheckOutcome(dir, head, { files: ['tests/other.test.ts'] }, final)
  assert.equal(other.kind, 'not-ledgered', 'a recheck of other files never rewrites the row')
  assert.deepEqual(recordFlakeRecheckOutcome(dir, head, { files: [FILE] }, final), {
    kind: 'ledgered',
  })
  const standing = preEnqueueStanding(dir, head.branch, head.sha)
  assert.deepEqual(standing, {
    kind: 'admitted',
    fact: { kind: 'unverified', diagnostic: final.diagnostic },
  })
})
