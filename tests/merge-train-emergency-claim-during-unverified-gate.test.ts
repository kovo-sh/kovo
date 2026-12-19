/**
 * Proof (P1 candidate, priority inversion): while an `unverified` ticket gates under a live claim, the queue holds
 * EVERY claim (`CLAIM_HELD reason=unverified_in_flight`), including the critical lane's `criticalOnly: 'emergency'`
 * claim. The critical lane's contract (merge-train-critical-lane.mts) says an EMERGENCY critical ticket (open P0 /
 * red-main fix) never waits behind a running normal batch to START gating; the lane already re-gates solo on main
 * when the head fails, so it need not wait for the unverified head's verdict.
 *
 * Correct behavior asserted here: the emergency ticket stays visible (`criticalClaimable`) and claimable
 * (`dequeueReadyBatch({ criticalOnly: 'emergency', max: 1 })`) while the unverified head gates. Clean twin: a normal
 * (non-critical) claim stays held, so nothing else stacks on the unverified head.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { deferredResult, recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)

const sha = (c: string) => c.repeat(40)
const INCONCLUSIVE = deferredResult('timeout', 'remote ETIMEDOUT after 1200000ms', 1)

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-emergency-unverified-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  let tick = 0
  const now = () => new Date(Date.UTC(2026, 11, 18, 0, 0, tick++)).toISOString()
  return { dir, file, now }
}

test('an emergency critical ticket is claimable while an unverified ticket gates', t => {
  const { dir, file, now } = setup(t)
  recordPreEnqueueVerdict(dir, { branch: 'agents/u', sha: sha('1'), result: INCONCLUSIVE })
  q.enqueueBranch({ branch: 'agents/u', sha: sha('1') }, { file, now })
  const head = q.dequeueReadyBatch({ file, soloSlots: 4 }).map((c: { branch: string }) => c.branch)
  assert.deepEqual(head, ['agents/u'], 'the unverified lead gates solo under this live pid')

  q.enqueueBranch(
    {
      branch: 'agents/red-main-fix',
      sha: sha('2'),
      priority: 'critical',
      criticalReason: 'main-red',
    },
    { file, now },
  )
  q.enqueueBranch({ branch: 'agents/normal', sha: sha('3') }, { file, now })
  const fix = q
    .readQueue(file)
    .entries.find((e: { branch: string }) => e.branch === 'agents/red-main-fix')
  assert.equal(fix.priority, 'critical')
  assert.equal(fix.laneAdmission.kind, 'critical', 'admitted as an emergency fix-forward')

  // Clean twin: a normal claim stays held behind the unverified gate.
  assert.deepEqual(
    q.dequeueReadyBatch({ file, soloSlots: 4, criticalOnly: false, max: 1 }).length,
    0,
  )

  assert.equal(
    q.criticalClaimable(file, 'emergency'),
    true,
    'the critical lane must see the emergency ticket while the unverified head gates',
  )
  const claimed = q
    .dequeueReadyBatch({ file, criticalOnly: 'emergency', max: 1 })
    .map((c: { branch: string }) => c.branch)
  assert.deepEqual(
    claimed,
    ['agents/red-main-fix'],
    'the emergency ticket starts gating without waiting',
  )
})
