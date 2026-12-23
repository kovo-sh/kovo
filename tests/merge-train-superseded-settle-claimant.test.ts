/**
 * A superseded old-head claim (merge-train-superseded-claim.mts) ends only by its claimant's settle or death: a
 * queuedOnly settle at the superseded sha (merge-train-queued-recheck.mts `markFailed`) never ends it, so the new head
 * stays queued while the old gate runs (never two gates on one branch). Hermetic: temp queue dir, the real queue lib.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)

const MAIN = 'f'.repeat(40)
const H1 = '1'.repeat(40)
const H2 = '2'.repeat(40)
const PASS: PreEnqueueResult = {
  ok: true,
  tsc: 'ok',
  elapsedMs: 0,
  selected: 0,
  deferredBuild: 0,
  selection: 'test',
}
const A = 'agents/a'

type Entry = { branch: string; sha: string; state: string; supersededClaim?: unknown }

/** A claimed at H1 by a live claimant (`ppid`, the test runner), then re-enqueued at H2. */
function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-superseded-settle-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  recordPreEnqueueVerdict(dir, { branch: A, sha: H1, result: PASS })
  q.enqueueBranch({ branch: A, sha: H1, nonKernel: true }, { file })
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 16, claimant: process.ppid })
  assert.deepEqual(
    claimed.map((e: Entry) => e.branch),
    [A],
  )
  recordPreEnqueueVerdict(dir, { branch: A, sha: H2, result: PASS })
  assert.equal(q.enqueueBranch({ branch: A, sha: H2, nonKernel: true }, { file }).enqueued, true)
  const entry = (): Entry => q.readQueue(file).entries.find((e: Entry) => e.branch === A)
  const claim = (): string[] =>
    q.dequeueReadyBatch({ file, soloSlots: 16 }).map((e: Entry) => e.branch)
  assert.notEqual(entry().supersededClaim, null)
  return { file, claimed, entry, claim }
}

test('a queuedOnly markFailed at the superseded sha leaves the live old-head claim held', t => {
  const { file, entry, claim } = fixture(t)
  assert.equal(q.markFailed(A, H1, { file, mainSha: MAIN, queuedOnly: true }), false)
  assert.notEqual(entry().supersededClaim, null, 'a non-claimant settle never ends the claim')
  assert.equal(entry().state, 'queued')
  assert.equal(entry().sha, H2)
  assert.deepEqual(claim(), [], 'the new head never gates beside the live old-head gate')
})

test("the claimant's own settle at the superseded sha ends the claim", t => {
  const { file, claimed, entry, claim } = fixture(t)
  const out = q.applyBatchResults(claimed, [{ branch: A, status: 'MERGED' }], {
    file,
    mainSha: MAIN,
  })
  assert.deepEqual(out.stale, [A])
  assert.equal(entry().supersededClaim, null)
  assert.deepEqual(claim(), [A])
})

test("the claimant's death ends the claim", t => {
  const { file, entry, claim } = fixture(t)
  const live = bootIdentity(process.ppid)
  q.withQueue(file, (s: { entries: (Entry & { supersededClaim: { claimOwner: unknown } })[] }) => {
    const e = s.entries.find(x => x.branch === A)!
    e.supersededClaim.claimOwner = { ...live, pidStart: String(Number(live.pidStart ?? '0') + 1) }
  })
  assert.deepEqual(claim(), [A], 'a gone claimant never keeps the new head parked')
  assert.equal(entry().supersededClaim, null)
})
