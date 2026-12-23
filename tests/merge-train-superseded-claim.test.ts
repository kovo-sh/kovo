/**
 * A new head enqueued over an in-flight ticket whose claimant still lives (merge-train-superseded-claim.mts): the
 * gate on the old head keeps running, so the queue keeps its claim visible. An unverified old head still holds every
 * other claim, the new head stays queued (never two gates on one branch), and the old gate's stale settle or its
 * claimant's death releases both. Hermetic: temp queue dir, the real queue lib, a real `sleep` child as claimant.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { deferredResult, recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)

const PASS: PreEnqueueResult = {
  ok: true,
  tsc: 'ok',
  elapsedMs: 0,
  selected: 0,
  deferredBuild: 0,
  selection: 'test',
}
const NO_VERDICT = deferredResult('setup', 'pre-enqueue unplaced: local_disabled', 0)
const OLD = '1'.repeat(40)
const NEW = '2'.repeat(40)
const OTHER = '3'.repeat(40)
const MAIN = 'f'.repeat(40)
type Entry = { branch: string; sha: string; state: string; supersededClaim?: unknown }

function fixture(t: TestContext, oldHead: PreEnqueueResult) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-superseded-claim-'))
  const child = spawn('sleep', ['30'], { stdio: 'ignore' })
  t.after(() => {
    child.kill('SIGKILL')
    rmSync(dir, { recursive: true, force: true })
  })
  const file = join(dir, 'merge-train-queue.json')
  const at = (s: number) => () => new Date(Date.UTC(2026, 0, 1, 0, 0, s)).toISOString()
  recordPreEnqueueVerdict(dir, { branch: 'agents/a', sha: OLD, result: oldHead })
  recordPreEnqueueVerdict(dir, { branch: 'agents/b', sha: OTHER, result: PASS })
  recordPreEnqueueVerdict(dir, { branch: 'agents/a', sha: NEW, result: PASS })
  q.enqueueBranch({ branch: 'agents/a', sha: OLD, nonKernel: true }, { file, now: at(0) })
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 16, max: 1, claimant: child.pid })
  assert.deepEqual(
    claimed.map((e: Entry) => [e.branch, e.sha]),
    [['agents/a', OLD]],
  )
  q.enqueueBranch({ branch: 'agents/b', sha: OTHER, nonKernel: true }, { file, now: at(1) })
  const re = q.enqueueBranch({ branch: 'agents/a', sha: NEW, nonKernel: true }, { file, now: at(2) })
  assert.equal(re.enqueued, true)
  const claim = () =>
    q.dequeueReadyBatch({ file, soloSlots: 16 }).map((e: Entry) => `${e.branch}@${e.sha.slice(0, 1)}`)
  const entryOf = (branch: string): Entry =>
    q.readQueue(file).entries.find((e: Entry) => e.branch === branch)
  return { file, child, claimed, claim, entryOf }
}

test('an unverified old-head gate still holds every claim after its branch is re-enqueued', t => {
  const f = fixture(t, NO_VERDICT)
  assert.equal(f.entryOf('agents/a').state, 'queued')
  assert.notEqual(f.entryOf('agents/a').supersededClaim, null)
  assert.deepEqual(q.claimableCount(f.file), 0)
  assert.deepEqual(f.claim(), [], 'nothing stacks on the still-running unverified gate')
  // The old gate settles at its own (now stale) head: the claim ends, the new head is claimable.
  const out = q.applyBatchResults(f.claimed, [{ branch: 'agents/a', status: 'MERGED' }], {
    file: f.file,
    mainSha: MAIN,
  })
  assert.deepEqual(out.stale, ['agents/a'])
  assert.equal(f.entryOf('agents/a').supersededClaim, null)
  assert.deepEqual(f.claim().sort(), ['agents/a@2', 'agents/b@3'])
})

test('a verified old-head gate keeps only its own branch queued until its claimant dies', async t => {
  const f = fixture(t, PASS)
  assert.deepEqual(f.claim(), ['agents/b@3'], 'the new head never gates beside the old one')
  f.child.kill('SIGKILL')
  await once(f.child, 'exit')
  assert.deepEqual(f.claim(), ['agents/a@2'])
  assert.equal(f.entryOf('agents/a').supersededClaim, null)
})
