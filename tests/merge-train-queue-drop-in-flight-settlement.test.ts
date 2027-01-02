/**
 * Operator drop of an IN-FLIGHT ticket (scripts/lib/merge-train-queue-store.mts `dropBranch`) must be terminal: the
 * consumer's later cycle settlement (applyBatchResults / markFailed / markLanded) must not overwrite the
 * superseded / DROPPED state, so the dropped branch is never re-claimed nor offered to the orphan-repair sweep.
 * The clean twin (an undropped in-flight claim) keeps settling normally.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = {
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}
const sweep = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-orphan-sweep.mts')).href
)

const SHA_X = 'a'.repeat(40)
const SHA_Y = 'b'.repeat(40)
const MAIN = 'c'.repeat(40)
type Entry = { branch: string; state: string; status: string | null }

function freshQueue(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-drop-inflight-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'queue.json')
  q.enqueueBranch({ branch: 'agents/x', sha: SHA_X }, { file })
  q.enqueueBranch({ branch: 'agents/y', sha: SHA_Y }, { file })
  return file
}

const stateOf = (file: string, branch: string): string => {
  const e = q.readQueue(file).entries.find((x: Entry) => x.branch === branch)
  return `${e.state}/${e.status}`
}

test('retry verdict after an in-flight drop keeps the ticket superseded and unclaimable', t => {
  const file = freshQueue(t)
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
  assert.deepEqual(claimed.map((c: Entry) => c.branch).sort(), ['agents/x', 'agents/y'])
  assert.equal(q.dropBranch('agents/x', 'superseded', file), 1)
  assert.equal(stateOf(file, 'agents/x'), 'superseded/DROPPED')
  q.applyBatchResults(
    claimed,
    [
      { branch: 'agents/x', status: 'CONFLICT_DEFERRED' },
      { branch: 'agents/y', status: 'CONFLICT_DEFERRED' },
    ],
    { file, mainSha: MAIN },
  )
  // Clean twin: the undropped claim re-queues as usual.
  assert.equal(stateOf(file, 'agents/y'), 'queued/CONFLICT_DEFERRED')
  assert.equal(stateOf(file, 'agents/x'), 'superseded/DROPPED')
  const next = q.dequeueReadyBatch({ file, soloSlots: 4 })
  assert.deepEqual(
    next.map((c: Entry) => c.branch),
    ['agents/y'],
  )
})

test('repairable failure after an in-flight drop never reaches the orphan-repair sweep', t => {
  const file = freshQueue(t)
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
  q.dropBranch('agents/x', 'superseded', file)
  q.markFailed('agents/x', SHA_X, { file, status: 'GATE_FAILED', reason: 'red', mainSha: MAIN })
  q.applyBatchResults(
    claimed.filter((c: Entry) => c.branch === 'agents/y'),
    [{ branch: 'agents/y', status: 'GATE_FAILED' }],
    { file, mainSha: MAIN },
  )
  assert.equal(stateOf(file, 'agents/x'), 'superseded/DROPPED')
  assert.equal(stateOf(file, 'agents/y'), 'failed/GATE_FAILED')
  const later = Date.now() + 3_600_000
  const cands = sweep.orphanCandidates(q.readQueue(file), { intervalMs: 1, nowMs: later })
  assert.deepEqual(
    cands.map((e: Entry) => e.branch),
    ['agents/y'],
  )
})
