/**
 * A hold set after its held branch's earlier ticket already settled (scripts/lib/merge-train-hold-sweep.mts
 * `holdVerdict`): an old superseded / landed round stamped before the hold's `at` never releases it on the next
 * consumer tick; a ticket of the held branch that lands after the hold was set does release it (`held_landed`).
 */
import { test, type TestContext } from 'node:test'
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
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
}
const hs = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-hold-sweep.mts')).href
)

const X = 'agents/held-x'
const Y = 'agents/target-y'
type Entry = { branch: string; state: string; updatedAt?: string }
type Hold = { branch: string; at: string }
type Doc = { entries: Entry[]; holds?: Hold[] }
const facts = (nowMs: number) => ({ nowMs, tipOnMain: () => false, liveDispatcher: () => false })
const holds = (file: string) => (q.readQueue(file) as Doc).holds ?? []
const tick = (file: string, nowMs: number) =>
  q.dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts(nowMs) }).map((e: Entry) => e.branch)

function queueFile(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mtq-hold-pre-settled-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return join(root, 'merge-train-queue.json')
}
/** Pin the hold's `at` relative to X's ticket settle stamp (`deltaMs` after it; negative = before it). */
const pinHoldAt = (file: string, deltaMs: number) =>
  q.withQueue(file, (d: Doc) => {
    const settled = Date.parse(d.entries.find(e => e.branch === X)!.updatedAt!)
    d.holds![0].at = new Date(settled + deltaMs).toISOString()
  })

test('a hold set after an old superseded ticket of the held branch survives consumer ticks', t => {
  const file = queueFile(t)
  q.enqueueBranch({ branch: X, sha: 'a'.repeat(40) }, { file })
  assert.equal(q.dropBranch(X, 'old round', file), 1)
  q.setHold(X, Y, 'waits on y', file)
  pinHoldAt(file, 1000)
  const at = Date.parse(holds(file)[0].at)
  assert.deepEqual(hs.holdVerdict(holds(file)[0], q.readQueue(file).entries, facts(at)), {
    kind: 'keep',
  })
  tick(file, at)
  assert.equal(holds(file).length, 1)

  // Same for an old landed round of the held branch.
  const landed = queueFile(t)
  q.enqueueBranch({ branch: X, sha: 'b'.repeat(40) }, { file: landed })
  assert.equal(q.markLanded(X, 'b'.repeat(40), { file: landed }), true)
  q.setHold(X, Y, 'waits on y', landed)
  pinHoldAt(landed, 1000)
  tick(landed, at)
  assert.equal(holds(landed).length, 1)
})

test('a held-branch ticket landing after the hold was set releases it (held_landed)', t => {
  const file = queueFile(t)
  q.enqueueBranch({ branch: X, sha: 'c'.repeat(40) }, { file })
  q.setHold(X, Y, 'waits on y', file)
  assert.equal(q.markLanded(X, 'c'.repeat(40), { file }), true)
  pinHoldAt(file, -1000)
  const now = Date.parse(holds(file)[0].at) + 2000
  assert.deepEqual(hs.holdVerdict(holds(file)[0], q.readQueue(file).entries, facts(now)), {
    kind: 'release',
    reason: 'held_landed',
  })
  tick(file, now)
  assert.deepEqual(holds(file), [])
})
