/**
 * E2L-BACKLOG a: an age-boosted ticket climbs into a lane where it is usually alone. A non-P0 batch keeps the chosen
 * lane's tickets first, then fills its spare slots up to `max` with the remaining ready tickets in claim-lane order
 * (higher lane first, oldest first within a lane), marked `piggybacked` so a red gate ejects them first
 * (merge-batch-piggyback.mts), instead of shrinking the batch to the one boosted branch. Pure selection + the real
 * queue claim (temp queue file, injected clock, no git).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  formatClaimLine,
  isPiggybackLead,
  selectPriorityBatch,
} from '../scripts/lib/merge-train-priority.mts'
import { splitPiggybacked } from '../scripts/lib/merge-batch-piggyback.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)

const MIN = 60_000
const NOW = Date.parse('2026-12-17T10:00:00Z')
const AGING = { boostMs: 20 * MIN, nowMs: NOW }
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const sha = (i: number) => i.toString(16).padStart(40, 'a')

// Oldest first (the queue's ready order): `boosted` waited 25m (normal -> high); the four normals are fresh.
const READY = [
  { branch: 'agents/boosted', sha: sha(1), priority: 'normal', enqueuedAt: at(25) },
  { branch: 'agents/n1', sha: sha(2), priority: 'normal', enqueuedAt: at(15) },
  { branch: 'agents/n2', sha: sha(3), priority: 'normal', enqueuedAt: at(10) },
  { branch: 'agents/n3', sha: sha(4), priority: 'normal', enqueuedAt: at(5) },
  { branch: 'agents/n4', sha: sha(5), priority: 'normal', enqueuedAt: at(0) },
]
const names = (xs: readonly { branch: string }[]) => xs.map(e => e.branch)

test('an age-boosted ticket alone in its lane leads a full batch; the oldest normals piggyback', () => {
  const sel = selectPriorityBatch(READY, null, 3, AGING, null)
  assert.equal(sel.lane, 'high')
  assert.deepEqual(names(sel.picked), ['agents/boosted', 'agents/n1', 'agents/n2'])
  assert.deepEqual(names(sel.piggybacked), ['agents/n1', 'agents/n2'])
  assert.deepEqual(
    sel.picked.map(e => isPiggybackLead(sel, e)),
    [true, false, false],
  )
  assert.equal(
    formatClaimLine(sel.picked, sel, 0),
    `claimed agents/boosted@${sha(1).slice(0, 12)} agents/n1@${sha(2).slice(0, 12)} ` +
      `agents/n2@${sha(3).slice(0, 12)} lane=high (age-boosted) n=3 (+2 normal)`,
  )
  // A red gate ejects the piggybacked normals; the boosted lead re-gates alone.
  const split = splitPiggybacked(
    sel.picked.map(e => ({ name: e.branch })),
    {
      priorities: {},
      drumLeads: sel.picked.filter(e => isPiggybackLead(sel, e)).map(e => e.branch),
    },
  )
  assert.equal(split.kind, 'eject')
  if (split.kind === 'eject')
    assert.deepEqual(
      split.piggybacked.map(b => b.name),
      ['agents/n1', 'agents/n2'],
    )
})

test('spare slots fill in claim-lane order (higher lane first), also behind the starvation-guard lane', () => {
  const ready = [
    { branch: 'agents/low', priority: 'low', enqueuedAt: at(1) },
    { branch: 'agents/norm', priority: 'normal', enqueuedAt: at(1) },
    { branch: 'agents/high', priority: 'high', enqueuedAt: at(0) },
  ]
  const top = selectPriorityBatch(ready, null, 3, AGING, null)
  assert.deepEqual(names(top.picked), ['agents/high', 'agents/norm', 'agents/low'])
  // Previous batch was `high`: the oldest lower ticket's lane (low) leads; the rest ride, higher lane first.
  const starved = selectPriorityBatch(ready, 'high', 2, AGING, null)
  assert.equal(starved.lane, 'low')
  assert.deepEqual(names(starved.picked), ['agents/low', 'agents/high'])
  assert.deepEqual(names(starved.piggybacked), ['agents/high'])
})

test('real queue claim: the boosted ticket leads an adaptive-size batch instead of a one-branch batch', (t: TestContext) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-spare-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = { ...process.env, KOVO_STATE_DIR: seedThisHostTrainRecord(dir) }
  const file = join(dir, 'merge-train-queue.json')
  for (const e of READY)
    q.enqueueBranch(
      { branch: e.branch, sha: e.sha, priority: e.priority },
      { file, now: () => e.enqueuedAt },
    )
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 4, max: 3, env }) as Array<{
    branch: string
    drumLead: boolean
  }>
  assert.deepEqual(names(claimed), ['agents/boosted', 'agents/n1', 'agents/n2'])
  assert.deepEqual(
    claimed.map(c => c.drumLead),
    [true, false, false],
    'the lead is flagged so merge-batch ejects the piggybacked riders first',
  )
})
