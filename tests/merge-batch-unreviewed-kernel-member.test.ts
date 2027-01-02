/**
 * A landing group that holds a kernel branch without a passed independent review (R3-05). Every branch is reviewed on
 * its own step and on the base it lands on, whatever path its group takes to main, so a reviewed sibling's trailer never
 * covers the unreviewed one: only that branch leaves, and the others land.
 *   - unreviewed from the start: it leaves before anything gates, also in a group gated ahead of time;
 *   - unreviewed since main moved: a landing that puts a file the branch edits into the kernel manifest makes it a kernel
 *     change while its group gates, is topped up, waits stacked on another head, or is pushed.
 * A red group that splits: merge-batch-split-group-reviews.test.ts. The manifest the train rebuilds:
 * merge-batch-rebuilt-manifest-reviews.test.ts. A group stacked on a running head: merge-train-stacked-member-reviews.test.ts.
 * Real git repo, queue claim, train, runMergeBatch, compose and review children and checker; only the gate and the parity
 * lanes are injected (and the answer of the model that names a red batch's culprit, and the manifest's generator).
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  LATE,
  promoteOnOrigin,
  rig,
  type Gate,
  type Rig,
  REST1,
  REST2,
  REVIEWED,
  UNREVIEWED,
  withOrigin,
} from './helpers/merge-member-reviews-rig.ts'

test('only the kernel branch without a passed review leaves its group; the others land in one check', async t => {
  const r = rig(t)
  const members = [REST1, UNREVIEWED, REVIEWED, REST2]
  r.prepare(...members)()
  const claimed = await r.batch(() => ({ ok: true }))
  assert.deepEqual(
    claimed,
    members.map(b => b.name),
    'one claim holds all four',
  )
  const others = [REST1, REVIEWED, REST2]
  assert.deepEqual(r.gated, [`landing:${others.map(b => b.name).join()}`], r.seen())
  r.assertOnlyLeaves(UNREVIEWED, others)
})

test('a group on an unmoved base is reviewed once per branch, and not again at its landing', async t => {
  const r = rig(t)
  const members = [REST1, REVIEWED, REST2]
  r.prepare(...members)()
  await r.batch(() => ({ ok: true }))
  for (const b of members) assert.equal(r.rows.get(b.name)?.status, 'MERGED', r.seen())
  assert.deepEqual(r.reviews.sort(), members.map(b => b.name).sort())
})

/** The landing that promotes VIA comes while the first gate runs. */
const movedDuringFirstGate = (r: Rig): Gate => {
  let moved = false
  return () => {
    if (!moved) r.promoteVia()
    moved = true
    return { ok: true }
  }
}

test('alone, an edit of a file that became kernel while it gated is blocked', async t => {
  const r = rig(t)
  r.prepare(LATE)()
  await r.batch(movedDuringFirstGate(r))
  r.assertOnlyLeaves(LATE, [])
})

const CRITICAL = { priority: 'critical', criticalReason: 'main-red' }
for (const [what, members] of [
  ['beside a reviewed kernel branch', [LATE, REVIEWED]],
  ['behind a critical reviewed kernel branch', [{ ...REVIEWED, ticket: CRITICAL }, LATE]],
  ['as the critical lead of a reviewed kernel branch', [{ ...LATE, ticket: CRITICAL }, REVIEWED]],
] as const)
  test(`${what}, it is blocked too and the reviewed one lands`, async t => {
    const r = rig(t)
    r.prepare(...members)()
    const claimed = await r.batch(movedDuringFirstGate(r))
    assert.deepEqual(
      claimed,
      members.map(b => b.name),
      'one claim holds both',
    )
    r.assertOnlyLeaves(LATE, [REVIEWED])
    const both = `landing:${claimed.join()}`
    assert.deepEqual(r.gated, [both, both, `landing:${REVIEWED.name}`], r.seen())
  })

test('a branch that joined the retest of a red batch after main moved is blocked, the kept one lands', async t => {
  const r = rig(t)
  const BAD = { ...REST1, name: 'agents/bad' }
  r.prepare(REVIEWED, BAD)()
  const queueLate = r.prepare(LATE)
  const logPath = join(r.state, 'red.log')
  writeFileSync(logPath, 'FAIL docs/one.txt\n  AssertionError: expected 1 got 2\n')
  const verdict = { branch: BAD.name, verdict: 'culprit', confidence: 'high', evidence: 'one.txt' }
  const model = async () => ({ ok: true, text: JSON.stringify({ members: [verdict] }) })
  await r.train(
    ({ branches }) => {
      if (!branches.includes(BAD.name)) return { ok: true }
      if (r.gated.length === 1) {
        queueLate()
        r.promoteVia()
      }
      return { ok: false, logPath }
    },
    { smartTriageModel: model },
  )
  const retest = `landing:${REVIEWED.name},${LATE.name}`
  assert.equal(r.gated.filter(g => g === retest).length, 2, r.seen())
  assert.equal(r.rows.get(BAD.name)?.status, 'GATE_FAILED', r.seen())
  r.assertOnlyLeaves(LATE, [REVIEWED])
})

test('a lost push: origin has the promotion the local main lacks, and the same one is blocked', async t => {
  const r = rig(t)
  const origin = withOrigin(r)
  r.prepare(LATE, REVIEWED)()
  let moved = false
  await r.batch(
    () => {
      if (!moved) {
        moved = true
        promoteOnOrigin(r)
      }
      return { ok: true }
    },
    { push: true },
  )
  r.assertOnlyLeaves(LATE, [REVIEWED])
  assert.equal(
    r.git('ls-remote', origin, 'refs/heads/main').slice(0, 40),
    r.git('rev-parse', 'main'),
  )
})
