/**
 * A red group is split, and main gets the landing that makes a branch's file kernel while its parts gate, from a sibling,
 * from outside or only on origin: on every one of these ways to main the unreviewed branch is blocked and the others land.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { HARMLESS, ORACLE } from './helpers/kernel-review-first-repo.ts'
import {
  LATE,
  promoteOnOrigin,
  PROMOTES,
  REST1,
  REST2,
  REVIEWED,
  rig,
  type Gate,
  type Rig,
  withOrigin,
} from './helpers/merge-member-reviews-rig.ts'

/** A red gate of all members, both halves green. `half` runs in the gate of each half. */
function redTogether(r: Rig, half: (branches: readonly string[]) => unknown) {
  const logPath = join(r.state, 'red.log')
  writeFileSync(logPath, 'FAIL docs/one.txt\n  AssertionError: expected 1 got 2\n')
  const gate: Gate = async ({ branches }) => {
    if (branches.length === 4) return { ok: false, logPath }
    await half(branches)
    return { ok: true }
  }
  const nobody = { ok: true, text: JSON.stringify({ members: [] }) }
  return [gate, { smartTriageModel: async () => nobody }] as const
}

test('a red group splits and one half lands the promotion: the edit in the other half is blocked', async t => {
  const r = rig(t)
  r.prepare(LATE, REST1, PROMOTES, REST2)()
  const landed = Promise.withResolvers<void>()
  const [gate, io] = redTogether(r, async branches => {
    if (branches.join() === `${LATE.name},${REST1.name}`) await landed.promise
  })
  const batch = r.batch(gate, {}, io).finally(landed.resolve)
  const poll = setInterval(() => {
    if (r.git('show', `main:${ORACLE}`) === HARMLESS.trim()) landed.resolve()
  }, 100)
  await batch.finally(() => clearInterval(poll))
  r.assertOnlyLeaves(LATE, [REST1, PROMOTES, REST2])
})

test('a red group splits and main moves under its halves: the same one is blocked', async t => {
  const r = rig(t)
  r.prepare(LATE, REST1, REVIEWED, REST2)()
  let moved = false
  const [gate, io] = redTogether(r, () => {
    if (!moved) r.promoteVia()
    moved = true
  })
  await r.batch(gate, {}, io)
  r.assertOnlyLeaves(LATE, [REST1, REVIEWED, REST2])
})

test('a red group splits and a half loses its push: on the tip that carries origin the same one is blocked', async t => {
  const r = rig(t)
  const origin = withOrigin(r)
  r.prepare(LATE, REST1, REVIEWED, REST2)()
  let moved = false
  const [gate, io] = redTogether(r, () => {
    if (!moved) promoteOnOrigin(r)
    moved = true
  })
  await r.batch(gate, { push: true }, io)
  assert.ok(
    r.gated.some(g => g.startsWith('landing:origin/main,')),
    r.seen(),
  )
  r.assertOnlyLeaves(LATE, [REST1, REVIEWED, REST2])
  const pushed = r.git('ls-remote', origin, 'refs/heads/main').slice(0, 40)
  assert.equal(pushed, r.git('rev-parse', 'main'))
})
