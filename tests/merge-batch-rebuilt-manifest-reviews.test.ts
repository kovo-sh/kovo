/**
 * The kernel manifest the train rebuilds on a group's tip. It is no branch's change: it needs no review, only to be what the
 * generator gives for that tip. And it says what is a kernel file for every branch of the group: an edit of a file that only
 * a sibling's import makes kernel needs a review, before or after that sibling.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { createMemberReviews, tipSteps } from '../scripts/lib/merge-batch-member-reviews.mts'
import { buildTipInChild, rebuiltFilesInChild } from '../scripts/lib/merge-train-compose-child.mts'
import {
  docs,
  EDITS_HELPER,
  generatorEnv,
  HELPER,
  IMPORTS_HELPER,
  MANIFEST,
  passes,
  REVIEWED,
  rig,
} from './helpers/merge-member-reviews-rig.ts'

for (const [what, members] of [
  ['behind the one kernel branch', [IMPORTS_HELPER, docs('a')]],
  ['in the middle of a group', [IMPORTS_HELPER, REVIEWED, docs('a'), docs('b')]],
  ['into the kernel branch itself', [docs('a'), IMPORTS_HELPER]],
] as const)
  test(`a manifest the train rebuilds ${what} is nobody's change: one gate, one review each`, async t => {
    const r = rig(t)
    r.prepare(...members)()
    await r.train(passes)
    const names = members.map(b => b.name)
    for (const b of names) assert.equal(r.rows.get(b)?.status, 'MERGED', r.seen())
    assert.ok(r.git('show', `main:${MANIFEST}`).includes(HELPER), 'the train rebuilt the manifest')
    assert.deepEqual(r.gated, [`landing:${names.join()}`], r.seen())
    assert.deepEqual(r.reviews.sort(), names.sort())
  })

test('a rebuilt manifest the generator does not give lands nothing', async t => {
  const r = rig(t)
  Object.assign(process.env, generatorEnv('src/server/extra.ts'))
  const members = [IMPORTS_HELPER, docs('a')]
  r.prepare(...members)()
  const main = r.git('rev-parse', 'main')
  await r.batch(passes)
  assert.equal(r.git('rev-parse', 'main'), main)
  for (const b of members) {
    assert.equal(r.rows.get(b.name)?.status, 'GATE_UNAVAILABLE', r.seen())
    assert.match(r.rows.get(b.name)!.note, /files the train rebuilt \(scripts\/kernel-manifest/)
  }
})

test('a change of no member on top of the last one, or inside its merge, gives no verdict', async t => {
  const r = rig(t)
  r.prepare(IMPORTS_HELPER, docs('a'))
  const members = [IMPORTS_HELPER, docs('a')].map(({ name }) => ({
    name,
    sha: r.git('rev-parse', name),
  }))
  const base = r.git('rev-parse', 'main')
  const { tip } = await buildTipInChild(r.repo, base, members)
  const reviews = createMemberReviews({ repo: r.repo, kernelReview: r.kernelReview as never })
  assert.equal((await reviews.tip(base, tip, members, null)).kind, 'pass', r.seen())
  r.git('checkout', '-q', '--detach', tip)
  const onTop = r.commit({ 'docs/other.txt': 'nobody\n' }, 'more')
  const parents = r.git('log', '-1', '--format=%P', tip).split(' ')
  const args = parents.flatMap(p => ['-p', p])
  const inside = r.git('commit-tree', `${onTop}^{tree}`, ...args, '-m', 'merge')
  for (const other of [onTop, inside]) {
    const v = await reviews.tip(base, other, members, null)
    assert.equal(v.kind, 'infra_fault', r.seen())
    assert.match(v.note, /of no member: docs\/other\.txt/)
  }
  const lost = { name: 'agents/lost', sha: onTop }
  assert.throws(() => tipSteps(r.repo, base, tip, [...members, lost]), /no step of agents\/lost/)
})

test('a stopped proof of the rebuilt files ends its check and leaves no worktree', async t => {
  const r = rig(t)
  const started = join(r.state, 'started')
  const hang = `require('node:fs').writeFileSync(${JSON.stringify(started)}, '')
setInterval(() => {}, 1000)`
  process.env.KOVO_MANIFEST_CHECK_CMD = JSON.stringify([process.execPath, '-e', hang])
  const stop = new AbortController()
  const at = { repo: r.repo, tip: r.git('rev-parse', 'main'), files: [MANIFEST] }
  const proof = rebuiltFilesInChild(at, stop.signal)
  const stopped = assert.rejects(proof, /not needed/)
  while (!existsSync(started) && (await Promise.race([proof, delay(50, 'runs')])) === 'runs');
  assert.ok(existsSync(started), r.seen())
  stop.abort(new Error('not needed'))
  await stopped
  assert.equal(r.git('worktree', 'list').split('\n').length, 1)
})

for (const [what, moves, members] of [
  ['after the import that makes it kernel', false, [IMPORTS_HELPER, EDITS_HELPER, REVIEWED]],
  ['before that import, on a moved base,', true, [EDITS_HELPER, IMPORTS_HELPER, REVIEWED]],
] as const)
  test(`an unreviewed edit ${what} leaves alone`, async t => {
    const r = rig(t)
    r.prepare(...members)()
    const others = members.filter(b => b !== EDITS_HELPER)
    let left: boolean = moves
    await r.batch(() => {
      if (left) r.commit({ 'docs/moved.txt': 'moved\n' }, 'main moves')
      left = false
      return { ok: true }
    })
    // It is fine by itself: only what lands beside it makes it kernel, so it is not blamed before that landed.
    assert.equal(r.rows.get(EDITS_HELPER.name)?.status, 'GATE_UNAVAILABLE', r.seen())
    assert.equal(r.gated.at(-1), `landing:${others.map(b => b.name).join()}`, r.seen())
    await r.batch(passes)
    r.assertOnlyLeaves(EDITS_HELPER, others)
  })
