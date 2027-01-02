/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a P0 is not held against a release because the reviewed
 * change reverted a part of itself. A revert that can bring back code from before the reviewed range still blocks, also
 * when both it and the reverted commit are in the range. Real CLI, real git history, real ledger.
 */
import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import { closed, fixture, p0, reasons } from './helpers/release-scope-rig.ts'

type Repo = ReturnType<typeof fixture>
const BACK = 'restored_by_revert'
const BRANCH = 'agents/x'
const undo = (...names: string[]) => `undo\n\n${names.map(n => `Revert-of: ${n}`).join('\n')}`
const tipOf = (f: Repo, ref: string) => f.git('rev-parse', ref)

/** Merges `from` into `into`; returns the merge. */
function merge(f: Repo, into: string, from: string): string {
  f.git('checkout', '-q', into)
  f.git('merge', '-q', '--no-ff', '-m', `Merge ${from}`, from)
  f.git('checkout', '-q', 'main')
  return tipOf(f, into)
}

/** Why a release of `commit` is blocked by a P0 on `base..head`, open and closed without its fix; null when it is not. */
function why(f: Repo, base: string, head: string, commit: string, over: object = {}) {
  const fix = f.commit('fix')
  const ids = [`open-${fix}`, `closed-${fix}`] as const
  f.file(p0(ids[0], base, head, over), p0(ids[1], base, head, over), closed(ids[1], fix))
  const got = new Map(
    reasons(f.check('--commit', commit).json).map(([id, reason]) => [id, reason] as const),
  )
  const [open, shut] = ids.map(id => got.get(id) ?? null)
  assert.equal(open === null, shut === null, 'an open and a closed P0 are judged alike')
  return open
}

/** `main` holds the defect, a release was cut there, `BRANCH` left there, and then `main` removed the defect. */
function defectRemoved(t: TestContext) {
  const f = fixture(t)
  const defect = f.write('main', 'a.txt', 'defect\n', 'defect')
  f.git('branch', BRANCH, defect)
  const removed = f.write('main', 'a.txt', 'good\n', 'remove the defect')
  return { ...f, defect, removed }
}

test('a branch that reverts its own commit does not block a release from before it', t => {
  const f = fixture(t)
  f.git('branch', BRANCH, f.m[4])
  const base = f.commit('main went on')
  const x = f.write(BRANCH, 'a.txt', 'x', 'x')
  f.write(BRANCH, 'b.txt', 'more', 'more work')
  const by = f.write(BRANCH, 'a.txt', 'less', undo(x))
  f.write(BRANCH, 'c.txt', 'rest', 'the rest')
  const head = merge(f, 'main', BRANCH)
  for (const release of [f.m[2], f.release, base]) assert.equal(why(f, base, head, release), null)
  assert.equal(why(f, base, head, x), 'partly_in_release')
  assert.equal(why(f, base, head, by), 'partly_in_release')
})

test('a revert of a revert, and of a range of commits, on one branch', t => {
  const f = fixture(t)
  f.git('branch', BRANCH, f.m[4])
  const a = f.write(BRANCH, 'a.txt', 'a', 'a')
  const b = f.write(BRANCH, 'a.txt', 'b', 'b')
  const c = f.write(BRANCH, 'a.txt', 'c', 'c')
  const both = f.write(BRANCH, 'a.txt', 'a', undo(`${a}..${c}`))
  const all = f.write(BRANCH, 'a.txt', '', undo(`${f.m[4]}..${both}`))
  f.write(BRANCH, 'a.txt', 'a', undo(all))
  const head = merge(f, 'main', BRANCH)
  assert.equal(why(f, f.m[4], head, f.release), null)
  assert.equal(why(f, a, head, f.release), BACK, 'the second range starts before this base')
  const early = f.write('main', 'd.txt', 'd', undo(`${f.m[3]}..${head}`))
  assert.equal(why(f, f.m[4], early, f.release), BACK, 'a range from before the base')
  assert.equal(why(f, f.m[4], f.commit(undo(`${c}..${b}`)), f.release), BACK, 'ends swapped')
})

test('a defect main removed comes back when a branch takes main in and then reverts its own commit', t => {
  const f = defectRemoved(t)
  const x = f.write(BRANCH, 'a.txt', 'good\n', 'x')
  merge(f, BRANCH, 'main')
  const by = f.write(BRANCH, 'a.txt', 'defect\n', undo(x))
  const head = merge(f, 'main', BRANCH)
  assert.equal(f.git('show', `${head}:a.txt`), 'defect', 'main has it again')
  const range = f.git('rev-list', `${f.removed}..${head}`).split('\n')
  assert.ok(range.includes(x) && range.includes(by), 'both commits are in the reviewed range')
  assert.equal(why(f, f.removed, head, f.defect), BACK)
})

test('the same reverts before main is taken in leave the defect removed', t => {
  const f = defectRemoved(t)
  const x = f.write(BRANCH, 'a.txt', 'good\n', 'x')
  f.write(BRANCH, 'a.txt', 'defect\n', undo(x))
  merge(f, BRANCH, 'main')
  f.write(BRANCH, 'b.txt', 'b', 'more work')
  const head = merge(f, 'main', BRANCH)
  assert.equal(f.git('show', `${head}:a.txt`), 'good')
  assert.equal(why(f, f.removed, head, f.defect), null)
})

test('a range that did not grow from its base proves nothing', t => {
  const f = defectRemoved(t)
  const x = f.write(BRANCH, 'a.txt', 'good\n', 'x')
  const head = f.write(BRANCH, 'a.txt', 'defect\n', undo(x))
  assert.equal(why(f, f.removed, head, f.defect), BACK)
  assert.equal(why(f, f.defect, head, f.m[4]), null, 'from the commit it did grow from')
})

test('a reverted merge blocks, also when the range brought it', t => {
  const f = defectRemoved(t)
  f.write(BRANCH, 'b.txt', 'b', 'work')
  const taken = merge(f, BRANCH, 'main')
  f.write(BRANCH, 'a.txt', 'defect\n', undo(taken))
  const head = merge(f, 'main', BRANCH)
  assert.equal(f.git('show', `${head}:a.txt`), 'defect', 'the fix main had is gone')
  assert.equal(why(f, f.removed, head, f.defect), BACK)
})

test('a revert of a commit that is on another branch of the landing blocks', t => {
  const f = fixture(t)
  const other = 'agents/y'
  for (const b of [BRANCH, other]) f.git('branch', b, f.m[4])
  const x = f.write(BRANCH, 'a.txt', 'x', 'x')
  f.write(other, 'b.txt', 'b', undo(x))
  merge(f, 'main', BRANCH)
  const head = merge(f, 'main', other)
  assert.equal(why(f, f.m[4], head, f.release), BACK)
})

test('one commit that reverts its own work and an older change blocks for the older one', t => {
  const f = fixture(t)
  const old = f.write('main', 'o.txt', 'old', 'old change')
  const x = f.write('main', 'a.txt', 'x', 'x')
  const head = f.write('main', 'a.txt', '', undo(x, old))
  f.file(p0('p0', old, head))
  const [blocking] = f.check('--commit', f.release).json.releaseScope.blocking
  assert.equal(blocking.reason, BACK)
  assert.match(blocking.detail, new RegExp(`reverts ${old}`))
})

test('the same revert is judged by the range of each finding', t => {
  const f = fixture(t)
  const x = f.write('main', 'a.txt', 'x', 'x')
  const head = f.write('main', 'a.txt', '', undo(x))
  f.file(p0('with-x', f.m[4], head), p0('without-x', x, head))
  const at = { landed: [head] }
  f.file(p0('kernel', x, f.commit('next'), at))
  assert.deepEqual(reasons(f.check('--commit', f.release).json), [
    ['without-x', BACK],
    ['kernel', BACK],
  ])
})
