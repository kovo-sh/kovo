/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a P0 about a revert that brought old code
 * back.
 * Real CLI, real git history, real ledger (helpers/release-scope-rig.ts). The rest: tests/check-post-merge-review-release-scope.test.ts.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { ABSENT, closed, fixture, p0, reasons, why } from './helpers/release-scope-rig.ts'

test('a P0 filed against a revert blocks a main commit from before the reverted change', t => {
  for (const closing of [false, true]) {
    const f = fixture(t)
    const old = f.write('main', 'a.txt', 'old', 'old code')
    f.git('checkout', '-q', '-b', 'agents/x')
    f.write('agents/x', 'a.txt', 'new', 'x')
    f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x')
    const x = f.git('rev-parse', 'main')
    const between = f.commit('between')
    const revert = f.write('main', 'a.txt', 'old', `take x back\n\nRevert-of: ${x}`)
    const fix = f.write('main', 'a.txt', 'fixed', 'fix')
    f.file(p0('p0', between, revert), ...(closing ? [closed('p0', fix)] : []))
    const held = closing ? 'fix_not_in_release' : 'in_release'
    assert.deepEqual(why(f, f.m[4], old, x, between, revert, fix), [
      ...['restored_by_revert', 'restored_by_revert', null, null, held],
      closing ? null : 'in_release',
    ])
    const [blocking] = f.check('--commit', old).json.releaseScope.blocking
    assert.match(blocking.detail, new RegExp(`^${revert} reverts ${x}; the release holds neither`))
    if (closing) assert.match(blocking.detail, new RegExp(`closed by ${fix}`))
    assert.equal(f.check('--commit', old, '--snapshot-pending-wait').code, 1)
  }
})

test('every reverted change a commit names counts, in each spelling the repository reads', t => {
  const f = fixture(t)
  const [m0, m1, m2, m3, m4] = f.m
  const both = f.commit(`both\n\nRevert-of: ${m1}\nrevert-of: ${m3.slice(0, 12)}`)
  f.file(p0('p0', m4, both))
  assert.deepEqual(why(f, m0, m1, m2, m3, m4), [
    ...['restored_by_revert', 'restored_by_revert', 'restored_by_revert', null, null],
  ])
  const [blocking] = f.check('--commit', m2).json.releaseScope.blocking
  assert.match(blocking.detail, new RegExp(`reverts ${m3}`), 'it names the one that is missing')
  const range = fixture(t)
  const tip = range.commit(`range\n\nRevert-of: ${range.m[1]}..${range.m[3]}`)
  range.file(p0('p0', range.m[4], tip))
  assert.deepEqual(why(range, range.m[1], range.m[2], range.m[3]), [
    ...['restored_by_revert', 'restored_by_revert', null],
  ])
  const plain = fixture(t)
  const x = plain.write('main', 'a.txt', 'x', 'x')
  plain.git('revert', '--no-edit', x)
  plain.file(p0('p0', x, plain.git('rev-parse', 'HEAD')))
  assert.deepEqual(why(plain, plain.m[4], x), ['restored_by_revert', null], 'git revert')
  const kernel = fixture(t)
  const landed = kernel.commit(`landed\n\nRevert-of: ${kernel.m[3]}`)
  const next = kernel.commit('next')
  kernel.file(p0('p0', landed, next, { landed: [landed] }))
  assert.deepEqual(why(kernel, kernel.m[2], kernel.m[3]), ['restored_by_revert', null])
})

test('a reverted change that is not in the repository cannot be placed', t => {
  const f = fixture(t)
  const fix = 'e'.repeat(40)
  const revert = f.commit(`revert\n\nRevert-of: ${f.m[1]}\nRevert-of: ${ABSENT}`)
  f.file(p0('open', f.m[4], revert), p0('closed', f.m[4], revert), closed('closed', fix))
  const { code, json } = f.check('--commit', f.m[2])
  assert.equal(code, 1)
  for (const id of ['open', 'closed'])
    assert.ok(reasons(json).some(r => r[0] === id && r[1] === 'unknown_ancestry'))
  assert.match(json.releaseScope.blocking[0].detail, new RegExp(ABSENT))
})

test('a release that holds the reverted change only as a cherry-pick holds it', t => {
  const f = fixture(t)
  const x = f.write('main', 'a.txt', 'x', 'x')
  const revert = f.write('main', 'a.txt', 'old', `revert\n\nRevert-of: ${x}`)
  f.file(p0('p0', x, revert))
  assert.deepEqual(why(f, f.release), ['restored_by_revert'])
  const picked = f.pick(x)
  assert.deepEqual(why(f, picked), [null])
  f.git('checkout', '-q', 'release/v1')
  f.git('revert', '--no-edit', picked)
  const undone = f.git('rev-parse', 'HEAD')
  assert.deepEqual(why(f, undone), ['restored_by_revert'], 'and gave the copy up again')
  f.git('checkout', '-q', 'main')
})

test('a picked merge counts as the reverted change only with what it changed on main', t => {
  const merged = () => {
    const f = fixture(t)
    f.git('checkout', '-q', '-b', 'agents/x')
    f.git('checkout', '-q', 'main')
    const inner = f.write('agents/x', 'a.txt', 'x', 'x')
    f.write('main', 'b.txt', 'other work', 'other work')
    f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x')
    return { ...f, inner, merge: f.git('rev-parse', 'main') }
  }
  for (const named of ['merge', 'inner'] as const)
    for (const [side, verdict] of [
      ['1', null],
      ['2', 'restored_by_revert'],
    ] as const) {
      const f = merged()
      f.file(p0('p0', f.merge, f.commit(`revert\n\nRevert-of: ${f[named]}`)))
      assert.deepEqual(why(f, f.pick('-m', side, f.merge)), [verdict], `-m ${side}, ${named}`)
    }
})

test('a release that reverted the change itself holds the old code again', t => {
  const f = fixture(t)
  f.git('checkout', '-q', '-b', 'agents/x')
  const inner = f.write('agents/x', 'a.txt', 'x', 'x')
  f.git('checkout', '-q', 'main')
  f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/x', 'agents/x')
  const x = f.git('rev-parse', 'main')
  f.git('branch', 'release/v2', x)
  const revert = f.commit(`revert\n\nRevert-of: ${x}`)
  f.file(p0('p0', x, revert))
  assert.deepEqual(why(f, x), [null])
  f.git('checkout', '-q', 'release/v2')
  const own = f.commit(`own revert, by the commit the merge brought\n\nRevert-of: ${inner}`)
  assert.deepEqual(why(f, own), ['restored_by_revert'])
  assert.match(f.check('--commit', own).json.releaseScope.blocking[0].detail, /reverts too/)
})

test('a revert of a revert: each P0 is judged by the revert it was filed against', t => {
  const f = fixture(t)
  const x = f.commit('x')
  const first = f.commit(`undo x\n\nRevert-of: ${x}`)
  const again = f.commit(`x again\n\nRevert-of: ${first}`)
  const third = f.commit(`undo x again\n\nRevert-of: ${x}`)
  const at = [f.m[4], x, first, again]
  const verdicts = (base: string, head: string) => {
    writeFileSync(f.ledger, '')
    f.file(p0('p0', base, head))
    return why(f, ...at)
  }
  const back = 'restored_by_revert'
  assert.deepEqual(verdicts(x, first), [back, null, 'in_release', 'in_release'])
  // x runs again after `again`: a release with x and not `first` has that code. One from before x blocks without need.
  assert.deepEqual(verdicts(first, again), [back, back, null, 'in_release'])
  // Between the first two reverts x is in the history but its old code is live; after `again` git cannot tell.
  assert.deepEqual(verdicts(again, third), [back, null, back, back])
})

test('a P0 filed against a change that was reverted later blocks while the release runs the change', t => {
  const f = fixture(t)
  const x = f.commit('x')
  const between = f.commit('between')
  const revert = f.commit(`undo x\n\nRevert-of: ${x}`)
  f.file(p0('p0', f.m[4], x))
  assert.deepEqual(why(f, f.m[4], x, between, revert), [
    ...[null, 'in_release', 'in_release', 'in_release'],
  ])
  f.file(closed('p0', revert))
  const unfixed = 'fix_not_in_release'
  assert.deepEqual(why(f, f.m[4], x, between, revert), [null, unfixed, unfixed, null])
})
