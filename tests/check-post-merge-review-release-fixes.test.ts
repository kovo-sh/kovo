/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: code and fixes a release got by
 * cherry-pick, and closed P0s whose fix it does not hold.
 * Real CLI, real git history, real ledger (helpers/release-scope-rig.ts). The rest: tests/check-post-merge-review-release-scope.test.ts.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ABSENT, closed, fixture, p0, reasons, spawnCounter } from './helpers/release-scope-rig.ts'

test('an open P0 on a cherry-picked commit blocks, whether it is the head, a landed sha or inside the range', t => {
  const f = fixture(t)
  const m5 = f.commit('m5')
  const [, , m2, m3, m4] = f.m
  f.file(
    p0('head', m2, m3),
    p0('inside', m2, m4),
    p0('landed', m4, m5, { landed: [m3] }),
    p0('not-picked', m3, m5),
  )
  assert.equal(f.check('--commit', f.release).code, 0, 'nothing is picked yet')
  const tip = f.pick(m3)
  for (const wait of [[], ['--snapshot-pending-wait']]) {
    const { code, json } = f.check('--commit', tip, ...wait)
    assert.deepEqual([code, json.ok, json.openP0Count], [1, false, 3])
    assert.deepEqual(reasons(json), [
      ['head', 'in_release'],
      ['inside', 'partly_in_release'],
      ['landed', 'in_release'],
    ])
    assert.deepEqual(
      json.releaseScope.excluded.map((x: { id: string }) => x.id),
      ['not-picked'],
    )
  }
})

test('a cherry-picked merge brings every commit it merged', t => {
  const f = fixture(t)
  f.git('checkout', '-q', '-b', 'side')
  const base = f.m[4]
  const side = f.commit('side')
  f.git('checkout', '-q', 'main')
  f.git('merge', '-q', '--no-ff', '-m', 'Merge side', 'side')
  const tip = f.pick('-m', '1', f.git('rev-parse', 'main'))
  f.file(p0('side', base, side))
  const { code, json } = f.check('--commit', tip)
  assert.deepEqual([code, reasons(json)], [1, [['side', 'in_release']]])
})

test('a closed P0 blocks while the release holds its code without its fix', t => {
  const f = fixture(t)
  const [m0, m1, m2, m3, m4] = f.m
  const fix = f.commit('fix-forward')
  const tip = f.pick(m3)
  f.file(
    ...[p0('by-ancestry', m0, m1), p0('by-pick', m2, m3), p0('not-held', m3, m4)],
    ...[p0('no-fix', m0, m1), p0('unplaced', ABSENT, m4), p0('minor', m0, m1, { severity: 'P1' })],
    ...['by-ancestry', 'by-pick', 'not-held', 'unplaced', 'minor'].map(id => closed(id, fix)),
    closed('no-fix', ABSENT),
  )
  for (const wait of [[], ['--snapshot-pending-wait']]) {
    const { code, json } = f.check('--commit', tip, ...wait)
    const { closedBlockingCount } = json.releaseScope
    assert.deepEqual([code, json.ok, json.openP0Count, closedBlockingCount], [1, false, 0, 4])
    assert.deepEqual(reasons(json), [
      ['by-ancestry', 'fix_not_in_release'],
      ['by-pick', 'fix_not_in_release'],
      ['no-fix', 'fix_not_in_release'],
      ['unplaced', 'unknown_ancestry'],
    ])
  }
  assert.equal(f.check().code, 0, 'without --commit a closed P0 never blocks')
})

test('a closed P0 passes once the release holds its fix, by ancestry or cherry-pick', t => {
  const f = fixture(t)
  const [m0, m1, m2, m3] = f.m
  const fix = f.commit('fix-forward')
  f.file(p0('by-ancestry', m0, m1), p0('by-pick', m2, m3), p0('fixed-before-cut', m0, m1))
  f.file(closed('by-ancestry', fix), closed('by-pick', fix), closed('fixed-before-cut', m2))
  assert.deepEqual(reasons(f.check('--commit', f.pick(m3)).json), [
    ['by-ancestry', 'fix_not_in_release'],
    ['by-pick', 'fix_not_in_release'],
  ])
  const { code, json, stderr } = f.check('--commit', f.pick(fix))
  assert.deepEqual([code, json.ok, json.releaseScope.blocking], [0, true, []], stderr)
})

test('a closed P0 passes on a picked merge only when the pick carries what the merge brought to main', t => {
  /** `release/v1` holds the defect; main merges `agents/fix`, whose commit closes the P0, beside other work. */
  const merged = () => {
    const f = fixture(t)
    const defect = f.write('release/v1', 'a.txt', 'defect', 'defect')
    f.git('checkout', '-q', '-B', 'main', defect)
    f.git('checkout', '-q', '-b', 'agents/fix')
    f.git('checkout', '-q', 'main')
    const fix = f.write('agents/fix', 'a.txt', 'fixed', 'fix')
    f.write('main', 'b.txt', 'other work', 'other work')
    f.git('merge', '-q', '--no-ff', '-m', 'Merge agents/fix', 'agents/fix')
    f.file(p0('p0', f.git('rev-parse', `${defect}^`), defect), closed('p0', fix))
    return { ...f, merge: f.git('rev-parse', 'main') }
  }
  const verdict = (f: ReturnType<typeof merged>, tip: string) => {
    const { code, json } = f.check('--commit', tip)
    return [f.git('show', `${tip}:a.txt`), code, reasons(json)]
  }
  const blocked = [['p0', 'fix_not_in_release']]
  const right = merged()
  assert.deepEqual(verdict(right, right.git('rev-parse', 'release/v1')), ['defect', 1, blocked])
  assert.deepEqual(verdict(right, right.pick('-m', '1', right.merge)), ['fixed', 0, []])
  const wrongSide = merged()
  const tip = wrongSide.pick('-m', '2', wrongSide.merge)
  assert.deepEqual(verdict(wrongSide, tip), ['defect', 1, blocked], 'the pick names the merge')
})

test('a cherry-pick whose source is not in the repo leaves nothing excluded', t => {
  const f = fixture(t)
  f.file(p0('after-cut', f.m[3], f.m[4]))
  f.git('checkout', '-q', 'release/v1')
  const tip = f.commit(`fix\n\n(cherry picked from commit ${ABSENT})`)
  const { code, json } = f.check('--commit', tip)
  assert.deepEqual([code, json.ok, reasons(json)], [1, false, [['after-cut', 'unknown_ancestry']]])
  assert.match(json.releaseScope.blocking[0].detail, new RegExp(ABSENT))
})

test('a pick already on main when the release left it is not traced, whatever sha it names', t => {
  const f = fixture(t)
  const fork = f.commit(`old\n\n(cherry picked from commit ${ABSENT})`)
  f.git('checkout', '-q', '-b', 'release/v2')
  const tip = f.commit('release only')
  f.git('checkout', '-q', 'main')
  const after = f.commit('after the cut')
  f.file(p0('after-cut', fork, after))
  const { code, json, stderr } = f.check('--commit', tip)
  assert.deepEqual([code, reasons(json), json.releaseScope.excludedCount], [0, [], 1], stderr)
  f.git('checkout', '-q', 'release/v2')
  const picked = f.commit(`new\n\n(cherry picked from commit ${ABSENT})`)
  assert.deepEqual(reasons(f.check('--commit', picked).json), [['after-cut', 'unknown_ancestry']])
})

test('a closed P0 whose closing commit was rebased away passes on a Fixes-post-merge line', t => {
  const f = fixture(t)
  const [id, other] = ['pmr-0123456789ab', 'pmr-ba9876543210']
  f.file(p0(id, f.m[0], f.m[1]), p0(other, f.m[0], f.m[1]), closed(id, ABSENT))
  f.file(closed(other, ABSENT))
  assert.deepEqual(reasons(f.check('--commit', f.release).json), [
    [id, 'fix_not_in_release'],
    [other, 'fix_not_in_release'],
  ])
  f.git('checkout', '-q', 'release/v1')
  const tip = f.commit(`fix: a\n\nFixes-post-merge: ${id}\n\nCo-Authored-By: t <t@t.local>`)
  assert.deepEqual(reasons(f.check('--commit', tip).json), [[other, 'fix_not_in_release']])
})

test('a closed P0 passes when the release holds the exact patch of its closing commit', t => {
  const f = fixture(t)
  f.git('branch', 'pre-rebase', f.m[0])
  const fix = f.write('pre-rebase', 'a.ts', 'fixed\n', 'fix a')
  const wrong = f.write('pre-rebase', 'b.ts', 'fixed\n', 'fix b')
  f.file(p0('same', f.m[0], f.m[1]), p0('differs', f.m[0], f.m[1]))
  f.file(closed('same', fix), closed('differs', wrong))
  const both = [
    ['same', 'fix_not_in_release'],
    ['differs', 'fix_not_in_release'],
  ]
  assert.deepEqual(reasons(f.check('--commit', f.release).json), both)
  f.write('release/v1', 'b.ts', 'fixed another way\n', 'fix b')
  const tip = f.write('release/v1', 'a.ts', 'fixed\n', 'fix a, rebased')
  const { code, json } = f.check('--commit', tip)
  assert.deepEqual([code, reasons(json)], [1, [['differs', 'fix_not_in_release']]])
})

test('a main commit: a closed P0 blocks until the commit holds the fix', t => {
  const f = fixture(t)
  f.file(p0('p0', f.m[0], f.m[1]), closed('p0', f.m[3]))
  const judge = (commit: string) => reasons(f.check('--commit', commit).json)
  assert.deepEqual(judge(f.m[0]), [], 'before the defect')
  assert.deepEqual(judge(f.m[2]), [['p0', 'fix_not_in_release']])
  assert.deepEqual(judge(f.m[3]), [], 'the fix itself')
})

test('the number of git processes does not grow with the closed P0s of the same reviewed ranges', t => {
  const f = fixture(t)
  const spawns = spawnCounter(f, f.release)
  f.git('branch', 'pre-rebase', f.m[0])
  const lost = f.write('pre-rebase', 'a.ts', 'fixed\n', 'fix a')
  const revert = f.commit(`revert\n\nRevert-of: ${f.m[3]}`)
  const file = (from: number, to: number) => {
    for (let i = from; i < to; i += 1) {
      f.file(p0(`fixed-${i}`, f.m[0], f.m[1]), closed(`fixed-${i}`, f.m[2]))
      f.file(p0(`after-${i}`, f.m[2], f.m[3]), closed(`after-${i}`, f.m[4]))
      f.file(p0(`lost-${i}`, f.m[0], f.m[1]), closed(`lost-${i}`, lost))
      f.file(p0(`revert-${i}`, f.m[4], revert), closed(`revert-${i}`, lost))
    }
  }
  file(0, 1)
  const one = spawns()
  assert.ok(one.git > 0, 'the shim is in use')
  assert.equal(one.blocking, 2)
  file(1, 100)
  assert.deepEqual(spawns(), { git: one.git, blocking: 200 })
})
