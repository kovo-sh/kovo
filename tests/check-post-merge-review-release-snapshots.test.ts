/**
 * `check-post-merge-review.mts --fail-on-open --commit <sha>`: a history that starts from a snapshot of
 * an older one.
 * Real CLI, real git history, real ledger (helpers/release-scope-rig.ts). The rest: tests/check-post-merge-review-release-scope.test.ts.
 */
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { ABSENT, closed, fixture, p0, reasons, why } from './helpers/release-scope-rig.ts'

/**
 * `old` is a history of its own, tree by tree: o0, code, x, undo (reverts x), fix, tip. `main` starts anew at `root`: a
 * snapshot of `tip` when `joined`, else a tree no commit of `old` has. `release` is a commit of it.
 */
function twoHistories(t: TestContext, { joined }: { joined: boolean }) {
  const f = fixture(t)
  f.git('checkout', '-q', '--orphan', 'old')
  const o0 = f.commit('o0')
  const code = f.write('old', 'a.txt', 'defect', 'code')
  const x = f.write('old', 'b.txt', 'x', 'x')
  const undo = f.write('old', 'b.txt', 'before x', `undo x\n\nRevert-of: ${x}`)
  const fix = f.write('old', 'a.txt', 'fixed', 'fix')
  const tip = f.write('old', 'c.txt', 'more', 'tip')
  f.git('checkout', '-q', '--orphan', 'fresh', tip)
  if (!joined) writeFileSync(join(f.repo, 'c.txt'), 'changed while copying')
  f.git('add', '-A')
  const root = f.commit('initial public root')
  f.git('branch', '-f', 'main', root)
  const release = f.write('main', 'd.txt', 'new work', 'new work')
  return { ...f, o0, code, x, undo, fix, tip, root, release }
}

test('a release that starts from a snapshot holds the history up to the commit with the same tree', t => {
  const f = twoHistories(t, { joined: true })
  const side = (name: string, from: string, file: string, message = name) => {
    f.git('branch', name, from)
    return f.write(name, file, name, message)
  }
  const sideFix = side('side-fix', f.code, 'a.txt')
  const unmerged = side('unmerged', f.tip, 'e.txt')
  const rebased = side('rebased', f.code, 'z.txt')
  const lineFix = 'pmr-0123456789ab'
  f.write('main', 'e.txt', 'line', `line\n\nFixes-post-merge: ${lineFix}`)
  const release = f.git('rev-parse', 'main')
  f.file(
    ...[p0('fixed', f.o0, f.code), closed('fixed', f.fix)],
    ...[p0('side-fix', f.o0, f.code), closed('side-fix', sideFix)],
    ...[p0('lost-fix', f.o0, f.code), closed('lost-fix', ABSENT)],
    ...[p0(lineFix, f.o0, f.code), closed(lineFix, rebased)],
    ...[p0('new-fix', f.o0, f.code), closed('new-fix', f.release)],
    ...[p0('revert', f.x, f.undo), closed('revert', f.fix)],
    ...[p0('unmerged', f.tip, unmerged), p0('open', f.o0, f.code)],
  )
  const { json } = f.check('--commit', release)
  assert.deepEqual(reasons(json), [
    ['open', 'in_release'],
    ['side-fix', 'fix_not_in_release'],
    ['lost-fix', 'fix_not_in_release'],
  ])
  assert.deepEqual(
    json.releaseScope.excluded.map((e: { id: string }) => e.id),
    ['unmerged'],
  )
})

test('a revert and its reverted change from before the snapshot are both in the release', t => {
  const f = twoHistories(t, { joined: true })
  f.git('branch', 'side', f.undo)
  const again = f.write('side', 'b.txt', 'x', `x again\n\nRevert-of: ${f.undo}`)
  const undoX = f.write('side', 'b.txt', 'before x', `undo x again\n\nRevert-of: ${f.x}`)
  f.file(p0('p0', f.undo, again), closed('p0', ABSENT))
  assert.deepEqual(why(f, f.release), [null], 'the release holds the reverted revert')
  writeFileSync(f.ledger, '')
  f.file(p0('p0', again, undoX), closed('p0', ABSENT))
  assert.deepEqual(why(f, f.release), ['restored_by_revert'], 'it reverted x before the snapshot')
})

test('a commit made after the snapshot undoes a change made before it', t => {
  const f = twoHistories(t, { joined: true })
  f.git('branch', 'side', f.tip)
  const undo = f.write('side', 'a.txt', 'defect', `undo fix\n\nRevert-of: ${f.fix}`)
  f.file(p0('p0', f.tip, undo))
  assert.deepEqual(why(f, f.release), [null])
  const own = f.write('main', 'a.txt', 'defect', `own undo\n\nRevert-of: ${f.fix}`)
  assert.deepEqual(why(f, own), ['restored_by_revert'])
})

test('a range from a new commit to an old branch holds only what the old branch added', t => {
  const f = twoHistories(t, { joined: true })
  f.git('branch', 'side', f.tip)
  f.file(p0('p0', f.release, f.write('side', 'e.txt', 'e', 'side')))
  assert.deepEqual(why(f, f.release), [null])
})

test('an old commit that came back to the tree of the snapshot is later than the snapshot', t => {
  const f = twoHistories(t, { joined: true })
  const fix = f.write('old', 'a.txt', 'fixed better', 'a second fix')
  const back = f.write('old', 'a.txt', 'fixed', 'without it again')
  assert.equal(f.git('rev-parse', `${back}^{tree}`), f.git('rev-parse', `${f.root}^{tree}`))
  f.file(p0('p0', f.o0, f.code), closed('p0', fix))
  assert.deepEqual(why(f, f.release), ['fix_not_in_release'])
})

test('without an identical tree the histories stay apart, and old code blocks', t => {
  const f = twoHistories(t, { joined: false })
  f.file(
    ...[p0('open', f.o0, f.code), p0('fixed', f.o0, f.code), closed('fixed', f.fix)],
    ...[p0('revert', f.x, f.undo), closed('revert', f.fix)],
    ...[p0('new-fix', f.o0, f.code), closed('new-fix', f.release)],
  )
  const { json } = f.check('--commit', f.release)
  assert.deepEqual(reasons(json), [
    ['open', 'unknown_ancestry'],
    ['fixed', 'unknown_ancestry'],
    ['revert', 'unknown_ancestry'],
  ])
  for (const b of json.releaseScope.blocking) assert.match(b.detail, /shares no commit with/)
})

test('a revert the release does not hold still blocks when both histories are joined', t => {
  const f = twoHistories(t, { joined: true })
  const x = f.write('main', 'b.txt', 'new x', 'new x')
  const undo = f.write('main', 'b.txt', 'before x', `undo new x\n\nRevert-of: ${x}`)
  const fix = f.write('main', 'b.txt', 'fixed', 'fix')
  f.file(p0('p0', x, undo), closed('p0', fix))
  assert.deepEqual(why(f, f.release, x, undo, fix), [
    ...['restored_by_revert', null, 'fix_not_in_release', null],
  ])
})
