/**
 * `check-bl-heuristic-ratchet` live-shim conserved-mass pooling against unused per-file slack.
 *
 * A branch may split a file and move hits between siblings at once (a subdir holds in sum while one file holds fewer
 * hits than at the base and a sibling more). Pooling a `liveShimUntil` split must not turn that into a failure of the
 * sibling, while every real growth (in the split, in another subdir, or in total) still fails closed.
 * Real CLI against a git fixture: the pre-split tree is the base, the split is the branch's commit.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { blRepo, regexes, type Tree } from './helpers/bl-ratchet-fixture.ts'

/** The ratchet over `tree` committed on a branch of `pre`. */
function judgeOn(t: TestContext, pre: Tree, tree: Tree) {
  const repo = blRepo(t, pre)
  repo.commit(tree)
  return repo.ratchet()
}

const ledger = (from: string, targets: string[]) =>
  JSON.stringify({
    version: 1,
    moves: targets.map(to => ({
      from,
      to,
      wave: 'W5',
      shimExpiresWave: 'W9',
      kind: 'split',
      liveShimUntil: 'c63-w9z',
    })),
  })

const shim = (specs: string[]) => specs.map(s => `export * from '${s}'\n`).join('')

describe('intra-subdir live-shim split (kernel/rbac.ts -> kernel/rbac-*.ts)', () => {
  const FROM = 'src/server/kernel/rbac.ts'
  const A = 'src/server/kernel/rbac-a.ts'
  const B = 'src/server/kernel/rbac-b.ts'
  const SIB = 'src/server/kernel/sibling.ts'
  // Base: rbac = 2, sibling = 1 (kernel = 3); the branch splits rbac and moves one of its hits into sibling.
  const PRE: Tree = { [FROM]: regexes(2), [SIB]: regexes(1) }
  const split = (a: number, b: number, sib: number): Tree => ({
    'scripts/path-moves.json': ledger(FROM, [A, B]),
    [FROM]: shim(['./rbac-a.ts', './rbac-b.ts']),
    [A]: regexes(a),
    [B]: regexes(b),
    [SIB]: regexes(sib),
  })

  test('unused per-file slack with zero net growth passes', t => {
    const r = judgeOn(t, PRE, split(1, 0, 2))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /PASS bl-heuristic ratchet: regexHits 3\/3/)
    assert.doesNotMatch(r.stderr, /refused/)
  })

  test('a regex added inside the split fails closed', t => {
    const r = judgeOn(t, PRE, split(1, 1, 2))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /src\/server\/kernel\/: regexHits 3 -> 4 \(\+1\)/)
  })
})

describe('cross-subdir live-shim split (foo.ts -> kernel/foo-a.ts)', () => {
  const FROM = 'src/server/foo.ts'
  const A = 'src/server/kernel/foo-a.ts'
  const ROOT_SIB = 'src/server/bar.ts'
  const K_SIB = 'src/server/kernel/k.ts'
  // Base: foo = 2, bar = 1 (<root> = 3), k = 1 (kernel = 1); total 4.
  const PRE: Tree = { [FROM]: regexes(2), [ROOT_SIB]: regexes(1), [K_SIB]: regexes(1) }
  const split = (a: number, bar: number, k: number): Tree => ({
    'scripts/path-moves.json': ledger(FROM, [A]),
    [FROM]: shim(['./kernel/foo-a.ts']),
    [A]: regexes(a),
    [ROOT_SIB]: regexes(bar),
    [K_SIB]: regexes(k),
  })
  const judge = (t: TestContext, tree: Tree) => judgeOn(t, PRE, tree)

  test('verbatim conserved-mass move pools and passes', t => {
    const r = judge(t, split(2, 1, 1))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /passes only via live-shim pooling/)
  })

  test('unused source-subdir slack never fails the untouched root sibling', t => {
    // One of foo's 2 hits moves to bar, the other lands in kernel: bar keeps the slack foo left in <root>.
    const r = judge(t, split(1, 2, 1))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /regexHits 4\/4/)
  })

  test('growth inside the split fails closed', t => {
    const r = judge(t, split(3, 1, 1))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /<live-shim:foo\.ts>\/: regexHits 2 -> 3 \(\+1\)/)
  })

  test('growth of the root sibling beyond the returned slack fails closed', t => {
    const r = judge(t, split(1, 3, 1))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /src\/server\/: regexHits 2 -> 3 \(\+1\)/)
  })

  test('growth of an untouched sibling in the target subdir fails closed', t => {
    const r = judge(t, split(1, 1, 2))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /src\/server\/kernel\/: regexHits 1 -> 2 \(\+1\)/)
  })
})
