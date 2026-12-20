/**
 * `check-bl-heuristic-ratchet` live-shim conserved-mass pooling against stale per-file baseline slack.
 *
 * The committed baseline's per-file counts can drift from the tree (a subdir passes in sum while one file holds fewer
 * hits than recorded and a sibling more). Pooling a `liveShimUntil` split must not turn that stale slack into a failure
 * on untouched siblings, while every real growth (in the split, in another subdir, or in total) still fails closed.
 * Real CLI against a hermetic temp fixture: `--write-baseline` on the pre-split tree, then the split is applied.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO, 'scripts', 'check-bl-heuristic-ratchet.mts')
const { KOVO_GATE_BASE_REF: _base, KOVO_CURRENT_WAVE: _wave, ...ENV } = process.env

/** A module with `n` regex-hit lines (one regex literal per line). */
const regexes = (n: number) =>
  Array.from({ length: n }, (_, i) => `export const r${i} = /tok${i}x/\n`).join('') || 'export {}\n'

type Tree = Record<string, string>

function fixture(t: TestContext, pre: Tree): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-bl-liveshim-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  write(dir, pre)
  const init = run(dir)
  assert.equal(init.status, 0, init.stderr)
  return dir
}

function write(dir: string, tree: Tree) {
  for (const [rel, text] of Object.entries(tree)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
}

function run(dir: string, judge = false) {
  return spawnSync(process.execPath, [SCRIPT, ...(judge ? [] : ['--write-baseline'])], {
    cwd: dir,
    env: ENV,
    encoding: 'utf8',
    timeout: 20_000,
  })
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
  // Baseline records rbac = 2, sibling = 1 (kernel = 3); the tree then drifts to rbac = 1, sibling = 2 (still 3).
  const PRE: Tree = { [FROM]: regexes(2), [SIB]: regexes(1) }
  const split = (a: number, b: number, sib: number): Tree => ({
    'scripts/path-moves.json': ledger(FROM, [A, B]),
    [FROM]: shim(['./rbac-a.ts', './rbac-b.ts']),
    [A]: regexes(a),
    [B]: regexes(b),
    [SIB]: regexes(sib),
  })

  test('stale per-file slack with zero net growth passes', t => {
    const dir = fixture(t, PRE)
    write(dir, split(1, 0, 2))
    const r = run(dir, true)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /PASS bl-heuristic ratchet: regexHits 3\/3/)
    assert.doesNotMatch(r.stderr, /refused/)
  })

  test('a regex added inside the split fails closed', t => {
    const dir = fixture(t, PRE)
    write(dir, split(1, 1, 2))
    const r = run(dir, true)
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /src\/server\/kernel\/: regexHits 3 -> 4 \(\+1\)/)
  })
})

describe('cross-subdir live-shim split (foo.ts -> kernel/foo-a.ts)', () => {
  const FROM = 'src/server/foo.ts'
  const A = 'src/server/kernel/foo-a.ts'
  const ROOT_SIB = 'src/server/bar.ts'
  const K_SIB = 'src/server/kernel/k.ts'
  // Baseline: foo = 2, bar = 1 (<root> = 3), k = 1 (kernel = 1); total 4.
  const PRE: Tree = { [FROM]: regexes(2), [ROOT_SIB]: regexes(1), [K_SIB]: regexes(1) }
  const split = (a: number, bar: number, k: number): Tree => ({
    'scripts/path-moves.json': ledger(FROM, [A]),
    [FROM]: shim(['./kernel/foo-a.ts']),
    [A]: regexes(a),
    [ROOT_SIB]: regexes(bar),
    [K_SIB]: regexes(k),
  })
  const judge = (t: TestContext, tree: Tree) => {
    const dir = fixture(t, PRE)
    write(dir, tree)
    return run(dir, true)
  }

  test('verbatim conserved-mass move pools and passes', t => {
    const r = judge(t, split(2, 1, 1))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /passes only via live-shim pooling/)
  })

  test('stale source-subdir slack never fails the untouched root sibling', t => {
    // foo held 1 of its recorded 2 and bar drifted to 2: the moved 1 lands in kernel, bar keeps the stale slack.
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
