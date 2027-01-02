/**
 * PARITY-PIN-SCOPE pick a (`corpusCaseScope` in `scripts/lib/test-impact-parity-routes.ts`): a diff that only ADDS
 * `tests/parity/corpus/<case>.json` files (absent from the git base, regular files on disk) or MODIFIES existing ones
 * (same path at the base) selects each case's owning cross-oracle parity shard, the corpus guards, and the tests
 * naming the case (file name, stem, `id`, `oracle` / `family`; a modified case unions its base and head blobs, so an
 * edited `id` selects suites naming either id), never the other shards or the whole kernel/parity suite. Every other
 * shape keeps all shards + `tests/dj-prove-cross-oracle-parity.test.ts`: a deleted or renamed case, a pin-signature
 * edit, a kernel co-change, a symlinked case, an unparseable base blob, or no git change base. G1: a newly added
 * `tests/parity/pin-signatures/<case>.json` paired with its newly added `tests/parity/corpus/<case>.json` keeps the
 * narrow selection; a modified, deleted, or orphan signature (no same-named added case), or one paired with a
 * modified case, keeps every shard. Hermetic git fixture repo; the shard formula is pinned against the real
 * `tests/helpers/dj-prove-cross-oracle-parity.ts`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectGateTests } from '../scripts/lib/gate-graph-select.mts'
import { parityShardOf } from '../scripts/lib/test-impact-parity-routes.ts'
import { computeImpactedTests, type ImpactResult } from '../scripts/lib/test-impact.ts'
import { SHARD_COUNT, shardOf } from './helpers/dj-prove-cross-oracle-parity.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const shardFile = (k: number): string => `tests/dj-prove-cross-oracle-parity-shard-${k}.test.ts`
const ALL_SHARDS = Array.from({ length: SHARD_COUNT }, (_, k) => shardFile(k)).sort()
const INDEX_PIN = 'tests/dj-prove-cross-oracle-parity.test.ts'
const GUARDS = [
  'tests/kernel-parity-pin.test.ts',
  'tests/kernel-parity-pin-per-file-directory.test.ts',
  'tests/check-contract-change-history.test.ts',
  INDEX_PIN,
]
const NEW_CASE = 'tests/parity/corpus/new-case-fp.json'
const BASE_CASE = 'tests/parity/corpus/base-case-fp.json'
const PIN_SIG = 'tests/parity/pin-signatures/base-case-fp.json'
const NEW_SIG = 'tests/parity/pin-signatures/new-case-fp.json'
const ORPHAN_SIG = 'tests/parity/pin-signatures/other-case-fp.json'
const KERNEL = 'src/server/kernel/core.ts'
const FUZZER = 'tests/corpus-walker-fuzzer.test.ts'
const SHADOW = 'tests/corpus-walker-shadow.test.ts'

function write(root: string, rel: string, content: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), content)
}
const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`
const git = (root: string, ...args: string[]): string =>
  execFileSync(
    'git',
    [
      '-c',
      'user.email=f@example.invalid',
      '-c',
      'user.name=f',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ],
    { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  )

/** Committed mini-repo: every shard + guards reading the corpus dir, case/oracle-naming suites, a kernel file, `extra`. */
function fixture(
  t: { after: (fn: () => void) => void },
  extra: Readonly<Record<string, string>> = {},
): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-parity-pin-scope-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [KERNEL] }))
  write(root, KERNEL, 'export const k = 1\n')
  write(
    root,
    'tests/kernel-core.test.ts',
    T("import { k } from '../src/server/kernel/core.ts'\nvoid k"),
  )
  write(
    root,
    'tests/helpers/parity.ts',
    "import { readdirSync } from 'node:fs'\nexport const cases = () => readdirSync('tests/parity/corpus')\n",
  )
  const readsCorpus = T("import { cases } from './helpers/parity.ts'\nvoid cases")
  for (const f of [...ALL_SHARDS, ...GUARDS]) write(root, f, readsCorpus)
  // Corpus-wide walkers naming no case (a tamper fuzzer, a shadow-parity suite reading an ancestor directory).
  write(
    root,
    FUZZER,
    T("import { readdirSync } from 'node:fs'\nvoid readdirSync('tests/parity/corpus')"),
  )
  write(root, SHADOW, T("import { join } from 'node:path'\nvoid join('tests/parity', 'corpus')"))
  write(root, 'tests/names-case-stem.test.ts', T("export const id = 'new-case-fp'"))
  write(root, 'tests/names-oracle.test.ts', T("export const oracle = 'fixture-oracle-x'"))
  for (let i = 0; i < 10; i++) write(root, `tests/unrelated-${i}.test.ts`, T(''))
  write(root, BASE_CASE, JSON.stringify({ id: 'base-case-fp', side: 'fp' }))
  write(root, PIN_SIG, JSON.stringify({ id: 'base-case-fp' }))
  for (const [rel, content] of Object.entries(extra)) write(root, rel, content)
  git(root, 'init', '-q')
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '-m', 'base')
  return root
}
const addCase = (root: string): void =>
  write(
    root,
    NEW_CASE,
    JSON.stringify({ id: 'new-case-fp', side: 'fp', oracle: 'fixture-oracle-x' }),
  )

const impact = (root: string, changed: string[], ref: string | null = 'HEAD'): ImpactResult =>
  computeImpactedTests(root, changed, {
    env: {},
    changeBase: ref === null ? { kind: 'unknown' } : { kind: 'git', ref },
  })
const shardsOf = (selected: readonly string[]): string[] =>
  selected.filter(t => ALL_SHARDS.includes(t)).sort()

function assertKeepsAll(r: ImpactResult): void {
  assert.equal(r.mode, 'scoped', r.reason)
  assert.deepEqual(shardsOf(r.selectedTests), ALL_SHARDS, r.reason)
  assert.ok(r.selectedTests.includes(INDEX_PIN), r.reason)
  assert.ok(r.kernelTouched, r.reason)
}

/** The gate's own pick of a kernel co-change: every shard and every kernel test, not every test. */
function assertGateKeepsAll(root: string, changed: string[]): void {
  const sel = selectGateTests(root, changed, 'HEAD')
  assert.equal(sel.kind, 'graph', sel.reason)
  const picked = sel.kind === 'graph' ? sel.selectedTests : []
  assert.deepEqual(shardsOf(picked), ALL_SHARDS, sel.reason)
  assert.ok(picked.includes('tests/kernel-core.test.ts'), sel.reason)
  assert.ok(!picked.includes('tests/unrelated-0.test.ts'), sel.reason)
}

describe('PARITY-PIN-SCOPE: added-only corpus cases select their owning shard', () => {
  test('an added-only case selects its owning shard, the corpus guards, and the case/oracle-naming suites', t => {
    const root = fixture(t)
    addCase(root)
    const r = impact(root, [NEW_CASE])
    assert.equal(r.mode, 'scoped', r.reason)
    const own = shardFile(parityShardOf('new-case-fp.json', SHARD_COUNT))
    assert.deepEqual(shardsOf(r.selectedTests), [own], r.reason)
    for (const g of [
      ...GUARDS,
      FUZZER,
      SHADOW,
      'tests/names-case-stem.test.ts',
      'tests/names-oracle.test.ts',
    ])
      assert.ok(r.selectedTests.includes(g), `${g} selected: ${r.selectedTests.join(', ')}`)
    for (const skip of ['tests/unrelated-0.test.ts', 'tests/kernel-core.test.ts'])
      assert.ok(!r.selectedTests.includes(skip), `${skip} not selected`)
    assert.equal(r.kernelTouched, false, r.reason)
    assert.match(r.reason, /; added parity corpus: tests\/parity\/corpus\/new-case-fp\.json -> /)
    assert.ok(r.selectedTests.length < SHARD_COUNT, `${r.selectedTests.length} selected`)

    const sel = selectGateTests(root, [NEW_CASE], 'HEAD')
    assert.equal(sel.kind, 'graph', sel.reason)
    assert.deepEqual(sel.kind === 'graph' ? shardsOf(sel.selectedTests) : [], [own])
    for (const walker of [FUZZER, SHADOW])
      assert.ok(
        sel.kind === 'graph' && sel.selectedTests.includes(walker),
        `${walker}: ${sel.reason}`,
      )
  })

  test('G1: a paired added case + pin signature selects only the owning shard, guards, and case/oracle suites', t => {
    const root = fixture(t)
    addCase(root)
    write(root, NEW_SIG, JSON.stringify({ id: 'new-case-fp' }))
    const r = impact(root, [NEW_CASE, NEW_SIG])
    assert.equal(r.mode, 'scoped', r.reason)
    const own = shardFile(parityShardOf('new-case-fp.json', SHARD_COUNT))
    assert.deepEqual(shardsOf(r.selectedTests), [own], r.reason)
    for (const g of [...GUARDS, 'tests/names-case-stem.test.ts', 'tests/names-oracle.test.ts'])
      assert.ok(r.selectedTests.includes(g), `${g} selected: ${r.selectedTests.join(', ')}`)
    for (const skip of ['tests/unrelated-0.test.ts', 'tests/kernel-core.test.ts'])
      assert.ok(!r.selectedTests.includes(skip), `${skip} not selected`)
    assert.equal(r.kernelTouched, false, r.reason)
    const sel = selectGateTests(root, [NEW_CASE, NEW_SIG], 'HEAD')
    assert.equal(sel.kind, 'graph', sel.reason)
    assert.deepEqual(sel.kind === 'graph' ? shardsOf(sel.selectedTests) : [], [own])
  })

  test('G1: an orphan added pin signature (alone, or beside a differently named added case) keeps every shard', t => {
    const root = fixture(t)
    write(root, ORPHAN_SIG, JSON.stringify({ id: 'other-case-fp' }))
    assertKeepsAll(impact(root, [ORPHAN_SIG]))
    addCase(root)
    assertKeepsAll(impact(root, [NEW_CASE, ORPHAN_SIG]))
  })

  test('G1: a deleted pin signature (alone, or beside an added case) keeps every shard', t => {
    const root = fixture(t)
    rmSync(join(root, PIN_SIG))
    assertKeepsAll(impact(root, [PIN_SIG]))
    addCase(root)
    assertKeepsAll(impact(root, [NEW_CASE, PIN_SIG]))
  })

  test('G1: a paired added case + signature beside a kernel edit keeps every shard', t => {
    const root = fixture(t)
    addCase(root)
    write(root, NEW_SIG, JSON.stringify({ id: 'new-case-fp' }))
    write(root, KERNEL, 'export const k = 2\n')
    assertKeepsAll(impact(root, [NEW_CASE, NEW_SIG, KERNEL]))
    assertGateKeepsAll(root, [NEW_CASE, NEW_SIG, KERNEL])
  })

  test('a deleted case keeps every shard and the index pin', t => {
    const root = fixture(t)
    rmSync(join(root, BASE_CASE))
    assertKeepsAll(impact(root, [BASE_CASE]))
  })

  test('an added case beside a pin-signature edit keeps every shard', t => {
    const root = fixture(t)
    addCase(root)
    write(root, PIN_SIG, JSON.stringify({ id: 'base-case-fp', edited: true }))
    assertKeepsAll(impact(root, [NEW_CASE, PIN_SIG]))
  })

  test('an added case beside a kernel edit keeps every shard', t => {
    const root = fixture(t)
    addCase(root)
    write(root, KERNEL, 'export const k = 2\n')
    assertKeepsAll(impact(root, [NEW_CASE, KERNEL]))
    assertGateKeepsAll(root, [NEW_CASE, KERNEL])
  })

  test('no git change base, an unresolvable base, or a symlinked case keeps every shard', t => {
    const root = fixture(t)
    addCase(root)
    assertKeepsAll(impact(root, [NEW_CASE], null))
    assertKeepsAll(impact(root, [NEW_CASE], 'no-such-ref'))
    const link = 'tests/parity/corpus/linked-case-fp.json'
    symlinkSync(join(root, BASE_CASE), join(root, link))
    assertKeepsAll(impact(root, [link]))
  })
})

// MODIFIED corpus cases: an edited existing case (same path at the base) routes like an added one; its naming
// tokens union the base and head blobs. Deletions and renames keep every shard.
const CASE_A = 'tests/parity/corpus/case-a-fp.json'
const CASE_B = 'tests/parity/corpus/case-b-fp.json'
const RENAMED = 'tests/parity/corpus/case-a-moved-fp.json'
const SIG_A = 'tests/parity/pin-signatures/case-a-fp.json'
const NAMES_OLD = 'tests/names-old-id.test.ts'
const NAMES_NEW = 'tests/names-new-id.test.ts'
const NAMES_B = 'tests/names-case-b.test.ts'

/** The shared mini-repo plus two committed cases whose ids differ from their stems, and suites naming those ids. */
const modifiedFixture = (t: { after: (fn: () => void) => void }): string =>
  fixture(t, {
    [NAMES_OLD]: T("export const id = 'old-id-x'"),
    [NAMES_NEW]: T("export const id = 'new-id-y'"),
    [NAMES_B]: T("export const id = 'case-b-id'"),
    [CASE_A]: JSON.stringify({ id: 'old-id-x', side: 'fp' }),
    [CASE_B]: JSON.stringify({ id: 'case-b-id', side: 'fp' }),
  })
const own = (file: string): string =>
  shardFile(parityShardOf(file.slice(file.lastIndexOf('/') + 1), SHARD_COUNT))

describe('PARITY-PIN-SCOPE: a modified corpus case selects its owning shard', () => {
  test('a modified case selects its owning shard, the index pin, the guards and the walkers only', t => {
    const root = modifiedFixture(t)
    write(root, CASE_A, JSON.stringify({ id: 'old-id-x', side: 'fp', note: 'edited' }))
    const r = impact(root, [CASE_A])
    assert.equal(r.mode, 'scoped', r.reason)
    assert.deepEqual(shardsOf(r.selectedTests), [own(CASE_A)], r.reason)
    for (const g of [...GUARDS, FUZZER, NAMES_OLD])
      assert.ok(r.selectedTests.includes(g), `${g} selected: ${r.selectedTests.join(', ')}`)
    for (const skip of [
      NAMES_NEW,
      NAMES_B,
      'tests/unrelated-0.test.ts',
      'tests/kernel-core.test.ts',
    ])
      assert.ok(!r.selectedTests.includes(skip), `${skip} not selected: ${r.reason}`)
    assert.equal(r.kernelTouched, false, r.reason)
    assert.match(
      r.reason,
      /; modified corpus file: tests\/parity\/corpus\/case-a-fp\.json -> tests\/dj-prove/,
    )

    const sel = selectGateTests(root, [CASE_A], 'HEAD')
    assert.equal(sel.kind, 'graph', sel.reason)
    assert.deepEqual(sel.kind === 'graph' ? shardsOf(sel.selectedTests) : [], [own(CASE_A)])
  })

  test('a case whose id changes selects the tests naming either the base or the head id', t => {
    const root = modifiedFixture(t)
    write(root, CASE_A, JSON.stringify({ id: 'new-id-y', side: 'fp' }))
    const r = impact(root, [CASE_A])
    assert.equal(r.mode, 'scoped', r.reason)
    assert.deepEqual(shardsOf(r.selectedTests), [own(CASE_A)], r.reason)
    for (const g of [NAMES_OLD, NAMES_NEW, INDEX_PIN])
      assert.ok(r.selectedTests.includes(g), `${g} selected: ${r.selectedTests.join(', ')}`)
    assert.ok(!r.selectedTests.includes(NAMES_B), r.reason)
  })

  test('an added and a modified case together select both owning shards and log each change kind', t => {
    const root = modifiedFixture(t)
    const added = 'tests/parity/corpus/case-c-fp.json'
    write(root, added, JSON.stringify({ id: 'case-c-id', side: 'fp' }))
    write(root, CASE_B, JSON.stringify({ id: 'case-b-id', side: 'fp', note: 'edited' }))
    const r = impact(root, [added, CASE_B])
    assert.equal(r.mode, 'scoped', r.reason)
    assert.deepEqual(
      shardsOf(r.selectedTests),
      [...new Set([own(added), own(CASE_B)])].sort(),
      r.reason,
    )
    assert.ok(r.selectedTests.includes(NAMES_B), r.reason)
    assert.match(r.reason, /; added parity corpus: tests\/parity\/corpus\/case-c-fp\.json -> /)
    assert.match(r.reason, /; modified corpus file: tests\/parity\/corpus\/case-b-fp\.json -> /)
  })

  test('a deleted case keeps every shard', t => {
    const root = modifiedFixture(t)
    rmSync(join(root, CASE_A))
    assertKeepsAll(impact(root, [CASE_A]))
    write(root, CASE_B, JSON.stringify({ id: 'case-b-id', side: 'fp', note: 'edited' }))
    assertKeepsAll(impact(root, [CASE_A, CASE_B]))
  })

  test('a renamed case (old path deleted, new path added) keeps every shard', t => {
    const root = modifiedFixture(t)
    renameSync(join(root, CASE_A), join(root, RENAMED))
    assertKeepsAll(impact(root, [CASE_A, RENAMED]))
  })

  test('a modified case beside a newly added pin signature or a kernel edit keeps every shard', t => {
    const root = modifiedFixture(t)
    write(root, CASE_A, JSON.stringify({ id: 'old-id-x', side: 'fp', note: 'edited' }))
    write(root, SIG_A, JSON.stringify({ id: 'old-id-x' }))
    assertKeepsAll(impact(root, [CASE_A, SIG_A]))
    rmSync(join(root, SIG_A))
    write(root, KERNEL, 'export const k = 2\n')
    assertKeepsAll(impact(root, [CASE_A, KERNEL]))
    assertGateKeepsAll(root, [CASE_A, KERNEL])
  })

  test('a modified case whose base blob is not a JSON object keeps every shard (unclassifiable)', t => {
    const root = modifiedFixture(t)
    write(root, CASE_A, '[1]')
    git(root, 'commit', '-qam', 'array case')
    write(root, CASE_A, JSON.stringify({ id: 'old-id-x', side: 'fp' }))
    assertKeepsAll(impact(root, [CASE_A]))
  })
})

test('the selector shard formula agrees with the parity helper on every real corpus case', () => {
  const shardFiles = readdirSync(join(REPO_ROOT, 'tests')).filter(f =>
    /^dj-prove-cross-oracle-parity-shard-\d+\.test\.ts$/.test(f),
  )
  assert.equal(shardFiles.length, SHARD_COUNT)
  const cases = readdirSync(join(REPO_ROOT, 'tests/parity/corpus')).filter(f => f.endsWith('.json'))
  assert.ok(cases.length > 0, 'no tests/parity/corpus/*.json')
  for (const c of cases) assert.equal(parityShardOf(c, SHARD_COUNT), shardOf(c, SHARD_COUNT), c)
})
