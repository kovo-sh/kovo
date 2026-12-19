/**
 * GATE-AUDIT-4 a (<5s, hermetic): a branch adding or changing a rejecting FP parity corpus case without its
 * `tests/parity/pin-signatures/<id>.json` is refused at pre-enqueue (`checkMergedTree`, the one point every path
 * passes) with the typed `parity-pin` reason naming the case id and the `add-parity-pin --case` fix, before any
 * gate plan / tsc / test spawn; a pinned case passes through. The guard keys on the case's `side`, not the file
 * name. Selection: corpus / pin-signature paths route to the pin suites through test-impact's `dataFileRoute`
 * (also the R3-05 pin-only re-run's list), and a diff without corpus files selects no pin suite.
 */
import assert from 'node:assert/strict'
import type { SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pinOnlyReviewDelta } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { checkMergedTree } from '../scripts/lib/pre-enqueue-tree-check.mts'
import { dataFileRoute } from '../scripts/lib/test-impact.ts'

const PIN_SUITES = [
  'tests/kernel-parity-pin.test.ts',
  'tests/kernel-parity-pin-per-file-directory.test.ts',
]
const DOCS_PLAN = JSON.stringify({ mode: 'docs-only', reason: 'fixture plan' })

/** A `validateCorpusCase`-valid case (one live entry point, expected verdict matching `side`). */
function corpusCase(id: string, side: 'fp' | 'tp', extra: Record<string, unknown> = {}) {
  return JSON.stringify({
    id,
    side,
    archetype: 'fixture',
    description: 'fixture case',
    canonicalLabel: {},
    paths: { composite: true },
    expected: { confirmed: side === 'tp' },
    personas: [],
    exchanges: [],
    ...extra,
  })
}

function mergedTree(t: TestContext, files: Record<string, string>): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const wt = realpathSync(mkdtempSync(join(base, 'pin-sig-guard-')))
  t.after(() => rmSync(wt, { recursive: true, force: true }))
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(wt, rel)), { recursive: true })
    writeFileSync(join(wt, rel), body)
  }
  return wt
}

/** `checkMergedTree` with a docs-lane plan shim: a guard pass returns ok; the spawn log shows whether it ran. */
function check(wt: string, changedFiles: string[]) {
  const spawned: string[] = []
  const spawnSync = (cmd: string, args: string[]): SpawnSyncReturns<string> => {
    spawned.push(`${cmd} ${args.join(' ')}`)
    return { pid: 0, output: [], stdout: DOCS_PLAN, stderr: '', status: 0, signal: null }
  }
  const verdict = checkMergedTree(
    wt,
    { main: 'main-sha', changedFiles },
    (selected, deferredBuild, selection) => ({ elapsedMs: 0, selected, deferredBuild, selection }),
    {
      git: () => assert.fail('the guard and docs lane never reach git'),
      spawnSync,
      env: { PATH: process.env.PATH },
    },
  )
  assert.equal(verdict.kind, 'conclusive')
  return { result: verdict.value as PreEnqueueResult, spawned }
}

function refused(r: PreEnqueueResult) {
  assert.equal(r.ok, false, JSON.stringify(r))
  if (r.ok) throw new Error('unreachable')
  assert.equal(r.reason, 'parity-pin')
  return r
}

test('a branch adding an unpinned FP case is refused with the case id and the add-parity-pin fix', t => {
  // Named without `-fp`: the guard keys on `side`, not the file name.
  const casePath = 'tests/parity/corpus/r305-new-case.json'
  const wt = mergedTree(t, { [casePath]: corpusCase('r305-new-case', 'fp') })
  const { result, spawned } = check(wt, [casePath, 'src/server/x.ts'])
  const r = refused(result)
  assert.deepEqual(spawned, [], 'refused before any gate plan / tsc / test spawn')
  assert.deepEqual(r.failedFiles, [casePath])
  assert.match(r.firstError, /case=r305-new-case /)
  assert.ok(r.detail.includes(`node scripts/add-parity-pin.mts --case ${casePath}`), r.detail)
  assert.equal(r.selection, 'parity-pin')
})

test('a pinned FP case passes the guard and the check proceeds', t => {
  const casePath = 'tests/parity/corpus/r305-pinned-fp.json'
  const pin = 'tests/parity/pin-signatures/r305-pinned-fp.json'
  const wt = mergedTree(t, {
    [casePath]: corpusCase('r305-pinned-fp', 'fp'),
    [pin]: '{"id":"r305-pinned-fp","signature":"x/y"}\n',
  })
  const { result, spawned } = check(wt, [casePath, pin])
  assert.equal(result.ok, true, JSON.stringify(result))
  assert.equal(spawned.length, 1, 'the gate plan ran after the guard passed')
})

test('a removed pin is refused even when the case file is not named after its id', t => {
  const wt = mergedTree(t, { 'tests/parity/corpus/renamed.json': corpusCase('r305-alias', 'fp') })
  const r = refused(check(wt, ['tests/parity/pin-signatures/r305-alias.json']).result)
  assert.deepEqual(r.failedFiles, ['tests/parity/corpus/renamed.json'])
  assert.match(r.firstError, /case=r305-alias /)
})

test('cases add-parity-pin cannot pin (tp, modernSaas-only, deleted) pass; unparseable JSON fails closed', t => {
  const tp = 'tests/parity/corpus/r305-true-fp.json' // a `-fp.json` name with side tp
  const saas = 'tests/parity/corpus/r305-saas.json'
  const bad = 'tests/parity/corpus/r305-bad.json'
  const wt = mergedTree(t, {
    [tp]: corpusCase('r305-true-fp', 'tp'),
    [saas]: corpusCase('r305-saas', 'fp', { paths: { modernSaas: true }, modernSaas: {} }),
  })
  const gone = 'tests/parity/corpus/r305-deleted.json'
  assert.equal(check(wt, [tp, saas, gone]).result.ok, true)
  writeFileSync(join(wt, bad), '{ not json')
  const r = refused(check(wt, [tp, bad]).result)
  assert.deepEqual(r.failedFiles, [bad])
  assert.match(
    r.firstError,
    /PRE_ENQUEUE_PARITY_CASE_UNREADABLE file=tests\/parity\/corpus\/r305-bad\.json/,
  )
})

test('corpus/pin paths route to the pin suites; a diff with no corpus file selects none', t => {
  for (const f of ['tests/parity/corpus/r305-x.json', 'tests/parity/pin-signatures/r305-x.json']) {
    const route = dataFileRoute(f)
    assert.ok(route && route.mode !== 'full', f)
    for (const suite of PIN_SUITES) assert.ok(route.tests.includes(suite), `${f} -> ${suite}`)
    const pinned = pinOnlyReviewDelta([{ path: f, deleted: false }])
    for (const suite of PIN_SUITES)
      assert.ok(pinned?.includes(suite), `review delta ${f} -> ${suite}`)
  }
  for (const f of ['src/server/x.ts', 'tests/foo.test.ts', 'plans/x.md', 'scripts/lib/a.mts'])
    assert.equal(dataFileRoute(f), undefined, f)
  assert.deepEqual(pinOnlyReviewDelta([{ path: 'tests/foo.test.ts', deleted: false }]), [
    'tests/foo.test.ts',
  ])
  const wt = mergedTree(t, { 'src/server/x.ts': 'export {}\n' })
  const { result, spawned } = check(wt, ['src/server/x.ts', 'tests/foo.test.ts'])
  assert.equal(result.ok, true)
  assert.equal(spawned.length, 1)
})
