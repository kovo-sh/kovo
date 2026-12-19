/**
 * `--target-branch` preflight flake triage (`classifyTargetBranchPreflightFlake`): a failed preflight gate is
 * retryable only when every failing test sits outside the branch's touched/import closure AND passes one
 * isolated head re-run or fails identically on the base ref. Branch-caused failures, closure hits, static /
 * typecheck phases and inconclusive re-runs all fail closed. Classifier cases inject a hermetic closure so
 * the verdicts never depend on which files the checked-out branch modifies (the real graph's `opaqueTests`
 * are repo-global: one unresolvable import on a cutover branch can make any test "opaque"). A separate case
 * pins the branch-independent facts of the real reverse-import graph (`testImpactClosure`). Isolated re-runs
 * are scripted (<5s).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mod = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-unrelated-flake.mts')).href
)) as Rec
const { parseFailedPhases } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-gate-phases.mts')).href
)) as Rec

const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'
const TSC_PHASE = 'typecheck (tsc --noEmit)'
const BASE = 'origin/main'
const UNRELATED = 'tests/prove-prg-and-stored-compute-expr.test.ts'
const TOUCHED_SRC = 'scripts/lib/kovo-dispatch-unrelated-flake.mts'
/** Imports TOUCHED_SRC through kovo-dispatch-repair-brief.mts: inside the real closure. */
const CLOSURE_TEST = 'tests/kovo-dispatch-repair-unrelated-flake.test.ts'
/** Hermetic closure dep: CLOSURE_TEST inside, UNRELATED outside, independent of the checked-out branch. */
const hermeticClosure = (touched: readonly string[]): Rec => {
  assert.deepEqual(touched, [TOUCHED_SRC], 'classifier passes the branch files to the closure dep')
  return { kind: 'scoped', closureTests: [CLOSURE_TEST], opaqueTests: [] }
}

const phases = (...labels: string[]) =>
  parseFailedPhases(
    [
      ...labels.map(l => `  FAIL       12.0s  ${l}`),
      `worker-gate: FAILED_PHASES=${labels.join(';')}`,
    ].join('\n'),
  )
type Result =
  | { kind: 'pass' }
  | { kind: 'fail'; signature: string }
  | { kind: 'error'; detail: string }
function scripted(head: Result, base: Result = { kind: 'pass' }) {
  const calls: string[] = []
  const run = async ({ test, ref }: { test: string; ref: Rec }) => {
    calls.push(`${ref.kind === 'head' ? 'head' : `base:${ref.ref}`} ${test}`)
    return ref.kind === 'head' ? head : base
  }
  return { calls, run }
}
const input = (over: Rec): Rec => ({
  failedTests: [UNRELATED],
  failedPhases: phases(FAST_PHASE),
  touchedFiles: mod.branchFilesFrom([TOUCHED_SRC]),
  baseRef: BASE,
  closure: hermeticClosure,
  ...over,
})

describe('classifyTargetBranchPreflightFlake', () => {
  it('(a) unrelated test passing one isolated head re-run is retryable (no base re-run)', async () => {
    const iso = scripted({ kind: 'pass' })
    const r = await mod.classifyTargetBranchPreflightFlake(input({ runIsolatedCheck: iso.run }))
    assert.equal(r.retryable, true, r.reason)
    assert.deepEqual(r.unrelatedTests, [UNRELATED])
    assert.deepEqual(iso.calls, [`head ${UNRELATED}`])
  })

  it('(b) unrelated test failing identically on the base ref is retryable', async () => {
    const sig = 'stored compute_expr replay: expected 200, got 500'
    const iso = scripted({ kind: 'fail', signature: sig }, { kind: 'fail', signature: sig })
    const r = await mod.classifyTargetBranchPreflightFlake(input({ runIsolatedCheck: iso.run }))
    assert.equal(r.retryable, true, r.reason)
    assert.deepEqual(r.unrelatedTests, [UNRELATED])
    assert.deepEqual(iso.calls, [`head ${UNRELATED}`, `base:${BASE} ${UNRELATED}`])
  })

  it('branch-caused: head fails but base passes, or base fails differently -> not retryable', async () => {
    for (const base of [
      { kind: 'pass' } as const,
      { kind: 'fail', signature: 'other assertion' } as const,
      { kind: 'error', detail: 'worktree add rc=128' } as const,
    ]) {
      const iso = scripted({ kind: 'fail', signature: 'expected 200, got 500' }, base)
      const r = await mod.classifyTargetBranchPreflightFlake(input({ runIsolatedCheck: iso.run }))
      assert.equal(r.retryable, false, `base=${base.kind}`)
    }
    const errored = scripted({ kind: 'error', detail: 'killed by SIGKILL' })
    const r = await mod.classifyTargetBranchPreflightFlake(input({ runIsolatedCheck: errored.run }))
    assert.equal(r.retryable, false)
    assert.match(r.reason, /errored \(killed by SIGKILL\)/)
    const unsigned = scripted({ kind: 'fail', signature: '' }, { kind: 'fail', signature: '' })
    const u = await mod.classifyTargetBranchPreflightFlake(
      input({ runIsolatedCheck: unsigned.run }),
    )
    assert.equal(u.retryable, false, 'empty signatures never compare identical')
  })

  it('(c) a touched or import-closure test failing is NOT retryable, before any re-run', async () => {
    for (const failedTests of [[CLOSURE_TEST], [UNRELATED, CLOSURE_TEST]]) {
      const iso = scripted({ kind: 'pass' })
      const r = await mod.classifyTargetBranchPreflightFlake(
        input({ failedTests, runIsolatedCheck: iso.run }),
      )
      assert.equal(r.retryable, false)
      assert.match(
        r.reason,
        /inside the branch closure: tests\/kovo-dispatch-repair-unrelated-flake/,
      )
      assert.deepEqual(iso.calls, [])
    }
    const touchedTest = scripted({ kind: 'pass' })
    const t = await mod.classifyTargetBranchPreflightFlake(
      input({
        touchedFiles: mod.branchFilesFrom([TOUCHED_SRC, UNRELATED]),
        closure: () => ({ kind: 'scoped', closureTests: [], opaqueTests: [] }),
        runIsolatedCheck: touchedTest.run,
      }),
    )
    assert.equal(t.retryable, false)
    assert.deepEqual(touchedTest.calls, [])
    // A FULL closure covers every test; unknown branch files prove nothing.
    for (const over of [
      { closure: () => ({ kind: 'full', reason: 'touches storage layer' }) },
      { touchedFiles: mod.branchFilesFrom(null) },
    ]) {
      const iso = scripted({ kind: 'pass' })
      const r = await mod.classifyTargetBranchPreflightFlake(
        input({ ...over, runIsolatedCheck: iso.run }),
      )
      assert.equal(r.retryable, false)
      assert.deepEqual(iso.calls, [])
    }
    const opaque = await mod.classifyTargetBranchPreflightFlake(
      input({
        closure: () => ({ kind: 'scoped', closureTests: [], opaqueTests: [UNRELATED] }),
        runIsolatedCheck: scripted({ kind: 'pass' }).run,
      }),
    )
    assert.equal(opaque.retryable, false, 'an opaque-closure test counts as inside the closure')
  })

  it('real reverse-import graph: CLOSURE_TEST is in the scoped closure; a package manifest diff is FULL', () => {
    // Only branch-independent facts: whether UNRELATED is outside depends on the checked-out branch.
    const scan = mod.testImpactClosure(REPO_ROOT)
    const scoped = scan([TOUCHED_SRC])
    assert.equal(scoped.kind, 'scoped', scoped.reason)
    assert.ok(
      scoped.closureTests.includes(CLOSURE_TEST),
      'import chain via kovo-dispatch-repair-brief.mts',
    )
    // Storage-layer diffs are graph-scoped now (post-merge full sweep backstop); package manifests stay FULL.
    assert.equal(scan(['package.json']).kind, 'full')
  })

  it('(d) a static / tsc phase failure, or no named test, is NOT retryable', async () => {
    const cases: Rec[] = [
      { failedPhases: phases(TSC_PHASE) },
      { failedPhases: phases(FAST_PHASE, TSC_PHASE) },
      { failedPhases: phases('check-no-arbitrary-caps') },
      { failedPhases: [] },
      { failedTests: [] },
      { baseRef: '' },
    ]
    for (const over of cases) {
      const iso = scripted({ kind: 'pass' })
      const r = await mod.classifyTargetBranchPreflightFlake(
        input({ ...over, runIsolatedCheck: iso.run }),
      )
      assert.equal(r.retryable, false, JSON.stringify(over))
      assert.deepEqual(iso.calls, [], JSON.stringify(over))
    }
  })
})
