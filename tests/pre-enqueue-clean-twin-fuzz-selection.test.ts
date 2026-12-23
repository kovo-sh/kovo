/**
 * Selection pins (real repo, the merge gate's graph selector `selectGraphTests`). The real-lane clean-twin fuzz suite
 * (`tests/pre-enqueue-clean-twin-fuzz.test.ts`, ~31 CPU-s) runs only when an input it reads changes. It was an
 * always-on repo guard (git over the repo; the quirk-kit / corpus walks with an unresolved root; the full fuzzer's
 * scenario-lane and merge-infra module graphs); now its edges are the `--fast` fuzzer's own closure (kernel,
 * clean-twin scripts and mutators, the parity corpus) plus the gate lane it pins (`clean-twin-fuzz-grader.mts`).
 * - not selected: an unrelated `scripts/` file, an unrelated `src/` file, and the full run's twin-cell scenario entry;
 * - selected: a clean-twin script, the fuzzer, the gate lane; a confirmation-kernel file is FULL (every suite).
 * The gate's base-pinned wiring suite (`tests/pre-enqueue-clean-twin-fuzz-gate.test.ts`) was an always-on repo guard (a
 * git process over the repo for HEAD); it now reads HEAD from the git dir, so only its import closure selects it:
 * - selected: a kernel file (FULL), the base-pinned materializer, the kernel-lane / shell-quote leaves, a fuzzer input;
 * - not selected: a `scripts/` file outside its import closure, including the static-ratchet runner, the heavy-script
 *   offload and the scratch-worktree helper (the lane reads `kernel-lane.mts` / `shell-quote.mts`, never their hubs).
 * Every probe reads this one unchanged checkout, so they share one import-graph + repo-guard session (built once).
 *
 * Each pinned suite's membership reads only its OWN repo-guard entry (`reasons`: always-on; `edges`: its forward edges)
 * plus the import graph, so the session derives those two entries for real (`extendRepoGuardScan`, a fresh cache dir)
 * and every other universe test carries an empty entry. A whole-universe scan would cold-derive every fast test:
 * the gate's hermetic `KOVO_CACHE_DIR` is always empty, and ~40 CPU-s of derive workers beside sibling suites
 * overran the per-file timeout under gate concurrency.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { selectGraphTests } from '../scripts/lib/gate-graph-select.mts'
import { extendRepoGuardScan } from '../scripts/lib/test-impact-repo-guards.mts'
import {
  assembleRepoGuardScan,
  type CacheEntry,
  type RepoGuardScan,
} from '../scripts/lib/test-impact-repo-guards-scan.mts'
import { importGraphSession, listFastTests } from '../scripts/lib/test-impact.ts'
import { REPO_ROOT } from './helpers/test-impact-fixture.ts'

const FUZZ_LANE = 'tests/pre-enqueue-clean-twin-fuzz.test.ts'
const FUZZ_GATE = 'tests/pre-enqueue-clean-twin-fuzz-gate.test.ts'
const PINNED = [FUZZ_LANE, FUZZ_GATE]
const cacheDir = mkdtempSync(join(tmpdir(), 'kovo-fuzz-lane-guards-'))
after(() => rmSync(cacheDir, { recursive: true, force: true }))

/** The repo-guard scan with only the pinned suites' entries derived (from scratch, one derive lane). */
function pinnedGuardScan(root: string): RepoGuardScan {
  const others = listFastTests(root).universe.filter(t => !PINNED.includes(t))
  const empty: CacheEntry = { reasons: [], edges: [], deps: {} }
  const cache = { path: cacheDir, hits: 0, misses: 0, failed: 0 }
  const prior = assembleRepoGuardScan(
    root,
    others,
    Object.fromEntries(others.map(t => [t, empty])),
    cache,
  )
  const env = { ...process.env, KOVO_CACHE_DIR: cacheDir, KOVO_FAST_TEST_JOBS: '1' }
  const scan = extendRepoGuardScan(root, prior, env)
  assert.equal(
    scan.cache.misses,
    PINNED.length,
    'the pinned suites are derived, never read from a cache',
  )
  return scan
}

let guardScan: RepoGuardScan | undefined
const graphs = {
  ...importGraphSession(),
  guards: (root: string) => (guardScan ??= pinnedGuardScan(root)),
}

/** Whether the merge gate's graph lane runs `suite` (default: the lane suite) for a diff of `file` alone. */
function selects(
  file: string,
  suite: string = FUZZ_LANE,
): { readonly selected: boolean; readonly how: string } {
  const sel = selectGraphTests(
    REPO_ROOT,
    [file],
    () => ({ kind: 'scoped', newKernelTests: [] }),
    { kind: 'unknown' },
    'full',
    graphs,
  )
  if (sel.kind === 'full') return { selected: true, how: `FULL (${sel.reason})` }
  return { selected: sel.selectedTests.includes(suite), how: sel.reason }
}

test('unrelated scripts / src files and the scenario entry never select the lane suite', () => {
  for (const file of [
    'scripts/lib/kovo-dispatch-gate-repair.mts',
    'src/server/app/cli/doctor-cli.ts',
    'scripts/kernel-clean-twin-scenario-fuzzer.mts',
  ]) {
    const r = selects(file)
    assert.equal(r.selected, false, `${file}: ${r.how}`)
  }
})

test('a kernel file, a clean-twin script, the fuzzer and the gate lane select it', () => {
  assert.match(selects('src/server/kernel/index.ts').how, /^FULL \(touches confirmation-kernel/)
  for (const file of [
    'scripts/lib/clean-twin-mutator.mts',
    'scripts/kernel-clean-twin-fuzzer.mts',
    'scripts/lib/clean-twin-fuzz-grader.mts',
    'scripts/lib/clean-twin-bmc-family-csrf.mts',
  ]) {
    const r = selects(file)
    assert.equal(r.selected, true, `${file}: ${r.how}`)
  }
})

test('the gate wiring suite is no repo guard: a kernel, materializer or fuzzer-input diff selects it, else not', () => {
  assert.deepEqual(
    guardScan?.entries[FUZZ_GATE]?.reasons,
    [],
    'no unbounded read keeps it always-on',
  )
  assert.match(
    selects('src/server/kernel/index.ts', FUZZ_GATE).how,
    /^FULL \(touches confirmation-kernel/,
  )
  for (const file of [
    'scripts/lib/base-pinned-grader.mts',
    'scripts/lib/kernel-lane.mts',
    'scripts/lib/shell-quote.mts',
    'scripts/kernel-clean-twin-fuzzer.mts',
    'scripts/lib/clean-twin-mutator.mts',
  ]) {
    const r = selects(file, FUZZ_GATE)
    assert.equal(r.selected, true, `${file}: ${r.how}`)
  }
  for (const file of [
    'scripts/arena-race.ts',
    'scripts/lib/pre-enqueue-static-ratchets.mts',
    'scripts/lib/heavy-script-offload.mts',
    'scripts/lib/with-scratch-worktree.mts',
  ]) {
    const r = selects(file, FUZZ_GATE)
    assert.equal(r.selected, false, `${file}: ${r.how}`)
  }
})
