/**
 * CPU-RADICAL-EFFICIENCY: a — kernel-core selection and kernel-closure soundness on the REAL repo import graph (the
 * lane contract is documented in tests/test-impact-kernel-closure.test.ts, which drives the same lane through the real
 * `worker-gate.sh`). A confirmation-kernel diff selects
 *
 *   the changed files' reverse-import closure (+ always-on spine and opaque suites)
 *   ∪ every test importing ANY `scripts/kernel-manifest.json` file (directly or through tests/** helpers)
 *   ∪ every kernel/parity/contract/invariant/r305-named, kernel-critical, or `@kernel`-tagged suite,
 *
 * and fails closed to FULL for KOVO_GATE_FORCE_FULL=1 / KOVO_GATE_FULL=1 and gate tooling / package / tsconfig changes.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildImportGraph,
  computeImpactedTests,
  gateMachineryFiles,
  kernelObservedFiles,
  listFastTests,
} from '../scripts/lib/test-impact.ts'
import { listCodeFiles } from '../scripts/lib/test-impact-graph.ts'
import { createImportGraphSession } from '../scripts/lib/test-impact-session.ts'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../scripts/test-tiers.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const KERNEL_FILE = 'src/server/kernel/oracles/timing-dose.ts'
const ANCHORS = [
  'tests/kernel-parity-pin.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/verification-lead-lattice-and-admission.test.ts',
]
const CORE_RE =
  /^tests\/(?:kernel-prop\/[^/]+|[^/]*(?:kernel|parity|contract|invariant|r305)[^/]*|verification-lead-lattice-and-admission)\.test\.ts$/
// The same predicate worker-gate.sh injects (test-tiers critical set + `@kernel` header tag).
const isCoreTest = (t: string): boolean =>
  isKernelOrCriticalTestFile(t) || parseTestFileTags(readFileSync(join(ROOT, t), 'utf8')).kernel
// ONE memoised import-graph session for every real-repo selection in this file: the whole-repo graph (~5 CPU-s) is
// built once and served to every case; the tree is unchanged while the file runs, the session's only precondition.
// Repo-guard scanning is orthogonal to kernel-core / closure / spine selection (guards only join every scoped
// selection's always-on set), and a cold per-host guard scan of the real repo fans out to ~70 CPU-s — so the session
// lists no guards. tests/test-impact-graph-kernel-closure.test.ts pins the real repo's spine + guards together, and
// tests/test-impact-kernel-closure.test.ts drives the kernel-core lane with the real guard scanner through
// worker-gate.sh.
// The gate-machinery closure (a ~1 CPU-s whole-closure graph walk) is the real scan, memoised by the session like the
// graph: every selection here used to rebuild it, ~7 CPU-s that pushed this file past its timeout under gate load.
const graphs = createImportGraphSession(
  () => ({
    tests: [],
    edges: new Map(),
    unresolvedWalks: [],
    cache: { path: '', hits: 0, misses: 0 },
  }),
  gateMachineryFiles,
)
const core = (changed: string[], env: Record<string, string> = {}) =>
  computeImpactedTests(ROOT, changed, {
    kernelScope: { kind: 'kernel-core', isCoreTest },
    maxClosureRatio: 1,
    graphs,
    env,
  })

describe('kernel-core selection on the real repo graph', () => {
  test('a single kernel oracle edit selects closure + mandatory core and drops unrelated suites', () => {
    const { universe } = listFastTests(ROOT)
    const sel = core([KERNEL_FILE])
    assert.equal(sel.mode, 'scoped', sel.reason)
    assert.match(sel.reason, /^kernel-core \(1 kernel file\(s\)\), graph-scoped: /)
    const picked = new Set(sel.selectedTests)
    for (const t of ANCHORS) assert.ok(picked.has(t), `anchor ${t}`)
    for (const t of universe.filter(t => CORE_RE.test(t) || isCoreTest(t)))
      assert.ok(picked.has(t), `core suite ${t}`)
    // Superset of the pre-enqueue kernel closure (closure + opaque + kernel/parity suite) — nothing is clipped.
    const closure = computeImpactedTests(ROOT, [KERNEL_FILE], {
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      graphs,
      env: {},
    })
    assert.equal(closure.mode, 'scoped', closure.reason)
    for (const t of closure.selectedTests) assert.ok(picked.has(t), `closure test ${t}`)
    assert.ok(
      sel.alwaysOnTests.length > closure.alwaysOnTests.length,
      'kernel-core widens the mandatory core',
    )
    for (const t of ['tests/kovo-seed-cli.test.ts', 'tests/telemetry-ui-model.test.ts']) {
      assert.ok(universe.includes(t), `${t} is a fast test`)
      assert.ok(!picked.has(t), `${t} sits outside the kernel core`)
    }
    assert.ok(
      picked.size < universe.length,
      `${picked.size}/${universe.length}: not the full inventory`,
    )
  })

  test('force-full env and protected gate/package/tsconfig triggers fail closed to FULL', () => {
    for (const env of [{ KOVO_GATE_FORCE_FULL: '1' }, { KOVO_GATE_FULL: '1' }] as Record<
      string,
      string
    >[]) {
      const sel = core([KERNEL_FILE], env)
      assert.equal(sel.mode, 'full')
      assert.match(sel.reason, /^forced full gate/)
    }
    for (const trigger of [
      'scripts/worker-gate.sh',
      'scripts/lib/test-impact.ts',
      'scripts/run-fast-tests.sh',
      'package.json',
      'tsconfig.json',
    ]) {
      const sel = core([KERNEL_FILE, trigger])
      assert.equal(sel.mode, 'full', `${trigger}: ${sel.reason}`)
      assert.equal(sel.selectedTests.length, 0)
    }
  })
})

/**
 * Test-10x C3: the always-on spine of a non-kernel change is 8 suites; the full kernel suite (KERNEL_SUITE_RE) joins
 * every kernel-touched change. The per-file kernel proof runs as one batched selection whose reason must classify every
 * changed file as a kernel or kernel-dependency file.
 */
describe('kernel-closure soundness and the 8-suite non-kernel spine (real repo graph)', () => {
  const { universe } = listFastTests(ROOT)
  const KERNEL_SUITE_RE =
    /^tests\/(?:kernel-[^/]+|kernel-prop\/[^/]+|[^/]*parity[^/]*|arch-w0b-kernel-gov|arch-w4c1-kernel-purity)\.test\.ts$/
  const kernelSuite = universe.filter(t => KERNEL_SUITE_RE.test(t))
  const SPINE = [
    'tests/kernel-parity-pin.test.ts',
    'tests/tp-scenarios-parity.test.ts',
    'tests/path-parity.test.ts',
    'tests/sys-contract-canary.test.ts',
    'tests/finding-ledger.test.ts',
    'tests/verification-lead-lattice-and-admission.test.ts',
    'tests/sim/v9-cassette-replay.test.ts',
    'tests/sim/recall-default-on-replay.test.ts',
  ]
  const select = (changed: string[], opts: Parameters<typeof computeImpactedTests>[2] = {}) =>
    computeImpactedTests(ROOT, changed, { ...opts, graphs, env: {}, maxClosureRatio: 1 })

  test('every kernelObservedFiles member is a kernel file or kernel dependency selecting 100% of the kernel suite', () => {
    const manifest = (
      JSON.parse(readFileSync(join(ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
        files: string[]
      }
    ).files
    const roots = [
      ...new Set([
        ...manifest,
        ...['src/server/kernel', 'src/server/proof-kernel'].flatMap(d => listCodeFiles(ROOT, d)),
      ]),
    ]
    const graph = buildImportGraph(ROOT, roots)
    const { observes } = kernelObservedFiles(graph, roots)
    const observed = [...graph.forward.keys()].filter(observes).sort()
    assert.ok(
      observed.length >= manifest.length && kernelSuite.length > 100,
      `${observed.length} observed`,
    )
    const lanes: Array<[string, string[], Parameters<typeof computeImpactedTests>[2]]> = [
      ['pre-enqueue-closure', observed, { kernelScope: 'pre-enqueue-closure' }],
      // The default lane sends a manifest file to FULL (a superset); its kernel lane covers the dependencies.
      ['default', observed.filter(f => !manifest.includes(f)), {}],
    ]
    for (const [lane, files, opts] of lanes) {
      if (files.length === 0) continue
      const r = select(files, opts)
      assert.equal(r.mode, 'scoped', `${lane}: ${r.reason}`)
      assert.equal(r.kernelTouched, true, lane)
      const m = /\((\d+) kernel file\(s\)\)(?: \+ (\d+) kernel-dependency file\(s\))?/.exec(
        r.reason,
      )
      assert.ok(m, `${lane}: ${r.reason}`)
      // Per-file proof: kernel + kernel-dependency counts account for every changed file individually.
      assert.equal(Number(m[1]) + Number(m[2] ?? 0), files.length, `${lane}: ${r.reason}`)
      const picked = new Set(r.selectedTests)
      assert.deepEqual(
        kernelSuite.filter(t => !picked.has(t)),
        [],
        `${lane} drops kernel suites`,
      )
    }
  })

  test('a non-kernel doc / UI / isolated-script edit selects the 8-suite spine, not the kernel suite', () => {
    for (const t of SPINE) assert.ok(universe.includes(t), `spine suite ${t} is a fast test`)
    const alwaysOn = universe.filter(t => SPINE.includes(t))
    const lanes: Array<Parameters<typeof computeImpactedTests>[2]> = [
      {},
      { kernelScope: 'pre-enqueue-closure' },
    ]
    let doc: ReturnType<typeof select> | undefined
    for (const f of [
      'docs/DEVELOPMENT.md',
      'src/components/access-policy-import.tsx',
      'scripts/check-docs-flag-drift.mts',
    ]) {
      for (const opts of lanes) {
        const r = select([f], opts)
        // The default-lane docs selection (deterministic over the shared session) is the bound case below.
        if (f === 'docs/DEVELOPMENT.md' && opts === lanes[0]) doc = r
        assert.equal(r.mode, 'scoped', `${f}: ${r.reason}`)
        assert.equal(r.kernelTouched, false, `${f}: ${r.reason}`)
        assert.deepEqual(r.alwaysOnTests, alwaysOn, `${f}: always-on is exactly the 8-suite spine`)
        // A kernel suite joins only through the change's own closure / opaque reach or the spine.
        const reached = new Set([...r.closureTests, ...r.opaqueTests, ...alwaysOn])
        assert.deepEqual(
          kernelSuite.filter(t => r.selectedTests.includes(t) && !reached.has(t)),
          [],
        )
      }
    }
    assert.ok(doc, 'the default-lane docs selection ran')
    const docKernel = kernelSuite.filter(t => doc.selectedTests.includes(t)).length
    assert.ok(
      docKernel * 2 < kernelSuite.length,
      `docs edit selects ${docKernel}/${kernelSuite.length}`,
    )
    assert.ok(doc.opaqueTests.length <= 50, `opaqueTests ${doc.opaqueTests.length} > 50`)
  })
})
