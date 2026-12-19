/**
 * Reverse-import-graph test selector (`scripts/lib/test-impact.ts`) on the real repository: every opaque script source
 * has a caller-supplied (runtime) specifier, a non-kernel edit stays scoped with the spine, every kernel dependency
 * selects 100% of kernel-*.test.ts, a 30-day history replay finds no observing pair a kernel-parity-pin-only spine
 * would drop, and CI's `main` push runs the whole fast inventory. Hermetic-fixture cases:
 * `tests/test-impact-graph-hermetic.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  buildImportGraph,
  buildReverseEdges,
  computeImpactedTests,
  importGraphSession,
  kernelObservedFiles,
  listFastTests,
} from '../scripts/lib/test-impact.ts'
import { resolveUrlAndBarrelEdges } from '../scripts/lib/test-impact-url-barrel.mts'
import { REPO_ROOT } from './helpers/test-impact-fixture.ts'

describe('real repository: URL folding, invariant spine, and kernel closure', () => {
  // The 8-suite non-kernel spine: kernel-*.test.ts joins only on a kernel-touched change (KERNEL_SUITE_RE).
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
  const KERNEL_TEST_RE = /^tests\/kernel-[^/]+\.test\.ts$/
  // One memoised import-graph + repo-guard session for every real-repo selection in this block: a per-call session
  // re-builds the whole repo graph and guard scan cold, once per kernel dependency, which pushed the block past the
  // gate's wall cap under concurrency. The tree is unchanged while the block runs (the session's only precondition).
  const graphs = importGraphSession()
  const kernelTests = (): string[] =>
    listFastTests(REPO_ROOT).universe.filter(t => KERNEL_TEST_RE.test(t))
  const manifestFiles = (): string[] =>
    (
      JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
        files: string[]
      }
    ).files

  test('opaque script sources are caller-supplied only; a non-kernel engine edit keeps the always-on spine', () => {
    const r = computeImpactedTests(REPO_ROOT, ['src/server/engine/coding-swarm/turn-ceiling.ts'], {
      env: {},
      graphs,
    })
    assert.equal(r.mode, 'scoped', r.reason)
    assert.ok(r.telemetry.urlResolvedEdges > 0, JSON.stringify(r.telemetry))
    const universe = new Set(listFastTests(REPO_ROOT).universe)
    // Every script source the folder cannot bound is a runtime (argv / parameter) loader, never a foldable constant.
    const graph = buildImportGraph(REPO_ROOT, [...universe], false, new Set(), true)
    const sources = [...graph.opaque]
      .filter(f => graph.dynamicFiles.has(f) && !f.startsWith('tests/'))
      .sort()
    const folded = resolveUrlAndBarrelEdges(REPO_ROOT, sources)
    const callerSupplied = (f: string): boolean =>
      !!folded
        .get(f)
        ?.dynamicSites.some(site => site.resolutions.some(res => res.kind === 'caller-supplied'))
    assert.deepEqual(
      sources.filter(f => !callerSupplied(f)),
      [],
    )
    // The session's scan (the one `r` was selected with), not a second cold `repoGuardTests` (~9 s uncached).
    const guards = new Set(graphs.guards(REPO_ROOT).tests)
    const spine = [...universe].filter(t => SPINE.includes(t) || guards.has(t)).sort()
    for (const t of SPINE) assert.ok(universe.has(t), `spine suite ${t} is a fast test`)
    assert.ok(kernelTests().length > 100)
    assert.equal(r.kernelTouched, false, r.reason)
    assert.deepEqual(r.alwaysOnTests, spine)
    assert.match(r.reason, new RegExp(`; repo-guards: ${guards.size};`))
    for (const t of spine) assert.ok(r.selectedTests.includes(t), t)
  })

  test('a kernel-manifest file and every non-manifest kernel dependency select 100% of kernel-*.test.ts', () => {
    const all = kernelTests()
    const manifest = manifestFiles()
    const lane = computeImpactedTests(REPO_ROOT, ['src/server/kernel/oracles/timing-dose.ts'], {
      env: {},
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      graphs,
    })
    assert.equal(lane.mode, 'scoped', lane.reason)
    assert.deepEqual(
      all.filter(t => !lane.selectedTests.includes(t)),
      [],
    )
    const graph = buildImportGraph(REPO_ROOT, manifest)
    const { observes } = kernelObservedFiles(graph, manifest)
    const deps = [...graph.forward.keys()].filter(
      f =>
        observes(f) && !manifest.includes(f) && !/^src\/server\/(?:kernel|proof-kernel)\//.test(f),
    )
    for (const dep of deps) {
      const r = computeImpactedTests(REPO_ROOT, [dep], { env: {}, maxClosureRatio: 1, graphs })
      assert.equal(r.mode, 'scoped', `${dep}: ${r.reason}`)
      assert.match(r.reason, /kernel-dependency file\(s\)/, dep)
      assert.deepEqual(
        all.filter(t => !r.selectedTests.includes(t)),
        [],
        `${dep} misses kernel suites`,
      )
    }
  })

  test('30-day replay: no history pair of a kernel-* test and code it observes would be dropped by a kernel-parity-pin spine', () => {
    // `--no-merges --min-parents=1`: exactly one parent. A parentless root commit is not a change — it lists every
    // tracked file, pairing each kernel test with the whole repo (the history rewrite to one root made it ~26 s).
    const log = execFileSync(
      'git',
      ['log', '--since=30.days', '--no-merges', '--min-parents=1', '--format=@%H', '--name-only'],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        maxBuffer: 1 << 28,
      },
    )
    const commits: string[][] = []
    for (const line of log.split('\n')) {
      if (line.startsWith('@')) commits.push([])
      else if (line) commits.at(-1)?.push(line)
    }
    const universe = listFastTests(REPO_ROOT).universe
    const manifest = manifestFiles()
    const graph = buildImportGraph(REPO_ROOT, [...universe, ...manifest])
    const { reverse } = buildReverseEdges(graph)
    const { observes } = kernelObservedFiles(graph, manifest)
    const forwardClosure = (test: string): Set<string> => {
      const seen = new Set([test])
      const stack = [test]
      while (stack.length > 0)
        for (const f of graph.forward.get(stack.pop()!)?.keys() ?? [])
          if (!seen.has(f)) (seen.add(f), stack.push(f))
      return seen
    }
    const reverseReach = (file: string): Set<string> => {
      const seen = new Set([file])
      const stack = [file]
      while (stack.length > 0)
        for (const r of reverse.get(stack.pop()!) ?? [])
          if (!seen.has(r)) (seen.add(r), stack.push(r))
      return seen
    }
    let pairs = 0
    const dropped: string[] = []
    for (const files of commits) {
      const code = files.filter(
        f => /^(?:src|worker|scripts)\/.+\.(?:ts|mts)$/.test(f) && graph.forward.has(f),
      )
      for (const test of files.filter(f => KERNEL_TEST_RE.test(f) && universe.includes(f))) {
        if (code.length === 0) continue
        pairs++
        const closure = forwardClosure(test)
        const observed = code.filter(f => closure.has(f) || observes(f))
        // Selected: the test reaches the change, or the change is a kernel dependency (whole kernel suite).
        if (observed.some(f => !observes(f) && !reverseReach(f).has(test)))
          dropped.push(`${test} <- ${observed.join(',')}`)
      }
    }
    // Parse guard: every window commit parsed, and any commit pairing a kernel-* test with graph code was replayed.
    // (Since the one-root history rewrite the window may hold no such commit; the root commit is not one.)
    const windowCount = Number(
      execFileSync(
        'git',
        ['rev-list', '--count', '--since=30.days', '--no-merges', '--min-parents=1', 'HEAD'],
        { cwd: REPO_ROOT, encoding: 'utf8' },
      ),
    )
    assert.equal(commits.length, windowCount, 'every window commit parsed')
    const pairable = commits.some(
      files =>
        files.some(f => KERNEL_TEST_RE.test(f) && universe.includes(f)) &&
        files.some(f => /^(?:src|worker|scripts)\/.+\.(?:ts|mts)$/.test(f) && graph.forward.has(f)),
    )
    assert.equal(pairs > 0, pairable, 'replay window pairs kernel-* tests with code changes')
    assert.deepEqual(dropped, [])
  })

  test('post-merge CI backstop: every main push runs the whole fast inventory, unsharded by any graph selector', () => {
    const yml = readFileSync(join(REPO_ROOT, '.github/workflows/verify.yml'), 'utf8')
    assert.match(yml, /\non:\n {2}push:\n {4}branches: \[main\]\n/)
    const job = /\n {2}fast-tests:\n([\s\S]*?)\n {2}[\w-]+:\n/.exec(yml)?.[1] ?? ''
    assert.doesNotMatch(job, /^ {4}if:/m, 'fast-tests job is unconditional')
    const runs = [...job.matchAll(/run: (bash scripts\/run-fast-tests\.sh[^\n]*)/g)].map(m => m[1])
    assert.equal(runs.length, 1, job)
    assert.doesNotMatch(runs[0], /--(?:changed|base|scope|files|only)\b/)
    assert.match(job, /shard: \[1, 2, 3, 4, 5\]/)
    assert.match(runs[0], /--shard \$\{\{ matrix\.shard \}\}\/5/)
  })
})
