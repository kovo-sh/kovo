/**
 * Gate fast-suite selection over the reverse import graph (MERGE-SPEEDUP-5, TRAIN-SPEED b).
 *
 * `worker-gate.sh` plans every non-preflight gate's non-docs diff (merge gates and standalone gates alike) through
 * `gate-lane-plan.mts`, which calls this selector (also the trusted base-tree selector of a selector diff) and takes
 * the kernel-core lane itself for a kernel file or a modified kernel test. Selection is `scripts/lib/test-impact.ts` in
 * its `pre-enqueue-closure` scope (so a `scripts/*.json` is routed by `dataFileRoute`, the one derived data route:
 * traced through its readers; a structural `full`-routed JSON, or one nothing reads, returns FULL): the tests
 * reachable from the changed files, the always-on invariant spine, every opaque-dependency suite (non-literal imports
 * the URL/barrel folder cannot resolve, or a static import the graph cannot resolve), and the whole kernel/parity
 * suite for any kernel dependency (a file the kernel closure observes). There is no closure-share fallback: a large
 * closure still runs only its closure
 * (post-merge CI, `.github/workflows/verify.yml` on every `main` push, runs the full fast suite). The reason carries
 * `test_impact.url_resolved_edges` / `test_impact.opaque_script_sources`.
 * FULL (fail-closed) for:
 *   - a confirmation-kernel file (`src/server/kernel/**` or any `scripts/kernel-manifest.json` member) or an
 *     unreadable kernel manifest;
 *   - a modified or deleted kernel-named, kernel-critical, or kernel-tagged test (working tree, index, or base
 *     version). A brand-new one (absent from the base tree, a regular file in the working tree) is scoped instead:
 *     it joins the graph selection with `tests/kernel-parity-pin.test.ts` and the changed files' import closure,
 *     and the lane stays FULL if the selection does not contain it;
 *   - test-impact's own FULL triggers: the execution hub, the gate runner (`gateRunnerFiles`) and, unless the caller
 *     passes `selectorCode: 'traced'` (gate-lane-plan.mts, which unions the base selector), the selector's own code
 *     (`gateSelectorFiles`), non-TS scripts,
 *     package manifests, tsconfig, deleted/missing code, paths outside the graph allowlist, or any scan error
 *     (storage / boundary / other scripts are graph-scoped; every scoped landing owes the post-merge full sweep);
 *   - the caller's own protected set (config/lockfiles, classifier files, non-regular entries), checked before calling.
 * Workers' `--preflight` and gate shards never come here (worker-gate's own plan decides that).
 * Only fast-suite selection changes: static checks, typecheck, strict-scope, and unwired still run in full.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, lstatSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { loadKernelManifestStrict } from '../kernel-manifest-membership.ts'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import type { ChangeBase } from './test-impact-barrel-symbols.mts'
import { computeImpactedTests, dataFileRoute, type ImpactOptions } from './test-impact.ts'

/** test-impact's `selectorCode`: the selector's own code FULL (default) or traced (the base ∪ tip lane plan only). */
type SelectorCode = NonNullable<ImpactOptions['selectorCode']>

export type MergeGraphSelection =
  | {
      readonly kind: 'graph'
      readonly reason: string
      readonly selectedTests: string[]
      readonly fastTestCount: number
    }
  | { readonly kind: 'full'; readonly reason: string }

const KERNEL_NAME_RE = /(?:^|[/-])kernel(?:[./-]|$)/
const KERNEL_SRC_DIR = 'src/server/kernel/'
/** Runs beside every brand-new kernel test the graph lane admits. */
const NEW_KERNEL_TEST_COMPANION = 'tests/kernel-parity-pin.test.ts'

function testVersions(root: string, file: string, baseRef: string): string[] {
  const out: string[] = []
  if (existsSync(join(root, file))) out.push(readFileSync(join(root, file), 'utf8'))
  for (const rev of [`${baseRef}:${file}`, `HEAD:${file}`, `:${file}`]) {
    try {
      out.push(
        execFileSync('git', ['show', rev], {
          cwd: root,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }),
      )
    } catch {
      // Absent in that tree/index: nothing to inspect there.
    }
  }
  return out
}

/**
 * Whether `file` is a regular file in the working tree and listed in `baseRef`'s tree, or null when it is not a
 * regular working-tree file. An unresolvable base ref throws (the caller fails closed to FULL).
 */
function inBaseTree(root: string, file: string, baseRef: string): boolean | null {
  if (!lstatSync(join(root, file), { throwIfNoEntry: false })?.isFile()) return null
  const listed = execFileSync('git', ['ls-tree', '-z', '--end-of-options', baseRef, '--', file], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  return listed.length > 0
}
/** True when `file` is absent from `baseRef`'s tree and a regular file in the working tree (`A` vs base). */
const isBrandNewFile = (root: string, file: string, baseRef: string): boolean =>
  inBaseTree(root, file, baseRef) === false

/** The changed-test verdict: brand-new kernel tests the graph may scope, or FULL (a modified/deleted protected test). */
export type ChangedTestVerdict =
  | { readonly kind: 'scoped'; readonly newKernelTests: readonly string[] }
  | { readonly kind: 'full'; readonly reason: string }
/** One changed test's sources (every version inspected) and whether it is brand-new vs the base (both read lazily). */
export type TestVersionReader = (file: string) => {
  sources: () => string[]
  brandNew: () => boolean
}

/** Changed kernel tests: brand-new and modified (regular file at both trees) ones, or FULL (deleted / unreadable). */
export type KernelTestDelta =
  | {
      readonly kind: 'scoped'
      readonly newKernelTests: readonly string[]
      readonly modifiedKernelTests: readonly string[]
    }
  | { readonly kind: 'full'; readonly reason: string }

/**
 * Pure: classify the changed `tests/*.test.ts` of `changedFiles` (kernel-named, kernel-critical or kernel-tagged in
 * any version): brand-new, `modified` (the caller's verdict), or FULL. The one classification of every gate selector.
 */
function kernelTestDelta(
  changedFiles: readonly string[],
  read: TestVersionReader,
  modified: (file: string) => boolean,
): KernelTestDelta {
  const newKernelTests: string[] = []
  const modifiedKernelTests: string[] = []
  for (const file of changedFiles) {
    if (!file.startsWith('tests/') || !file.endsWith('.test.ts')) continue
    const named = isKernelOrCriticalTestFile(file) || KERNEL_NAME_RE.test(file)
    const v = read(file)
    if (!named && !v.sources().some(src => parseTestFileTags(src).kernel)) continue
    if (v.brandNew()) {
      newKernelTests.push(file)
      continue
    }
    if (modified(file)) {
      modifiedKernelTests.push(file)
      continue
    }
    // Deleted, an unreadable working-tree entry, or a modified one the caller cannot scope: fail closed.
    return {
      kind: 'full',
      reason: `touches ${named ? 'protected' : 'kernel-tagged'} test: ${file}`,
    }
  }
  return { kind: 'scoped', newKernelTests, modifiedKernelTests }
}

/** {@link kernelTestDelta} for the graph lane: a brand-new kernel test may be scoped, any other is FULL. */
export function classifyChangedTests(
  changedFiles: readonly string[],
  read: TestVersionReader,
): ChangedTestVerdict {
  const delta = kernelTestDelta(changedFiles, read, () => false)
  return delta.kind === 'full' ? delta : { kind: 'scoped', newKernelTests: delta.newKernelTests }
}

/**
 * The merge gate's kernel-test delta on `root` vs `baseRef`: a MODIFIED kernel test (a regular file in both trees)
 * is named for the kernel-core lane (`gate-lane-plan.mts`); a deleted or non-regular one is FULL. Throws on Git errors.
 */
export function mergeGateKernelTests(
  root: string,
  changedFiles: readonly string[],
  baseRef: string,
): KernelTestDelta {
  return kernelTestDelta(
    changedFiles,
    file => ({
      sources: () => testVersions(root, file, baseRef),
      brandNew: () => isBrandNewFile(root, file, baseRef),
    }),
    file => inBaseTree(root, file, baseRef) === true,
  )
}

/** The first confirmation-kernel file of `changedFiles` (under `src/server/kernel/` or a strict-manifest member). */
export function changedKernelFile(
  root: string,
  changedFiles: readonly string[],
): string | undefined {
  const { files: kernel } = loadKernelManifestStrict(root, {
    manifestPath: 'scripts/kernel-manifest.json',
  })
  return changedFiles.find(f => f.startsWith(KERNEL_SRC_DIR) || kernel.has(f))
}

/** Graph-scoped fast suites for a gate's changed files (tests classified on `root` vs `baseRef`), or FULL. */
export function selectMergeGateTests(
  root: string,
  changedFiles: readonly string[],
  baseRef: string,
  selectorCode: SelectorCode = 'full',
): MergeGraphSelection {
  return selectGraphTests(
    root,
    changedFiles,
    () =>
      classifyChangedTests(changedFiles, file => ({
        sources: () => testVersions(root, file, baseRef),
        brandNew: () => isBrandNewFile(root, file, baseRef),
      })),
    { kind: 'git', ref: baseRef },
    selectorCode,
  )
}

/**
 * Graph-scoped fast suites of `root` for `changedFiles` whose changed tests `classify` judges (after the kernel-file
 * check), or FULL with the reason. `changeBase`: the diff's base ref (changed modules' pre-change text). Never throws
 * (a throwing `classify` is FULL).
 */
export function selectGraphTests(
  root: string,
  changedFiles: readonly string[],
  classify: () => ChangedTestVerdict,
  changeBase: ChangeBase,
  selectorCode: SelectorCode = 'full',
): MergeGraphSelection {
  try {
    const kernelFile = changedKernelFile(root, changedFiles)
    if (kernelFile)
      return { kind: 'full', reason: `touches confirmation-kernel file: ${kernelFile}` }
    const tests = classify()
    if (tests.kind === 'full') return tests
    const { newKernelTests } = tests
    const impact = computeImpactedTests(root, changedFiles, {
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      changeBase,
      selectorCode,
    })
    if (impact.mode !== 'scoped')
      return { kind: 'full', reason: `graph selector: ${impact.reason}` }
    // Telemetry (`FAST_LANE=` / `mode=` reason): name every scripts JSON the data route scoped.
    const routed = changedFiles.filter(
      f => f.startsWith('scripts/') && dataFileRoute(f) !== undefined,
    )
    const unselected = newKernelTests.filter(f => !impact.selectedTests.includes(f))
    if (unselected.length)
      return {
        kind: 'full',
        reason: `brand-new kernel test outside the graph selection: ${unselected.join(', ')}`,
      }
    if (newKernelTests.length && !existsSync(join(root, NEW_KERNEL_TEST_COMPANION)))
      return { kind: 'full', reason: `brand-new kernel test without ${NEW_KERNEL_TEST_COMPANION}` }
    const selectedTests = newKernelTests.length
      ? [...new Set([...impact.selectedTests, NEW_KERNEL_TEST_COMPANION])].sort()
      : impact.selectedTests
    const { urlResolvedEdges, opaqueScriptSources } = impact.telemetry
    return {
      kind: 'graph',
      reason:
        impact.reason +
        `; test_impact.url_resolved_edges=${urlResolvedEdges} test_impact.opaque_script_sources=${opaqueScriptSources}` +
        (routed.length ? `; routed scripts JSON: ${routed.join(', ')}` : '') +
        (newKernelTests.length
          ? `; brand-new kernel test(s) scoped: ${newKernelTests.join(', ')}`
          : ''),
      selectedTests,
      fastTestCount: impact.fastTestCount,
    }
  } catch (err) {
    return {
      kind: 'full',
      reason: `graph selection error (fail-closed): ${(err as Error)?.message ?? err}`,
    }
  }
}
