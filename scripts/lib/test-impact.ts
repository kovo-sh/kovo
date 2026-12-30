#!/usr/bin/env node
/**
 * Fail-closed reverse-import-graph test selector (Test-Suite v2 Move 3b, `worker-gate.sh --scope=graph`).
 *
 * Given the changed files of a diff, selects the fast suites that can observe the change:
 *
 *   selected = ALWAYS-ON kernel spine (+ cassette replay)
 *            ∪ every fast test whose transitive forward dependency closure contains a changed file
 *            ∪ every fast test whose closure contains an OPAQUE file (a dependency we cannot resolve
 *              statically, e.g. `import(variable)`, or a read of the generated `build/` bundle)
 *            ∪ the whole kernel/parity suite when a change is a KERNEL DEPENDENCY (fail closed: a manifest file, a
 *              file under `src/server/{kernel,proof-kernel}/`, or anything their forward closure observes).
 *
 * Non-literal dynamic imports outside `DYNAMIC_IMPORT_RESOLUTIONS` are folded by `test-impact-url-barrel.mts`
 * (`new URL(lit, import.meta.url)`, `pathToFileURL`, consts, loader helpers); a genuine runtime value stays opaque.
 *
 * The graph follows static and dynamic imports, exact repo paths, and directory references. An unresolved import
 * in code (lexer-checked) makes that one file opaque; graph errors and protected paths widen to the full inventory.
 * The closure lanes (merge-gate graph lane, pre-enqueue) route data JSON (`dataFileRoute`), add kernel suites, run
 * the exact closure (no ratio fallback), trace data files through their path / directory referrers, and resolve
 * deleted files as ghost nodes. The default (CLI) lane keeps those FULL plus a 40% closure-ratio fallback.
 * Storage / boundary layers and `scripts/**` tooling are graph-scoped like any other code (a script a shell/npm
 * entrypoint runs also selects the suites spawning that entry); only the gate's runner (`gateRunnerFiles`,
 * `test-impact-routes.mts`), kernel files, manifests, and configs stay FULL. A scoped merge-gate landing owes the
 * post-merge full sweep (`post-merge-full-sweep.mts`), the backstop for any edge this graph cannot see.
 * For ordinary changes, advisory pre-enqueue narrows traversal to concrete edges and targeted guards.
 *
 * CLI:
 *   node scripts/lib/test-impact.ts --changed src/a.ts,src/b.ts [--root <dir>] [--full] [--max-ratio 0.4]
 *   node scripts/lib/test-impact.ts --base <sha>        # changed = base...HEAD + staged/unstaged/untracked
 *   printf 'src/a.ts\n' | node scripts/lib/test-impact.ts --changed-stdin
 * Prints one JSON `ImpactResult`; always exits 0 for a computed result (2 on usage errors).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import {
  GRAPH_CODE_ROOTS,
  dataFileRoute,
  gateRunnerFiles,
  gateSelectorFiles,
  isShippedTreeFile,
  KERNEL_MANIFEST,
  NESTED_BUILD_INPUT_RE,
  SELECTOR_ROOT,
} from './test-impact-routes.mts'
import { withNamedEdges } from './test-impact-named-edges.mts'
import { type ChangeBase, narrowClosureTests } from './test-impact-barrel-symbols.mts'
import {
  directObserverTests,
  kernelObservedFiles,
  opaqueSelection,
  reverseReach,
  type ReachScope,
} from './test-impact-opaque.mts'

export { kernelObservedFiles } from './test-impact-opaque.mts'
export {
  dataFileRoute,
  gateRunnerFiles,
  gateSelectorFiles,
  KERNEL_MANIFEST,
  type ScriptsJsonRoute,
} from './test-impact-routes.mts'

import {
  buildReverseEdges,
  isCodeFile,
  listCodeFiles,
  toPosixRel,
  type ImportGraph,
} from './test-impact-graph.ts'
import { shellEntries, shellEntrySeeds, type ShellEntry } from './test-impact-shell-entries.ts'
import {
  corpusCaseScope,
  corpusScopeReason,
  isTpScenarioRecord,
} from './test-impact-parity-routes.ts'

export {
  buildImportGraph,
  buildReverseEdges,
  codeMask,
  dynamicImportResolution,
  isCodeFile,
  isTypeOnlyClause,
  scanSource,
  toPosixRel,
  type DynamicImportResolution,
  type ImportGraph,
} from './test-impact-graph.ts'

import { createImportGraphSession, type ImportGraphSession } from './test-impact-session.ts'

export type { ImportGraphSession } from './test-impact-session.ts'
type RepoGuardLister = typeof import('./test-impact-repo-guards.mts').repoGuardTests
/** Repo-wide guard tests (GUARD-SET: a), loaded like the URL/barrel folder: that module imports `listFastTests`. */
const repoGuardTests = (root: string): ReturnType<RepoGuardLister> =>
  (
    createRequire(import.meta.url)('./test-impact-repo-guards.mts') as {
      repoGuardTests: RepoGuardLister
    }
  ).repoGuardTests(root)
export function gateMachineryFiles(): Set<string> {
  return new Set([...gateRunnerFiles(), ...gateSelectorFiles()])
}
/** One tree's import-graph + repo-guard + gate-machinery memo (test-impact-session.ts); the tree must not change while held. */
export const importGraphSession = (): ImportGraphSession =>
  createImportGraphSession(repoGuardTests, gateMachineryFiles)

export interface ImpactOptions {
  /** Force FULL (also honoured: `env.KOVO_GATE_FULL === '1'`). */
  readonly forceFull?: boolean
  /** Impacted non-always-on closure share above which we fall back to FULL (default 0.4; closure lanes: none). */
  readonly maxClosureRatio?: number
  /** Environment consulted for `KOVO_GATE_FULL` (default `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Kernel diffs: `full` (CLI default), graph closure + kernel/parity suite (pre-enqueue), or `kernel-core`
   *  (worker-gate: closure + every kernel-manifest importer + named core + caller-tagged `isCoreTest` suites). */
  readonly kernelScope?: KernelScope
  /** Advisory enqueue selection with concrete edges and change-specific guards. */
  readonly preEnqueue?: { readonly blocksIndirectImpact: (file: string) => boolean }
  /** Import-graph + repo-guard scan memo shared by calls over one unchanged tree (default: a fresh session per call). */
  readonly graphs?: ImportGraphSession
  /** The ref `changedFiles` were diffed against: a changed module whose evaluation is pure at BOTH the base and the
   *  head narrows its evaluators (default `unknown`: every changed module's evaluation observes, fail closed). */
  readonly changeBase?: ChangeBase
  /** The selector's own code (`gateSelectorFiles`): `full` (default, fail closed) or `traced` like any code, for a
   *  caller that also unions the base tree's selector over the diff (`gate-lane-plan.mts`). The runner is always FULL. */
  readonly selectorCode?: 'full' | 'traced'
}

export type KernelScope =
  | 'full'
  | 'pre-enqueue-closure'
  | { readonly kind: 'kernel-core'; readonly isCoreTest: (test: string) => boolean }

export interface ImpactResult {
  readonly mode: 'scoped' | 'full'
  readonly reason: string
  /** Sorted union of always-on, closure, and opaque tests (empty in FULL mode). */
  readonly selectedTests: string[]
  readonly alwaysOnTests: string[]
  /** Fast tests whose dependency closure contains a changed file (or a directory prefix covering one). */
  readonly closureTests: string[]
  /** Fast tests with an unresolvable (opaque) dependency; always selected in scoped mode. */
  readonly opaqueTests: string[]
  /** Files that made `opaqueTests` opaque, with how many fast tests each reaches (diagnostics). */
  readonly opaqueSources: Array<{ file: string; tests: number }>
  /** Closure lanes: a changed file is a kernel file, kernel metadata, or observed by the kernel closure (FULL: false). */
  readonly kernelTouched: boolean
  readonly changedFiles: string[]
  /** `urlResolvedEdges`: edges the URL/barrel folder added; `opaqueScriptSources`: non-test unresolved dynamic files. */
  readonly telemetry: { readonly urlResolvedEdges: number; readonly opaqueScriptSources: number }
  readonly fastTestCount: number
  readonly scannedFiles: number
  readonly elapsedMs: number
}

export const DEFAULT_MAX_CLOSURE_RATIO = 0.4

const FAST_TEST_RE = /^tests\/(?:(?:sim|kernel-prop|chaos|coding-prove)\/)?[^/]+\.test\.ts$/
/**
 * Always-on spine of every scoped (non-narrow) selection. The kernel suite (KERNEL_SUITE_RE) joins it whenever a
 * change is kernel-touched: a kernel/metadata file, any file below KERNEL_DIRS, or a kernel-observed dependency.
 * Fail closed: an entry missing from the selector's own checkout (a stale spine) or deleted by the diff is FULL.
 */
const ALWAYS_ON_SPINE: ReadonlySet<string> = new Set([
  'tests/kernel-parity-pin.test.ts',
  'tests/tp-scenarios-parity.test.ts',
  'tests/path-parity.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/finding-ledger.test.ts',
  'tests/verification-lead-lattice-and-admission.test.ts',
  'tests/sim/v9-cassette-replay.test.ts',
  'tests/sim/recall-default-on-replay.test.ts',
])
const RUN_FAST_TESTS = 'scripts/run-fast-tests.sh'
/** Confirmation-kernel source trees: every code file below them roots the kernel-dependency closure. */
export const KERNEL_DIRS: readonly string[] = ['src/server/kernel', 'src/server/proof-kernel']
/** Mandatory kernel/parity suite of a `pre-enqueue-closure` kernel diff (always-on of that lane). */
const KERNEL_SUITE_RE =
  /^tests\/(?:kernel-[^/]+|kernel-prop\/[^/]+|[^/]*parity[^/]*|arch-w0b-kernel-gov|arch-w4c1-kernel-purity)\.test\.ts$/
/** `kernel-core` mandatory safety core (CPU-RADICAL-EFFICIENCY: a), beside every reverse importer of a manifest file. */
const KERNEL_CORE_RE =
  /^tests\/(?:kernel-prop\/[^/]+|[^/]*(?:kernel|parity|contract|invariant|r305)[^/]*|verification-lead-lattice-and-admission)\.test\.ts$/
/** Tier rows (`"tier|tests/x.test.ts|reason"`) in run-fast-tests.sh EXCLUDE_SPECS / UI_TIER_PINNED. */
const TIER_ROW_RE = /^\s*"[a-z][a-z0-9-]*\|(tests\/[^|"]+\.test\.ts)\|/gm

/** Changed paths that always force FULL (checked before the allowlist so the reason is specific). */
const FULL_TRIGGERS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^src\/server\/execution\.ts$/, 'execution hub (src/server/execution.ts)'],
  [/^scripts\/(?!.*\.(?:ts|mts|mjs)$)/, 'non-TS script, shell, or config (scripts/**)'],
  [/^package[^/]*\.json$/, 'package manifest'],
  [/^tsconfig[^/]*\.json$/, 'TypeScript config'],
  [/^tests\/QUARANTINE\.json$/, 'quarantine ledger'],
  [/^tests\/parity\//, 'parity corpus (tests/parity/**)'],
  [/^\.github\//, 'CI config (.github/**)'],
]
/** Non-code files whose readers are found via path literals (docs pinned by suites). */
const NON_CODE_SCOPED_RE = /^(?:(?:docs|plans|\.agents|\.opencode)\/.+|[^/]+\.md)$/
const TRACED_TOPS: ReadonlySet<string> = new Set(GRAPH_CODE_ROOTS)

/** Kernel closure roots: every manifest file plus every code file under KERNEL_DIRS (existing files only). */
function kernelRoots(root: string, kernel: ReadonlySet<string>): string[] {
  const dirs = KERNEL_DIRS.filter(d => existsSync(resolve(root, d))).flatMap(d =>
    listCodeFiles(root, d),
  )
  return [...new Set([...kernel, ...dirs])].filter(f => existsSync(resolve(root, f))).sort()
}

/**
 * Readers of a `referrers` data JSON: files naming it by path, plus, for a `<name>.d/` drop-in, files naming its
 * drop-in directory or its sibling `<name>.json` ledger (whose loader merges every drop-in). A flat `scripts/*.json`
 * never takes the `scripts/` directory's walkers (every gate script).
 */
export function dataReaders(
  graph: ImportGraph,
  reverse: ReadonlyMap<string, readonly string[]>,
  f: string,
): string[] {
  const dir = f.slice(0, f.lastIndexOf('/'))
  const out = new Set(reverse.get(f) ?? [])
  if (dir.endsWith('.d')) {
    for (const r of reverse.get(`${dir.slice(0, -2)}.json`) ?? []) out.add(r)
    for (const refs of [graph.preciseDirRefs, graph.dirRefs, graph.runtimeDirRefs])
      for (const r of refs.get(dir) ?? []) out.add(r)
  }
  return [...out]
}

/** A spine entry the selector's own checkout lacks, or one this diff deletes from `root` (see ALWAYS_ON_SPINE). */
function staleSpineEntry(
  root: string,
  changed: readonly string[],
  universe: readonly string[],
): string | undefined {
  const own = root === SELECTOR_ROOT ? universe : listFastTests(SELECTOR_ROOT).universe
  return [...ALWAYS_ON_SPINE].find(
    t => !own.includes(t) || (changed.includes(t) && !universe.includes(t)),
  )
}

export function listFastTests(
  root: string,
  changed: readonly string[] = [],
): { universe: string[]; excluded: Set<string> } {
  const excluded = new Set<string>()
  const runner = resolve(root, RUN_FAST_TESTS)
  if (existsSync(runner)) {
    for (const m of readFileSync(runner, 'utf8').matchAll(TIER_ROW_RE)) excluded.add(m[1])
  }
  const universe = new Set(
    changed.filter(
      f => /^tests\/.+\.test\.ts$/.test(f) && !excluded.has(f) && existsSync(resolve(root, f)),
    ),
  )
  for (const sub of ['', 'sim/', 'kernel-prop/', 'chaos/', 'coding-prove/']) {
    let names: string[]
    try {
      names = readdirSync(resolve(root, 'tests', sub))
    } catch {
      continue
    }
    for (const name of names) {
      const rel = `tests/${sub}${name}`
      if (FAST_TEST_RE.test(rel) && !excluded.has(rel)) universe.add(rel)
    }
  }
  return { universe: [...universe].sort(), excluded }
}

/**
 * `traced`: graph-traced as is (closure lanes: deleted files are ghost graph nodes); `data`: traced via its referrers.
 */
type ChangeClass = 'traced' | 'data' | { readonly full: string }

function classifyChanged(
  root: string,
  f: string,
  kernelFull: ReadonlySet<string>,
  machinery: () => ReadonlySet<string>,
  precise: boolean,
): ChangeClass {
  if (kernelFull.has(f)) return { full: `touches confirmation-kernel file: ${f}` }
  if ((f.startsWith('scripts/') || f.startsWith('docs/')) && machinery().has(f))
    return { full: `touches gate selection machinery: ${f}` }
  for (const [re, label] of FULL_TRIGGERS) if (re.test(f)) return { full: `touches ${label}: ${f}` }
  const top = f.split('/')[0]
  const isCode = isCodeFile(f)
  const exists = existsSync(resolve(root, f))
  const traced = TRACED_TOPS.has(top) && f.includes('/')
  if (
    traced &&
    !isCode &&
    (!precise || NESTED_BUILD_INPUT_RE.test(f) || f.includes('/node_modules/'))
  )
    return { full: `non-code file under ${top}/ is not graph-traceable: ${f}` }
  if (traced) {
    if (f.includes('/node_modules/')) return { full: `touches vendored dependency: ${f}` }
    if (!isCode) return 'data'
    if (!exists && !precise)
      return { full: `deleted/missing code file requires full inventory: ${f}` }
    if (isShippedTreeFile(f)) return precise ? 'data' : { full: `shipped tree file: ${f}` }
    return 'traced'
  }
  if (!isCode && NON_CODE_SCOPED_RE.test(f)) return 'traced'
  return { full: `path outside graph-scoping allowlist: ${f}` }
}

/** Changed files a shell/npm entrypoint may run (scripts/** that exist or closure lanes; closure-lane data files). */
const shellRunnable = (root: string, f: string, precise: boolean): boolean =>
  f.startsWith('scripts/')
    ? existsSync(resolve(root, f)) || precise
    : precise && TRACED_TOPS.has(f.split('/')[0]) && (!isCodeFile(f) || isShippedTreeFile(f))

/**
 * Compute the fast tests impacted by `changedFiles` (repo-relative POSIX paths). Never throws:
 * every internal error is reported as a FULL result (fail-closed).
 */
export function computeImpactedTests(
  repoRoot: string,
  changedFiles: readonly string[],
  opts: ImpactOptions = {},
): ImpactResult {
  const t0 = performance.now()
  const root = resolve(repoRoot)
  const changed = [...new Set(changedFiles.map(toPosixRel).filter(Boolean))].sort()
  let fastTestCount = 0
  let scannedFiles = 0
  let telemetry = { urlResolvedEdges: 0, opaqueScriptSources: 0 }
  const full = (reason: string): ImpactResult => ({
    mode: 'full',
    reason,
    selectedTests: [],
    alwaysOnTests: [],
    closureTests: [],
    opaqueTests: [],
    opaqueSources: [],
    kernelTouched: false,
    changedFiles: changed,
    telemetry,
    fastTestCount,
    scannedFiles,
    elapsedMs: Math.round(performance.now() - t0),
  })
  const env = opts.env ?? process.env
  if (opts.forceFull || env.KOVO_GATE_FULL === '1' || env.KOVO_GATE_FORCE_FULL === '1')
    return full('forced full gate (KOVO_GATE_FULL=1, KOVO_GATE_FORCE_FULL=1, or --full)')
  if (changed.length === 0) return full('empty changed-file list')
  try {
    const kernelCore = typeof opts.kernelScope === 'object' ? opts.kernelScope : undefined
    const kernel = new Set<string>()
    const manifestPath = resolve(root, KERNEL_MANIFEST)
    if (existsSync(manifestPath)) {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as { files?: unknown }
      if (!Array.isArray(manifest.files)) return full(`malformed ${KERNEL_MANIFEST}`)
      for (const f of manifest.files) if (typeof f === 'string') kernel.add(f.trim())
    }
    // The core seeds from every manifest file: an absent/empty manifest cannot bound it (callers verify it strictly).
    if (kernelCore && kernel.size === 0)
      return full(`kernel-core lane needs a non-empty ${KERNEL_MANIFEST}`)
    let shell: ShellEntry[] | undefined
    const graphs = opts.graphs ?? importGraphSession()
    const runnerFiles = opts.selectorCode === 'traced' ? gateRunnerFiles() : undefined
    const machinery = runnerFiles ? () => runnerFiles : graphs.machinery
    const loadGuards = () => graphs.guards(root)
    const preEnqueue = opts.preEnqueue
    const kernelClosure = !!preEnqueue || !!kernelCore || opts.kernelScope === 'pre-enqueue-closure'
    const [metadataChanged, scopedJson, guardTests, dataFiles]: string[][] = [[], [], [], []]
    /** `referrers`-routed JSONs (a subset of `scopedJson`): seeded by their readers, FULL without one. */
    const readerJson: string[] = []
    /** Shell/npm entrypoints running a changed file: seeds traced like changed files (their spawning suites). */
    const shellSeeds = new Set<string>()
    const shellRunners = new Map<string, string[]>()
    // PARITY-PIN-SCOPE: a corpus-only diff of added / modified cases (vs a git base) routes each case to its owning
    // shard + guards.
    const corpusScope =
      kernelClosure && opts.changeBase
        ? corpusCaseScope(
            root,
            changed,
            opts.changeBase,
            () => listFastTests(root).universe,
            f => {
              const route = dataFileRoute(f)
              return route?.mode === 'kernel-metadata' ? route.tests : []
            },
          )
        : undefined
    const corpusRoutes = corpusScope?.kind === 'case-scoped' ? corpusScope.routes : undefined
    for (const f of changed) {
      const route = kernelClosure ? (corpusRoutes?.get(f)?.route ?? dataFileRoute(f)) : undefined
      if (route?.mode === 'full')
        return full(`touches full-suite config JSON (${route.reason}): ${f}`)
      if (route?.mode === 'referrers') {
        scopedJson.push(f)
        readerJson.push(f)
        continue
      }
      if (route) {
        guardTests.push(...route.tests)
        ;(route.mode === 'scoped' ? scopedJson : metadataChanged).push(f)
        continue
      }
      // A non-runner shell script in a closure lane is data: observed by its path / directory referrers and the shell
      // entries running it (transitively); none observing it is FULL. Pre-enqueue also needs a repo-guard path edge.
      const scopedShell =
        kernelClosure &&
        f.startsWith('scripts/') &&
        f.endsWith('.sh') &&
        !machinery().has(f) &&
        (!preEnqueue ||
          [...loadGuards().edges.values()].some(edges =>
            edges.some(([target, kind]) => kind === 'path' && target === f),
          ))
      const cls = scopedShell
        ? 'data'
        : classifyChanged(
            root,
            f,
            kernelClosure ? new Set<string>() : kernel,
            machinery,
            kernelClosure,
          )
      if (typeof cls === 'object') return full(cls.full)
      if (cls === 'data') dataFiles.push(f)
      const viaShell = shellRunnable(root, f, kernelClosure)
        ? shellEntrySeeds((shell ??= shellEntries(root)), f)
        : []
      if (viaShell.length > 0) shellRunners.set(f, viaShell)
      for (const e of viaShell) shellSeeds.add(e)
    }
    // Deleted files (closure lanes) are ghost graph nodes: referrers that still name one gain an edge to it.
    const ghosts = new Set(kernelClosure ? changed.filter(f => !existsSync(resolve(root, f))) : [])
    const kernelChanged = kernelClosure
      ? changed.filter(f => kernel.has(f) || (!!kernelCore && f.startsWith('src/server/kernel/')))
      : []
    // Kernel changes retain the full kernel/parity suite and its import, manifest, and opaque closure.
    let narrowLane = kernelChanged.length + metadataChanged.length > 0 ? undefined : preEnqueue
    const { universe } = listFastTests(root, preEnqueue ? changed : [])
    fastTestCount = universe.length
    if (universe.length === 0) return full('no fast tests discovered')
    const staleSpine = staleSpineEntry(root, changed, universe)
    if (staleSpine !== undefined)
      return full(
        `always-on spine suite missing from the fast universe (fail-closed): ${staleSpine}`,
      )
    const kRoots = kernelRoots(root, kernel)
    const graphRoots = [...new Set([...universe, ...kRoots])]
    const guardScan = loadGuards()
    let graph = graphs.graph(root, graphRoots, !!narrowLane, ghosts, guardScan.edges)
    let kernelView = kernelObservedFiles(withNamedEdges(graph), kRoots)
    if (narrowLane && kernelView.dynamic)
      kernelView = kernelObservedFiles(
        withNamedEdges(graphs.graph(root, kRoots, false, ghosts)),
        kRoots,
      )
    const kernelChangedSet = new Set(kernelChanged)
    const inKernelDir = (f: string): boolean => KERNEL_DIRS.some(d => f.startsWith(`${d}/`))
    const kernelDeps = changed.filter(
      f => !kernelChangedSet.has(f) && (inKernelDir(f) || kernelView.observes(f)),
    )
    // kernel-core: a changed suite the caller classifies as core (kernel-named / kernel-tagged) runs the core too.
    const coreTestsChanged = kernelCore
      ? changed.filter(
          f => FAST_TEST_RE.test(f) && existsSync(resolve(root, f)) && kernelCore.isCoreTest(f),
        )
      : []
    const kernelTouched =
      kernelChanged.length + metadataChanged.length + kernelDeps.length + coreTestsChanged.length >
      0
    if (narrowLane && kernelTouched) {
      narrowLane = undefined // a kernel dependency is never narrowed: rebuild with every scope edge
      graph = graphs.graph(root, graphRoots, false, ghosts, guardScan.edges)
    }
    // A changed kernel file or kernel suite selects by every edge, also one whose literal only names its target.
    if (kernelCore || changed.some(f => kernel.has(f) || inKernelDir(f) || KERNEL_SUITE_RE.test(f)))
      graph = withNamedEdges(graph)
    const narrow = narrowLane
    scannedFiles = graph.forward.size
    const opaqueScriptSources = [...graph.opaque].filter(
      f => graph.dynamicFiles.has(f) && !f.startsWith('tests/'),
    ).length
    telemetry = { urlResolvedEdges: graph.urlResolvedEdges, opaqueScriptSources }

    const edges = buildReverseEdges(graph)
    const core = kernelTouched ? kernelCore : undefined
    if (core) {
      const failClosed = changed.find(
        f => graph.opaque.has(f) || (f.startsWith('tests/') && ghosts.has(f)),
      )
      if (failClosed)
        return full(`kernel-core lane fails closed (opaque/deleted change): ${failClosed}`)
    }
    const changedSet = new Set([...changed, ...shellSeeds])
    const universeSet = new Set(universe)
    const { reverse, reverseImport } = edges
    const reachScope: ReachScope = {
      ...edges,
      changed: changedSet,
      tests: universeSet,
      narrow,
    }
    // A scoped-routed JSON seeds its route's guards (below) + direct observers only, never its readers' closures.
    const scopedSet = new Set(scopedJson)
    const seeds = new Set([...changedSet].filter(f => !scopedSet.has(f)))
    for (const f of scopedJson) for (const t of directObserverTests(reachScope, f)) seeds.add(t)
    // A `referrers` JSON: its readers (fail closed without one outside tests/) and the suites reaching one in a hop.
    // A shell entry passing it to a checker (the gate's unconditional static phase) is a reader that seeds no suite.
    for (const f of readerJson) {
      const readers = dataReaders(graph, reverse, f)
      if (
        !readers.some(r => !r.startsWith('tests/')) &&
        shellEntrySeeds((shell ??= shellEntries(root)), f).length === 0
      )
        return full(
          `data JSON has no reader outside tests/ (path, drop-in directory, or shell entry): ${f}`,
        )
      for (const r of readers)
        for (const t of [r, ...(reverse.get(r) ?? [])]) if (universeSet.has(t)) seeds.add(t)
    }
    const dirRootTests = new Set<string>()
    const dirObservers = (f: string, refs: ReadonlyMap<string, ReadonlySet<string>>): string[] =>
      [...refs].flatMap(([dir, referrers]) =>
        f === dir || f.startsWith(`${dir}/`) ? [...referrers] : [],
      )
    for (const f of dataFiles) {
      // A data file is observed by its path referrers and by test walkers / runtime loaders of an ancestor dir.
      const observers = [
        ...(reverse.get(f) ?? []),
        ...dirObservers(f, graph.preciseDirRefs),
        ...dirObservers(f, graph.dirRefs),
        ...dirObservers(f, graph.runtimeDirRefs),
        ...(shellRunners.get(f) ?? []),
      ]
      // A gate rule scoped to the folder reads the file in every merge check: an observer that seeds no suite.
      if (observers.length === 0 && dirObservers(f, graph.ruleDirRefs).length === 0)
        return full(
          `${isCodeFile(f) ? 'shipped' : 'non-code'} file under ${f.split('/')[0]}/ has no path referrer or ancestor directory reference: ${f}`,
        )
      for (const o of observers) seeds.add(o)
    }
    if (!narrow) {
      for (const t of guardTests) seeds.add(t)
      // Manifest readers observe every kernel file without a direct edge.
      if (kernelTouched) seeds.add(KERNEL_MANIFEST)
    }
    for (const f of changed.filter(c => !scopedSet.has(c))) {
      for (const r of dirObservers(f, graph.preciseDirRefs).concat(
        narrow ? [] : dirObservers(f, graph.dirRefs),
      )) {
        seeds.add(r)
        dirRootTests.add(r)
      }
    }
    // A changed corpus case or a TP scenario record is observed by every walker of its directory (corpus-wide fuzzers,
    // shadow-parity and recall-stack suites name no case): seed them all; only non-owning parity shards drop below.
    for (const f of [...(corpusRoutes?.keys() ?? []), ...scopedJson.filter(isTpScenarioRecord)])
      for (const refs of [graph.preciseDirRefs, graph.dirRefs, graph.runtimeDirRefs])
        for (const r of dirObservers(f, refs)) {
          seeds.add(r)
          dirRootTests.add(r)
        }
    const guards = new Set(guardTests)
    // kernel-core: every test importing ANY kernel file (directly or via tests/** helpers) + tagged/named core suites.
    const kernelImporters = new Set<string>()
    const importerStack = core ? [...kernel] : []
    while (importerStack.length > 0) {
      for (const r of reverseImport.get(importerStack.pop()!) ?? []) {
        if (!r.startsWith('tests/') || kernelImporters.has(r)) continue
        kernelImporters.add(r)
        importerStack.push(r)
      }
    }
    const coreTest = (t: string): boolean =>
      kernelImporters.has(t) || KERNEL_CORE_RE.test(t) || !!core?.isCoreTest(t)
    // Repo-wide guards read files the import graph cannot tie to a change: always on in every scoped selection.
    const repoGuards = new Set(guardScan.tests.filter(t => universeSet.has(t)))
    // Cache traffic rides a stderr line, not `reason`: a selection (plan) stays byte-identical cold vs warm.
    process.stderr.write(
      `test-impact: repo-guards=${repoGuards.size} repo_guard_cache_hits=${guardScan.cache.hits} ` +
        `repo_guard_cache_misses=${guardScan.cache.misses}\n`,
    )
    const alwaysOnTests = universe.filter(
      t =>
        repoGuards.has(t) ||
        (narrow
          ? guards.has(t)
          : ALWAYS_ON_SPINE.has(t) ||
            (kernelTouched && KERNEL_SUITE_RE.test(t)) ||
            (core && coreTest(t))),
    )
    const alwaysOnSet = new Set(alwaysOnTests)
    const changeBase = opts.changeBase ?? { kind: 'unknown' }
    const hit = narrowClosureTests(root, graph, changed, changeBase, seeds, s =>
      reverseReach(reachScope, s),
    )
    const partitioned =
      corpusScope?.kind === 'case-scoped' ? corpusScope.partitionedShards : new Set<string>()
    const closureTests = [...hit].filter(f => universeSet.has(f) && !partitioned.has(f)).sort() // symbol-level barrels
    const { tests: opaqueTests, sources: opaqueSources } = opaqueSelection(reachScope, graph)
    const impacted = new Set([...closureTests, ...opaqueTests].filter(t => !alwaysOnSet.has(t)))
    const maxRatio =
      opts.maxClosureRatio ?? (kernelClosure ? Number.POSITIVE_INFINITY : DEFAULT_MAX_CLOSURE_RATIO)
    const ratio = impacted.size / universe.length
    if (ratio > maxRatio) {
      return full(
        `impacted closure ${impacted.size}/${universe.length} (${(ratio * 100).toFixed(1)}%) exceeds ` +
          `${(maxRatio * 100).toFixed(0)}% of fast tests`,
      )
    }
    const selectedTests = [...new Set([...alwaysOnTests, ...impacted])].sort()
    const jsonLane = scopedJson.length > 0 ? `${scopedJson.length} scoped-json file(s)` : ''
    const lane = kernelTouched
      ? `${core ? 'kernel-core' : kernelClosure ? 'pre-enqueue kernel-closure' : 'kernel-dependency closure'} ` +
        `(${kernelChanged.length} kernel file(s))` +
        (kernelDeps.length > 0 ? ` + ${kernelDeps.length} kernel-dependency file(s)` : '') +
        (metadataChanged.length > 0 ? ` + ${metadataChanged.length} kernel-metadata file(s)` : '') +
        (coreTestsChanged.length > 0 ? ` + ${coreTestsChanged.length} kernel test(s)` : '') +
        (jsonLane && ` + ${jsonLane}`)
      : jsonLane && `pre-enqueue ${jsonLane}`
    return {
      mode: 'scoped',
      reason:
        (lane && `${lane}, `) +
        `graph-scoped: ${selectedTests.length}/${universe.length} fast tests ` +
        `(${alwaysOnTests.length} always-on, ${closureTests.length} closure, ${opaqueTests.length} opaque) ` +
        `for ${changed.length} changed file(s); repo-guards: ${repoGuards.size}` +
        `; dir-root safety ${universe.filter(t => dirRootTests.has(t)).length}` +
        (shellSeeds.size > 0
          ? `; via shell/npm entrypoint(s): ${[...shellSeeds].join(', ')}`
          : '') +
        corpusScopeReason(corpusRoutes),
      selectedTests,
      alwaysOnTests,
      closureTests,
      opaqueTests,
      opaqueSources,
      kernelTouched,
      changedFiles: changed,
      telemetry,
      fastTestCount,
      scannedFiles,
      elapsedMs: Math.round(performance.now() - t0),
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    // Telemetry: a stale import or unreadable file must never widen the gate to FULL silently.
    process.stderr.write(`test-impact: graph resolution error, selecting FULL inventory: ${msg}\n`)
    return full(`graph builder error (fail-closed): ${msg}`)
  }
}

/** Changed files of `base...HEAD` plus staged, unstaged, and untracked working-tree changes. */
export function changedFilesSince(repoRoot: string, base: string): string[] {
  const git = (...args: string[]): string =>
    execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
  const out = new Set<string>()
  const add = (raw: string): void => {
    for (const line of raw.split(/\r?\n/)) {
      const f = toPosixRel(line.trim())
      if (f) out.add(f)
    }
  }
  add(git('diff', '--name-only', `${base}...HEAD`))
  add(git('diff', '--cached', '--name-only'))
  add(git('diff', '--name-only'))
  add(git('ls-files', '--others', '--exclude-standard'))
  return [...out].sort()
}

function main(argv: readonly string[]): number {
  let root = process.cwd()
  let changed: string[] | null = null
  let base: string | null = null
  let forceFull = false
  let maxClosureRatio: number | undefined
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const val = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--root') root = val()
    else if (a === '--changed') changed = [...(changed ?? []), ...val().split(',')]
    else if (a === '--changed-stdin')
      changed = [...(changed ?? []), ...readFileSync(0, 'utf8').split(/\r?\n/)]
    else if (a === '--base') base = val()
    else if (a === '--full') forceFull = true
    else if (a === '--max-ratio') maxClosureRatio = Number(val())
    else {
      process.stderr.write(`test-impact: unknown option ${a}\n`)
      return 2
    }
  }
  if (changed === null && base === null) {
    process.stderr.write('test-impact: pass --changed <files>, --changed-stdin, or --base <sha>\n')
    return 2
  }
  let files = changed ?? []
  if (base !== null) {
    try {
      files = [...files, ...changedFilesSince(root, base)]
    } catch {
      process.stdout.write(
        `${JSON.stringify({ ...computeImpactedTests(root, [], { forceFull: true }), reason: `cannot diff against base '${base}'` })}\n`,
      )
      return 0
    }
  }
  process.stdout.write(
    `${JSON.stringify(
      computeImpactedTests(root, files, {
        forceFull,
        maxClosureRatio,
        ...(base !== null && { changeBase: { kind: 'git', ref: base } }),
      }),
    )}\n`,
  )
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // After evaluation: the lazily `require`d URL/barrel folder imports this module, which must be evaluated by then.
  setImmediate(() => (process.exitCode = main(process.argv.slice(2))))
}
