/**
 * Reverse reach of the graph-scoped test selector (consumer: `scripts/lib/test-impact.ts`): the files observing a
 * seed set, and the fast tests an opaque (unresolvable dynamic-import) file forces into every scoped selection.
 *
 * Edge kinds: an `import` edge carries behaviour; a `path` edge (a repo path literal a file names: a read, a spawn,
 * a directory walk) carries the named file's text or its run. Reach follows both, except out of a fast test reached
 * at hop > 0: the test's own text is unchanged (only its importers observe its changed dependencies), so a checker,
 * scheduler, or census naming it by path reads the same bytes. A changed test (hop 0) keeps every path reader. A
 * name-only `path` edge (`ImportGraph.nameOnly`: its literal is only ever compared) is followed out of a changed file
 * only: the referrer observes the name, never what the named file runs.
 * `kernelObservedFiles` is the forward (fail-closed) reach of the kernel roots.
 * DYNAMIC_IMPORT_RESOLUTIONS is the reviewed registry that keeps a non-literal import site from being opaque.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { registryCheckScripts } from './static-check-specs.mts'
import type { ImportGraph } from './test-impact-graph.ts'

type Edges = ReadonlyMap<string, readonly string[]>

export interface ReachScope {
  /** Every edge kind (`import` + `path`): hop 0, out of a changed file. */
  readonly reverse: Edges
  /** Every edge but a name-only `path` one: hop > 0. */
  readonly reverseIndirect: Edges
  readonly reverseImport: Edges
  /** Hop 0: the changed files plus the shell/npm entrypoints running one. */
  readonly changed: ReadonlySet<string>
  /** The fast-test universe: a test reached indirectly is a sink for `path` edges. */
  readonly tests: ReadonlySet<string>
  /** Pre-enqueue narrow lane: indirect hops follow imports only, and a file it blocks stops the walk there. */
  readonly narrow: { readonly blocksIndirectImpact: (file: string) => boolean } | undefined
}

/**
 * Seeds plus every file that observes one, transitively (see the module doc for the edge rules). `importsOnly`: follow
 * `import` edges alone (a test-side opaque file reaches its importers only).
 */
export function reverseReach(
  scope: ReachScope,
  seeds: Iterable<string>,
  importsOnly = false,
): Set<string> {
  const hit = new Set<string>(seeds)
  const stack = [...hit]
  while (stack.length > 0) {
    const file = stack.pop() as string
    const indirect = !scope.changed.has(file)
    if (indirect && scope.narrow?.blocksIndirectImpact(file)) continue
    const edges =
      importsOnly || (indirect && (scope.narrow !== undefined || scope.tests.has(file)))
        ? scope.reverseImport
        : indirect
          ? scope.reverseIndirect
          : scope.reverse
    for (const r of edges.get(file) ?? []) {
      if (!hit.has(r)) {
        hit.add(r)
        stack.push(r)
      }
    }
  }
  return hit
}

/**
 * FAIL-CLOSED KERNEL CLOSURE: what the confirmation kernel observes — the forward closure (import AND path edges) of
 * `roots`, plus every file below a directory a closure member names. An opaque member leaves the closure unbounded,
 * so every file counts as observed. `dynamic`: a member resolved a dynamic import (a concrete-only graph may then
 * have skipped its scope edges; the caller recomputes on a full graph).
 */
export function kernelObservedFiles(
  graph: ImportGraph,
  roots: readonly string[],
): { observes: (f: string) => boolean; dynamic: boolean } {
  const seen = new Set(roots)
  const stack = [...roots]
  while (stack.length > 0) {
    for (const t of graph.forward.get(stack.pop()!)?.keys() ?? []) {
      if (!seen.has(t)) {
        seen.add(t)
        stack.push(t)
      }
    }
  }
  const dynamic = [...seen].some(f => graph.dynamicFiles.has(f))
  if ([...seen].some(f => graph.opaque.has(f))) return { observes: () => true, dynamic }
  const dirs = [graph.dirRefs, graph.runtimeDirRefs].flatMap(refs =>
    [...refs].filter(([, rs]) => [...rs].some(r => seen.has(r))).map(([d]) => `${d}/`),
  )
  return { observes: f => seen.has(f) || dirs.some(d => f.startsWith(d)), dynamic }
}

export interface OpaqueSelection {
  /** Fast tests reaching any opaque file (always selected in scoped mode). */
  readonly tests: string[]
  /** Each opaque file with how many fast tests it reaches, widest first (diagnostics). */
  readonly sources: Array<{ file: string; tests: number }>
}

/**
 * Fast tests forced by opaque files: a test-side opaque file reaches its importers only, any other one every observer.
 * The narrow lane keeps only files whose opacity is an unresolved dynamic import.
 */
export function opaqueSelection(
  scope: ReachScope,
  graph: Pick<ImportGraph, 'opaque' | 'dynamicFiles'>,
): OpaqueSelection {
  const all = new Set<string>()
  const sources = [...graph.opaque]
    .filter(file => scope.narrow === undefined || graph.dynamicFiles.has(file))
    .map(file => {
      const reached = [...reverseReach(scope, [file], file.startsWith('tests/'))].filter(f =>
        scope.tests.has(f),
      )
      for (const t of reached) all.add(t)
      return { file, tests: reached.length }
    })
    .sort((a, b) => b.tests - a.tests || a.file.localeCompare(b.file))
  return { tests: [...all].sort(), sources }
}

/**
 * A `scoped`-routed data file's observers: its direct referrers that are fast tests plus the fast tests importing a
 * direct referrer (one hop each). Its readers' wider closures and ancestor-directory walkers rely on the route's
 * guard suites instead (`dataFileRoute`), never on the whole transitive reverse closure.
 */
export function directObserverTests(scope: ReachScope, file: string): string[] {
  const out = new Set<string>()
  for (const r of scope.reverse.get(file) ?? []) {
    if (scope.tests.has(r)) out.add(r)
    for (const t of scope.reverseImport.get(r) ?? []) if (scope.tests.has(t)) out.add(t)
  }
  return [...out]
}

/**
 * How a reviewed non-literal `import(expr)` site loads modules:
 * `bare` loads npm packages by name only; `callers` loads a repo path its callers pass as a literal (already an edge
 * at each call site); `scope` loads code files under `dirs` whose repo path matches `files`; `modules` loads a bundle
 * compiled from the `entries` of `dir`, so the entries' own import closure is the dependency set; `registry` loads the scripts the
 * `static_check` sites of the shell files directly in `dirs` matching `files` name (`registryScripts`).
 */
export type DynamicImportResolution =
  | { readonly kind: 'bare' | 'callers'; readonly reason: string }
  | {
      readonly kind: 'scope'
      readonly dirs: readonly string[]
      readonly files: RegExp
      readonly reason: string
    }
  | {
      readonly kind: 'modules'
      readonly dir: string
      /** Modules of `dir`, without extension: a setting of the graph, never a repo path this module depends on. */
      readonly entries: readonly string[]
      readonly reason: string
    }
  | {
      readonly kind: 'registry'
      readonly dirs: readonly string[]
      readonly files: RegExp
      readonly reason: string
    }

const ANY_FILE = /(?:)/
/** A service file of the lab's fake vendors: directly in the folder, never below it. */
const VENDOR_SERVICE = /^packages\/cli\/assets\/emulate-compat\/services\/[^/]+\.mjs$/

/**
 * Reviewed non-literal `import(expr)` sites. Anything not listed stays OPAQUE (fail-closed): a non-test
 * opaque file makes every test that reaches it (by import OR path edge) always-run. A key names a loader, it is no
 * dependency of this module: the table stays private and is only looked up by key, which `nameOnlyLiterals` proves, so a
 * listed loader never reaches the suites importing the selector. Stale entries (file gone or no longer dynamic) are
 * caught by `tests/test-impact-opaque.test.ts` (always on: it lists `tests/`); a missing `scope` dir or `modules` entry
 * fails the graph closed at runtime.
 * Opaque on purpose: `flash-dx-eval-spec.mts` imports the file `--spec` names and the grader that file names, so any file.
 */
const DYNAMIC_IMPORT_RESOLUTIONS: Readonly<Record<string, DynamicImportResolution>> = {
  'src/server/boundary/browser/launch.ts': {
    kind: 'bare',
    reason: 'loadPlaywrightChromium imports playwright-core / @playwright/test by name',
  },
  'scripts/qa-ui-crawler.ts': {
    kind: 'bare',
    reason: 'loadPlaywright imports @playwright/test / playwright-core / playwright by name',
  },
  'tests/v4-tier-helpers.ts': {
    kind: 'callers',
    reason: 'loadV4Module(relPathFromRepoRoot): every caller passes a repo-path literal',
  },
  'scripts/run-static-checks.ts': {
    kind: 'registry',
    dirs: ['scripts', 'scripts/lib'],
    files: /^scripts\/(?:worker-gate|lib\/gate-[^/]+)\.sh$/,
    reason:
      'imports the spec scripts: registry static_check sites, or a caller-named spec (its own literal edge)',
  },
  'scripts/lib/clean-twin-bmc-registry.mts': {
    kind: 'scope',
    dirs: ['scripts/lib'],
    files: /^scripts\/lib\/clean-twin-bmc-family-[^/]+\.mts$/,
    reason: 'loadBmcFamilies imports every bounded-model-checker family module it lists',
  },
  'scripts/lib/algebraic-laws/runner.mts': {
    kind: 'scope',
    dirs: ['scripts/lib/algebraic-laws'],
    files: /\.law\.mts$/,
    reason: 'discoverLaws imports every *.law.mts module beside it',
  },
  'scripts/lib/clean-twin-mutator-registry.mts': {
    kind: 'scope',
    dirs: ['scripts/lib'],
    files: /^scripts\/lib\/clean-twin-mutators-[^/]+\.mts$/,
    reason:
      'discoverMutatorFamilies imports every clean-twin-mutators-*.mts family module beside it',
  },
  'scripts/lib/flash-dx-eval-discovery.mts': {
    kind: 'scope',
    dirs: ['scripts/lib/flash-decision-eval/scenarios'],
    files: /\.mts$/,
    reason:
      'discoverDecisionPoints imports every decision-point module of the dir the one committed spec names',
  },
  'tests/fixtures/micro-exercises/registry.ts': {
    kind: 'scope',
    dirs: ['tests/fixtures/micro-exercises'],
    files: /\/ex\d+-[^/]+\.ts$/,
    reason: 'discoverExercises imports every ex<N>-*.ts exercise of the one fixture dir',
  },
  'scripts/serve.ts': {
    kind: 'modules',
    dir: 'src',
    entries: ['server', 'router'],
    reason:
      'imports the build/server bundle vite ssr compiles from the start server entry + router (route tree)',
  },
  // `dirs` is a bare top-level name and `files` narrows it: a folder path here would make this module an observer of the
  // folder, so that a change in it picks every suite of the selector.
  'packages/cli/src/lab-vendor-catalog.mjs': {
    kind: 'scope',
    dirs: ['packages'],
    files: VENDOR_SERVICE,
    reason: 'loadVendorServices imports every .mjs file directly in the services folder',
  },
  'packages/cli/assets/emulate-compat/https-front.mjs': {
    kind: 'scope',
    dirs: ['packages'],
    files: VENDOR_SERVICE,
    reason: 'serviceHosts imports ./services/<name>.mjs of each running service',
  },
  'packages/cli/assets/emulate-compat/layer.mjs': {
    kind: 'scope',
    dirs: ['packages'],
    files: VENDOR_SERVICE,
    reason: 'serviceModule imports ./services/<name>.mjs; SERVICE_NAME refuses a name with a slash',
  },
  'packages/cli/assets/emulate-compat/keep/emulate-state.mjs': {
    kind: 'scope',
    dirs: ['tests'],
    files: /^tests\/fixtures\/(?:.*\/)?chunk-[^/]*\.js$/,
    reason:
      'imports chunk-*.js beside the entry of the Emulate it runs in: the npm package, or a stand-in among the fixtures',
  },
  'packages/cli/src/self-install.mjs': {
    kind: 'scope',
    dirs: ['packages'],
    files: /^packages\/cli\/src\/install-layout\.mjs$/,
    reason:
      'keptLauncher imports src/install-layout.mjs of the Kovo in ~/.kovo/cli: a release, or a copy of packages/cli',
  },
  // Directory keys (trailing `/`) cover every file below them: self-contained benchmark trees whose apps,
  // sites, solvers, module registries, and materialized copies only load modules inside the same tree.
  'benchmarks/realistic-bench/': {
    kind: 'scope',
    dirs: ['benchmarks/realistic-bench'],
    files: ANY_FILE,
    reason: 'self-contained benchmark tree (apps/sites/solvers/materialized copies)',
  },
  'scripts/lib/flash-gauntlet/': {
    kind: 'scope',
    dirs: ['scripts/lib/flash-gauntlet'],
    files: ANY_FILE,
    reason:
      'self-contained gauntlet tree: discoverCases imports cases/*.mts; serveRepoApp imports a generated tmp-dir app',
  },
  'tests/fixtures/multihop-compat/': {
    kind: 'scope',
    dirs: ['tests/fixtures/multihop-compat'],
    files: ANY_FILE,
    reason:
      'relocated multihop-saas fixture tree (grade.ts loadAppModule imports apps/<app>/index.ts)',
  },
}

/** Exact-file entry, else the longest directory-prefix (`dir/`) entry covering `file`. */
export function dynamicImportResolution(file: string): DynamicImportResolution | undefined {
  if (Object.hasOwn(DYNAMIC_IMPORT_RESOLUTIONS, file)) return DYNAMIC_IMPORT_RESOLUTIONS[file]
  for (let i = file.lastIndexOf('/'); i > 0; i = file.lastIndexOf('/', i - 1)) {
    const dir = file.slice(0, i + 1)
    if (Object.hasOwn(DYNAMIC_IMPORT_RESOLUTIONS, dir)) return DYNAMIC_IMPORT_RESOLUTIONS[dir]
  }
  return undefined
}

/**
 * The `registry` resolution's sources and the scripts their `static_check` sites name (every branch, see
 * `registryCheckScripts`). Throws (the graph then fails closed to FULL) on a missing registry or a site the scan
 * cannot bound.
 */
export function registryScripts(
  root: string,
  r: Extract<DynamicImportResolution, { kind: 'registry' }>,
): { sources: string[]; scripts: readonly string[] } {
  const sources = r.dirs
    .flatMap(d =>
      (existsSync(join(root, d)) ? readdirSync(join(root, d)) : []).map(n => `${d}/${n}`),
    )
    .filter(f => r.files.test(f))
    .sort()
  if (sources.length === 0) throw new Error(`static-check registry ${r.files} is missing`)
  const scan = registryCheckScripts(
    sources.map(file => ({ file, text: readFileSync(join(root, file), 'utf8') })),
  )
  if (scan.kind === 'unresolved')
    throw new Error(`static-check registry site cannot be bounded: ${scan.site}`)
  return { sources, scripts: scan.scripts }
}
