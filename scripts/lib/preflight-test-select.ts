#!/usr/bin/env node
/**
 * Worker-preflight affected-test selector (`scripts/worker-gate.sh --preflight`).
 *
 * Moves the fast behavioural suites that most often bounce on the serial merge lock into the parallel worker
 * preflight. It reuses the reverse-import graph of `scripts/lib/test-impact.ts`, with one difference. The
 * authoritative merge-gate selector fails closed to FULL: on kernel, `scripts/**`, or hub diffs, or when an opaque
 * loader is present. This selector never does. It ranks each affected fast test by its shortest reverse-edge
 * distance (hops) from a changed file:
 *
 *   hop 0  a changed fast test itself
 *   hop 1  a test that imports, spawns, path-references, or walks the directory of a changed file, a runtime
 *          loader naming an ancestor directory of a changed data file, or a guard suite `dataFileRoute`
 *          registers for a changed `scripts/*.json` or parity corpus/pin JSON
 *   hop n  a test reaching a changed file through n - 1 intermediate modules
 *
 * Deleted changed files are ghost graph nodes, so every file still naming one is ranked from it.
 *
 * Only the concrete impact closure is ranked: changed fast tests, transitive reverse importers, path references
 * naming a changed file of any extension (spawned scripts and `.sh` entrypoints, source readers) or a changed code
 * file through n - 1 intermediates, registered `dataFileRoute` guard suites, and the importers of runtime loaders of
 * a changed data file. An observer edge is a dependency: a direct path observer of a changed file (hop 1 via a
 * `path` edge) is, like hop 0, never budgeted. Coarse test-side directory-literal walkers stay counted in `reason`
 * and left to the merge gate, which always runs the authoritative selection (the pre-enqueue floor matches the
 * guard scan's precise walk roots by containment). Mandatory invariants are pinned at priority 0 (never deferred):
 * the kernel parity pin on any confirmation-kernel diff, and the contract canary on contract/engine/verify/CLI diffs.
 *
 * It ranks the closure by (hops, estimated duration, path). It always selects hop-0, direct path observers and
 * mandatory tests and recorded gate failures (a test the merge train already saw fail for a change overlapping this
 * diff, `gate-failure-history.mts`; never deferred, counted as `promoted` in the reason). A test that failed the
 * merge gates of two or more other streams in the last 24 hours is promoted the same way when this change can affect it:
 * it is in the closure, observes a changed file through a directory walk or non-code path, or is a repo-wide guard the
 * merge gate always runs. One that failed a single other stream is budgeted, ahead of the other suites at its hop
 * distance (a repo-wide guard outside the graph walks the changed file itself: hop 1). The rest fills a wall-clock budget (`KOVO_PREFLIGHT_TEST_BUDGET_MS`, default 45 s) estimated from
 * `scripts/fast-test-timings.json` / jobs. Closure tests that do not fit are reported as `deferredTests` (truncation telemetry), never silently
 * dropped. Opaque-only reachability (tests reaching an unresolvable loader) is also left to the merge gate.
 * Preflight is advisory: the merge gate stays the authority.
 *
 * CLI (prints one JSON `PreflightTestSelection`; exit 0 on a computed result, 2 on usage errors):
 *   node scripts/lib/preflight-test-select.ts --changed a.ts,b.ts [--root <dir>] [--budget-ms N] [--jobs N]
 *   node scripts/lib/preflight-test-select.ts --base <sha>   # changed = base...HEAD + working tree
 *   ... --pre-enqueue   # also every scoped `selectPreEnqueueTests` suite (worker-self-check.sh; `withPreEnqueueTests`)
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { liveTimingsLocation, readLiveTimings } from './fast-test-timings-live.mts'
import {
  promotableGateFailures,
  readGateFailureHistory,
  type GateFailureHistory,
} from './gate-failure-history.mts'
import {
  buildImportGraph,
  buildReverseEdges,
  changedFilesSince,
  computeImpactedTests,
  dataFileRoute,
  dataReaders,
  importGraphSession,
  isCodeFile,
  listFastTests,
  toPosixRel,
  type ImpactOptions,
} from './test-impact.ts'

export const DEFAULT_PREFLIGHT_TEST_BUDGET_MS = 45_000
/** Invariant suites pinned at priority 0 whenever a changed file matches their trigger. */
const KERNEL_TRIGGER = /^src\/server\/(?:proof-)?kernel\//
const MANDATORY_SUITES: ReadonlyArray<{ readonly test: string; readonly trigger: RegExp }> = [
  { test: 'tests/kernel-parity-pin.test.ts', trigger: KERNEL_TRIGGER },
  // The TP scenario recall floor (C103): an FP-tightening kernel edit must not drop an `active` TP scenario.
  { test: 'tests/tp-scenarios-parity.test.ts', trigger: KERNEL_TRIGGER },
  {
    test: 'tests/sys-contract-canary.test.ts',
    trigger:
      /^(?:src\/server\/(?:engine|verify|app\/cli)\/|src\/shared\/agent-contract\/|packages\/cli\/|scripts\/cli\.ts$)/,
  },
]
const TIMINGS_SEED_REL = 'scripts/fast-test-timings.json'
// These composition roots aggregate otherwise independent areas. Their own edits still reach their callers.
const COMPOSITION_ROOTS = new Set([
  'scripts/run-static-checks.ts',
  'scripts/serve.ts',
  'src/server/app/in-process-execution-seam.ts',
  'src/server/execution.ts',
  'src/server/orchestration/run-session.ts',
  'src/server/orchestration/run-session-turn-sources.ts',
])
const BARREL_OR_PORT_RE = /\/(?:index|(?:[^/]+-)?ports?)\.[cm]?[jt]sx?$/
const BUILD_INPUTS = [
  /^(?:(?:worker|packages\/[^/]+)\/)?(?:package(?:-lock)?\.json|tsconfig[^/]*\.json|Dockerfile[^/]*|\.dockerignore|\.npmrc)$/,
  /^(?:vite\.config\.[^/]+|docker-compose\.yml|\.github\/workflows\/release\.yml)$/,
  /^(?:packages\/cli\/(?:assets|bin|src)|src\/server\/app\/cli)\//,
  /^scripts\/(?:cli\.ts|serve\.ts|worker-source-hash\.sh)$/,
  /^scripts\/(?:.*\/)?(?:build|bundle|pack(?:age|aging)?|publish)[./-]/,
]
const BUILD_SUITE_PATH_RE = /^tests\/(?:ui\/|ux-|ui-|e2e-)/
const BUILD_SUITE_TEXT = [
  /\bbuild\/(?:server|client)\b|['"]build['"]\s*,\s*['"](?:server|client)['"]/,
  /\bnpm\s+(?:run\s+build|pack)\b|['"]run['"]\s*,\s*['"]build['"]/,
]

/** True when `changed` touches a build input: every build-artifact consumer in the fast inventory then runs. */
export const touchesBuildInput = (changed: readonly string[]): boolean =>
  changed.some(file => BUILD_INPUTS.some(re => re.test(file)))

/**
 * True when the fast suite `file` may consume a build artifact (`build/server`, `npm run build`, UI / e2e suites).
 * It decides only whether the check builds the bundle first (`pre-enqueue-tree-check.mts`), never whether it runs.
 */
export function needsBuild(root: string, file: string): boolean {
  if (BUILD_SUITE_PATH_RE.test(file)) return true
  const text = readFileSync(resolve(root, file), 'utf8')
  return BUILD_SUITE_TEXT.some(re => re.test(text))
}

/** The production server bundle a build-artifact consumer reads. */
export const PRODUCTION_BUNDLE = 'build/server/server.js'

/** True when `root` lacks the production bundle and a file of `tests` may consume it: build it before they run. */
export const bundleMissingFor = (root: string, tests: readonly string[]): boolean =>
  !existsSync(resolve(root, PRODUCTION_BUNDLE)) &&
  tests.some(t => existsSync(resolve(root, t)) && needsBuild(root, t))

/** Select suites for the advisory enqueue check: the graph selection, plus every build consumer when a build input changed. */
export function selectPreEnqueueTests(
  root: string,
  changedFiles: readonly string[],
  env: Readonly<Record<string, string | undefined>> = {},
  impactOpts: Pick<ImpactOptions, 'maxClosureRatio' | 'graphs'> = {},
): { tests: string[]; selection: string } {
  const impact = computeImpactedTests(root, changedFiles, {
    ...impactOpts,
    env,
    preEnqueue: {
      blocksIndirectImpact: file => COMPOSITION_ROOTS.has(file) || BARREL_OR_PORT_RE.test(file),
    },
  })
  const changed = impact.changedFiles
  const buildTouched = touchesBuildInput(changed)
  const candidates =
    impact.mode === 'full' || buildTouched
      ? listFastTests(root, changed).universe
      : impact.selectedTests
  const impacted = new Set(impact.selectedTests)
  const tests = candidates.filter(
    file =>
      impact.mode === 'full' || impacted.has(file) || (buildTouched && needsBuild(root, file)),
  )
  return { tests, selection: `${impact.mode}: ${impact.reason}` }
}

export interface PreflightTestOptions {
  /** Estimated wall-clock budget for the selected suites (ms). */
  readonly budgetMs: number
  /** Parallel `node --test` jobs the runner will use (estimated wall = sum(durations) / jobs). */
  readonly jobs: number
  /** Expected suite duration (ms), normally `readExpectedTimings(repoRoot)`. */
  readonly expectedMs: (file: string) => number
  /** Merge-gate failures already recorded: read from this host's train state, sent by the coordinator, or none. */
  readonly gateFailures: GateFailureHistory
}

export interface PreflightTestSelection {
  /** `scoped`: run `selectedTests`; `skip`: nothing affected; `error`: the graph could not be built. */
  readonly mode: 'scoped' | 'skip' | 'error'
  readonly reason: string
  /** Mandatory invariants first, then the concrete closure sorted by (hops, estimated ms, path). */
  readonly selectedTests: string[]
  /** Affected tests left to the merge gate because they did not fit the budget (same ordering). */
  readonly deferredTests: string[]
  /** Concrete-closure distance of every selected / deferred test (a mandatory or promoted suite outside the closure ranks at 0). */
  readonly hopsByTest: Record<string, number>
  readonly estimatedWallMs: number
  readonly budgetMs: number
  readonly jobs: number
  readonly changedFiles: string[]
  readonly fastTestCount: number
  readonly elapsedMs: number
}

/**
 * Expected per-suite durations, using the same model as the runner's LPT scheduler (`scripts/run-fast-tests.sh`).
 * It takes the checked-in seed, then overlays the host's live EMA overlay (`fast-test-timings-live.mts`:
 * `KOVO_FAST_TEST_TIMINGS`, default `$XDG_CACHE_HOME/kovo/fast-test-timings-live.json`; `0`/`off` disables it).
 * Unknown suites get the p90 estimate.
 */
export function readExpectedTimings(
  root: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): (file: string) => number {
  const known = new Map<string, number>()
  const load = (path: string): void => {
    if (!existsSync(path)) return
    const files =
      (JSON.parse(readFileSync(path, 'utf8')) as { files?: Record<string, unknown> }).files ?? {}
    for (const [file, ms] of Object.entries(files))
      if (typeof ms === 'number' && Number.isFinite(ms) && ms >= 0) known.set(file, ms)
  }
  load(resolve(root, TIMINGS_SEED_REL))
  const live = liveTimingsLocation(env)
  if (live.kind === 'enabled')
    for (const [file, ms] of readLiveTimings(live.path).files) known.set(file, ms)
  const sorted = [...known.values()].sort((a, b) => a - b)
  const unknownMs = sorted.length > 0 ? sorted[Math.floor(sorted.length * 0.9)]! : 1000
  return file => known.get(file) ?? unknownMs
}

type Graph = ReturnType<typeof buildImportGraph>

/** Breadth-first shortest distance over `referrers`; `depthOne` adds observers that sit one hop from `changed`. */
function shortestHops(
  changed: readonly string[],
  referrers: ReadonlyMap<string, readonly string[]>,
  depthOne: () => Iterable<string>,
): Map<string, number> {
  const hops = new Map<string, number>()
  const visit = (file: string, depth: number, into: string[]): void => {
    if (hops.has(file)) return
    hops.set(file, depth)
    into.push(file)
  }
  let frontier: string[] = []
  for (const f of changed) visit(f, 0, frontier)
  for (let depth = 1; frontier.length > 0; depth += 1) {
    const next: string[] = []
    for (const file of frontier) for (const r of referrers.get(file) ?? []) visit(r, depth, next)
    if (depth === 1) for (const r of depthOne()) visit(r, 1, next)
    frontier = next
  }
  return hops
}

/**
 * Routed guard suites of changed data files, the readers of a `referrers`-routed JSON (test-impact `dataReaders`),
 * and runtime loaders naming an ancestor directory of a changed data file.
 */
function dataObservers(graph: Graph, changed: readonly string[]): string[] {
  const out: string[] = []
  const readerJson: string[] = []
  for (const f of changed) {
    const route = dataFileRoute(f)
    if (route?.mode === 'scoped' || route?.mode === 'kernel-metadata') out.push(...route.tests)
    if (route?.mode === 'referrers') readerJson.push(f)
  }
  if (readerJson.length > 0) {
    const { reverse } = buildReverseEdges(graph)
    for (const f of readerJson) out.push(...dataReaders(graph, reverse, f))
  }
  for (const [dir, loaders] of graph.runtimeDirRefs)
    if (changed.some(f => !isCodeFile(f) && f.startsWith(`${dir}/`))) out.push(...loaders)
  return out
}

function reachGraph(
  root: string,
  changed: readonly string[],
): { universe: string[]; graph: Graph } {
  const { universe } = listFastTests(root)
  const ghosts = new Set(changed.filter(f => !existsSync(resolve(root, f))))
  return { universe, graph: buildImportGraph(root, universe, false, ghosts) }
}

/**
 * Shortest reverse-edge distance from any of `changed` to every file that can observe it (imports, spawns,
 * path references, test-side directory walkers), plus the fast-test universe. Throws on graph errors.
 */
export function reverseReachHops(
  root: string,
  changed: readonly string[],
): { universe: string[]; hops: Map<string, number> } {
  const { universe, graph } = reachGraph(root, changed)
  return { universe, hops: observerHops(graph, changed) }
}

function observerHops(graph: Graph, changed: readonly string[]): Map<string, number> {
  // Test-side directory walkers (`join(ROOT, 'src', 'server')`) observe every file below that directory.
  return shortestHops(changed, buildReverseEdges(graph).reverse, () => [
    ...dataObservers(graph, changed),
    ...[...graph.dirRefs]
      .filter(([dir]) => changed.some(f => f.startsWith(`${dir}/`)))
      .flatMap(([, referrers]) => [...referrers]),
  ])
}

/**
 * The concrete impact closure: import edges, path edges naming a code file (spawned scripts, source readers) or a
 * changed file of any extension (an observer edge is a dependency), and data observers. Directory-literal walkers
 * and path literals naming an unchanged non-code file stay out.
 */
function concreteHops(graph: Graph, changed: readonly string[]): Map<string, number> {
  const changedSet = new Set(changed)
  const referrers = new Map<string, string[]>()
  for (const [from, tos] of graph.forward)
    for (const [to, kind] of tos) {
      if (kind !== 'import' && !isCodeFile(to) && !changedSet.has(to)) continue
      let list = referrers.get(to)
      if (!list) referrers.set(to, (list = []))
      list.push(from)
    }
  return shortestHops(changed, referrers, () => dataObservers(graph, changed))
}

/**
 * `worker-gate.sh` scripts-only lane: every fast suite that observes a changed `scripts/**` file through the
 * reverse graph, transitively (a suite spawning `scripts/a.mjs` that spawns the changed `scripts/b.mjs` counts).
 * Throws on graph errors so the caller fails closed to the full lane.
 */
export function scriptReferenceTests(root: string, changedScripts: readonly string[]): string[] {
  const { universe, hops } = reverseReachHops(resolve(root), changedScripts.map(toPosixRel))
  return universe.filter(t => hops.has(t))
}

export function selectPreflightTests(
  repoRoot: string,
  changedFiles: readonly string[],
  opts: PreflightTestOptions,
): PreflightTestSelection {
  const t0 = performance.now()
  const root = resolve(repoRoot)
  const changed = [...new Set(changedFiles.map(toPosixRel).filter(Boolean))].sort()
  const jobs = Math.max(1, Math.floor(opts.jobs))
  let fastTestCount = 0
  const result = (
    mode: PreflightTestSelection['mode'],
    reason: string,
    extra: Partial<PreflightTestSelection> = {},
  ): PreflightTestSelection => ({
    mode,
    reason,
    selectedTests: [],
    deferredTests: [],
    hopsByTest: {},
    estimatedWallMs: 0,
    budgetMs: opts.budgetMs,
    jobs,
    changedFiles: changed,
    fastTestCount,
    ...extra,
    elapsedMs: Math.round(performance.now() - t0),
  })
  if (changed.length === 0) return result('skip', 'empty changed-file list')
  try {
    const { universe, graph } = reachGraph(root, changed)
    fastTestCount = universe.length
    const inUniverse = new Set(universe)
    const estMs = opts.expectedMs
    const hops = concreteHops(graph, changed)
    const observed = observerHops(graph, changed)
    const pins = MANDATORY_SUITES.filter(
      m => inUniverse.has(m.test) && changed.some(f => m.trigger.test(f)),
    ).map(m => m.test)
    // Recorded gate failures of an overlapping change: must-run like a mandatory pin (outside the budget).
    const recorded = promotableGateFailures(opts.gateFailures, changed)
    const promoted = recorded.overlap.filter(t => inUniverse.has(t) && !pins.includes(t))
    const isCandidate = (t: string) =>
      inUniverse.has(t) && !pins.includes(t) && !promoted.includes(t)
    const recent = recorded.recent.filter(isCandidate)
    const once = recorded.recentOnce.filter(isCandidate)
    // The repo-guard scan runs only for a recent failure the import graph does not already reach.
    const isReached = (t: string) => hops.has(t) || observed.has(t)
    const guards = new Set(
      [...recent, ...once].every(isReached) ? [] : importGraphSession().guards(root).tests,
    )
    const promotedRecent = recent.filter(t => isReached(t) || guards.has(t))
    const budgetedRecent = new Set(once.filter(t => isReached(t) || guards.has(t)))
    const mandatory = [...pins, ...promoted, ...promotedRecent]
    const pinned = new Set(mandatory)
    const rankHops = (t: string): number => hops.get(t) ?? observed.get(t) ?? 1
    const closure = universe
      .filter(t => (hops.has(t) || budgetedRecent.has(t)) && !pinned.has(t))
      .sort(
        (a, b) =>
          rankHops(a) - rankHops(b) ||
          Number(budgetedRecent.has(b)) - Number(budgetedRecent.has(a)) ||
          estMs(a) - estMs(b) ||
          a.localeCompare(b),
      )
    const ranked = new Set([...mandatory, ...closure])
    const indirect = universe.filter(t => observed.has(t) && !hops.has(t) && !ranked.has(t)).length
    const indirectNote = `${indirect} indirect (directory-walk / non-code path) observer(s) left to the merge gate`
    // Direct path observers of a changed file (a spawned `.sh`, a source reader) run outside the budget, like hop 0.
    const changedSet = new Set(changed)
    const pathObservers = new Set(
      universe.filter(t =>
        [...(graph.forward.get(t) ?? [])].some(
          ([to, kind]) => kind !== 'import' && changedSet.has(to),
        ),
      ),
    )
    if (closure.length === 0 && mandatory.length === 0) {
      return result(
        'skip',
        `no fast test is in the concrete impact closure of the ${changed.length} changed file(s); ${indirectNote}`,
      )
    }
    const selectedTests: string[] = []
    const deferredTests: string[] = []
    let totalMs = 0
    // A promoted suite runs outside the budget: its time never pushes a closure suite out of the fill.
    const offBudget = new Set([...promoted, ...promotedRecent])
    let promotedMs = 0
    for (const t of [...mandatory, ...closure]) {
      const unbudgeted = pinned.has(t) || hops.get(t) === 0 || pathObservers.has(t)
      if (unbudgeted || (totalMs - promotedMs + estMs(t)) / jobs <= opts.budgetMs) {
        selectedTests.push(t)
        totalMs += estMs(t)
        if (offBudget.has(t)) promotedMs += estMs(t)
      } else deferredTests.push(t)
    }
    const hopsByTest: Record<string, number> = {}
    for (const t of mandatory) hopsByTest[t] = hops.get(t) ?? 0
    for (const t of closure) hopsByTest[t] = rankHops(t)
    const maxHop = Math.max(...selectedTests.map(t => hopsByTest[t]!))
    const estimatedWallMs = Math.round(totalMs / jobs)
    const pinNote = pins.length ? `, mandatory: ${pins.join(', ')}` : ''
    const { unreadable } = recorded
    const promotedNote =
      `; ${promoted.length} promoted from recorded gate failures, ` +
      `${promotedRecent.length} must-run from recent failures of 2+ other branches, ` +
      `${selectedTests.filter(t => budgetedRecent.has(t)).length}/${budgetedRecent.size} budgeted from recent ` +
      `failures of 1 other branch selected` +
      (unreadable ? ` (${unreadable} unreadable record(s))` : '')
    return result(
      'scoped',
      `preflight-affected: ${selectedTests.length}/${selectedTests.length + deferredTests.length} affected fast tests ` +
        `selected (hops<=${maxHop}${pinNote}), ${deferredTests.length} deferred to the merge gate (est ` +
        `${(estimatedWallMs / 1000).toFixed(1)}s / budget ${(opts.budgetMs / 1000).toFixed(0)}s @ ${jobs} jobs) for ` +
        `${changed.length} changed file(s); ${indirectNote}${promotedNote}`,
      { selectedTests, deferredTests, hopsByTest, estimatedWallMs },
    )
  } catch (err) {
    return result(
      'error',
      `preflight test graph error: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
}

/** Budget from `KOVO_PREFLIGHT_TEST_BUDGET_MS` (positive integer ms), else the default. */
export function preflightBudgetMs(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number {
  const raw = env.KOVO_PREFLIGHT_TEST_BUDGET_MS?.trim()
  if (!raw) return DEFAULT_PREFLIGHT_TEST_BUDGET_MS
  if (!/^[1-9][0-9]*$/.test(raw))
    throw new Error(`KOVO_PREFLIGHT_TEST_BUDGET_MS must be a positive integer (got '${raw}')`)
  return Number(raw)
}

/**
 * Fixed width of a selection estimate or a pool without live sizing: `KOVO_FAST_TEST_JOBS`, else the load-aware
 * `scripts/run-fast-tests.mjs --print-adaptive-concurrency`, else 8. Deliberately not the ceiling of a live
 * `scripts/run-fast-tests.sh` run (`--print-live-ceiling`): that is an upper bound, and estimating with it would change
 * which tests the preflight budget selects.
 */
export function resolveFastTestJobs(
  root: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
): number {
  const isJobs = (v: string | undefined): v is string =>
    v !== undefined && /^[1-9][0-9]*$/.test(v.trim())
  if (isJobs(env.KOVO_FAST_TEST_JOBS)) return Math.min(48, Number(env.KOVO_FAST_TEST_JOBS))
  const r = spawnSync(
    process.execPath,
    [resolve(root, 'scripts/run-fast-tests.mjs'), '--print-adaptive-concurrency'],
    { encoding: 'utf8' },
  )
  const adaptive = r.status === 0 ? r.stdout.trim() : undefined
  return isJobs(adaptive) ? Math.min(48, Number(adaptive)) : 8
}

/** `worker-gate.sh --preflight` / pre-enqueue entry: env-resolved budget, runner job count, runner timing model, and
 *  the caller's recorded gate failures (`GateFailureHistory`). */
export function selectGatePreflightTests(
  root: string,
  changedFiles: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
  gateFailures: GateFailureHistory,
): PreflightTestSelection {
  return selectPreflightTests(root, changedFiles, {
    budgetMs: preflightBudgetMs(env),
    jobs: resolveFastTestJobs(root, env),
    expectedMs: readExpectedTimings(root, env),
    gateFailures,
  })
}

/**
 * The worker self-check selection (`worker-self-check.sh` -> `--pre-enqueue`): the budgeted preflight closure plus,
 * when the enqueue selection is scoped, EVERY suite `selectPreEnqueueTests` will run on the branch (never budgeted),
 * so a local run fails on exactly the impacted suites that would bounce the pre-enqueue check. A FULL enqueue
 * selection (the whole fast inventory) stays sharded on the pool: only the budgeted closure runs locally and the
 * deferred list is printed (truncation telemetry).
 */
export function withPreEnqueueTests(
  preflight: PreflightTestSelection,
  enqueue: { readonly tests: readonly string[]; readonly selection: string },
): PreflightTestSelection {
  if (preflight.mode === 'error' || !enqueue.selection.startsWith('scoped:')) return preflight
  const selectedTests = [...new Set([...preflight.selectedTests, ...enqueue.tests])]
  const chosen = new Set(selectedTests)
  return {
    ...preflight,
    mode: selectedTests.length ? 'scoped' : preflight.mode,
    reason: `${preflight.reason}; pre-enqueue impacted suites: ${enqueue.tests.length} (${enqueue.selection})`,
    selectedTests,
    deferredTests: preflight.deferredTests.filter(t => !chosen.has(t)),
  }
}

function main(argv: readonly string[]): number {
  let root = process.cwd()
  let preEnqueue = false
  let changed: string[] = []
  let base: string | null = null
  let budgetMs: number | null = null
  let jobs: number | null = null
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const val = (): string => {
      const v = argv[++i]
      if (v === undefined) throw new Error(`${a} requires a value`)
      return v
    }
    if (a === '--root') root = val()
    else if (a === '--changed') changed = [...changed, ...val().split(',')]
    else if (a === '--base') base = val()
    else if (a === '--budget-ms') budgetMs = Number(val())
    else if (a === '--jobs') jobs = Number(val())
    else if (a === '--pre-enqueue') preEnqueue = true
    else {
      process.stderr.write(`preflight-test-select: unknown option ${a}\n`)
      return 2
    }
  }
  if (changed.length === 0 && base === null) {
    process.stderr.write('preflight-test-select: pass --changed <files> or --base <sha>\n')
    return 2
  }
  if (
    (jobs !== null && !(Number.isInteger(jobs) && jobs >= 1)) ||
    (budgetMs !== null && !(budgetMs > 0))
  ) {
    process.stderr.write('preflight-test-select: --jobs and --budget-ms must be positive numbers\n')
    return 2
  }
  const files = base === null ? changed : [...changed, ...changedFilesSince(root, base)]
  const preflight = selectPreflightTests(root, files, {
    budgetMs: budgetMs ?? preflightBudgetMs(),
    jobs: jobs ?? resolveFastTestJobs(root),
    expectedMs: readExpectedTimings(root),
    gateFailures: readGateFailureHistory(root, process.env),
  })
  const selection = preEnqueue
    ? withPreEnqueueTests(preflight, selectPreEnqueueTests(root, files, process.env))
    : preflight
  process.stdout.write(`${JSON.stringify(selection)}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // After this module finishes evaluating: the repo-guard scan `require`s a module that imports this one.
  setImmediate(() => {
    process.exitCode = main(process.argv.slice(2))
  })
}
