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
 *   hop 1  a test that imports, spawns, path-references, or walks the directory of a changed file
 *   hop n  a test reaching a changed file through n - 1 intermediate modules
 *
 * It ranks tests by (hops, estimated duration, path). It always selects hop-0 tests, then fills a wall-clock
 * budget (`KOVO_PREFLIGHT_TEST_BUDGET_MS`, default 45 s) estimated from `scripts/fast-test-timings.json` / jobs.
 * Affected tests that do not fit are reported as `deferredTests` (truncation telemetry), never silently dropped.
 * Opaque-only reachability (tests reaching an unresolvable loader) is also left to the merge gate, which always
 * runs the authoritative selection. Preflight is advisory: the merge gate stays the authority.
 *
 * CLI (prints one JSON `PreflightTestSelection`; exit 0 on a computed result, 2 on usage errors):
 *   node scripts/lib/preflight-test-select.ts --changed a.ts,b.ts [--root <dir>] [--budget-ms N] [--jobs N]
 *   node scripts/lib/preflight-test-select.ts --base <sha>   # changed = base...HEAD + working tree
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  buildImportGraph,
  buildReverseEdges,
  changedFilesSince,
  listFastTests,
  toPosixRel,
} from './test-impact.ts'

export const DEFAULT_PREFLIGHT_TEST_BUDGET_MS = 45_000
const TIMINGS_SEED_REL = 'scripts/fast-test-timings.json'

export interface PreflightTestOptions {
  /** Estimated wall-clock budget for the selected suites (ms). */
  readonly budgetMs: number
  /** Parallel `node --test` jobs the runner will use (estimated wall = sum(durations) / jobs). */
  readonly jobs: number
  /** Expected suite duration (ms), normally `readExpectedTimings(repoRoot)`. */
  readonly expectedMs: (file: string) => number
}

export interface PreflightTestSelection {
  /** `scoped`: run `selectedTests`; `skip`: nothing affected; `error`: the graph could not be built. */
  readonly mode: 'scoped' | 'skip' | 'error'
  readonly reason: string
  /** Sorted by (hops, estimated ms, path). */
  readonly selectedTests: string[]
  /** Affected tests left to the merge gate because they did not fit the budget (same ordering). */
  readonly deferredTests: string[]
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
 * It takes the checked-in seed, then overlays the host timing history (`KOVO_FAST_TEST_TIMINGS`, default
 * `$XDG_CACHE_HOME/kovo/fast-test-timings.json`; `0`/`off` disables it). Unknown suites get the p90 estimate.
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
  const host =
    env.KOVO_FAST_TEST_TIMINGS?.trim() ||
    join(env.XDG_CACHE_HOME || join(homedir(), '.cache'), 'kovo', 'fast-test-timings.json')
  if (host !== '0' && host !== 'off') load(host)
  const sorted = [...known.values()].sort((a, b) => a - b)
  const unknownMs = sorted.length > 0 ? sorted[Math.floor(sorted.length * 0.9)]! : 1000
  return file => known.get(file) ?? unknownMs
}

/** Rank affected fast tests by reverse-graph distance and fill the wall-clock budget, nearest first. */
/**
 * Shortest reverse-edge distance from any of `changed` to every file that can observe it (imports, spawns,
 * path references, test-side directory walkers), plus the fast-test universe. Throws on graph errors.
 */
export function reverseReachHops(
  root: string,
  changed: readonly string[],
): { universe: string[]; hops: Map<string, number> } {
  const { universe } = listFastTests(root)
  const graph = buildImportGraph(root, universe)
  const { reverse } = buildReverseEdges(graph)
  // Breadth-first over reverse edges: `hops` is the shortest distance from any changed file.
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
    for (const file of frontier)
      for (const referrer of reverse.get(file) ?? []) visit(referrer, depth, next)
    // Test-side directory walkers (`join(ROOT, 'src', 'server')`) observe every file below that directory.
    if (depth === 1) {
      for (const [dir, referrers] of graph.dirRefs) {
        if (changed.some(f => f.startsWith(`${dir}/`))) for (const r of referrers) visit(r, 1, next)
      }
    }
    frontier = next
  }
  return { universe, hops }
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
    const { universe, hops } = reverseReachHops(root, changed)
    fastTestCount = universe.length
    const estMs = opts.expectedMs
    const affected = universe
      .filter(t => hops.has(t))
      .sort((a, b) => hops.get(a)! - hops.get(b)! || estMs(a) - estMs(b) || a.localeCompare(b))
    if (affected.length === 0) {
      return result(
        'skip',
        `no fast test reaches the ${changed.length} changed file(s) through the import graph`,
      )
    }
    const selectedTests: string[] = []
    const deferredTests: string[] = []
    let totalMs = 0
    for (const t of affected) {
      if (hops.get(t) === 0 || (totalMs + estMs(t)) / jobs <= opts.budgetMs) {
        selectedTests.push(t)
        totalMs += estMs(t)
      } else deferredTests.push(t)
    }
    const hopsByTest: Record<string, number> = {}
    for (const t of affected) hopsByTest[t] = hops.get(t)!
    const maxHop = hops.get(selectedTests[selectedTests.length - 1]!)!
    const estimatedWallMs = Math.round(totalMs / jobs)
    return result(
      'scoped',
      `preflight-affected: ${selectedTests.length}/${affected.length} affected fast tests selected (hops<=${maxHop}), ` +
        `${deferredTests.length} deferred to the merge gate (est ${(estimatedWallMs / 1000).toFixed(1)}s / budget ` +
        `${(opts.budgetMs / 1000).toFixed(0)}s @ ${jobs} jobs) for ${changed.length} changed file(s)`,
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
 * Parallel jobs `scripts/run-fast-tests.sh` will use: `KOVO_FAST_TEST_JOBS`, else the runner's adaptive default
 * (`scripts/run-fast-tests.mjs --print-adaptive-concurrency`), else the runner's own fallback of 8.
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

/** `worker-gate.sh --preflight` entry: env-resolved budget, runner job count, and runner timing model. */
export function selectGatePreflightTests(
  root: string,
  changedFiles: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): PreflightTestSelection {
  return selectPreflightTests(root, changedFiles, {
    budgetMs: preflightBudgetMs(env),
    jobs: resolveFastTestJobs(root, env),
    expectedMs: readExpectedTimings(root, env),
  })
}

function main(argv: readonly string[]): number {
  let root = process.cwd()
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
  const selection = selectPreflightTests(root, files, {
    budgetMs: budgetMs ?? preflightBudgetMs(),
    jobs: jobs ?? resolveFastTestJobs(root),
    expectedMs: readExpectedTimings(root),
  })
  process.stdout.write(`${JSON.stringify(selection)}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = main(process.argv.slice(2))
}
