#!/usr/bin/env node
/**
 * The fast-test picker of the check before queueing and of the merge check. It runs the tests near the change:
 *
 *   selected = every changed or new test
 *            ∪ every test at most `NEAR_IMPORT_STEPS` steps from a changed file (`test-impact-links.mts` says what a step is)
 *            ∪ the tests that always run: a small fixed set and the repo rule tests (`test-impact-repo-guards.mts`)
 *            ∪ for a kernel change, the kernel tests (see `KernelChange`).
 *
 * Every fast test runs only when a change can alter how every test runs (`everyTestCause`), when the run is forced, or
 * when the import graph cannot be built. GitHub runs every test on `main` after each landing.
 *
 * Which tests a change can reach at any distance is another question (who broke this test?): `test-impact-reach.mts`.
 *
 * CLI:
 *   node scripts/lib/test-impact.ts --changed src/a.ts,src/b.ts [--root <dir>]
 *   node scripts/lib/test-impact.ts --base <sha>        # changed = base...HEAD + staged/unstaged/untracked
 *   printf 'src/a.ts\n' | node scripts/lib/test-impact.ts --changed-stdin
 * Prints one JSON `ImpactResult`; always exits 0 for a computed result (2 on usage errors).
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import { listFastTests } from './fast-test-inventory.mts'
import { fullGateForced } from './forced-full-gate.mts'
import {
  buildReverseEdges,
  isCodeFile,
  listCodeFiles,
  toPosixRel,
  type ImportGraph,
} from './test-impact-graph.ts'
import { editedKernelTest } from './test-impact-kernel-edit.mts'
import { NEAR_IMPORT_STEPS, walkLinks, type ChangeLinks } from './test-impact-links.mts'
import { kernelObservedFiles } from './test-impact-opaque.mts'
import { corpusCaseScope, corpusScopeReason, type ChangeBase } from './test-impact-parity-routes.ts'
import { dataFileRoute, everyTestCause, KERNEL_MANIFEST } from './test-impact-routes.mts'
import { createImportGraphSession, type ImportGraphSession } from './test-impact-session.ts'

export { listFastTests } from './fast-test-inventory.mts'
export {
  buildImportGraph,
  buildReverseEdges,
  dynamicImportResolution,
  isCodeFile,
  toPosixRel,
  type ImportGraph,
} from './test-impact-graph.ts'
export { dataFileRoute, KERNEL_MANIFEST } from './test-impact-routes.mts'
export type { ImportGraphSession } from './test-impact-session.ts'

type RepoGuardLister = typeof import('./test-impact-repo-guards.mts').repoGuardTests
/** The repo rule tests, loaded when asked for: that module imports `listFastTests` from here. */
const repoGuardTests = (root: string): ReturnType<RepoGuardLister> =>
  (
    createRequire(import.meta.url)('./test-impact-repo-guards.mts') as {
      repoGuardTests: RepoGuardLister
    }
  ).repoGuardTests(root)
/** One tree's import-graph + repo-guard memo (test-impact-session.ts); the tree must not change while held. */
export const importGraphSession = (): ImportGraphSession => createImportGraphSession(repoGuardTests)

export interface ImpactOptions {
  /** Environment consulted for `KOVO_GATE_FULL` (default `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>
  /** Import-graph + repo-guard scan memo shared by calls over one unchanged tree (default: a fresh session per call). */
  readonly graphs?: ImportGraphSession
  /**
   * The ref `changedFiles` were diffed against: tells an edited kernel test from a new one, and a new or edited parity case
   * by its own shard (default unknown: neither is told).
   */
  readonly changeBase?: ChangeBase
  /** A new or edited parity case counts as kernel data, never as a change to its own shard alone. */
  readonly wholeCorpus?: boolean
}

/**
 * What a diff does to the kernel: `file`: it touches a kernel file, a file that kernel code imports, or an older kernel
 * test (`editedKernelTest`), so every kernel test runs (`kernelTests`); `data`: only the kernel's manifest or parity data, so the kernel and parity suites run.
 */
type KernelChange =
  | { readonly kind: 'file'; readonly why: string }
  | { readonly kind: 'data'; readonly files: number }
  | { readonly kind: 'none' }

export interface ImpactResult {
  readonly mode: 'scoped' | 'full'
  readonly reason: string
  /** Sorted union of the always-on and the near tests (empty in FULL mode). */
  readonly selectedTests: string[]
  readonly alwaysOnTests: string[]
  /** The changed tests, the tests near a changed file and the suites its data route names. */
  readonly closureTests: string[]
  /** The changed files that lead to no fast test: only what always runs can notice them (empty in FULL mode). */
  readonly unlinkedFiles: string[]
  /** A changed file is a kernel file, one that kernel code imports, kernel data or an edited kernel test (FULL: false). */
  readonly kernelTouched: boolean
  readonly changedFiles: string[]
  readonly fastTestCount: number
  readonly scannedFiles: number
  readonly elapsedMs: number
}

/** The tests that always run, beside the repo rule tests. */
export const ALWAYS_ON_SPINE: ReadonlySet<string> = new Set([
  'tests/kernel-parity-pin.test.ts',
  'tests/tp-scenarios-parity.test.ts',
  'tests/path-parity.test.ts',
  'tests/sys-contract-canary.test.ts',
  'tests/finding-ledger.test.ts',
  'tests/verification-lead-lattice-and-admission.test.ts',
  'tests/sim/v9-cassette-replay.test.ts',
  'tests/sim/recall-default-on-replay.test.ts',
])
/** Confirmation-kernel source trees. */
export const KERNEL_DIRS: readonly string[] = ['src/server/kernel', 'src/server/proof-kernel']
/** The kernel and parity suites: what a change to the kernel's data runs. */
const KERNEL_SUITE_RE =
  /^tests\/(?:kernel-[^/]+|kernel-prop\/[^/]+|[^/]*parity[^/]*|arch-w0b-kernel-gov|arch-w4c1-kernel-purity)\.test\.ts$/
/** Kernel tests by name, beside the tagged ones and every test that imports a kernel file. */
const KERNEL_CORE_RE =
  /^tests\/(?:kernel-prop\/[^/]+|[^/]*(?:kernel|parity|contract|invariant|r305)[^/]*|verification-lead-lattice-and-admission)\.test\.ts$/

/** The kernel manifest's files (none without a manifest). Throws on a malformed one. */
export function kernelManifestFiles(root: string): ReadonlySet<string> {
  const path = resolve(root, KERNEL_MANIFEST)
  if (!existsSync(path)) return new Set()
  const { files } = JSON.parse(readFileSync(path, 'utf8')) as { files?: unknown }
  if (!Array.isArray(files)) throw new Error(`malformed ${KERNEL_MANIFEST}`)
  return new Set(files.filter((f): f is string => typeof f === 'string').map(f => f.trim()))
}

/** True for a confirmation-kernel file: in the manifest, or below a kernel folder. */
export const isKernelFile = (manifest: ReadonlySet<string>, f: string): boolean =>
  manifest.has(f) || KERNEL_DIRS.some(d => f.startsWith(`${d}/`))

/** The kernel's own code files: what the manifest lists and every code file below a kernel folder. */
const kernelCode = (root: string, manifest: ReadonlySet<string>): string[] =>
  [
    ...new Set([
      ...[...manifest].filter(isCodeFile),
      ...KERNEL_DIRS.filter(d => existsSync(resolve(root, d))).flatMap(d => listCodeFiles(root, d)),
    ]),
  ]
    .filter(f => existsSync(resolve(root, f)))
    .sort()

/** The links of the tree at `root` for `changed`, the same for every question about it, and the kernel's code files. */
export function linksFor(
  root: string,
  changed: readonly string[],
  graphs: ImportGraphSession,
): ChangeLinks & { readonly kernelFiles: readonly string[] } {
  const kernelFiles = kernelCode(root, kernelManifestFiles(root))
  const roots = [...new Set([...listFastTests(root).universe, ...kernelFiles])]
  return { ...graphs.links(root, roots, changed), kernelFiles }
}

/**
 * The kernel tests of `universe`: by name, by tag, and every test that imports a kernel file, itself or through a helper
 * below `tests/`.
 */
function kernelTests(
  root: string,
  graph: ImportGraph,
  universe: readonly string[],
  manifest: ReadonlySet<string>,
): ReadonlySet<string> {
  const { reverseImport } = buildReverseEdges(graph)
  const importers = new Set<string>()
  const stack = [...manifest]
  for (let f = stack.pop(); f !== undefined; f = stack.pop())
    for (const r of reverseImport.get(f) ?? [])
      if (r.startsWith('tests/') && !importers.has(r)) {
        importers.add(r)
        stack.push(r)
      }
  return new Set(
    universe.filter(
      t =>
        importers.has(t) ||
        KERNEL_SUITE_RE.test(t) ||
        KERNEL_CORE_RE.test(t) ||
        isKernelOrCriticalTestFile(t) ||
        parseTestFileTags(readFileSync(resolve(root, t), 'utf8')).kernel,
    ),
  )
}

/**
 * The fast tests to run for `changedFiles` (repo-relative POSIX paths). Never throws: an error while picking is a FULL
 * result.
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
  const full = (reason: string): ImpactResult => ({
    mode: 'full',
    reason,
    selectedTests: [],
    alwaysOnTests: [],
    closureTests: [],
    unlinkedFiles: [],
    kernelTouched: false,
    changedFiles: changed,
    fastTestCount,
    scannedFiles: 0,
    elapsedMs: Math.round(performance.now() - t0),
  })
  const env = opts.env ?? process.env
  if (fullGateForced(env))
    return full('forced full gate (KOVO_GATE_FULL=1 or KOVO_GATE_FORCE_FULL=1)')
  if (changed.length === 0) return full('empty changed-file list')
  const everyTest = everyTestCause(changed)
  if (everyTest !== undefined) return full(everyTest)
  try {
    const graphs = opts.graphs ?? importGraphSession()
    const { universe } = listFastTests(root, changed)
    fastTestCount = universe.length
    if (universe.length === 0) return full('no fast tests discovered')
    const fast = new Set(universe)
    const manifest = kernelManifestFiles(root)

    // New or edited parity cases alone run only the shards that own them.
    const base: ChangeBase = opts.changeBase ?? { kind: 'unknown' }
    const corpus = corpusCaseScope(
      root,
      changed,
      opts.wholeCorpus ? { kind: 'unknown' } : base,
      () => universe,
      f => {
        const route = dataFileRoute(f)
        return route?.mode === 'kernel-metadata' ? route.tests : []
      },
    )
    const cases = corpus.kind === 'case-scoped' ? corpus : undefined
    const routed = new Map<string, readonly string[]>()
    let kernelData = 0
    for (const f of changed) {
      const route = cases?.routes.get(f)?.route ?? dataFileRoute(f)
      if (route === undefined || route.mode === 'referrers') continue
      routed.set(
        f,
        route.tests.filter(t => fast.has(t)),
      )
      if (route.mode === 'kernel-metadata') kernelData++
    }
    const { graph, sure, kernelFiles } = linksFor(root, changed, graphs)
    const inKernel = kernelObservedFiles(graph, kernelFiles)
    const kernelFile = changed.find(f => isKernelFile(manifest, f) || inKernel(f))
    const kernelTest = kernelFile ? undefined : editedKernelTest(root, changed, base)
    const kernelWhy = kernelFile
      ? `kernel file ${kernelFile}`
      : kernelTest && `kernel test ${kernelTest}`
    const kernel: KernelChange = kernelWhy
      ? { kind: 'file', why: kernelWhy }
      : kernelData > 0
        ? { kind: 'data', files: kernelData }
        : { kind: 'none' }

    const near = walkLinks(sure, changed, NEAR_IMPORT_STEPS)
    const foreignShards = cases?.partitionedShards ?? new Set<string>()
    const closureTests = [
      ...new Set([...universe.filter(t => near.has(t)), ...[...routed.values()].flat()]),
    ]
      .filter(t => !foreignShards.has(t))
      .sort()

    const unlinkedFiles = changed.filter(
      f =>
        !routed.get(f)?.length &&
        ![...walkLinks(sure, [f], NEAR_IMPORT_STEPS).keys()].some(t => fast.has(t)),
    )

    const guards = graphs.guards(root)
    const repoGuards = new Set(guards.tests.filter(t => fast.has(t)))
    const core =
      kernel.kind === 'file' ? kernelTests(root, graph, universe, manifest) : new Set<string>()
    const alwaysOnTests = universe.filter(
      t =>
        repoGuards.has(t) ||
        ALWAYS_ON_SPINE.has(t) ||
        core.has(t) ||
        (kernel.kind === 'data' && KERNEL_SUITE_RE.test(t)),
    )
    // Cache traffic rides a stderr line, not `reason`: a selection (plan) stays byte-identical cold vs warm.
    process.stderr.write(
      `test-impact: repo-guards=${repoGuards.size} repo_guard_cache_hits=${guards.cache.hits} ` +
        `repo_guard_cache_misses=${guards.cache.misses}\n`,
    )
    const selectedTests = [...new Set([...alwaysOnTests, ...closureTests])].sort()
    const lane =
      kernel.kind === 'file'
        ? `kernel tests for ${kernel.why}, `
        : kernel.kind === 'data'
          ? `kernel suites for ${kernel.files} kernel data file(s), `
          : ''
    return {
      mode: 'scoped',
      reason:
        `${lane}near tests: ${selectedTests.length}/${universe.length} fast tests ` +
        `(${alwaysOnTests.length} always-on, ${closureTests.length} within ${NEAR_IMPORT_STEPS} import steps) ` +
        `for ${changed.length} changed file(s); repo-guards: ${repoGuards.size}` +
        corpusScopeReason(cases?.routes) +
        (unlinkedFiles.length > 0 ? `; no test is near ${unlinkedFiles.join(', ')}` : ''),
      selectedTests,
      alwaysOnTests,
      closureTests,
      unlinkedFiles,
      kernelTouched: kernel.kind !== 'none',
      changedFiles: changed,
      fastTestCount,
      scannedFiles: graph.forward.size,
      elapsedMs: Math.round(performance.now() - t0),
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    // Telemetry: an unreadable file must never widen the gate to FULL silently.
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
        `${JSON.stringify({ ...computeImpactedTests(root, []), reason: `cannot diff against base '${base}'` })}\n`,
      )
      return 0
    }
  }
  process.stdout.write(
    `${JSON.stringify(
      computeImpactedTests(
        root,
        files,
        base === null ? {} : { changeBase: { kind: 'git', ref: base } },
      ),
    )}\n`,
  )
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // After evaluation: the lazily `require`d URL/barrel folder imports this module, which must be evaluated by then.
  setImmediate(() => (process.exitCode = main(process.argv.slice(2))))
}
