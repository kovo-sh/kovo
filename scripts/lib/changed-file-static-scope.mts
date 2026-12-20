/**
 * Changed-files-only scope planner for `scripts/run-static-checks.ts --changed-only --base <ref>`
 * (THROUGHPUT-10X-LAYER2: c).
 *
 * Every static check is classified as either:
 *   - file-local: its verdict is a pure per-file function of the `.ts`/`.mts` files under its declared scan scope plus
 *     its committed baseline/manifest (all under `scripts/`). When no changed source file falls inside that scope,
 *     re-running it over the untouched tree reproduces the base verdict, so a worker run skips it.
 *   - global: anything reading an import/type graph (`check-unwired`, `check-layer-boundaries`,
 *     `gen-kernel-manifest`, `file-scc`, the typechecker-backed `check-strict-scope`) and EVERY unclassified check.
 *     Global checks always run full-repo.
 *
 * Fail closed to a full-repo scan (no check is skipped) when the changed set cannot be listed, or when it touches any
 * script (`scripts/**`, which holds every check, baseline and ledger), any `.json` (baselines, tsconfig, lockfiles),
 * any `path-moves*` ledger, or any `tsconfig*`. The merged-tree gate never uses this mode: it stays full-repo.
 *
 * Declared input scope ({@link scopedSkipVerdict}, gate + pre-enqueue + worker runs): a check that spawns whole-engine
 * children (`check-test-signal`) declares its module roots plus the data prefixes its import closure cannot see. When
 * no changed path since the merge-base falls in that closure or under those prefixes, main's gated verdict stands and
 * the check exits 0 without running. Any doubt (unlistable or empty changed set, a closure walk error) runs it.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basename, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { foldInfraVerdict, verdictExitsReading } from './merge-infra-verdict.mts'
import { moduleClosure } from './static-check-file-cache.mts'

/** Hard wall clock for each `git` call that lists the changed set (a hung git fails closed to full-repo). */
const GIT_LIST_TIMEOUT_MS = 30_000

/** A file-local check's scan scope: repo-relative path prefixes, or the kernel-manifest file list. */
export type FileLocalScope =
  | { kind: 'prefixes'; prefixes: readonly string[] }
  | { kind: 'kernel-manifest' }

export type StaticCheckClass =
  | { kind: 'file-local'; scope: FileLocalScope }
  | { kind: 'global'; reason: string }

const SRC_SERVER: FileLocalScope = { kind: 'prefixes', prefixes: ['src/server/'] }

/** Check id (script basename, `specId`) -> scan scope, read from each check's own header contract. */
const FILE_LOCAL_SCOPES: ReadonlyMap<string, FileLocalScope> = new Map<string, FileLocalScope>([
  ['check-no-semantic-regex', SRC_SERVER],
  ['check-no-arbitrary-caps', { kind: 'prefixes', prefixes: ['src/server/', 'scripts/'] }],
  ['check-bl-heuristic-ratchet', SRC_SERVER],
  ['check-status-literals', { kind: 'kernel-manifest' }],
])

/** Checks that read a cross-file graph; listed so the classification is explicit, not just the default. */
const GLOBAL_GRAPH_CHECKS: ReadonlyMap<string, string> = new Map([
  ['check-unwired', 'import graph'],
  ['check-layer-boundaries', 'layer DAG'],
  ['gen-kernel-manifest', 'kernel reachability closure'],
  ['file-scc', 'file SCC graph'],
  [
    'check-strict-scope',
    'type-checker closure (an imported type change surfaces in an unchanged file)',
  ],
])

export function classifyStaticCheck(id: string): StaticCheckClass {
  const scope = FILE_LOCAL_SCOPES.get(id)
  if (scope) return { kind: 'file-local', scope }
  return { kind: 'global', reason: GLOBAL_GRAPH_CHECKS.get(id) ?? 'unclassified (fail closed)' }
}

const SOURCE_EXT_RE = /\.m?ts$/

/** Why a changed path forces a full-repo scan, or null when it is safe to narrow on. */
export function fullScanTrigger(path: string): string | null {
  const name = basename(path)
  if (path.startsWith('scripts/')) return 'script/baseline/ledger changed'
  if (name.startsWith('path-moves')) return 'move ledger changed'
  if (name.startsWith('tsconfig')) return 'tsconfig changed'
  if (name.endsWith('.json')) return 'JSON (baseline/config/lockfile) changed'
  return null
}

export type ChangedScopePlan =
  | { mode: 'full'; reason: string }
  | { mode: 'narrow'; changedSources: readonly string[] }

/** Plan from an explicit repo-relative changed set (deleted and renamed paths included). */
export function planChangedScope(changedFiles: readonly string[]): ChangedScopePlan {
  for (const file of changedFiles) {
    const why = fullScanTrigger(file)
    if (why) return { mode: 'full', reason: `${why}: ${file}` }
  }
  return { mode: 'narrow', changedSources: changedFiles.filter(f => SOURCE_EXT_RE.test(f)) }
}

type GitReadResult = { ok: true; out: string } | { ok: false; error: string }

/**
 * Repo-relative paths changed between the merge-base of `baseRef`..HEAD and the working tree (committed, staged,
 * unstaged, untracked; both sides of a rename), or an error string. Never guesses an empty set.
 */
export function listChangedFiles(
  rootDir: string,
  baseRef: string,
): { ok: true; files: string[] } | { ok: false; error: string } {
  const git = (args: string[]): GitReadResult => {
    const r = spawnSync('git', args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: GIT_LIST_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    })
    const verdict = syncGateVerdict(
      r,
      `git ${args.join(' ')}`,
      verdictExitsReading([0], () => (typeof r.stdout === 'string' ? r.stdout : null)),
    )
    return foldInfraVerdict<string, GitReadResult>(verdict, {
      conclusive: out => ({ ok: true, out }),
      inconclusive: (_fault, detail) => ({
        ok: false,
        error: [detail, r.stderr?.trim()].filter(Boolean).join(': '),
      }),
    })
  }
  const mb = git(['merge-base', '--end-of-options', baseRef, 'HEAD'])
  if (!mb.ok) return mb
  const diff = git(['diff', '--name-only', '--no-renames', '-z', mb.out.trim(), '--'])
  if (!diff.ok) return diff
  const untracked = git(['ls-files', '--others', '--exclude-standard', '-z'])
  if (!untracked.ok) return untracked
  const files = [...diff.out.split('\0'), ...untracked.out.split('\0')].filter(Boolean)
  return { ok: true, files: [...new Set(files)].sort() }
}

/** Kernel-manifest file list, or null when unreadable (the caller then runs the check: never a silent skip). */
function readKernelManifestFiles(rootDir: string): ReadonlySet<string> | null {
  try {
    const parsed = JSON.parse(
      readFileSync(resolve(rootDir, 'scripts/kernel-manifest.json'), 'utf8'),
    ) as { files?: unknown }
    if (!Array.isArray(parsed.files) || !parsed.files.every(f => typeof f === 'string')) return null
    return new Set(parsed.files as string[])
  } catch (err) {
    process.stderr.write(
      `changed-file-static-scope: kernel manifest unreadable (${(err as Error).message}); check runs\n`,
    )
    return null
  }
}

function scopeTouched(scope: FileLocalScope, changed: readonly string[], rootDir: string): boolean {
  if (scope.kind === 'prefixes') return changed.some(f => scope.prefixes.some(p => f.startsWith(p)))
  const manifest = readKernelManifestFiles(rootDir)
  return manifest === null || changed.some(f => manifest.has(f))
}

export interface ChangedScopeSelection<T> {
  plan: ChangedScopePlan
  run: T[]
  skipped: { spec: T; reason: string }[]
}

/** Split `specs` into the ones to run and the file-local ones whose scope no changed source file touches. */
export function selectChangedScopeSpecs<T>(
  specs: readonly T[],
  idOf: (spec: T) => string,
  plan: ChangedScopePlan,
  rootDir: string,
): ChangedScopeSelection<T> {
  if (plan.mode === 'full') return { plan, run: [...specs], skipped: [] }
  const run: T[] = []
  const skipped: { spec: T; reason: string }[] = []
  for (const spec of specs) {
    const cls = classifyStaticCheck(idOf(spec))
    if (cls.kind === 'file-local' && !scopeTouched(cls.scope, plan.changedSources, rootDir)) {
      skipped.push({ spec, reason: 'file-local: no changed .ts/.mts file in its scan scope' })
    } else run.push(spec)
  }
  return { plan, run, skipped }
}

/** CLI glue for `--changed-only --base <ref>`: list, plan (fail closed on a listing error), select. */
export function changedOnlySelection<T>(
  specs: readonly T[],
  idOf: (spec: T) => string,
  rootDir: string,
  baseRef: string,
): ChangedScopeSelection<T> {
  const listed = listChangedFiles(rootDir, baseRef)
  const plan: ChangedScopePlan = listed.ok
    ? planChangedScope(listed.files)
    : { mode: 'full', reason: `changed set unavailable: ${listed.error}` }
  return selectChangedScopeSpecs(specs, idOf, plan, rootDir)
}

export function describeChangedScopePlan(plan: ChangedScopePlan, skipped: number): string {
  return plan.mode === 'full'
    ? `run-static-checks: --changed-only fell back to full-repo scan (${plan.reason})\n`
    : `run-static-checks: --changed-only narrowed: ${plan.changedSources.length} changed source file(s), ` +
        `${skipped} file-local check(s) skipped (global checks stay full-repo)\n`
}

/**
 * A check's declared input scope: repo-relative module roots, walked to their local import closure (the code its
 * verdict runs, child-process entry points included; a package import adds `package.json` + `package-lock.json`),
 * plus repo-relative prefixes for the data that closure reads without importing (fixtures, ledgers). The planner itself only decides whether the check runs, so it is never part
 * of a closure.
 */
export interface DeclaredInputScope {
  readonly roots: readonly string[]
  readonly prefixes: readonly string[]
}

export type ScopedSkipVerdict =
  | { kind: 'skip'; changed: number; closure: number }
  | { kind: 'run'; reason: string }

/** This planner's repo-relative path (`scripts/lib/...`): stopped at inside whichever tree a scope is walked in. */
const PLANNER_MODULE = relative(
  resolve(fileURLToPath(import.meta.url), '../../..'),
  fileURLToPath(import.meta.url),
)
const PACKAGE_PINS = ['package.json', 'package-lock.json'] as const

/**
 * `skip` only when a non-empty changed set since the merge-base of `baseRef` lies entirely outside `scope`. An empty
 * set (HEAD is the base: no distinct gated verdict to reuse), an unlistable set or a closure walk error runs the check.
 */
export function scopedSkipVerdict(
  rootDir: string,
  baseRef: string,
  scope: DeclaredInputScope,
): ScopedSkipVerdict {
  const listed = listChangedFiles(rootDir, baseRef)
  if (!listed.ok) return { kind: 'run', reason: `changed set unavailable: ${listed.error}` }
  if (listed.files.length === 0)
    return { kind: 'run', reason: `no change since the merge-base of ${baseRef}` }
  let closure: Set<string>
  try {
    const roots = scope.roots.map(r => resolve(rootDir, r))
    let packages = false
    const texts = moduleClosure(roots, new Set([resolve(rootDir, PLANNER_MODULE)]), () => {
      packages = true
    })
    closure = new Set([...texts.keys()].map(a => relative(rootDir, a)))
    // node_modules is outside the walk: the manifest and lockfile that pin it stand in for every package import.
    if (packages) for (const f of PACKAGE_PINS) closure.add(f)
  } catch (err) {
    return { kind: 'run', reason: `input scope unresolved: ${(err as Error).message}` }
  }
  const hit = listed.files.find(f => closure.has(f) || scope.prefixes.some(p => f.startsWith(p)))
  if (hit !== undefined) return { kind: 'run', reason: `in-scope change: ${hit}` }
  return { kind: 'skip', changed: listed.files.length, closure: closure.size }
}
