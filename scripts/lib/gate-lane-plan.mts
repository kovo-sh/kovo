/**
 * The graph-lane plan of every non-preflight gate (`worker-gate.sh`): a diff that is not docs-only and has no
 * hard-protected path (the gate runner, config, classifier files) selects its fast suites here. This module is a gate
 * runner file (`gateRunnerFiles`): it decides which selection to trust, so a diff to it always runs the full lane.
 *
 *   - kernel-core lane: a confirmation-kernel file, or a MODIFIED kernel-named / kernel-critical / kernel-tagged test
 *     (a regular file in both trees), runs the changed files' closure + every kernel-manifest importer + the
 *     kernel/parity/contract/r305/critical/@kernel suites (`computeImpactedTests` `kernel-core`). Every changed kernel
 *     test must be in that selection. A deleted or non-regular kernel test stays FULL.
 *   - graph lane: otherwise `selectMergeGateTests` (the reverse import graph).
 *   - a diff touching the selector's own code (`gateSelectorFiles`) runs the lane above (whose graph traces the changed
 *     selector modules to their own suites) UNION the base tree's `selectMergeGateTests` over the same diff: the
 *     selector proved on the gate's static base, materialized under `.kovo/gate-base-selector/<sha>/scripts`. Either
 *     side FULL is FULL, so a selector bug cannot under-select its own landing.
 *   - every changed suite the scoped run can execute (a regular-file `.test.ts` under `tests/`) joins the
 *     selection, also one outside the backend fast universe (a `tests/ui/**` Playwright suite): `run-fast-tests.sh
 *     --file` runs it, and worker-gate.sh prebuilds for it (`test_needs_build`).
 * Never throws: an error is FULL. Static checks, tsc, strict-scope and unwired are not selected here (they run in full).
 */
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import {
  changedKernelFile,
  type MergeGraphSelection,
  mergeGateKernelTests,
  selectMergeGateTests,
} from './gate-graph-select.mts'
import { computeImpactedTests, gateSelectorFiles } from './test-impact.ts'

export interface GateLaneInput {
  readonly root: string
  readonly changedFiles: readonly string[]
  /** The diff's selection base (`changedFiles` = `baseRef...HEAD` + working tree). */
  readonly baseRef: string
  /** The tree whose selector is trusted for a selector diff: the gate's static base (merge-base with its base ref). */
  readonly trustedRef: string
}

type SelectMergeGateTests = typeof selectMergeGateTests

/** Ignored state dir (repo root `.kovo/`): the base selector's imports resolve `node_modules` from the root. */
const SNAPSHOT_DIR = '.kovo/gate-base-selector'
/** `git archive` of the base tree's `scripts/` (stdout buffer ceiling; a larger tree fails closed to FULL). */
const BASE_SELECTOR_ARCHIVE_MAX_BYTES = 1024 * 1024 * 1024
/** Root entries a snapshot does not link back to the gate's tree: its own `scripts/`, Git, and the state dir. */
const SNAPSHOT_OWN_ENTRIES: ReadonlySet<string> = new Set(['scripts', '.git', '.kovo'])

const full = (reason: string): MergeGraphSelection => ({ kind: 'full', reason })

/** The kernel-core lane for `changedFiles`; every `coreTests` member must be selected. */
function kernelCoreLane(
  root: string,
  changedFiles: readonly string[],
  why: string,
  coreTests: readonly string[],
): MergeGraphSelection {
  const named = new Set(coreTests)
  const isCoreTest = (t: string): boolean =>
    named.has(t) ||
    isKernelOrCriticalTestFile(t) ||
    parseTestFileTags(readFileSync(join(root, t), 'utf8')).kernel
  const core = computeImpactedTests(root, changedFiles, {
    kernelScope: { kind: 'kernel-core', isCoreTest },
    maxClosureRatio: 1,
  })
  if (core.mode !== 'scoped') return full(`${core.reason}; ${why}`)
  const missing = coreTests.filter(t => !core.selectedTests.includes(t))
  if (missing.length)
    return full(`kernel test outside the kernel-core selection: ${missing.join(', ')}; ${why}`)
  return {
    kind: 'graph',
    reason: core.reason,
    selectedTests: core.selectedTests,
    fastTestCount: core.fastTestCount,
  }
}

/** The tip tree's lane: kernel-core for a kernel file or a modified kernel test, else the graph selector. */
function tipLane(input: GateLaneInput): MergeGraphSelection {
  const { root, changedFiles, baseRef } = input
  const tests = mergeGateKernelTests(root, changedFiles, baseRef)
  if (tests.kind === 'full') return tests
  const kernelFile = changedKernelFile(root, changedFiles)
  const { modifiedKernelTests, newKernelTests } = tests
  if (!kernelFile && !modifiedKernelTests.length)
    return selectMergeGateTests(root, changedFiles, baseRef, 'traced')
  const why = kernelFile
    ? `touches confirmation-kernel file: ${kernelFile}`
    : `modified kernel test(s): ${modifiedKernelTests.join(', ')}`
  return kernelCoreLane(root, changedFiles, why, [...modifiedKernelTests, ...newKernelTests])
}

/**
 * `selectMergeGateTests` of `ref`'s tree, loaded from a `scripts/` snapshot under `<root>/.kovo/gate-base-selector`
 * (one per commit, written atomically; other commits' snapshots are pruned). Every other root entry links to the
 * gate's tree (`node_modules`, `package.json`, `src/`), so a base path the tip no longer has stays unresolved.
 */
async function baseSelector(root: string, ref: string): Promise<SelectMergeGateTests> {
  const sha = execFileSync(
    'git',
    ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`],
    {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  ).trim()
  const parent = join(root, SNAPSHOT_DIR)
  const dir = join(parent, sha)
  const done = join(dir, '.complete')
  if (!existsSync(done)) {
    mkdirSync(parent, { recursive: true })
    for (const name of readdirSync(parent))
      if (!name.startsWith(sha) && !name.endsWith('.tmp'))
        rmSync(join(parent, name), { recursive: true, force: true })
    const tmp = `${dir}.${process.pid}.tmp`
    rmSync(tmp, { recursive: true, force: true })
    mkdirSync(tmp)
    const tar = execFileSync('git', ['archive', '--format=tar', sha, '--', 'scripts'], {
      cwd: root,
      maxBuffer: BASE_SELECTOR_ARCHIVE_MAX_BYTES,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const x = spawnSync('tar', ['-x', '-C', tmp], { input: tar, stdio: ['pipe', 'ignore', 'pipe'] })
    if (x.status !== 0) throw new Error(`tar -x exited ${x.status}: ${String(x.stderr).trim()}`)
    // The base selector's import graph (its machinery closure) resolves non-`scripts/` paths in the gate's tree.
    for (const name of readdirSync(root))
      if (!SNAPSHOT_OWN_ENTRIES.has(name)) symlinkSync(join(root, name), join(tmp, name))
    writeFileSync(join(tmp, '.complete'), `${sha}\n`)
    try {
      renameSync(tmp, dir)
    } catch (err) {
      rmSync(tmp, { recursive: true, force: true })
      if (!existsSync(done)) throw err // a concurrent gate that won the rename leaves a complete snapshot
    }
  }
  const mod = (await import(
    pathToFileURL(join(dir, 'scripts/lib/gate-graph-select.mts')).href
  )) as {
    selectMergeGateTests?: unknown
  }
  if (typeof mod.selectMergeGateTests !== 'function')
    throw new Error(
      `no selectMergeGateTests in ${sha.slice(0, 12)}:scripts/lib/gate-graph-select.mts`,
    )
  return mod.selectMergeGateTests as SelectMergeGateTests
}

const CHANGED_SUITE_RE = /^tests\/.+\.test\.ts$/

/** Changed regular-file suites `lane` does not select yet (e.g. a `tests/ui/**` suite outside the fast universe). */
function withChangedSuites(
  root: string,
  changedFiles: readonly string[],
  lane: MergeGraphSelection,
): MergeGraphSelection {
  if (lane.kind !== 'graph') return lane
  const extra = changedFiles.filter(
    f =>
      CHANGED_SUITE_RE.test(f) &&
      !lane.selectedTests.includes(f) &&
      lstatSync(join(root, f), { throwIfNoEntry: false })?.isFile(),
  )
  if (!extra.length) return lane
  return {
    ...lane,
    reason: `${lane.reason}; changed suites not graph-selected: ${extra.join(', ')}`,
    selectedTests: [...lane.selectedTests, ...extra].sort(),
  }
}

/** The gate's fast-suite lane for a graph-eligible diff (see the module doc), or FULL with the reason. */
export async function planGateGraphLane(input: GateLaneInput): Promise<MergeGraphSelection> {
  try {
    return withChangedSuites(input.root, input.changedFiles, await planLane(input))
  } catch (err) {
    return full(`gate lane plan error (fail-closed): ${(err as Error)?.message ?? err}`)
  }
}

/** The tip lane, unioned with the trusted base tree's selector for a selector diff. Throws on a snapshot error. */
async function planLane(input: GateLaneInput): Promise<MergeGraphSelection> {
  const tip = tipLane(input)
  const { root, changedFiles, baseRef, trustedRef } = input
  if (tip.kind !== 'graph' || !changedFiles.some(f => f.startsWith('scripts/'))) return tip
  const selector = gateSelectorFiles()
  const touched = changedFiles.filter(f => selector.has(f))
  if (!touched.length) return tip
  const label = `selector diff (${touched.join(', ')})`
  const base = (await baseSelector(root, trustedRef))(root, changedFiles, baseRef, 'traced')
  if (base.kind !== 'graph')
    return full(`${label}: base selector at ${trustedRef.slice(0, 12)}: ${base.reason}`)
  const selectedTests = [...new Set([...tip.selectedTests, ...base.selectedTests])].sort()
  return {
    kind: 'graph',
    reason:
      `${tip.reason}; ${label}: tip ∪ base selector at ${trustedRef.slice(0, 12)} = ` +
      `${selectedTests.length} (tip ${tip.selectedTests.length}, base ${base.selectedTests.length})`,
    selectedTests,
    fastTestCount: tip.fastTestCount,
  }
}
