/** The pre-enqueue check's test scope helpers (split out of pre-enqueue-check.mts).
 * Default scope: the worker-preflight selector (`selectGatePreflightTests`: hop-0 tests of changed files, the
 * mandatory kernel / contract pins, then the concrete impact closure within its wall-clock budget), never the
 * merge gate's selection. Pre-enqueue is an admission filter: the merge gate proves every landed tree. Its label is
 * always `scoped: …` (never `full: …`), so a receipt records its exact `ran` list under the scoped lane and never
 * satisfies a full-lane reuse check; closure suites over budget stay the merge gate's (counted in the label). A
 * selected build-artifact consumer is never deferred: the tree check builds the bundle once before it runs
 * (`needsBuild` decides only whether to build).
 * Floor suites: a branch's kernel-guard (`kernel-guard:`), script-contract (`contract-suite:`), mechanical pin
 * (`mechanical-pin:`) and matched guard (`matched-guard:`, pre-enqueue-matched-guards.mts) suites. They run whatever
 * the scope is: on top of the default impacted selection, or alone when the impacted suites are opted out
 * (`static-only` when there are none). */

import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { kernelLaneOf } from './kernel-lane.mts'
import type { GateFailureHistory } from './gate-failure-history.mts'
import type { PreEnqueueStats } from './pre-enqueue-check.mts'
import { gateFailuresFrom, type GateFailureSource } from './pre-enqueue-gate-failures.mts'
import type { ForkDiff } from './fork-diff.mts'
import { matchedGuardTests } from './pre-enqueue-matched-guards.mts'
import { KERNEL_GUARD_SUITES, scriptContractSuites } from './pre-enqueue-guard-suites.mts'
import { selectGatePreflightTests, selectPreEnqueueTests } from './preflight-test-select.ts'
import { importGraphSession, listFastTests, type ImportGraphSession } from './test-impact.ts'

type Env = Readonly<Record<string, string | undefined>>
const STATIC_ONLY = 'static-only'
/** checkMergedTree's selection label of a fixed (here: empty) test list. */
const PIN_ONLY_SELECTION = 'pin-only:'
/** Selection label of a kernel-lane branch's floor suites. */
const KERNEL_GUARD = 'kernel-guard'
/** Selection label of a script-contract branch's floor suites. */
const CONTRACT_SUITE = 'contract-suite'
/** Selection label of the mechanical pin / lattice / path-parity suites (~12s) a matching edit runs. */
const MECHANICAL_PIN = 'mechanical-pin'
const MECHANICAL_PIN_RULES: ReadonlyArray<readonly [RegExp, readonly string[]]> = [
  [
    /^(?:src\/server\/kernel|tests\/parity)\//,
    ['path-parity', 'verification-lead-lattice-and-admission', 'outcome-enabling-site-census'],
  ],
  [
    /^src\/server\/verify\/coding-prove\/oracle-spec-[^/]+\.ts$/,
    ['oracle-spec-registry-split-parity'],
  ],
]

/** The mechanical pin suites `changed` triggers that exist under `root` (sorted). */
const mechanicalPinSuites = (root: string, changed: readonly string[]): string[] =>
  [
    ...new Set(
      MECHANICAL_PIN_RULES.filter(([re]) => changed.some(p => re.test(p))).flatMap(([, s]) => s),
    ),
  ]
    .map(t => `tests/${t}.test.ts`)
    .filter(t => existsSync(join(root, t)))
    .sort()

/** Impacted suites a kernel-lane branch runs pre-enqueue: the kernel suites + the path-parity corpus. */
const KERNEL_IMPACTED_SUITE_RE = /^tests\/(?:kernel-[^/]+|path-parity)\.test\.ts$/

/**
 * Pre-enqueue suites of a kernel-lane branch (null when `changed` touches no kernel-lane path of `root`'s
 * manifest): the impacted kernel / path-parity suites of the graph selection ∪ the KERNEL_GUARD_SUITES in `root`.
 * `graphs`: the plan's session (its repo-guard scan and import graphs are shared with the matched-guard floor).
 */
function kernelGuardTests(
  root: string,
  changed: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
  graphs: ImportGraphSession,
): { tests: string[]; lane: string[] } | null {
  const lane = kernelLaneOf(root, changed)
  if (lane.length === 0) return null
  const impacted = selectPreEnqueueTests(root, changed, env, { graphs }).tests
  const guards = KERNEL_GUARD_SUITES.filter(t => existsSync(join(root, t)))
  const kernel = impacted.filter(t => KERNEL_IMPACTED_SUITE_RE.test(t))
  return { tests: [...new Set([...kernel, ...guards])].sort(), lane }
}

/** `root`'s floor suites for `diff` (sorted, deduplicated), the selection label naming why ('' when none) and the
 *  matched guard count (guards `selected` already runs are never matched again). `graphs`: the plan's session, shared
 *  by the kernel-guard selection and the matched-guard floor so one plan scans repo guards and builds each import
 *  graph once (the opted-out floor runs alone, so it owns a fresh one). */
export function preEnqueueFloorSuites(
  root: string,
  diff: ForkDiff,
  env: Env,
  selected: ReadonlySet<string> = new Set(),
  graphs: ImportGraphSession = importGraphSession(),
): { tests: string[]; why: string; matchedGuards: number } {
  const { changed } = diff
  const kernel = kernelGuardTests(root, changed, env, graphs)
  const contract = scriptContractSuites(root, changed)
  const pins = mechanicalPinSuites(root, changed)
  const guards = matchedGuardTests(root, diff, selected, graphs)
  const tests = [
    ...new Set([...(kernel?.tests ?? []), ...contract.tests, ...pins, ...guards.tests]),
  ].sort()
  const why = [
    kernel?.tests.length &&
      `${KERNEL_GUARD}: ${kernel.tests.length} suite(s) for ${kernel.lane.length} kernel-lane file(s)`,
    contract.tests.length &&
      `${CONTRACT_SUITE}: ${contract.tests.length} suite(s) for ${contract.triggers.join(',')}`,
    pins.length && `${MECHANICAL_PIN}: ${pins.length} suite(s)`,
    guards.why,
  ]
    .filter(Boolean)
    .join('; ')
  return { tests, why, matchedGuards: guards.tests.length }
}

/** The preflight selection. A graph error fails closed: the whole fast inventory runs (never zero suites, which
 *  would attest a conclusive pass). Still labelled `scoped:` so the receipt reuses exactly its `ran` list and never
 *  satisfies a full-lane check. */
function preflightPick(
  root: string,
  changed: readonly string[],
  env: Env,
  gateFailures: GateFailureHistory,
): { tests: string[]; selection: string; overBudget: string[] } {
  const sel = selectGatePreflightTests(root, changed, env, gateFailures)
  const failClosed = sel.mode === 'error'
  const tests = failClosed ? listFastTests(root, sel.changedFiles).universe : sel.selectedTests
  const why = failClosed ? `fail-closed to the full fast inventory: ${sel.reason}` : sel.reason
  return { tests, selection: `scoped: ${why}`, overBudget: failClosed ? [] : sel.deferredTests }
}

/** The default scope: the preflight selection (with the recorded gate failures `gateFailures` promotes) plus the
 *  floor suites it missed (named in the selection label). `overBudget`: the affected tests it leaves to the merge gate. */
export function selectPreEnqueueScope(
  root: string,
  diff: ForkDiff,
  env: Env,
  gateFailures: GateFailureHistory,
): { tests: string[]; selection: string; matchedGuards: number; overBudget: string[] } {
  const pick = preflightPick(root, diff.changed, env, gateFailures)
  const floor = preEnqueueFloorSuites(root, diff, env, new Set(pick.tests))
  const extra = floor.tests.filter(t => !pick.tests.includes(t))
  if (extra.length === 0) return { ...pick, matchedGuards: 0 }
  return {
    tests: [...pick.tests, ...extra],
    selection: `${pick.selection}; ${floor.why}`,
    matchedGuards: floor.matchedGuards,
    overBudget: pick.overBudget.filter(t => !extra.includes(t)),
  }
}

type Stats = (selected: number, deferredBuild: number, selection: string) => PreEnqueueStats
/** The merged checkout to select in, its diff, and where its recorded gate failures come from. */
interface ScopeTree {
  readonly wt: string
  readonly diff: ForkDiff
  readonly gateFailures: GateFailureSource
}

/**
 * The merged-tree check's test scope: a pinned list as given; else (`runs`, the default) the `tree`'s impacted suites
 * plus its floor suites (`selectPreEnqueueScope`; it needs the tree); opted out: the floor suites alone
 * (`preEnqueueFloorSuites`), its passing verdict labelled `static-only` when there are none (tsc + static ratchets).
 */
export function mergedTreeTestScope(
  runs: boolean,
  env: Env,
  tests: readonly string[] | undefined,
  stats: Stats,
  tree: ScopeTree | null,
): { tests: readonly string[]; stats: Stats } {
  if (tests) return { tests, stats }
  if (runs && !tree) throw new Error('pre-enqueue: no merged tree to select tests in')
  const scope = (t: ScopeTree) => {
    if (runs)
      return selectPreEnqueueScope(t.wt, t.diff, env, gateFailuresFrom(t.gateFailures, t.wt, env))
    const floor = preEnqueueFloorSuites(t.wt, t.diff, env)
    const { tests, matchedGuards } = floor
    return { tests, selection: floor.why || STATIC_ONLY, matchedGuards }
  }
  const none = { tests: [], selection: STATIC_ONLY, matchedGuards: 0 }
  const pick = tree ? scope(tree) : none
  // Only checkMergedTree's fixed-list label is replaced: docs-lane / failure labels pass through.
  // Only a scope that matched guards reports a count (an unmatched verdict keeps its shape).
  const guards = pick.matchedGuards ? { matchedGuards: pick.matchedGuards } : {}
  const scoped: Stats = (n, deferred, selection) =>
    selection.startsWith(PIN_ONLY_SELECTION)
      ? { ...stats(n, 0, pick.selection), ...guards }
      : stats(n, deferred, selection)
  return { tests: pick.tests, stats: scoped }
}
