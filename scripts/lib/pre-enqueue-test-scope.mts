/** The test scope of the check before queueing (split out of pre-enqueue-check.mts).
 * Default scope: the merge check's own selection (`selectGateTests`: the tests near the change and the small set that
 * always runs) in the merged tree, plus the tests the merge train already saw fail (`recordedFailures`). Its label is
 * always `scoped: …` (never `full: …`), so a receipt records its exact `ran` list under the scoped lane and never
 * satisfies a full-lane reuse check. A selected build-artifact consumer is never left out: the tree check builds the
 * bundle once before it runs (`needsBuild` decides only whether to build).
 * Floor suites: a branch's kernel-guard (`kernel-guard:`), script-contract (`contract-suite:`) and mechanical pin
 * (`mechanical-pin:`) suites. They run alone when the tests near the change are opted out (`static-only` when there are
 * none). */

import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { kernelLaneOf } from './kernel-lane.mts'
import { promotableGateFailures, type GateFailureHistory } from './gate-failure-history.mts'
import type { PreEnqueueStats } from './pre-enqueue-check.mts'
import { gateFailuresFrom, type GateFailureSource } from './pre-enqueue-gate-failures.mts'
import type { ForkDiff } from './fork-diff.mts'
import { selectGateTests } from './gate-graph-select.mts'
import { KERNEL_GUARD_SUITES, scriptContractSuites } from './pre-enqueue-guard-suites.mts'
import { reachedTests } from './test-impact-reach.mts'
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

/** `root`'s floor suites for `changed` (sorted, deduplicated) and the selection label naming why ('' when none). */
export function preEnqueueFloorSuites(
  root: string,
  changed: readonly string[],
): { tests: string[]; why: string } {
  const lane = kernelLaneOf(root, changed)
  const kernel = lane.length > 0 ? KERNEL_GUARD_SUITES.filter(t => existsSync(join(root, t))) : []
  const contract = scriptContractSuites(root, changed)
  const pins = mechanicalPinSuites(root, changed)
  const why = [
    kernel.length &&
      `${KERNEL_GUARD}: ${kernel.length} suite(s) for ${lane.length} kernel-lane file(s)`,
    contract.tests.length &&
      `${CONTRACT_SUITE}: ${contract.tests.length} suite(s) for ${contract.triggers.join(',')}`,
    pins.length && `${MECHANICAL_PIN}: ${pins.length} suite(s)`,
  ]
    .filter(Boolean)
    .join('; ')
  return { tests: [...new Set([...kernel, ...contract.tests, ...pins])].sort(), why }
}

/**
 * The tests a check must run because the merge train already saw them fail, at any distance from the change: a failure of
 * an open change to one of the same files, and a recent failure on two or more other branches that this change can
 * reach.
 */
function recordedFailures(
  root: string,
  changed: readonly string[],
  history: GateFailureHistory,
  picked: ReadonlySet<string>,
  graphs: ImportGraphSession,
): { tests: string[]; why: string } {
  const recorded = promotableGateFailures(history, changed)
  const fast = new Set(listFastTests(root).universe)
  const overlap = recorded.overlap.filter(t => fast.has(t))
  const far = recorded.recent.filter(t => fast.has(t) && !picked.has(t) && !overlap.includes(t))
  const reach = far.length > 0 ? reachedTests(root, changed, graphs) : null
  const reached = new Set(reach?.mode === 'full' ? far : reach?.closureTests)
  const recent = far.filter(t => reached.has(t))
  return {
    tests: [...overlap, ...recent],
    why:
      `${overlap.length} promoted from recorded gate failures, ` +
      `${recent.length} far test(s) that recently failed 2+ other branches` +
      (recorded.unreadable ? ` (${recorded.unreadable} unreadable record(s))` : ''),
  }
}

/** The default scope: the merge check's selection and the recorded failures. An error picks every fast test, never none:
 *  a check of no tests would attest a pass. */
export function selectPreEnqueueScope(
  root: string,
  diff: ForkDiff,
  env: Env,
  gateFailures: GateFailureHistory,
): { tests: string[]; selection: string } {
  const graphs = importGraphSession()
  const pick = selectGateTests(root, diff.changed, diff.base, { env, graphs })
  if (pick.kind === 'full')
    return {
      tests: listFastTests(root, diff.changed).universe,
      selection: `scoped: every fast test: ${pick.reason}`,
    }
  const picked = new Set(pick.selectedTests)
  const failures = recordedFailures(root, diff.changed, gateFailures, picked, graphs)
  return {
    tests: [...new Set([...picked, ...failures.tests])],
    selection: `scoped: ${pick.reason}; ${failures.why}`,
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
 * The merged-tree check's test scope: a pinned list as given; else (`runs`, the default) the `tree`'s picked suites
 * (`selectPreEnqueueScope`; it needs the tree); opted out: the floor suites alone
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
    const floor = preEnqueueFloorSuites(t.wt, t.diff.changed)
    return { tests: floor.tests, selection: floor.why || STATIC_ONLY }
  }
  const pick = tree ? scope(tree) : { tests: [], selection: STATIC_ONLY }
  // Only checkMergedTree's fixed-list label is replaced: docs-lane / failure labels pass through.
  const scoped: Stats = (n, deferred, selection) =>
    selection.startsWith(PIN_ONLY_SELECTION)
      ? stats(n, 0, pick.selection)
      : stats(n, deferred, selection)
  return { tests: pick.tests, stats: scoped }
}
