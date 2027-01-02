/**
 * The fast tests of a check, the same for the check before queueing (`pre-enqueue-test-scope.mts`) and the merge check
 * (`worker-gate.sh`, every diff but a docs-only one): the tests near the change, picked by `test-impact.ts`, plus every
 * changed test file the picker's list of fast tests does not hold (a browser suite below `tests/ui/`). An error runs every
 * fast test.
 *
 * Only the choice of fast tests is made here: static checks, typecheck, strict-scope and unwired run in full. Workers'
 * `--preflight` and gate shards never come here (`worker-gate.sh` has its own plan for them).
 */
import { lstatSync } from 'node:fs'
import { join } from 'node:path'
import { loadKernelManifestStrict } from '../kernel-manifest-membership.ts'
import { TEST_FILE_RE } from './test-impact-kernel-edit.mts'
import { computeImpactedTests, KERNEL_MANIFEST, type ImpactOptions } from './test-impact.ts'

export type GateTestSelection =
  | {
      readonly kind: 'graph'
      readonly reason: string
      readonly selectedTests: string[]
      readonly fastTestCount: number
    }
  | { readonly kind: 'full'; readonly reason: string }

/**
 * The fast tests to run in the checkout `root` for `changedFiles`, diffed against `baseRef`, or FULL with the reason. Never
 * throws. `graphs`: the memo of `root`'s unchanged tree, shared with the caller's other questions about it.
 */
export function selectGateTests(
  root: string,
  changedFiles: readonly string[],
  baseRef: string,
  opts: Pick<ImpactOptions, 'env' | 'graphs'> = {},
): GateTestSelection {
  try {
    loadKernelManifestStrict(root, { manifestPath: KERNEL_MANIFEST })
    const impact = computeImpactedTests(root, changedFiles, {
      ...opts,
      changeBase: { kind: 'git', ref: baseRef },
    })
    if (impact.mode === 'full') return { kind: 'full', reason: impact.reason }
    const picked = new Set(impact.selectedTests)
    const others = changedFiles.filter(
      f =>
        TEST_FILE_RE.test(f) &&
        !picked.has(f) &&
        lstatSync(join(root, f), { throwIfNoEntry: false })?.isFile(),
    )
    return {
      kind: 'graph',
      reason:
        impact.reason +
        (others.length > 0 ? `; changed suites outside the fast list: ${others.join(', ')}` : ''),
      selectedTests: [...picked, ...others].sort(),
      fastTestCount: impact.fastTestCount,
    }
  } catch (err) {
    return {
      kind: 'full',
      reason: `test selection error (fail-closed): ${(err as Error)?.message ?? err}`,
    }
  }
}
