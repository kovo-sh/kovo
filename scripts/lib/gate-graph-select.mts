/**
 * The fast tests of a check, the same for the check before queueing (`pre-enqueue-test-scope.mts`) and the merge check
 * (`worker-gate.sh`, every diff but a docs-only one): the tests near the change, picked by `test-impact.ts` from the list of
 * what the fast runner runs (`listFastTests`). A changed test of another tier is not in that list: the reason names it and
 * where it runs. An error runs every fast test.
 *
 * Only the choice of fast tests is made here: static checks, typecheck, strict-scope and unwired run in full. Workers'
 * `--preflight` and gate shards never come here (`worker-gate.sh` has its own plan for them).
 */
import { loadKernelManifestStrict } from '../kernel-manifest-membership.ts'
import { FAST_TEST_RE, listFastTests, otherTierNote } from './fast-test-inventory.mts'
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
 * For the reason of a merge check that runs every fast test: the `changed` tests that this leaves out, the browser suites
 * below `tests/ui/`. Picked tests and the check before queueing run these by name.
 */
export function browserSuitesNote(root: string, changed: readonly string[]): string {
  const every = new Set(listFastTests(root).universe)
  const left = listFastTests(root, changed).universe.filter(t => !every.has(t))
  return left.length > 0
    ? `; not run here: ${left.map(t => otherTierNote(t, 'ui')).join(', ')}`
    : ''
}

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
    const { excluded } = listFastTests(root)
    const elsewhere = changedFiles.flatMap(f => {
      const tier = excluded.get(f)
      return tier === undefined ? [] : [otherTierNote(f, tier)]
    })
    const reason =
      impact.reason + (elsewhere.length > 0 ? `; not run here: ${elsewhere.join(', ')}` : '')
    if (impact.mode === 'full') return { kind: 'full', reason }
    const { selectedTests, fastTestCount } = impact
    const others = selectedTests.filter(t => !FAST_TEST_RE.test(t))
    return {
      kind: 'graph',
      reason:
        reason +
        (others.length > 0 ? `; changed suites outside the fast list: ${others.join(', ')}` : ''),
      selectedTests,
      fastTestCount,
    }
  } catch (err) {
    return {
      kind: 'full',
      reason: `test selection error (fail-closed): ${(err as Error)?.message ?? err}`,
    }
  }
}
