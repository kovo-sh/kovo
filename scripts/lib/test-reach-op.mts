/**
 * Which fast tests each changed-file list reaches in one checkout, by the merge gate's own import graph (test-impact
 * `computeImpactedTests`, no closure cap). Run through pool-op.mts by merge-batch-flake-attribution.mts `testReachIn`.
 */
import { poolOpMain } from './pool-op-main.mts'
import { computeImpactedTests, importGraphSession, type ImpactResult } from './test-impact.ts'

export type ReachFacts = Pick<ImpactResult, 'mode' | 'reason' | 'closureTests'>

/** One entry per list of `changed`, in order; the lists share one graph of the unchanged checkout. */
export function testReaches(root: string, changed: readonly (readonly string[])[]): ReachFacts[] {
  const graphs = importGraphSession()
  return changed.map(files => {
    const { mode, reason, closureTests } = computeImpactedTests(root, files, {
      maxClosureRatio: 1,
      kernelScope: 'pre-enqueue-closure',
      graphs,
    })
    return { mode, reason, closureTests }
  })
}

poolOpMain(import.meta.url, testReaches)
