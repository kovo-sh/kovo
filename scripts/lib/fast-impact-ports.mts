/**
 * The FAST_IMPACT_P0 admission ports (post-merge-full-sweep.mts `planFastImpactGate`) answered inside one checkout: the
 * test-impact closure and the merge gate's own selection over the same import graph.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { type MergeGraphSelection, selectMergeGateTests } from './gate-graph-select.mts'
import { computeImpactedTests, importGraphSession, type ImpactResult } from './test-impact.ts'

/** The tip checkout's answers to the admission ports (`fast-impact-ports`, run where `tipExecutor` says). */
export interface FastImpactPorts {
  readonly changedFiles: readonly string[]
  readonly impact: ImpactResult
  readonly selection: MergeGraphSelection
  readonly missingGuards: readonly string[]
}

export function portsInCheckout(
  root: string,
  changedFiles: readonly string[],
  baseSha: string,
  guardSuites: readonly string[],
): FastImpactPorts {
  // One tree, one import-graph + repo-guard scan for both answers.
  const graphs = importGraphSession()
  return {
    changedFiles,
    impact: computeImpactedTests(root, changedFiles, {
      kernelScope: 'pre-enqueue-closure',
      maxClosureRatio: 1,
      graphs,
    }),
    selection: selectMergeGateTests(root, changedFiles, baseSha, 'full', graphs),
    missingGuards: guardSuites.filter(g => !existsSync(join(root, g))),
  }
}
