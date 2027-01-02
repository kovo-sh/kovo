/**
 * Which fast tests each changed-file list reaches in one checkout, at any distance (test-impact-reach.mts). Run through
 * pool-op.mts by merge-batch-flake-attribution.mts `testReachIn`.
 */
import { poolOpMain } from './pool-op-main.mts'
import { reachedTests, type TestReachResult } from './test-impact-reach.mts'
import { importGraphSession } from './test-impact.ts'

export type ReachFacts = TestReachResult

/** One entry per list of `changed`, in order; the lists share one graph of the unchanged checkout. */
export function testReaches(root: string, changed: readonly (readonly string[])[]): ReachFacts[] {
  const graphs = importGraphSession()
  return changed.map(files => reachedTests(root, files, graphs))
}

poolOpMain(import.meta.url, testReaches)
