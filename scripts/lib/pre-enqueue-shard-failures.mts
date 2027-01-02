/**
 * Every failing shard of one pre-enqueue fanout, merged into ONE branch failure (`pre-enqueue-sharded.mts`).
 *
 * A conclusive `fast-test` failure on one test shard no longer cancels its siblings: the tail queue drains
 * (`BatchDispatch.drain`), every in-flight shard finishes its head + claimed batches, and each shard's failure is
 * recorded here. The merged failure carries the sorted, deduplicated union of every shard's failing test files, so a
 * repair worker fixes every regression in one pass instead of one shard's worth per gate round. Any other failure
 * (tsc, static ratchets, a conflict, a host fault) still cancels the fanout, and leads the merged result only when it
 * arrived before the first `fast-test` failure: the first conclusive failure always leads, exactly as when the first
 * failure cancelled every sibling. A sibling's later failure (e.g. a `node-runtime` / `host-deps` host fault read
 * after its suites finished) never overrides the branch's earlier, real failing tests.
 */
import type { PreEnqueueResult } from './pre-enqueue-check.mts'
import { TEST_TOO_SLOW } from './pre-enqueue-slow-tests.mts'

export type ShardFailure = Extract<PreEnqueueResult, { ok: false }>

/** True when a shard failure lets in-flight siblings finish: only conclusive failing test suites drain. */
export const drainsSiblings = (failure: Pick<ShardFailure, 'reason'>): boolean =>
  failure.reason === 'fast-test'

/**
 * One failure from every recorded shard failure (in arrival order), or null when none. The first failure leads; a
 * `fast-test` lead's `failedFiles` is the sorted union over every `fast-test` failure (later non-draining failures,
 * recorded while the queue drained, are dropped). The lead's detail stands for all of them, but for the line that refuses
 * a slow file: nothing else says what is wrong with a file that passes.
 */
export function mergeShardFailures(failures: readonly ShardFailure[]): ShardFailure | null {
  const lead = failures[0]
  if (!lead) return null
  if (!drainsSiblings(lead)) return lead
  const tests = failures.filter(drainsSiblings)
  const failedFiles = [...new Set(tests.flatMap(f => f.failedFiles))].sort()
  if (tests.length === 1) return { ...lead, failedFiles }
  const others = tests.slice(1).flatMap(f => f.detail.split('\n'))
  const tooSlow = others.filter(l => l.startsWith(TEST_TOO_SLOW))
  const detail = [`${lead.detail} (${tests.length} failing shards merged)`, ...tooSlow].join('\n')
  return { ...lead, failedFiles, detail }
}

/** The fanout's one summary line naming every failing test file across all shards. */
export const failedFilesLine = (failure: Pick<ShardFailure, 'failedFiles'>): string =>
  `PRE_ENQUEUE_FAILED_FILES count=${failure.failedFiles.length} files=${failure.failedFiles.join(',')}`
