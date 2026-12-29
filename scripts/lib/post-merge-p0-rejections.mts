/**
 * The kernel review rejections a post-merge P0 fix must answer. Every rejection of `agents/<stream>` is saved as
 * `review-rejects/<stream>-<head>.md` (kernel-review-reject-log.mts) on the dispatching host, which no pool worker can
 * read, so a brief that only names the path hides the counterexamples. Both brief builders quote the files instead: the
 * dispatch pass (a continuation, a reclaim, or a finding that used to ride a rejected lead) and the lease-widened retry.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { reviewRejectsDir, reviewRejectStream } from './kernel-review-reject-log.mts'
import { p0Stream, p0WidenedStream } from './post-merge-p0-superseded.mts'
import type { LedgerRecord } from './post-merge-review-ledger.mts'

export interface P0Rejection {
  /** The saved file's name: `<stream>-<short head>.md`, or `<stream>-unknown-head.md` when git could not resolve the head. */
  readonly name: string
  readonly text: string
}

/** `ids` plus every lead they were grouped behind: that lead's stream carried their fix too. */
function withLeads(ids: readonly string[], records: readonly LedgerRecord[]): string[] {
  const leads = records.flatMap(r =>
    r.kind === 'p0_grouped' && ids.includes(r.id) ? [r.lead] : [],
  )
  return [...new Set([...ids, ...leads])]
}

/** Every saved rejection of a fix for `ids`, oldest first. No saved file = none; any other read fault throws. */
export function p0Rejections(
  ids: readonly string[],
  records: readonly LedgerRecord[],
  env: NodeJS.ProcessEnv,
): P0Rejection[] {
  const dir = reviewRejectsDir(env)
  if (dir === null) return []
  const streams = withLeads(ids, records).flatMap(id => [p0Stream(id), p0WidenedStream(id)])
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  const isOurs = (name: string): boolean => {
    const stream = reviewRejectStream(name)
    return stream !== null && streams.includes(stream)
  }
  return names
    .filter(isOurs)
    .map(name => ({ name, at: statSync(join(dir, name)).mtimeMs }))
    .sort((a, b) => a.at - b.at)
    .map(({ name }) => ({ name, text: readFileSync(join(dir, name), 'utf8').trim() }))
}
