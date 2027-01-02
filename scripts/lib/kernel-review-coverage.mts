/**
 * Which kernel edits of a range no accepted review has read (R3-05). A review covers the tree it read: a `Reviewed-by:`
 * trailer counts for its own commit and everything that commit contains, never for a kernel edit made later. Without this,
 * a branch cut from a reviewed kernel branch lands its own unreviewed kernel edit under the other branch's trailer.
 *
 * A later edit needs no review of its own when
 *   - it is format- or emit-equivalent, judged over that one commit by the predicates the range itself is judged by; or
 *   - the file still stands at HEAD as in every newest review (the edit was undone again).
 * A merge git makes by itself edits nothing. A conflict somebody resolved, or any other hand edit in a merge commit, is an
 * edit of that commit. The generated kernel manifest is left out: the merge train rewrites it after the review, and
 * `gen-kernel-manifest.ts --check` judges it.
 *
 * Every git read fails closed (`GateGitReadError`).
 */
import { spawnSync } from 'node:child_process'
import { GATE_GIT_MAX_BUFFER_BYTES, GateGitReadError, gateGitRead } from './gate-git.mts'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { KERNEL_MANIFEST_REL } from './kernel-lane.mts'
import { type KernelReviewRange, splitKernelEdits } from './kernel-review-range.ts'

export interface UnreviewedKernelEdit {
  readonly file: string
  readonly commit: string
}

const lines = (text: string): string[] => text.split('\n').filter(Boolean)

function diffNames(rootDir: string, from: string, to: string): string[] {
  const args = ['diff', '--no-renames', '--name-only', '-z', from, to]
  return gateGitRead(rootDir, args).split('\0').filter(Boolean)
}

/** The files a merge commit does not simply take from git's own merge of its parents. */
function mergeEdits(rootDir: string, commit: string, parents: readonly string[]): string[] {
  const [ours, theirs, ...more] = parents
  // Git cannot redo a merge of three or more parents here: every file that differs from any parent counts.
  if (ours === undefined || theirs === undefined || more.length > 0)
    return parents.flatMap(p => diffNames(rootDir, p, commit))
  const args = [
    // Only the generated JSON uses this driver; `false` leaves it conflicted instead of starting node for it.
    ...['-c', 'merge.kovo-generated-json.driver=false'],
    ...['merge-tree', '--write-tree', '--name-only', '--no-messages', '-z', ours, theirs],
  ]
  const r = spawnSync('git', args, {
    cwd: rootDir,
    encoding: 'utf8',
    maxBuffer: GATE_GIT_MAX_BUFFER_BYTES,
  })
  // 0: a clean merge, 1: conflicts (the files follow the tree). Anything else is no answer.
  const [tree, ...conflicted] = (r.stdout ?? '').split('\0').filter(Boolean)
  if (r.error || (r.status !== 0 && r.status !== 1) || !tree)
    throw new GateGitReadError(args, r.error?.message ?? `exit ${r.status} ${r.stderr.trim()}`)
  return [...conflicted, ...diffNames(rootDir, tree, commit)]
}

export function unreviewedKernelEdits(
  range: KernelReviewRange,
  /** The range's behavioural kernel files. */
  kernelFiles: readonly string[],
  /** Whether one commit's `Reviewed-by:` values hold an accepted review. */
  accepts: (reviewedBy: readonly string[]) => boolean,
): readonly UnreviewedKernelEdit[] {
  const { rootDir } = range
  const wanted = new Set(kernelFiles.filter(f => f !== KERNEL_MANIFEST_REL))
  if (wanted.size === 0) return []
  const logArgs = ['log', ...COMMIT_BODY_LOG_ARGS, range.range]
  const commits = parseCommitTrailerLog(gateGitRead(rootDir, logArgs), 'Reviewed-by')
  if (!commits) throw new GateGitReadError(logArgs, 'a record without a commit sha')
  const reviews = commits.filter(c => accepts(c.values)).map(c => c.sha)
  const later = ['rev-list', '--parents', range.range, ...reviews.map(sha => `^${sha}`)]

  const edits: UnreviewedKernelEdit[] = []
  for (const line of lines(gateGitRead(rootDir, later))) {
    const [commit = '', ...parents] = line.split(' ')
    const [parent] = parents
    if (parent === undefined) {
      // A root commit: every kernel file it holds is new.
      const held = lines(gateGitRead(rootDir, ['ls-tree', '-r', '--name-only', commit]))
      edits.push(...held.filter(f => wanted.has(f)).map(file => ({ file, commit })))
      continue
    }
    const merge = parents.length > 1
    const changed = merge
      ? mergeEdits(rootDir, commit, parents)
      : diffNames(rootDir, parent, commit)
    const kernel = [...new Set(changed)].filter(f => wanted.has(f))
    if (kernel.length === 0) continue
    const behavioural = merge
      ? kernel
      : splitKernelEdits({
          rootDir,
          baseRef: parent,
          headRef: commit,
          changedFiles: kernel,
          protectedFiles: wanted,
        }).emitSplit.behavioral
    edits.push(...behavioural.map(file => ({ file, commit })))
  }
  if (edits.length === 0 || reviews.length === 0) return edits

  const newest = lines(gateGitRead(rootDir, ['merge-base', '--independent', ...reviews]))
  const moved = new Set(newest.flatMap(sha => diffNames(rootDir, sha, 'HEAD')))
  return edits.filter(e => moved.has(e.file))
}
