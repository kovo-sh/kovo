/**
 * Kernel facts of a post-merge P0 (post-merge-p0-dispatch.mts): is its file on the confirmation-kernel lane, and do two
 * P0s come from one review of one kernel branch. Such P0s are one fix stream (post-merge-p0-group.mts) even on disjoint
 * files: they correct one kernel change, and parallel fixes of it clash on landing (2026-12-25: one landed fix broke its
 * sibling's, another left its sibling in a merge conflict).
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isTrainSpecialPath } from './kernel-lane.mts'
import { kernelPostReviewId } from './kernel-post-merge-review-child-argv.mts'
import { type FoldedFinding } from './post-merge-review-ledger.mts'

/**
 * Is `file` on the confirmation-kernel lane: the fence `checkKernelManifestGuard` enforces (kernel-lane.mts: every
 * `src/server/kernel/**` path and the manifest itself, whether listed or not) or a manifest-listed file? An unreadable
 * manifest throws (fail closed).
 */
export function isKernelFile(repo: string, file: string): boolean {
  if (isTrainSpecialPath(file)) return true
  const manifest = JSON.parse(
    readFileSync(join(repo, 'scripts', 'kernel-manifest.json'), 'utf8'),
  ) as {
    files?: unknown
  }
  if (!Array.isArray(manifest.files)) throw new Error('scripts/kernel-manifest.json has no files[]')
  return manifest.files.includes(file)
}

export type KernelSiblingP0 = Pick<FoldedFinding, 'reviewId' | 'file' | 'branch'>
export type SameKernelBranch = (a: KernelSiblingP0, b: KernelSiblingP0) => boolean

/**
 * Two kernel P0s one review filed against one branch:
 *   - an async R3-05 review (`kernel-<id>`) reviews exactly one landing, so all its findings qualify, whatever file they
 *     name and even when that landing's branch ref is gone (`branch` null);
 *   - an 8-Rule review may cover a whole merge batch: both files are kernel files and both findings are blamed on the
 *     same single branch (null or a comma-joined list is an unresolved blame, never "the same branch").
 */
export function sameKernelBranchIn(repo: string): SameKernelBranch {
  const kernel = (file: string): boolean => {
    try {
      return isKernelFile(repo, file)
    } catch {
      return false // unreadable manifest: grouping cannot tell; each P0's own dispatch fails closed and ledgers why
    }
  }
  return (a, b) => {
    if (!a.reviewId || a.reviewId !== b.reviewId) return false
    if (kernelPostReviewId(a.reviewId) !== null) return true
    const branch = a.branch?.trim()
    if (!branch || branch.includes(',') || branch !== b.branch?.trim()) return false
    return kernel(a.file) && kernel(b.file)
  }
}
