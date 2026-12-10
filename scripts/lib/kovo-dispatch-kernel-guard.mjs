/**
 * Fail-fast kernel-manifest guard for kovo-dispatch `implement` jobs (shift-left of the R3-05 merge-time
 * detour). From the `job-done` pre-merge seam, after the job's commits are pulled back and BEFORE the
 * pre-gate oxfmt / any merge or `ok` report:
 *   `git diff --name-only <baseSha>...agents/<stream>` ∩ (`scripts/kernel-manifest.json` ∪ `src/server/kernel/**`).
 * A non-empty intersection on a job without `allowKernel` (`--allow-kernel` / `"allowKernel": true`) or the
 * R3-05 lane (`--kernel-review` / `"kernelReview": true`) fails the job with `KERNEL_MANIFEST_VIOLATION`
 * listing every offending file. The branch and worktree are left untouched for inspection. An unreadable
 * manifest or an undiffable branch fails closed (`KERNEL_MANIFEST_GUARD_FAILED`). An allowed kernel diff on a job
 * that would land on main (`autoMerge`, the default) without the R3-05 lane fails `KERNEL_REVIEW_REQUIRED`.
 */

import {
  branchChangedFiles,
  KERNEL_REVIEW_BASE,
  loadKernelManifest,
} from './kovo-dispatch-kernel-review.mjs'
import { kernelReviewRequiredDetail } from './kovo-dispatch-auto-merge.mts'

const KERNEL_MANIFEST_VIOLATION = 'KERNEL_MANIFEST_VIOLATION'
const KERNEL_MANIFEST_GUARD_FAILED = 'KERNEL_MANIFEST_GUARD_FAILED'
const KERNEL_DIR_PREFIX = 'src/server/kernel/'

/** Sorted changed paths that are kernel-manifest files or live under `src/server/kernel/`. */
function kernelGuardHits(changed, kernel) {
  const hit = p => kernel.has(p) || p.startsWith(KERNEL_DIR_PREFIX)
  return [...new Set(changed.map(p => p.trim()).filter(p => p && hit(p)))].sort()
}

/**
 * job-done ctx fields: the pre-merge seam trigger (`kernelReview`) is on for every implement job so the
 * guard always runs; `allowKernel` records the explicit opt-in. `kernelLane` (R3-05) is left unchanged.
 */
export function kernelGuardJobCtx(planJob, premergeCtx) {
  const implement = planJob.mode === 'implement'
  return {
    ...premergeCtx,
    kernelReview: Boolean(premergeCtx.kernelReview) || implement,
    allowKernel: implement && Boolean(planJob.allowKernel || planJob.kernelReview),
  }
}

/**
 * Check one finished job. Returns `{ ok: true, kernelFiles }` or `{ ok: false, detail, reason, kernelFiles? }`.
 * `deps`: { repoRoot, say, spawnSync, readFile }.
 */
function checkKernelManifestGuard(job, deps) {
  const { repoRoot, say = () => {} } = deps
  if (job.mode !== 'implement' || !job.branch) return { ok: true, skipped: true, kernelFiles: [] }
  const fail = reason => {
    say(
      `[kovo-dispatch] ${KERNEL_MANIFEST_GUARD_FAILED} job=${job.stream} branch=${job.branch} ${reason}`,
    )
    return { ok: false, detail: `${KERNEL_MANIFEST_GUARD_FAILED} ${reason}`, reason }
  }
  let kernel
  try {
    kernel = loadKernelManifest(repoRoot, deps.readFile)
  } catch (err) {
    return fail(`manifest: ${err?.message ?? err}`)
  }
  const base = job.baseSha || KERNEL_REVIEW_BASE
  const changed = branchChangedFiles(repoRoot, job.branch, { base, spawnSync: deps.spawnSync })
  if (!changed) return fail(`cannot diff ${base}...${job.branch}`)
  const kernelFiles = kernelGuardHits(changed, kernel)
  const reviewRequired = kernelReviewRequiredDetail(job, kernelFiles)
  if (reviewRequired && job.allowKernel) {
    say(
      `[kovo-dispatch] ${reviewRequired} job=${job.stream} branch=${job.branch} (preserved; not enqueued)` +
        ' (re-dispatch with --kernel-review, or --hold to keep the branch unlanded)',
    )
    return { ok: false, detail: reviewRequired, reason: 'kernel-review-required', kernelFiles }
  }
  if (kernelFiles.length === 0 || job.allowKernel || job.kernelLane) {
    if (kernelFiles.length) {
      const why = job.kernelLane ? 'kernelReview' : 'allowKernel'
      say(
        `[kovo-dispatch] KERNEL_MANIFEST_ALLOWED job=${job.stream} files=${kernelFiles.length} via=${why}`,
      )
    }
    return { ok: true, kernelFiles }
  }
  const files = kernelFiles.join(',')
  say(
    `[kovo-dispatch] ${KERNEL_MANIFEST_VIOLATION} job=${job.stream} branch=${job.branch} (preserved) files=${files}` +
      ' (re-dispatch with "allowKernel": true / --allow-kernel or --kernel-review)',
  )
  return {
    ok: false,
    detail: `${KERNEL_MANIFEST_VIOLATION} files=${files}`,
    reason: 'kernel-files',
    kernelFiles,
  }
}

/** The job-done pre-merge seam: the kernel-manifest guard first, then the existing pre-merge chain. */
export function runKernelGuardedPreMerge(job, deps, chain) {
  const guard = checkKernelManifestGuard(job, deps)
  if (!guard.ok) return guard
  return chain(job, deps)
}
