/**
 * kovo-dispatch `--dag` lease enforcement (extracted from kovo-dispatch-dag.mjs).
 *
 * A leased implement node's OWN commits must stay inside its declared `lease` globs (DAG_LEASE_VIOLATION
 * otherwise). The gate runs BEFORE landing (`preLandingLeaseVerdict`: the dispatch CLI refuses the merge-train
 * enqueue / `--target-branch` fast-merge) and again after the node (`auditNodeLease`, defense in depth). "Own commits" come from the shared `branchOwnChanges` primitive (dispatch-branch-changes.mts):
 * commits on the branch not reachable from the plan `baseSha`, main / origin/main, or the node's merge
 * target (`--target-branch` ref), plus hand-edited merge resolutions. Rebased-in or merged-in upstream
 * commits are therefore never attributed to the job, and an already-landed branch is bounded by the
 * target's pre-merge head. Unreadable history fails closed.
 *
 * Auto-maintained ledgers (`DAG_LEASE_LEDGER_FILES`) are allowed outside the lease by default (reported as
 * `ledgers`); pass `allowLedgers: false` for strict mode. Other out-of-lease edits fail, except a main merge-train
 * landing whose PRE_ENQUEUE_CHECK passed and whose overrun is zero-kernel, agent-doc-free and collides with no
 * sibling DAG node (dispatch-lease-overrun.mts): that one logs DAG_LEASE_OVERRUN_AUTO_ENQUEUED and lands.
 */

import { BranchChangesError, branchOwnChanges } from './dispatch-branch-changes.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import { kernelLaneFilesTouched, loadKernelManifest } from './kovo-dispatch-kernel-review.mjs'
import { classifyLeaseOverrun } from './dispatch-lease-overrun.mts'

export const DAG_LEASE_DEFAULT_TARGET = 'main'
/** Auto-refreshed ledgers a job may rewrite outside its lease (allowed unless `allowLedgers: false`). */
export const DAG_LEASE_LEDGER_FILES = Object.freeze([
  'scripts/path-moves.json',
  'scripts/strict-scope-baseline.json',
  'scripts/clone-baseline.json',
])

/** Post-run lease audit: `{ ok, outOfLease, ledgers }` for the files a job touched (no lease -> ok). */
export function auditLeaseFiles(node, touchedFiles, { allowLedgers = true } = {}) {
  if (!node?.lease) return { ok: true, outOfLease: [] }
  const outside = [...new Set(touchedFiles)].filter(f => f && !fileInLease(f, node.lease)).sort()
  const isLedger = f => allowLedgers && DAG_LEASE_LEDGER_FILES.includes(f)
  const outOfLease = outside.filter(f => !isLedger(f))
  const ledgers = outside.filter(isLedger)
  return { ok: outOfLease.length === 0, outOfLease, ...(ledgers.length ? { ledgers } : {}) }
}

/** Files the job's own commits on `branch` touched (see module doc), or null when git cannot answer. */
export function branchTouchedFiles({
  repoRoot,
  baseSha,
  branch,
  targetRef = DAG_LEASE_DEFAULT_TARGET,
}) {
  try {
    return branchOwnChanges({ repoRoot, branch, baseSha, targetRefs: [targetRef] })
  } catch (err) {
    if (err instanceof BranchChangesError) return null
    throw err
  }
}

/**
 * Lease verdict for one implement branch: every file its own commits touched must match `lease` (ledgers
 * aside unless `allowLedgers: false`). `{ ok, outOfLease, ledgers?, note }`; unreadable history fails closed.
 */
export function branchLeaseVerdict(
  { lease, allowLedgers = true },
  { repoRoot, baseSha, branch, targetRef = DAG_LEASE_DEFAULT_TARGET },
  touchedFiles = branchTouchedFiles,
) {
  const files = branch ? touchedFiles({ repoRoot, baseSha, branch, targetRef }) : null
  if (!files)
    return { ok: false, outOfLease: [], note: `lease-audit-unreadable branch=${branch ?? '-'}` }
  const r = auditLeaseFiles({ lease }, files, { allowLedgers })
  const shown = r.outOfLease.slice(0, 20).join(', ')
  return {
    ...r,
    note: r.ok ? null : `lease-violation (${r.outOfLease.length} file(s) outside lease): ${shown}`,
  }
}

/**
 * Pre-landing lease gate (S-P1-01): checked BEFORE a leased implement job's branch is enqueued on the main
 * merge train or fast-merged onto `--target-branch`, so out-of-lease commits are never landed. `planJob`
 * carries the DAG node's `lease` / `allowLedgers` (buildDispatchPlan); null when it declares no lease.
 */
export function preLandingLeaseVerdict(planJob, plan, branch, touchedFiles = branchTouchedFiles) {
  if (!planJob?.lease || planJob.mode !== 'implement') return null
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const where = { repoRoot: plan.repoRoot, baseSha: plan.baseSha, branch, targetRef }
  return branchLeaseVerdict(planJob, where, touchedFiles)
}

/**
 * Post-run lease audit of one finished implement node (lease declared). Defense in depth behind
 * `preLandingLeaseVerdict`: also covers held nodes and repair landings that bypass the pre-landing gate.
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles, ledger = null) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const lease = { lease: node.lease, allowLedgers: node.allowLedgers !== false }
  const verdict = branchLeaseVerdict(
    lease,
    { repoRoot: plan?.repoRoot, baseSha: plan?.baseSha, branch, targetRef },
    touchedFiles,
  )
  // An overrun the pre-landing gate auto-enqueued (exactly these files) is not re-failed after landing.
  if (!verdict.ok && ledger?.covers(node.job.stream, verdict.outOfLease))
    return { ...verdict, ok: true, note: null }
  return verdict
}

/**
 * Zero-kernel overrun check for a pre-landing verdict (see dispatch-lease-overrun.mts). `overrun`:
 * `{ dag, ledger }` from a `--dag` run whose PRE_ENQUEUE_CHECK passed; absent -> no overrun is accepted.
 */
function overrunClass(row, planJob, plan, verdict, overrun) {
  if (!overrun?.ledger || !Array.isArray(overrun.dag) || verdict.outOfLease.length === 0)
    return null
  let kernelFiles
  try {
    kernelFiles = kernelLaneFilesTouched(verdict.outOfLease, loadKernelManifest(plan.repoRoot))
  } catch {
    kernelFiles = null // unreadable manifest: classifyLeaseOverrun fails closed (kernel_manifest_unreadable)
  }
  const siblings = overrun.dag
    .filter(n => n.job && Array.isArray(n.lease))
    .map(n => ({ stream: n.job.stream, lease: n.lease }))
  return classifyLeaseOverrun({
    stream: row.stream,
    outOfLease: verdict.outOfLease,
    siblings,
    ledger: overrun.ledger,
    kernelFiles,
    kernelCleared: Boolean(planJob.allowKernel && planJob.kernelReview),
    inLease: fileInLease,
  })
}

/**
 * Landing-site wrapper: null when `row` may land, else the refused row (exit 1, the verdict note as detail)
 * after logging `DAG_LEASE_VIOLATION ... (preserved; not landed)`. The branch and worktree stay untouched.
 * With `overrun` (main merge train, PRE_ENQUEUE_CHECK passed) a zero-kernel, agent-doc-free, non-colliding
 * overrun lands (DAG_LEASE_OVERRUN_AUTO_ENQUEUED); a failed invariant is named as `reason=` on the violation.
 */
export function refuseOutOfLeaseLanding(
  row,
  planJob,
  plan,
  { say, touchedFiles = branchTouchedFiles, overrun = null },
) {
  let touched = null
  const capture = q => (touched = touchedFiles(q))
  const verdict = preLandingLeaseVerdict(planJob, plan, row.branch, capture)
  if (!verdict) return null
  if (touched) overrun?.ledger?.observe(row.stream, touched)
  if (verdict.ok) return null
  const cls = overrunClass(row, planJob, plan, verdict, overrun)
  if (cls?.ok) {
    overrun.ledger.accept(row.stream, cls.files)
    const files = cls.files.join(',')
    say(
      `[kovo-dispatch] DAG_LEASE_OVERRUN_AUTO_ENQUEUED job=${row.stream} extra=${cls.files.length} files=${files}`,
    )
    return null
  }
  const reason = cls ? ` reason=${cls.reasons.join(',')}` : ''
  say(
    `[kovo-dispatch] DAG_LEASE_VIOLATION job=${row.stream} branch=${row.branch} (preserved; not landed)${reason} ${verdict.note}`,
  )
  return { ...row, exit: 1, detail: cls ? `${verdict.note}${reason}` : verdict.note }
}
