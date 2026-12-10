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
 * `ledgers`); pass `allowLedgers: false` for strict mode. Source/test edits outside the lease always fail.
 */

import { BranchChangesError, branchOwnChanges } from './dispatch-branch-changes.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'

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
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const lease = { lease: node.lease, allowLedgers: node.allowLedgers !== false }
  return branchLeaseVerdict(
    lease,
    { repoRoot: plan?.repoRoot, baseSha: plan?.baseSha, branch, targetRef },
    touchedFiles,
  )
}

/**
 * Landing-site wrapper: null when `row` may land, else the refused row (exit 1, the verdict note as detail)
 * after logging `DAG_LEASE_VIOLATION ... (preserved; not landed)`. The branch and worktree stay untouched.
 */
export function refuseOutOfLeaseLanding(
  row,
  planJob,
  plan,
  { say, touchedFiles = branchTouchedFiles },
) {
  const verdict = preLandingLeaseVerdict(planJob, plan, row.branch, touchedFiles)
  if (!verdict || verdict.ok) return null
  say(
    `[kovo-dispatch] DAG_LEASE_VIOLATION job=${row.stream} branch=${row.branch} (preserved; not landed) ${verdict.note}`,
  )
  return { ...row, exit: 1, detail: verdict.note }
}
