/**
 * kovo-dispatch `--dag` post-run lease audit (extracted from kovo-dispatch-dag.mjs).
 *
 * A green implement node's OWN commits must stay inside its declared `lease` globs (DAG_LEASE_VIOLATION
 * otherwise). "Own commits" come from the shared `branchOwnChanges` primitive (dispatch-branch-changes.mts):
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
 * Post-run lease audit of one finished implement node (lease declared): every file its own non-merge
 * commits touched must match `node.lease` (ledgers aside). Fails closed on unreadable branch history.
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const files = branch
    ? touchedFiles({ repoRoot: plan.repoRoot, baseSha: plan.baseSha, branch, targetRef })
    : null
  if (!files)
    return { ok: false, outOfLease: [], note: `lease-audit-unreadable branch=${branch ?? '-'}` }
  const r = auditLeaseFiles(node, files, { allowLedgers: node.allowLedgers !== false })
  const shown = r.outOfLease.slice(0, 20).join(', ')
  return {
    ...r,
    note: r.ok ? null : `lease-violation (${r.outOfLease.length} file(s) outside lease): ${shown}`,
  }
}
