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
 * ONE landing gate: every path that lands a node's branch (merge-train enqueue, `--target-branch` fast-merge,
 * auto-repair remerge incl. merge-batch.mjs, blocked-red-main re-merge) runs inside `landWithLeaseGate`
 * (static guard: tests/kovo-dispatch-landing-lease-gate.test.ts).
 *
 * Auto-maintained ledgers (`DAG_LEASE_LEDGER_FILES`) are allowed outside the lease by default (reported as
 * `ledgers`); pass `allowLedgers: false` for strict mode. A lease-bound admission never gets the exemption
 * (`leasePolicy`): its ledger edits must sit inside the explicit lease. Other out-of-lease edits fail, except a main merge-train
 * landing whose PRE_ENQUEUE_CHECK passed and whose overrun is zero-kernel, agent-doc-free and collides with no
 * sibling DAG node (dispatch-lease-overrun.mts): that one logs DAG_LEASE_OVERRUN_AUTO_ENQUEUED and lands. A job
 * admitted by its lease shape (dispatch-agy `leaseBoundAdmission`) never overruns it: DAG_LEASE_OVERRUN_REFUSED
 * reason=admission_bound_lease at landing, and the post-run audit never honors a ledger entry for it.
 * Per-ID sidecars the branch ADDS (absent at the plan base: `addedSidecars`) collide only with an exact sibling
 * claim, so a passing branch's new parity pins / plan docs / tests land despite a sibling's directory glob.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { BranchChangesError, branchOwnChanges } from './dispatch-branch-changes.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import { kernelLaneFilesTouched, loadKernelManifest } from './kovo-dispatch-kernel-review.mjs'
import {
  LEASE_OVERRUN_REASON,
  classifyLeaseOverrun,
  isPerIdSidecarPath,
} from './dispatch-lease-overrun.mts'
import { leaseBoundAdmission } from './dispatch-agy.mts'
import {
  SUPERSEDED_STATUS,
  p0RepairSuperseded,
  p0SupersededLine,
} from './post-merge-p0-superseded.mts'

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
 * The one lease policy of a leased implement job: its globs plus whether auto-maintained ledgers may sit outside
 * them. A job admitted by its lease shape (`leaseBoundAdmission`) gets no ledger exemption, so a docs-only
 * Gemini job can never land a loosened ratchet baseline; every other job keeps it unless `allowLedgers: false`.
 */
export function leasePolicy(job, lease, allowLedgers) {
  return { lease, allowLedgers: allowLedgers !== false && !leaseBoundAdmission(job, lease) }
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
  const policy = leasePolicy(planJob, planJob.lease, planJob.allowLedgers)
  return branchLeaseVerdict(policy, where, touchedFiles)
}

/**
 * Post-run lease audit of one finished implement node (lease declared). Defense in depth behind
 * `preLandingLeaseVerdict`: also covers held nodes and repair landings that bypass the pre-landing gate.
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles, ledger = null) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const verdict = branchLeaseVerdict(
    leasePolicy(node.job, node.lease, node.allowLedgers),
    { repoRoot: plan?.repoRoot, baseSha: plan?.baseSha, branch, targetRef },
    touchedFiles,
  )
  // An overrun the pre-landing gate auto-enqueued (exactly these files) is not re-failed after landing,
  // unless the node's admission was bound to its lease shape (never widened, whatever the ledger says).
  const bound = leaseBoundAdmission(node.job, node.lease)
  if (!verdict.ok && !bound && ledger?.covers(node.job.stream, verdict.outOfLease))
    return { ...verdict, ok: true, note: null }
  return verdict
}

/**
 * Per-ID sidecars among `files` (dispatch-lease-overrun.mts `isPerIdSidecarPath`) absent from the `baseSha` tree,
 * i.e. added by the branch. Unreadable base tree -> empty set: every file keeps the strict sibling-glob rule.
 */
function addedSidecars(repoRoot, baseSha, files, spawnSync = nodeSpawnSync) {
  const candidates = files.filter(isPerIdSidecarPath)
  if (!candidates.length || !repoRoot || !baseSha) return new Set()
  const args = ['-C', repoRoot, 'ls-tree', '-z', '--name-only', '--full-tree', baseSha, '--']
  const r = spawnSync('git', [...args, ...candidates], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status !== 0) return new Set()
  const atBase = new Set(
    String(r.stdout ?? '')
      .split('\0')
      .filter(Boolean),
  )
  return new Set(candidates.filter(f => !atBase.has(f)))
}

/**
 * Overrun check for a pre-landing verdict (see dispatch-lease-overrun.mts). A lease-bound admission is refused
 * first, at EVERY landing site (main train, `--target-branch`), as `admission_bound_lease`. Otherwise `overrun`:
 * `{ dag, ledger }` from a `--dag` run whose PRE_ENQUEUE_CHECK passed; absent -> no overrun is accepted.
 */
function overrunClass(row, planJob, plan, verdict, overrun) {
  if (verdict.outOfLease.length === 0) return null // unreadable history: the verdict note already fails closed
  if (leaseBoundAdmission(planJob, planJob.lease))
    return { ok: false, reasons: [LEASE_OVERRUN_REASON.admissionBound] }
  if (!overrun?.ledger || !Array.isArray(overrun.dag)) return null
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
    added: addedSidecars(plan.repoRoot, plan.baseSha, verdict.outOfLease),
    inLease: fileInLease,
  })
}

/**
 * Gate verdict: null when `row` may land, else the refused row (exit 1, the verdict note as detail)
 * after logging `DAG_LEASE_VIOLATION ... (preserved; not landed)`. The branch and worktree stay untouched.
 * With `overrun` (main merge train, PRE_ENQUEUE_CHECK passed) a zero-kernel, agent-doc-free, non-colliding
 * overrun lands (DAG_LEASE_OVERRUN_AUTO_ENQUEUED); a failed invariant is named as `reason=` on the violation.
 */
function refuseOutOfLeaseLanding(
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
  const bound = LEASE_OVERRUN_REASON.admissionBound
  if (cls?.reasons.includes(bound)) {
    const extra = verdict.outOfLease.length
    say(
      `[kovo-dispatch] DAG_LEASE_OVERRUN_REFUSED job=${row.stream} reason=${bound} extra=${extra}`,
    )
  }
  say(
    `[kovo-dispatch] DAG_LEASE_VIOLATION job=${row.stream} branch=${row.branch} (preserved; not landed)${reason} ${verdict.note}`,
  )
  return { ...row, exit: 1, detail: cls ? `${verdict.note}${reason}` : verdict.note }
}

/** `overrun` context for a landing gate: a `--dag` run's DAG + ledger, none when PRE_ENQUEUE_CHECK was skipped. */
export function landingOverrun(opts, ledger) {
  return opts.noPreEnqueueCheck ? null : { dag: opts.dag, ledger }
}

/**
 * A `fix-p0-<id>` row whose P0 is already closed (or deferred) in the post-merge review ledger settles as a clean,
 * non-failing SUPERSEDED exit: it is never enqueued / re-merged and never auto-repaired again. Null otherwise.
 */
export function supersededP0Row(row, { say, env }) {
  const s = row.branch ? p0RepairSuperseded({ branch: row.branch, stream: row.stream }, env) : null
  if (!s) return null
  const line = p0SupersededLine(s)
  say(`[kovo-dispatch] ${line}`)
  return {
    ...row,
    exit: 0,
    detail: 'superseded',
    merge: { exit: 0, status: SUPERSEDED_STATUS, line },
  }
}

/**
 * THE landing gate (S-P1-01): every path that lands a DAG node's branch on main or `--target-branch` calls its
 * landing primitive ONLY inside `land`. Resolves the refused row when the branch's own commits leave the job's
 * lease (`land` never runs), the SUPERSEDED row of a closed P0's fix-forward (`supersededP0Row`), else `land()`'s
 * result. `gate`: `{ say, env, touchedFiles?, overrun? }`.
 */
export async function landWithLeaseGate(row, planJob, plan, gate, land) {
  const { say, env, touchedFiles = branchTouchedFiles, overrun = null } = gate
  return (
    supersededP0Row(row, { say, env }) ??
    refuseOutOfLeaseLanding(row, planJob, plan, { say, touchedFiles, overrun }) ??
    land()
  )
}
