/**
 * kovo-dispatch settle seam for the R3-05 kernel lane's attested head (extracted from kovo-dispatch.mjs):
 *
 *  - `recoveredHookGuard`: a hook-less recovered tip (JOB_DONE_HOOK_RECOVERED_ENQUEUE) skipped every job-done gate, so
 *    it re-runs the gates job-done runs before enqueue, in job-done order, and fails closed on any of them:
 *      1. `sniperVerify` is always refused (SNIPER_VERIFY_UNVERIFIED): its live verdict exists only inside the hook;
 *      2. the Proof-GT enqueue gates (`runProofGtEnqueueGates`: No-Cutover-Deferral guard + Prove-a-Flip gate) on an
 *         auto-merge tip: a recovered `prove-flip` / cutover (`plans/*.md` deferral) tip never enqueues ungated;
 *      3. the kernel-manifest guard (KERNEL_MANIFEST_VIOLATION / KERNEL_REVIEW_REQUIRED / KERNEL_MANIFEST_GUARD_FAILED);
 *      4. an auto-merge kernel-lane tip stays unattested (MERGE_REFUSED_UNATTESTED at admission): the R3-05 review runs
 *         only inside the hook. Re-dispatching the job reuses a review the dead hook already recorded (memo).
 *  - `admitKernelLaneHead`: the merge admission of a kernel-lane row. The branch tip must be exactly the attested head;
 *    any commit past it (or an unattested row) fails closed.
 */
import { runKernelGuardedPreMerge, type KernelGuardResult } from './kovo-dispatch-kernel-guard.mjs'
import { PROVE_FLIP_INFRA_FAULT, runProofGtEnqueueGates } from './proof-gt-enqueue-gates.mts'

type Env = Record<string, string | undefined>
type GitOut = { code: number; stdout: string; stderr?: string }
type Git = (cwd: string, args: string[], timeout?: number) => GitOut
type Say = (line: string) => void
type ProofGtOutcome = ReturnType<typeof runProofGtEnqueueGates>

/** The recovered DAG row fields the guard reads (a kovo-dispatch job record). */
export interface RecoveredRow {
  readonly stream: string
  readonly branch: string
  readonly localWorktree: string
  readonly baseSha?: string | null
  readonly sniperVerify?: boolean
  readonly autoMerge?: boolean
  readonly kernelReview?: boolean
  readonly kernelLane?: boolean
  readonly proveFlip?: readonly string[]
  readonly drum?: string
  readonly postJobPool?: string
  readonly allowPlanDoc?: boolean
}
export interface RecoveredGuardDeps {
  readonly repoRoot: string
  readonly say: Say
  readonly env: Env
  readonly git: Git
  readonly proofGtGates?: (
    rec: RecoveredRow,
    deps: { repoRoot: string; git: Git; say: Say; env: Env },
  ) => ProofGtOutcome
}
export interface RecoveredGuardResult {
  readonly exit: 0 | 1
  readonly detail: string | null
  readonly attestedHead: null
}
export type KernelLaneAdmission =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string }

const SNIPER_VERIFY_UNVERIFIED = 'SNIPER_VERIFY_UNVERIFIED' // recovered tip of a sniperVerify job: no live verdict
const SHA_RE = /^[0-9a-f]{40}$/

/**
 * `{ exit, detail, attestedHead }` of a recovered row (see the module doc). `deps.proofGtGates` injects
 * the Proof-GT gates (default: the job-done implementation).
 */
export function recoveredHookGuard(
  rec: RecoveredRow,
  deps: RecoveredGuardDeps,
): RecoveredGuardResult {
  const { repoRoot, say, env, git } = deps
  const refuse = (detail: string): RecoveredGuardResult => {
    say(
      `[kovo-dispatch] JOB_DONE_HOOK_RECOVERY_REFUSED job=${rec.stream} branch=${rec.branch} detail=${detail}`,
    )
    return { exit: 1, detail, attestedHead: null }
  }
  if (rec.sniperVerify) return refuse(SNIPER_VERIFY_UNVERIFIED)
  if (rec.autoMerge) {
    const proofGt = (deps.proofGtGates ?? runProofGtEnqueueGates)(rec, { repoRoot, git, say, env })
    if (proofGt.kind === 'fail') return refuse(`PRE_ENQUEUE_FAIL reason=${proofGt.failure.reason}`)
    if (proofGt.kind === 'fault') return refuse(PROVE_FLIP_INFRA_FAULT)
  }
  if (rec.kernelReview) {
    let guard: KernelGuardResult
    try {
      guard = runKernelGuardedPreMerge(rec, { repoRoot, say }, () => ({ ok: true }))
    } catch (err) {
      guard = {
        ok: false,
        detail: `KERNEL_MANIFEST_GUARD_FAILED ${errText(err)}`,
        reason: errText(err),
      }
    }
    if (!guard.ok) return refuse(guard.detail)
  }
  if (rec.kernelLane && rec.autoMerge)
    say(
      `[kovo-dispatch] JOB_DONE_HOOK_RECOVERY_UNATTESTED job=${rec.stream} (the R3-05 review runs only in the hook)`,
    )
  return { exit: 0, detail: null, attestedHead: null }
}

/** Whether `row.sha` (the branch tip) is the head the kernel review attested (see the module doc). */
export function admitKernelLaneHead(row: {
  readonly attestedHead?: string | null
  readonly sha?: string | null
}): KernelLaneAdmission {
  const { attestedHead: attested, sha } = row
  if (!attested || !SHA_RE.test(attested))
    return { ok: false, reason: 'no kernel review attested a head' }
  if (!sha || !SHA_RE.test(sha)) return { ok: false, reason: 'branch tip unresolved' }
  return attested === sha
    ? { ok: true }
    : { ok: false, reason: 'the branch moved past the attested head' }
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
