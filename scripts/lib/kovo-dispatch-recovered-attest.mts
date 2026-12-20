/**
 * kovo-dispatch settle seam for the R3-05 kernel lane's attested head (extracted from kovo-dispatch.mjs):
 *
 *  - `recoveredHookGuard`: a hook-less recovered tip (JOB_DONE_HOOK_RECOVERED_ENQUEUE) skipped every job-done gate, so
 *    it re-runs the gates job-done runs before enqueue, in job-done order, and fails closed on any of them:
 *      1. `sniperVerify` is always refused (SNIPER_VERIFY_UNVERIFIED): its live verdict exists only inside the hook;
 *      2. the Proof-GT enqueue gates (`runProofGtEnqueueGates`: No-Cutover-Deferral guard + Prove-a-Flip gate) on an
 *         auto-merge tip: a recovered `prove-flip` / cutover (`plans/*.md` deferral) tip never enqueues ungated;
 *      3. the kernel-manifest guard (KERNEL_MANIFEST_VIOLATION / KERNEL_REVIEW_REQUIRED / KERNEL_MANIFEST_GUARD_FAILED);
 *      4. the R3-05 kernel lane on an auto-merge kernel tip: the default post-merge lane (`runPostMergeKernelLane`)
 *         re-runs on the recovered tip. It is idempotent: a tip the dead hook already stamped
 *         `Post-review: pending <id>` passes the range gate unchanged, an unstamped tip is fuzzed + stamped. Its
 *         `head` is the recovered row's `attestedHead`. A `sync` lane's reviewer turn runs only inside the hook, so a
 *         recovered sync-lane tip stays unattested (MERGE_REFUSED_UNATTESTED at admission).
 *  - `admitKernelLaneHead`: the merge admission of a kernel-lane row. The branch tip must be the attested head, OR
 *    sit past it by host bookkeeping only: every commit in `<attested>..<tip>` is a non-merge commit whose
 *    `Post-review:` trailer is a concrete `pending <id>` and the tip's tree is byte-identical to the attested tree.
 *    Any code byte after attestation (or an unattested row) still fails closed.
 */
import {
  laneInfraFault,
  runPostMergeKernelLane,
  kernelReviewModeOf,
} from './kernel-async-post-review.mts'
import { parsePostReviewPendingTrailers } from './kernel-post-review.ts'
import { runKernelGuardedPreMerge, type KernelGuardResult } from './kovo-dispatch-kernel-guard.mjs'
import { PROVE_FLIP_INFRA_FAULT, runProofGtEnqueueGates } from './proof-gt-enqueue-gates.mts'
import {
  gateVerdict,
  type InfraVerdict,
  type VerdictExits,
  verdictExits,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import type { PostMergeLaneResult } from './kernel-async-post-review.mts'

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
  readonly kernelReviewMode?: unknown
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
  readonly postMergeLane?: (
    rec: RecoveredRow,
    deps: { repoRoot: string; env: Env; say: Say },
  ) => PostMergeLaneResult
}
export interface RecoveredGuardResult {
  readonly exit: 0 | 1
  readonly detail: string | null
  readonly attestedHead: string | null
}
export type KernelLaneAdmission =
  | { readonly ok: true; readonly carried: readonly string[] }
  | { readonly ok: false; readonly reason: string }

const SNIPER_VERIFY_UNVERIFIED = 'SNIPER_VERIFY_UNVERIFIED' // recovered tip of a sniperVerify job: no live verdict
const SHA_RE = /^[0-9a-f]{40}$/

/**
 * `{ exit, detail, attestedHead }` of a recovered row (see the module doc). `deps.proofGtGates` /
 * `deps.postMergeLane` inject the two gates (defaults: the job-done implementations).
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
  if (!rec.kernelLane || !rec.autoMerge) return { exit: 0, detail: null, attestedHead: null }
  const mode = kernelReviewModeOf(rec)
  if (mode === 'sync') {
    say(
      `[kovo-dispatch] JOB_DONE_HOOK_RECOVERY_UNATTESTED job=${rec.stream} (sync R3-05 reviewer runs only in the hook)`,
    )
    return { exit: 0, detail: null, attestedHead: null }
  }
  let lane: PostMergeLaneResult
  try {
    lane = (deps.postMergeLane ?? runPostMergeKernelLane)(rec, { repoRoot, env, say })
  } catch (err) {
    // A throwing lane reached no review verdict: a fail-closed infra fault, never `kernel-review-failed`.
    lane = laneInfraFault(errText(err))
  }
  if (!lane.ok) return refuse(`${lane.detail} ${lane.reason}`)
  return { exit: 0, detail: null, attestedHead: lane.head }
}

/**
 * `{ ok: true, carried }` when `row.sha` (the branch tip) may enqueue on `row.attestedHead` (`carried`: the
 * bookkeeping commits past it), else `{ ok: false, reason }` (see the module doc).
 */
export function admitKernelLaneHead(
  row: { readonly attestedHead?: string | null; readonly sha?: string | null },
  { repoRoot, git }: { readonly repoRoot: string; readonly git: Git },
): KernelLaneAdmission {
  const { attestedHead: attested, sha } = row
  if (!attested || !SHA_RE.test(attested))
    return { ok: false, reason: 'no pre-merge lane attested a head' }
  if (!sha || !SHA_RE.test(sha)) return { ok: false, reason: 'branch tip unresolved' }
  if (attested === sha) return { ok: true, carried: [] }
  const read = (args: string[]) => gitRead(git, repoRoot, args, OUTPUT_ON_SUCCESS)
  const faulted = (v: { readonly detail: string }): KernelLaneAdmission => ({
    ok: false,
    reason: `git probe inconclusive (${v.detail})`,
  })
  const ancestry = gitRead(
    git,
    repoRoot,
    ['merge-base', '--is-ancestor', attested, sha],
    IS_ANCESTOR,
  )
  if (ancestry.kind !== 'conclusive') return faulted(ancestry)
  if (!ancestry.value) return { ok: false, reason: 'tip does not descend from the attested head' }
  const merges = read(['rev-list', '--merges', `${attested}..${sha}`])
  if (merges.kind !== 'conclusive') return faulted(merges)
  if (merges.value) return { ok: false, reason: 'merge commit past the attested head' }
  const attestedTree = read(['rev-parse', `${attested}^{tree}`])
  if (attestedTree.kind !== 'conclusive') return faulted(attestedTree)
  const tipTree = read(['rev-parse', `${sha}^{tree}`])
  if (tipTree.kind !== 'conclusive') return faulted(tipTree)
  if (!attestedTree.value || attestedTree.value !== tipTree.value)
    return { ok: false, reason: 'tree changed past the attested head' }
  const list = read(['rev-list', '--reverse', `${attested}..${sha}`])
  if (list.kind !== 'conclusive') return faulted(list)
  const commits = list.value
    .split('\n')
    .map(s => s.trim())
    .filter(Boolean)
  if (commits.length === 0)
    return { ok: false, reason: 'cannot list commits past the attested head' }
  for (const c of commits) {
    const body = read(['log', '-1', '--format=%B', c])
    if (body.kind !== 'conclusive') return faulted(body)
    const trailers = parsePostReviewPendingTrailers(body.value)
    if (trailers.pending.length === 0 || trailers.malformed.length > 0)
      return {
        ok: false,
        reason: `non-bookkeeping commit ${c.slice(0, 12)} past the attested head`,
      }
  }
  return { ok: true, carried: commits }
}

/** `git` read -> InfraVerdict via gateVerdict: a killed / timed-out / unspawnable probe is inconclusive. */
function gitRead<T>(
  git: Git,
  repoRoot: string,
  args: string[],
  exits: (stdout: string) => VerdictExits<T>,
): InfraVerdict<T> {
  const r = git(repoRoot, args)
  return gateVerdict(r.code, `git ${args[0]}`, exits(r.stdout ?? ''))
}
/** Exit 0 -> trimmed stdout; any other exit names no verdict. */
const OUTPUT_ON_SUCCESS = (stdout: string): VerdictExits<string> =>
  verdictExitsReading([0], () => stdout.trim())
/** `merge-base --is-ancestor`: 0 = ancestor, 1 = not an ancestor, anything else = a git fault. */
const IS_ANCESTOR_EXITS = verdictExits({ 0: true, 1: false })
const IS_ANCESTOR = (): VerdictExits<boolean> => IS_ANCESTOR_EXITS
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))
