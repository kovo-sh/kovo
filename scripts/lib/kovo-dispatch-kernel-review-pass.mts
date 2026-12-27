/**
 * One review pass of the R3-05 chain (kovo-dispatch-kernel-review.mjs): the reviewer session, its verdict, the
 * post-review guards and both gates.
 */
import { reviewerCyberHop } from './kernel-review-cyber-hop.mts'
import { persistReviewReject, reviewRejectsDir } from './kernel-review-reject-log.mts'
import {
  KERNEL_REVIEW_MODEL,
  type KernelReviewer,
  spilloverLadderDeps,
  spilloverNodeFallback,
} from './kernel-review-spillover-fallback.mts'
import {
  deltaEscalation,
  type DeltaReviewEligibility,
  deltaSessionAttempt,
  recordReviewerSession,
  reviewerSessionJson,
} from './kernel-reviewer-sessions.mts'
import { kernelGatesFailure, tail } from './kovo-dispatch-kernel-review-gates.mts'
import {
  type HeadMoved,
  hostReviewCommit,
  postReviewGuard,
  type ReviewPassDeps,
} from './kovo-dispatch-kernel-review-guards.mts'
import { branchHeadSha } from './kovo-dispatch-kernel-review-lane.mts'
import { type KernelReviewJob, runPlacedSession } from './kovo-dispatch-kernel-review-session.mts'
import {
  boundRejection,
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
  reviewerCounterexample,
  reviewerRejection,
} from './kovo-dispatch-repair-brief.mts'
import {
  reviewVerdictFromStdout,
  reviewVerdictRejectionText,
} from './kovo-dispatch-review-commit.mts'
import { HANDOFF_EXIT_CODE } from './worker-registry.mjs'

type ReviewScope =
  | { readonly pass: 'full' }
  | {
      readonly pass: 'delta'
      readonly eligibility: Extract<DeltaReviewEligibility, { pass: 'delta' }>
    }
/** The chain's pass state: a pass may replace the reviewer and records what it reviewed. */
interface PassState extends ReviewPassDeps {
  reviewer: KernelReviewer
  reviewedSession: {
    readonly head: string | null
    readonly range: string
    readonly ms: number
  } | null
  memoPass:
    | { readonly pass: 'full' }
    | { readonly pass: 'delta'; readonly priorFullReviewHead: string; readonly range: string }
}
interface PassFailure {
  readonly detail: string
  readonly rejection: string | null
  readonly counterexampleHead?: string
  readonly escalate?: string
}

/**
 * One reviewer session + both post-review gates; returns null when all pass, else `{ detail, rejection }` where
 * `rejection` is the structured counterexample excerpt (null for every other failure).
 * `headMoved()` (the chain's reviewer-commit attestation) runs between the session and the gates, and again after a
 * fix-up session or a host review commit (which carries the reviewer's `Author-model:` trailer, so it attests like the reviewer's own).
 * `promptOf(model)` briefs the active reviewer; an unplaceable spillover pin re-runs the pass on the next AgY node
 * that admits it, else once on unpinned Opus. `scope` is `{ pass: 'full' }` or `{ pass: 'delta', eligibility }`;
 * a delta pass returns `{ escalate }` (never a pass) on the reviewer's ESCALATE_FULL_REVIEW or a red delta-chain gate.
 */
export function runReviewPass(
  job: KernelReviewJob,
  promptOf: (reviewerModel: string) => string,
  passDeps: PassState,
  headMoved: HeadMoved,
  fixesTrailers: readonly string[],
  freshHead: string | null,
  scope: ReviewScope,
): PassFailure | null {
  const { say, repoRoot, spawnSync, env, reviewer } = passDeps
  const failed = (detail: string): PassFailure => ({ detail, rejection: null })
  const [startedAt, head] = [Date.now(), () => branchHeadSha(repoRoot, job.branch, spawnSync)]
  const session = (pin: { model?: string; effort: string | null }) =>
    runPlacedSession(job, promptOf(reviewer.model), 'kovo-kernel-review-', passDeps, {
      ...pin,
      reviewer,
    })
  const opus = reviewer.kind === 'opus' // effort + the cyber hop are Claude-only; neon runs agy at its pinned effort
  const [before, effort] = [head(), opus ? (job.reviewEffort ?? null) : null] // the author revision keeps its default
  if (freshHead && before !== freshHead) return failed('branch moved before the fresh re-review')
  let rev = session({ effort })
  const ladder = spilloverLadderDeps({ env, repoRoot, spawnSync })
  const fallback = spilloverNodeFallback(job.stream, reviewer, rev, KERNEL_REVIEW_MODEL, ladder)
  if (fallback) {
    say(fallback.line)
    passDeps.reviewer = fallback.reviewer // the chain's attestation (headMoved) binds to the replacement
    return runReviewPass(job, promptOf, passDeps, headMoved, fixesTrailers, freshHead, scope)
  }
  // Exit 42 hops ONCE to opus-cyber only under the shared Tier-1.5 policy (kernel-review-cyber-hop.mts: a genuine,
  // pre-commit safety stop); a refused hop, a second 42 or any other non-zero exit fails closed below.
  if (opus && !freshHead && rev.status === HANDOFF_EXIT_CODE) {
    const hop = reviewerCyberHop({ job, startedAt, committed: !before || head() !== before, env })
    say(hop.line)
    if (hop.kind === 'hop') rev = session({ model: hop.model, effort })
  }
  const truncated = (bytes: number) =>
    say(
      `[kovo-dispatch] KERNEL_REVIEW_REJECT_EXCERPT_TRUNCATED job=${job.stream} bytes=${bytes} kept=${KERNEL_REVIEW_REJECT_EXCERPT_BYTES}`,
    )
  const verdict = reviewVerdictFromStdout(rev.stdout)
  // Every rejection lands in the canonical counterexample file; the detail names it (kernel-review-reject-log.mts).
  const persisted = (detail: string, excerpt: string) =>
    persistReviewReject(
      {
        stream: job.stream,
        branch: job.branch,
        head: head(),
        reviewerModel: passDeps.reviewer.model,
        detail,
        excerpt,
        stdout: String(rev.stdout ?? ''),
        verdict,
      },
      say,
      reviewRejectsDir(env),
    )
  const rejected = (rejection: string): PassFailure => {
    const first = rejection.split('\n', 1)[0]!.slice(0, 200)
    return { detail: persisted(`reviewer rejected: ${first}`, rejection), rejection }
  }
  const counterexample = reviewerCounterexample(
    rev,
    verdict,
    job.allowKernel === true && Array.isArray(job.lease),
  )
  if (counterexample && before && head() === before) {
    const rejection = boundRejection(counterexample, truncated)
    const detail = `reviewer exit=${rev.status} with a structured counterexample`
    return { detail: persisted(detail, rejection), rejection, counterexampleHead: before }
  }
  if (rev.status !== 0) return failed(`reviewer exit=${rev.status ?? 'signal'}: ${tail(rev)}`)
  const moved = headMoved()
  if (moved) return failed(`branch moved during the review: ${moved}`)
  const escalate = scope.pass === 'delta' ? deltaEscalation(rev) : null
  if (escalate) return { detail: `delta review escalated: ${escalate}`, rejection: null, escalate }
  const rejection = reviewerRejection(rev, truncated)
  if (rejection) return rejected(rejection)
  if (verdict.kind === 'invalid') return failed(verdict.detail)
  if (verdict.kind === 'verdict' && verdict.verdict.verdict === 'reject') {
    const text = reviewVerdictRejectionText(KERNEL_REVIEW_REJECT, verdict.verdict)
    return rejected(boundRejection(text, truncated))
  }
  // Post-review fast guard on the reviewer's own commits (+ one bounded fix-up session), before host bookkeeping.
  const post = before && head() !== before ? postReviewGuard(job, passDeps, headMoved) : null
  if (post) return failed(post)
  // A green guard and an already-reviewed verdict attest nothing new: a commit landed meanwhile was never audited.
  if (head() !== passDeps.attestedHead) return failed('branch moved after the reviewer attestation')
  if (verdict.kind === 'verdict' && verdict.verdict.verdict === 'pass') {
    const hostFailure = hostReviewCommit(job, verdict.verdict, fixesTrailers, passDeps, headMoved)
    if (hostFailure) return failed(hostFailure)
  }
  // The audited head is the one `headMoved` last attested, never a fresh read of the branch: any later commit fails
  // closed here or after the gates, never folded in (QA-A0D3863D2).
  const reviewed = passDeps.attestedHead
  if (head() !== reviewed) return failed('branch moved after the reviewer attestation')
  if (freshHead && (!reviewed || reviewed === before))
    return failed('fresh reviewer made no new review commit')
  const delta =
    scope.pass === 'delta'
      ? deltaSessionAttempt(job.branch, before, reviewed, scope.eligibility)
      : null
  const gates = kernelGatesFailure(job, passDeps, delta && reviewerSessionJson(delta))
  // Only the delta-chain range gate escalates; a red --fail-on-pending gate would fail the full pass alike.
  if (gates?.includes('--delta-session'))
    return { detail: gates, rejection: null, escalate: `delta chain gate red: ${gates}` }
  if (gates) return failed(gates)
  if (head() !== reviewed) return failed('branch moved during the review gates')
  // Host custody: the landing gate's reviewer/worker split anchors on this range, never on commit trailers.
  recordReviewerSession(env, delta ?? { branch: job.branch, from: before, to: reviewed }, say)
  const range = `${before ?? '?'}..${reviewed}`
  passDeps.reviewedSession = { head: reviewed, range, ms: Date.now() - startedAt }
  passDeps.memoPass = delta
    ? {
        pass: 'delta',
        priorFullReviewHead: delta.scope.priorFullReviewHead,
        range: delta.scope.range,
      }
    : { pass: 'full' }
  return null
}
