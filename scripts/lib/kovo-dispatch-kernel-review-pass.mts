/**
 * One review pass of the R3-05 chain (kovo-dispatch-kernel-review.mjs): the reviewer session, its verdict, the
 * post-review guards and the range gate. A rejection blocks only on a finding this host reproduced (KERNEL-REVIEW-FIRST a:
 * kernel-review-repro-gate-cli.mts); one without any is returned as `notes` for a single follow-up session.
 */
import { join } from 'node:path'
import { reviewerCyberHop } from './kernel-review-cyber-hop.mts'
import { gateSessionFindings, type ReproGateOutcome } from './kernel-review-repro-gate-cli.mts'
import { persistReviewReject, reviewRejectsDir } from './kernel-review-reject-log.mts'
import { refreshTpBaseline } from './kernel-review-tp-baseline.mts'
import {
  KERNEL_REVIEW_MODEL,
  type KernelReviewer,
  opusStandIn,
  sessionRerun,
} from './kernel-review-spillover-fallback.mts'
import {
  deltaEscalation,
  type DeltaReviewEligibility,
  deltaSessionAttempt,
  recordReviewerSession,
  reviewerSessionJson,
} from './kernel-reviewer-sessions.mts'
import { kernelReviewerLine } from './kovo-dispatch-kernel-review-brief.mts'
import { kernelGatesFailure, tail } from './kovo-dispatch-kernel-review-gates.mts'
import {
  type HeadMoved,
  hostReviewCommit,
  missingJudgment,
  postReviewGuard,
  type ReviewPassDeps,
} from './kovo-dispatch-kernel-review-guards.mts'
import { branchHeadSha, KERNEL_REVIEW_BASE } from './kovo-dispatch-kernel-review-lane.mts'
import {
  type KernelReviewJob,
  runPlacedSession,
  runReviewerSession,
} from './kovo-dispatch-kernel-review-session.mts'
import { type ReviewChecks, sayKernelStep } from './kovo-dispatch-kernel-steps.mts'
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
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { HANDOFF_EXIT_CODE } from './worker-registry.mjs'

type ReviewScope =
  | { readonly pass: 'full' }
  | {
      readonly pass: 'delta'
      readonly eligibility: Extract<DeltaReviewEligibility, { pass: 'delta' }>
    }
/** The chain's pass state: a pass may replace the reviewer and records what it reviewed. */
interface PassState extends ReviewPassDeps {
  /** The verdict of the checks that run beside the session (kovo-dispatch-kernel-steps.mts `ReviewChecks`). */
  readonly settleChecks: ReviewChecks['settle']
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
  /** The reviewer rejected, but this host reproduced none of it: what it said, for the one follow-up session. */
  readonly notes?: readonly string[]
}

/**
 * One reviewer session + the post-review gates; returns null when all pass, else `{ detail, rejection }` where
 * `rejection` is the structured counterexample excerpt (null for every other failure). `notes` marks a rejection without
 * one host-reproduced finding: it never blocks by itself.
 * `headMoved()` (the chain's reviewer-commit attestation) runs between the session and the gates, and again after a
 * fix-up session or a host review commit (which carries the reviewer's `Author-model:` trailer, so it attests like the reviewer's own).
 * `promptOf(model)` briefs the active reviewer; a Neon session that found no node, or died without a verdict or a commit,
 * re-runs the pass once on Opus, and so does an Opus session that memory ended that way (`sessionRerun`). `scope` is `{ pass: 'full' }` or `{ pass: 'delta', eligibility }`;
 * no pass without a judgment this session made of this head (`missingJudgment`);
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
  const opus = reviewer.kind === 'opus' // effort + the cyber hop are Claude-only; neon runs agy at its pinned effort
  const [before, effort] = [head(), opus ? (job.reviewEffort ?? null) : null] // the author revision keeps its default
  if (freshHead && before !== freshHead) return failed('branch moved before the fresh re-review')
  const standIn = (by: ReturnType<typeof opusStandIn>) => {
    say(by.line)
    say(kernelReviewerLine(job.stream, by.reviewer))
    passDeps.reviewer = by.reviewer // the chain's attestation (headMoved) binds to the stand-in
    return runReviewPass(job, promptOf, passDeps, headMoved, fixesTrailers, freshHead, scope)
  }
  const brief = promptOf(reviewer.model)
  const pin = { effort, reviewer }
  const first = runReviewerSession(job, brief, 'kovo-kernel-review-', passDeps, pin)
  if (first.kind === 'unavailable')
    return standIn(opusStandIn(job.stream, first.cause, first.detail))
  let rev = first.result
  // Any answer counts, also from a session that lost a child to the memory cap: a verdict line, a bare rejection, an escalation.
  const answered =
    reviewVerdictFromStdout(rev.stdout).kind !== 'absent' ||
    reviewerRejection(rev) !== null ||
    (scope.pass === 'delta' && deltaEscalation(rev) !== null)
  const untouched = head() === before && !answered
  const rerun = untouched ? sessionRerun(job.stream, reviewer, rev, KERNEL_REVIEW_MODEL) : null
  if (rerun) return standIn(rerun)
  // Exit 42 hops ONCE to opus-cyber only under the shared Tier-1.5 policy (kernel-review-cyber-hop.mts: a genuine,
  // pre-commit safety stop); a refused hop, a second 42 or any other non-zero exit fails closed below.
  if (opus && !freshHead && rev.status === HANDOFF_EXIT_CODE) {
    const hop = reviewerCyberHop({ job, startedAt, committed: !before || head() !== before, env })
    say(hop.line)
    if (hop.kind === 'hop') {
      const cyber = { model: hop.model, effort }
      rev = runPlacedSession(job, brief, 'kovo-kernel-review-', passDeps, cyber)
    }
  }
  // Nothing of this session is judged or recorded before the checks beside it passed on the head it reviewed.
  const unsound = passDeps.settleChecks()
  if (unsound) return unsound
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
  /** The session's findings, each P0 claim run by this host with and without the change. */
  const gateFindings = (approved: boolean): ReproGateOutcome => {
    const findings = verdict.kind === 'verdict' ? verdict.findings : []
    if (findings.length === 0) return { kind: 'gated', blocking: [], notes: [] }
    const git = ['-C', repoRoot, 'merge-base', KERNEL_REVIEW_BASE, job.branch]
    const mergeBase = spawnSync('git', git, { encoding: 'utf8' })
    const base = String(mergeBase.stdout ?? '').trim()
    if (mergeBase.status !== 0 || !base)
      return { kind: 'fault', detail: `no merge-base ${KERNEL_REVIEW_BASE}...${job.branch}` }
    const scripts = `repros-${job.stream}-${(head() ?? 'unknown-head').slice(0, 12)}`
    const logDir = join(reviewRejectsDir(env) ?? resolveKovoTmpDir(env), scripts)
    const worktree = job.localWorktree
    const reproAt = Date.now()
    const gate = { approved, findings, worktree, base, logDir }
    const outcome = gateSessionFindings(gate, { env, spawnSync })
    sayKernelStep(say, job.stream, 'repro', reproAt)
    return outcome
  }
  const sayNotes = (notes: readonly string[]) => {
    for (const n of notes) say(`[kovo-dispatch] KERNEL_REVIEW_NOTE job=${job.stream} ${n}`)
  }
  /** A rejection settles on the host's repro runs: a reproduced finding blocks, anything else is notes. */
  const rejected = (
    excerpt: string,
    detail: string,
    at: { readonly counterexampleHead?: string } = {},
  ): PassFailure => {
    const gate = gateFindings(false)
    if (gate.kind === 'fault') return failed(gate.detail)
    sayNotes(gate.notes)
    if (gate.blocking.length === 0) {
      const notes = gate.notes.length ? gate.notes : [excerpt]
      return {
        detail: persisted(`${detail} (no host-verified repro)`, excerpt),
        rejection: excerpt,
        notes,
      }
    }
    const [marker, ...rest] = excerpt.split('\n')
    const text = [marker, 'host-verified findings:', ...gate.blocking, ...rest].join('\n')
    const rejection = boundRejection(text, truncated)
    return { detail: persisted(detail, rejection), rejection, ...at }
  }
  const firstLine = (text: string) => text.split('\n', 1)[0]!.slice(0, 200)
  const counterexample = reviewerCounterexample(
    rev,
    verdict,
    job.allowKernel === true && Array.isArray(job.lease),
  )
  if (counterexample && before && head() === before) {
    const detail = `reviewer exit=${rev.status} with a structured counterexample`
    const settled = rejected(boundRejection(counterexample, truncated), detail, {
      counterexampleHead: before,
    })
    // A failed session is never retried as notes: without a reproduced finding it stays a failed session below.
    if (rev.status === 0 || !settled.notes) return settled
  }
  if (rev.status !== 0) return failed(`reviewer exit=${rev.status ?? 'signal'}: ${tail(rev)}`)
  // From `before`, also in an unbound chain: a foreign commit landed mid-session is no head this reviewer judged.
  const moved = headMoved(before)
  if (moved) return failed(`branch moved during the review: ${moved}`)
  const escalate = scope.pass === 'delta' ? deltaEscalation(rev) : null
  if (escalate) return { detail: `delta review escalated: ${escalate}`, rejection: null, escalate }
  const rejection = reviewerRejection(rev, truncated)
  // Without its verdict line the host never saw the findings, so the rejection stands: it is no unreproduced claim.
  if (rejection && verdict.kind !== 'verdict')
    return failed(persisted(`reviewer rejected, verdict line ${verdict.kind}`, rejection))
  if (rejection) return rejected(rejection, `reviewer rejected: ${firstLine(rejection)}`)
  if (verdict.kind === 'invalid') return failed(verdict.detail)
  if (verdict.kind === 'verdict' && verdict.verdict.verdict === 'reject') {
    const text = reviewVerdictRejectionText(KERNEL_REVIEW_REJECT, verdict.verdict)
    return rejected(boundRejection(text, truncated), `reviewer rejected: ${firstLine(text)}`)
  }
  // Judged where the session ended, before any fix-up or host commit; enforced below, before anything is recorded.
  const unjudged = missingJudgment(job, passDeps, verdict, before, passDeps.attestedHead)
  // A pass may carry findings too: a reproduced one beats the approval, the rest are notes.
  const claims = gateFindings(true)
  if (claims.kind === 'fault') return failed(claims.detail)
  if (claims.blocking.length) {
    const text = [KERNEL_REVIEW_REJECT, 'host-verified findings:', ...claims.blocking].join('\n')
    const detail = 'reviewer passed a change with a host-verified blocking finding'
    return { detail: persisted(detail, text), rejection: boundRejection(text, truncated) }
  }
  sayNotes(claims.notes)
  // Post-review fast guard on the reviewer's own commits (+ one bounded fix-up session), before host bookkeeping.
  const post = before && head() !== before ? postReviewGuard(job, passDeps, headMoved) : null
  if (post) return failed(post)
  // A green guard and an already-reviewed verdict attest nothing new: a commit landed meanwhile was never audited.
  if (head() !== passDeps.attestedHead) return failed('branch moved after the reviewer attestation')
  // Read before the host's baseline commit, which is bookkeeping: it never counts as the review commit of this pass.
  const reviewedBefore = scope.pass === 'delta' && head() === scope.eligibility.prior.to
  const sessionCommitted = head() !== before
  const stale = refreshTpBaseline(job, passDeps, headMoved)
  if (stale) return failed(stale)
  const unreviewed = sessionCommitted ? before : passDeps.attestedHead
  if (verdict.kind === 'verdict' && verdict.verdict.verdict === 'pass') {
    const hostFailure = hostReviewCommit(
      job,
      verdict.verdict,
      fixesTrailers,
      passDeps,
      headMoved,
      reviewedBefore,
    )
    if (hostFailure) return failed(hostFailure)
  }
  // The audited head is the one `headMoved` last attested, never a fresh read of the branch: any later commit fails
  // closed here or after the gates, never folded in (QA-A0D3863D2).
  const reviewed = passDeps.attestedHead
  if (head() !== reviewed) return failed('branch moved after the reviewer attestation')
  if (freshHead && (!reviewed || reviewed === unreviewed))
    return failed('fresh reviewer made no new review commit')
  const delta =
    scope.pass === 'delta'
      ? deltaSessionAttempt(job.branch, before, reviewed, scope.eligibility)
      : null
  const gates = kernelGatesFailure(job, passDeps, delta && reviewerSessionJson(delta))
  // Only the delta-chain range gate escalates.
  if (gates?.includes('--delta-session'))
    return { detail: gates, rejection: null, escalate: `delta chain gate red: ${gates}` }
  if (gates) return failed(gates)
  if (head() !== reviewed) return failed('branch moved during the review gates')
  // The gates also pass on an earlier review's trailer and pin, so a silent session fails here: a failed session (no
  // rejection, nothing recorded), which a retry reviews again.
  if (unjudged) return failed(unjudged)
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
