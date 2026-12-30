/**
 * The R3-05 review chain's guards around a reviewer session (kovo-dispatch-kernel-review.mjs): memo reuse, the
 * reviewer-commit attestation, the post-review fast guard and the host review commit. Each fails closed.
 */
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { lookupKernelHashReuse, lookupKernelReviewMemo } from './kernel-review-memo.mts'
import { KERNEL_REVIEW_MODEL, type KernelReviewer } from './kernel-review-spillover-fallback.mts'
import { kernelFastGuardPlaced } from './kovo-dispatch-kernel-overlap.mts'
import { readReviewerSessions, reviewChainGit, reviewedMain } from './kernel-reviewer-sessions.mts'
import { staleKernelImports } from './kernel-review-staleness.mts'
import {
  attestedReviewerModel,
  DEFAULT_REVIEW_MODEL,
  KERNEL_REVIEWER_MODELS,
} from './kovo-dispatch-kernel-review-brief.mts'
import { kernelGatesFailure, kernelRangeGate, tail } from './kovo-dispatch-kernel-review-gates.mts'
import { branchHeadSha, KERNEL_REVIEW_BASE } from './kovo-dispatch-kernel-review-lane.mts'
import {
  type KernelReviewJob,
  runReviewerSession,
  type SessionDeps,
} from './kovo-dispatch-kernel-review-session.mts'
import {
  buildReviewerFixupPrompt,
  bypassCasePinProblem,
  commitReviewVerdict,
  reviewerPostCheck,
  type ReviewVerdict,
  type SessionVerdict,
  type SpawnFn,
} from './kovo-dispatch-review-commit.mts'
import { poolOpPorts } from './pool-op.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'

/** The chain state one review pass reads; `attestedHead` = the head `headMoved` last accepted. */
export interface ReviewPassDeps extends SessionDeps {
  readonly reviewer: KernelReviewer
  readonly attestedHead: string | null
}
/** The chain's reviewer-commit attestation: null, or why the branch head may not have moved. */
export type HeadMoved = (since?: string | null) => string | null

/** Reviewer models a reused PASS may come from under the job's review policy (`--review-model`). */
const reuseReviewerModels = (choice: string): readonly string[] =>
  ({ opus: [KERNEL_REVIEW_MODEL] } as Record<string, readonly string[]>)[choice] ??
  KERNEL_REVIEWER_MODELS

/**
 * Reuse a passing review whose kernel-diff fingerprint is byte-identical on this branch, else one whose
 * branch-independent `kernelDiffHash` matches (an `-r2` retry); true = hit, not stale (no behavioural kernel edit on main
 * since that review touches a file the branch imports) AND the gates re-passed.
 */
export function kernelReviewMemoHit(
  job: KernelReviewJob,
  memoCtx: Parameters<typeof lookupKernelReviewMemo>[0],
  { say, spawnSync, opts }: Pick<SessionDeps, 'say' | 'spawnSync' | 'opts'>,
): boolean {
  const memo = lookupKernelReviewMemo(memoCtx)
  const policy = {
    worktree: job.localWorktree,
    reviewerModels: reuseReviewerModels(job.reviewModel ?? DEFAULT_REVIEW_MODEL),
    nowMs: Date.now(),
  }
  const reuse = memo.kind === 'hit' ? null : lookupKernelHashReuse(memoCtx, policy)
  const hit = memo.kind === 'hit' ? memo : reuse?.kind === 'hit' ? reuse : null
  const stale = hit ? memoStaleReason(memoCtx, hit.record.headSha) : null
  const gateFailure = hit && !stale ? kernelGatesFailure(job, { spawnSync, opts }) : null
  if (hit && stale === null && gateFailure === null) {
    const { fingerprint, reviewerId, headSha, branch } = hit.record
    if (reuse?.kind !== 'hit')
      say(
        `[kovo-dispatch] KERNEL_REVIEW_MEMO_HIT job=${job.stream} fingerprint=${fingerprint} reviewer=${reviewerId}`,
      )
    else {
      const { reviewerModel, reviewSession, reviewMs } = reuse.attestation
      say(
        `[kovo-dispatch] KERNEL_REVIEW_REUSE_KERNEL_HASH job=${job.stream} hash=${reuse.hash} orig_sha=${headSha} ` +
          `orig_branch=${branch} reviewer=${reviewerModel} session=${reviewSession} saved_ms=${reviewMs}`,
      )
    }
    return true
  }
  const misses = [memo, reuse].flatMap(r => (r?.kind === 'miss' ? [r.reason] : []))
  const why = stale ?? (hit ? `gate failed: ${gateFailure}` : misses.join('; '))
  say(`[kovo-dispatch] KERNEL_REVIEW_MEMO_MISS job=${job.stream} (${why}); running a fresh review`)
  return false
}

/** Why the memoized review of `reviewedHead` is stale for the branch as it stands, else null (unreadable = stale). */
function memoStaleReason(
  c: Parameters<typeof lookupKernelReviewMemo>[0],
  reviewedHead: string,
): string | null {
  const git = reviewChainGit(c.repoRoot, c.spawnSync as SessionDeps['spawnSync'])
  const from = reviewedMain(readReviewerSessions(c.env), git, c.base, reviewedHead)
  const stale = from
    ? staleKernelImports({ ...c, reviewedMain: from, head: c.branch }, poolOpPorts(c.env))
    : { kind: 'unreadable' as const, reason: `no merge-base ${c.base}...${reviewedHead}` }
  if (stale.kind === 'unreadable') return `cannot tell whether the review is stale: ${stale.reason}`
  return stale.files.length ? `stale review: main changed ${stale.files.join(',')}` : null
}

/** `reviewerPostCheck` in the branch worktree; the fix-up session is the active reviewer, attested like its review. */
export function postReviewGuard(
  job: KernelReviewJob,
  passDeps: ReviewPassDeps,
  headMoved: HeadMoved,
): string | null {
  const { say, opts, reviewer } = passDeps
  const base = KERNEL_REVIEW_BASE
  const fixup = (failure: string) => {
    const brief = {
      stream: job.stream,
      branch: job.branch,
      reviewerModel: reviewer.model,
      base,
      failure,
    }
    const session = runReviewerSession(
      job,
      buildReviewerFixupPrompt(brief),
      'kovo-kernel-fixup-',
      passDeps,
      {
        reviewer,
      },
    )
    // No stand-in here: another model's commit would not attest as this reviewer's.
    if (session.kind === 'unavailable') return `${session.cause}: ${session.detail}`
    const rev = session.result
    return rev.status === 0
      ? headMoved(passDeps.attestedHead)
      : `exit=${rev.status ?? 'signal'}: ${tail(rev)}`
  }
  // Placed like the pre-review guard: a pool remote when `local` is disabled, never the devbox (fleet CPU).
  const check = () =>
    kernelFastGuardPlaced(job.localWorktree, opts.env ?? process.env, spawnPoolScheduler)
  return reviewerPostCheck({ stream: job.stream, check, fixup, say })
}

/** The host commit for a `pass` verdict (kovo-dispatch-review-commit.mts); the failure detail or null. */
export function hostReviewCommit(
  job: KernelReviewJob,
  verdict: Extract<ReviewVerdict, { verdict: 'pass' }>,
  fixesTrailers: readonly string[],
  { say, spawnSync, opts, reviewer, attestedHead }: ReviewPassDeps,
  headMoved: HeadMoved,
  restamp = false, // a stale-review delta on an unchanged branch (ReviewCommitInput.restamp)
): string | null {
  const outcome = commitReviewVerdict({
    worktree: job.localWorktree,
    verdict,
    reviewerModel: reviewer.model,
    fixesTrailers,
    baseGate: kernelRangeGate(job, { spawnSync, opts }),
    restamp,
    spawnSync,
    env: opts.env,
  })
  const id = verdict.bypassCaseId
  if (outcome.kind === 'failed') return `host review commit (${id}): ${outcome.detail}`
  if (outcome.kind === 'already-reviewed') {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_HOST_COMMIT_SKIPPED job=${job.stream} case=${id} (already reviewed)`,
    )
    return null
  }
  say(
    `[kovo-dispatch] KERNEL_REVIEW_HOST_COMMIT job=${job.stream} case=${id} sha=${outcome.sha.slice(0, 12)}`,
  )
  const moved = headMoved(attestedHead)
  return moved ? `host review commit failed attestation: ${moved}` : null
}

/**
 * Reviewer-session attestation: null when `to` is `from` or descends from it through commits that ALL carry the
 * ACTIVE reviewer's `Author-model: <model>` trailer (the brief's commit protocol); otherwise the reason the head
 * moved under the review (a foreign commit, another reviewer model, a rewrite, or a git failure) -> fail closed.
 * Commits trusted `main` already holds are not the branch's own, so a merge of `main` needs the trailer only on the
 * merge commit itself; an unresolvable `main` (null) excludes nothing.
 */
export function reviewerHeadMoveProblem(
  repoRoot: string,
  from: string,
  to: string,
  spawnSync: SpawnFn,
  model: string,
  trustedMainSha: string | null = branchHeadSha(repoRoot, KERNEL_REVIEW_BASE, spawnSync),
): string | null {
  if (from === to) return null
  const git = (args: readonly string[]) =>
    spawnSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  if (git(['merge-base', '--is-ancestor', from, to]).status !== 0)
    return `head ${from.slice(0, 12)} -> ${to.slice(0, 12)} is not a descendant`
  const range = `${from.slice(0, 12)}..${to.slice(0, 12)}`
  const notMain = trustedMainSha ? [`^${trustedMainSha}`] : []
  const log = git(['log', ...COMMIT_BODY_LOG_ARGS, `${from}..${to}`, ...notMain])
  if (log.status !== 0) return `cannot list ${range}`
  const commits = parseCommitTrailerLog(String(log.stdout ?? ''), 'Author-model')
  if (!commits?.length) return `cannot parse commit log ${range}`
  // Every trailer paragraph counts (a trailing Co-Authored-By paragraph never hides Author-model); a commit
  // attests only with >= 1 Author-model trailer and every one naming the reviewer model.
  const foreign = commits.filter(c => attestedReviewerModel(c.values, model) === null)
  return foreign.length
    ? `commit(s) without the reviewer's Author-model trailer: ${foreign.map(c => c.sha.slice(0, 12)).join(',')}`
    : null
}

/**
 * Why a finished session gave no approval of `head`, else null: the one rule behind every recorded pass, whatever the
 * scope or reviewer. A session approves by its own `pass` verdict line, or by its own review commit at the tip: made after
 * `before`, `Reviewed-by: <active reviewer> <case-id>` with a valid pin. An older commit's trailer, a pin without one, or
 * one the session committed past approves nothing. Call it once `headMoved(before)` attested `before..head`.
 */
export function missingJudgment(
  job: Pick<KernelReviewJob, 'localWorktree'>,
  { repoRoot, spawnSync, reviewer }: Pick<ReviewPassDeps, 'repoRoot' | 'spawnSync' | 'reviewer'>,
  verdict: SessionVerdict,
  before: string | null,
  head: string | null,
): string | null {
  if (verdict.kind === 'verdict' && verdict.verdict.verdict === 'pass') return null
  const missing = (commit: string) =>
    `reviewer session ended without a judgment of ${head?.slice(0, 12) ?? 'the branch head'}: ` +
    `no pass verdict line (${verdict.kind}) and ${commit}; review it again`
  if (!before || !head || head === before) return missing('no commit of its own')
  const args = ['-C', repoRoot, 'log', '-1', ...COMMIT_BODY_LOG_ARGS, head]
  const log = spawnSync('git', args, { encoding: 'utf8' })
  const tip =
    log.status === 0 ? parseCommitTrailerLog(String(log.stdout ?? ''), 'Reviewed-by') : null
  if (!tip) return missing('its last commit is unreadable')
  const cases = tip.flatMap(c => c.values).map(v => v.split(/\s+/))
  const caseId = cases.find(([model]) => model === reviewer.model)?.[1]
  if (!caseId) return missing(`its last commit has no "Reviewed-by: ${reviewer.model} <case-id>"`)
  const pin = bypassCasePinProblem(job.localWorktree, caseId)
  return pin && missing(`its review commit names a bad case: ${pin}`)
}
