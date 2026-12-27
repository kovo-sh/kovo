/**
 * The kovo-dispatch `job-done` hook runs independent R3-05 review after a successful `implement` job with
 * `--kernel-review` or `"kernelReview": true`, before pre-gate formatting and merge.
 *   1. Diff `main...agents/<stream>` and number every changed manifest entry, `src/server/kernel/**` path,
 *      and the manifest itself. Missing or invalid manifests fail closed. An empty lane or format-equivalence
 *      proven for every file against main's pinned oxfmt and strict AST logs `KERNEL_REVIEW_SKIP`, as does an
 *      AST-verified pure `Kernel-move: <ticket>` (the checker's verdict: 0 behavioral diffs, 0 demotions).
 *   2. A fresh independent Opus 5.6 reviewer session (`--review-model opus`; kernel reviews are Opus-only) reviews the raw diff and oracle spec, commits a rejecting FP pin, and emits
 *      `KERNEL_REVIEW_VERDICT {...}`. Opus permits one `opus-cyber` hop on a genuine pre-commit exit-42 stop. Pool placement returns commits and stdout. On pass, the host validates the pin and
 *      handles `Reviewed-by:` and any branch-local `Closes-post-review:` trailers.
 *   3. Both `check-kernel-review.ts --base main` and `--fail-on-pending --base main --range-only` must pass on the pulled head.
 *   4. The `train-parity` child runs `trainKernelReview()` on the exact train `special` list derived from the
 *      reviewed head's net `main...HEAD` diff. A coverage gap gets one focused follow-up with fresh gates and
 *      parity before `KERNEL_REVIEW_PASS` and the caller's pre-enqueue check. A remaining gap fails closed.
 * A memo hit requires a matching branch kernel-diff fingerprint against the current main merge-base and both
 * gates passing again; else a PASS of another branch (an `-r2` retry) is reused only on an identical
 * branch-independent `kernelDiffHash` (kernel-lane + parity-pin blobs, admitted reviewer family, <= 24h,
 * `KOVO_FORCE_KERNEL_REVIEW=1` skips), logged `KERNEL_REVIEW_REUSE_KERNEL_HASH`. One structured rejection may trigger one author revision. A non-zero review exit
 * requires a concrete structured counterexample to qualify. A new descendant commit requires a fresh review
 * and gates with memo skip. A retry chained to a host-recorded `pass=full` of an ancestor with a small kernel
 * delta runs as a focused `pass=delta` review (kernel-reviewer-sessions.mts), verified by `--delta-session`. Infrastructure failures, no-commit revisions and repeat rejections fail closed.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { writeGeneratedBrief } from './log-redact.mts'
import { fileURLToPath } from 'node:url'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  kernelDeltaLineCount,
  lookupKernelHashReuse,
  lookupKernelReviewMemo,
  recordKernelReviewPass,
} from './kernel-review-memo.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS, trainKernelReview } from './merge-train-kernel-review.mts'
import { settleKernelCheckUnplaced } from './kernel-check-offload.mts'
import { settleKernelCheckFault } from './kernel-gate-verdict.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'
import { buildKernelReviewPacket, kernelReviewPacketLogLine } from './kernel-review-packet.mts'
import {
  branchLocalOpenPostReviews,
  buildReviewerFixupPrompt,
  commitReviewVerdict,
  postReviewClosePromptSection,
  reviewerPostCheck,
  reviewVerdictFromStdout,
  reviewVerdictRejectionText,
} from './kovo-dispatch-review-commit.mts'
import {
  KERNEL_DIR_PREFIX,
  KERNEL_MANIFEST_REL,
  isTrainSpecialPath,
  kernelLaneFilesTouched,
} from './kernel-lane.mts'
import { kernelFastGuardPlaced } from './kovo-dispatch-kernel-overlap.mts'
import { runPostJobSession, wallClock } from './post-job-placement.mts'
import {
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
  boundRejection,
  buildKernelRevisionPrompt,
  kernelRepairBlock,
  kernelRepairCommitProblem,
  kernelRepairWorktreeProblem,
  reviewerCounterexample,
  reviewerRejection,
} from './kovo-dispatch-repair-brief.mts'
import { reviewerCyberHop } from './kernel-review-cyber-hop.mts'
import {
  KERNEL_REVIEW_MODEL,
  KERNEL_REVIEW_NEON_MODEL,
  spilloverLadderDeps,
  spilloverNodeFallback,
} from './kernel-review-spillover-fallback.mts'
import {
  deltaEscalation,
  deltaReviewEligibility,
  deltaSessionAttempt,
  readReviewerSessions,
  recordReviewerSession,
  reviewChainGit,
  reviewerSessionJson,
} from './kernel-reviewer-sessions.mts'
import { LOCAL_NODE } from './agy-node-registry.mts'
import { HANDOFF_EXIT_CODE } from './worker-registry.mjs'
import { DEFAULT_EXPECTED_MODEL } from '../dispatch-worker.mjs'
import { persistReviewReject, reviewRejectsDir } from './kernel-review-reject-log.mts'
import { cleanTwinFuzzPrecheck } from './kernel-clean-twin-precheck.mts'
import { preReviewReceiptLines } from './r305-review-receipt.mts'
import { join } from 'node:path'
import {
  attestedReviewerModel,
  buildKernelReviewPrompt,
  buildReviewerArgv,
  DEFAULT_REVIEW_MODEL,
  KERNEL_REVIEWER_MODELS,
  kernelReviewerLine,
  selectKernelReviewer,
} from './kovo-dispatch-kernel-review-brief.mts'
import {
  allKernelFilesFormatEquivalent,
  buildKernelCheckCommands,
  ensureWorktree,
  kernelGatesFailure,
  tail,
  TRAIN_PARITY_CMD,
  trainParityGap,
  verifiedKernelMoveTicket,
} from './kovo-dispatch-kernel-review-gates.mts'
import {
  branchChangedFiles,
  branchFixesTrailers,
  branchHeadSha,
  KERNEL_REVIEW_BASE,
  loadKernelManifest,
} from './kovo-dispatch-kernel-review-lane.mts'

export {
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
  buildKernelRevisionPrompt,
  reviewerRejection,
} from './kovo-dispatch-repair-brief.mts'
// The kernel-lane rule (one definition, shared with the pre-enqueue kernel guard).
export { KERNEL_DIR_PREFIX, KERNEL_MANIFEST_REL, isTrainSpecialPath, kernelLaneFilesTouched }
export { KERNEL_REVIEW_MODEL, KERNEL_REVIEW_NEON_MODEL }
export {
  attestedReviewerModel,
  buildKernelReviewPrompt,
  buildReviewerArgv,
  DEFAULT_REVIEW_MODEL,
  KERNEL_REVIEWER_MODELS,
  kernelReviewerLine,
  REVIEW_MODEL_CHOICES,
  selectKernelReviewer,
} from './kovo-dispatch-kernel-review-brief.mts'
export {
  buildKernelCheckCommands,
  buildTrainParityArgv,
} from './kovo-dispatch-kernel-review-gates.mts'
export {
  branchChangedFiles,
  branchFixesTrailers,
  KERNEL_REVIEW_BASE,
  kernelFilesTouched,
  loadKernelManifest,
  parseKernelManifest,
} from './kovo-dispatch-kernel-review-lane.mts'
/** The `buildReviewerArgv` pin of a session that writes the fix instead of reviewing it. */
export const AUTHOR_SESSION_PIN = Object.freeze({ expectedModel: DEFAULT_EXPECTED_MODEL })
export const KERNEL_REVIEW_FAILED = 'kernel-review-failed'
export const KERNEL_REVIEW_COVERAGE_GAP = 'KERNEL_REVIEW_COVERAGE_GAP'
const SELF = fileURLToPath(import.meta.url)

/** Reviewer models a reused PASS may come from under the job's review policy (`--review-model`). */
const reuseReviewerModels = choice =>
  ({ opus: [KERNEL_REVIEW_MODEL] })[choice] ?? KERNEL_REVIEWER_MODELS

/**
 * Reuse a passing review whose kernel-diff fingerprint is byte-identical on this branch, else one whose
 * branch-independent `kernelDiffHash` matches (an `-r2` retry); true = hit AND both gates re-passed.
 */
function kernelReviewMemoHit(job, memoCtx, { say, spawnSync, opts }) {
  const memo = lookupKernelReviewMemo(memoCtx)
  const policy = {
    worktree: job.localWorktree,
    reviewerModels: reuseReviewerModels(job.reviewModel ?? DEFAULT_REVIEW_MODEL),
    nowMs: Date.now(),
  }
  const reuse = memo.kind === 'hit' ? null : lookupKernelHashReuse(memoCtx, policy)
  const hit = memo.kind === 'hit' || reuse.kind === 'hit'
  const gateFailure = hit ? kernelGatesFailure(job, { spawnSync, opts }) : null
  if (hit && gateFailure === null) {
    const { fingerprint, reviewerId, headSha, branch } =
      memo.kind === 'hit' ? memo.record : reuse.record
    if (memo.kind === 'hit')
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
  const why = hit ? `gate failed: ${gateFailure}` : `${memo.reason}; ${reuse.reason}`
  say(`[kovo-dispatch] KERNEL_REVIEW_MEMO_MISS job=${job.stream} (${why}); running a fresh review`)
  return false
}

/** One dispatch-worker session on the branch worktree, placed like a coding worker (POST-JOB-PLACEMENT). */
function runPlacedSession(
  job,
  prompt,
  tmpPrefix,
  { repoRoot, env, say, spawnSync, opts },
  pin = {},
) {
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), tmpPrefix))
  try {
    const promptFile = join(tmp, 'prompt.md')
    writeGeneratedBrief(promptFile, prompt)
    const local = { worktree: job.localWorktree, promptFile }
    // A remote session's commits are pulled back onto the branch before any later check runs on the pulled
    // head, and its stdout (the verdict line) crosses as the remote stdout frame; local only when no remote is
    // eligible. Nothing uncommitted ever survives a remote session, so the protocol never relies on it.
    const session = {
      prompt,
      argv: at => buildReviewerArgv({ ...at, ...pin }),
      runLocal: () => spawnSync(process.execPath, buildReviewerArgv({ ...local, ...pin }), opts),
    }
    // A neon review runs on exactly the AgY node selectKernelReviewer picked (the signed-in account its quota check
    // counted; pool nodes may lack agy sign-in), never moved; a forced neon without a qualified node stays local.
    const node = pin.reviewer?.kind === 'neon' ? (pin.reviewer.node ?? LOCAL_NODE) : null
    return runPostJobSession(job, session, { repoRoot, env: opts.env, say, spawnSync }, node)
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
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
function runReviewPass(job, promptOf, passDeps, headMoved, fixesTrailers, freshHead, scope) {
  const { say, repoRoot, spawnSync, env, reviewer } = passDeps
  const failed = detail => ({ detail, rejection: null })
  const [startedAt, head] = [Date.now(), () => branchHeadSha(repoRoot, job.branch, spawnSync)]
  const session = pin =>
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
  const truncated = bytes =>
    say(
      `[kovo-dispatch] KERNEL_REVIEW_REJECT_EXCERPT_TRUNCATED job=${job.stream} bytes=${bytes} kept=${KERNEL_REVIEW_REJECT_EXCERPT_BYTES}`,
    )
  const verdict = reviewVerdictFromStdout(rev.stdout)
  // Every rejection lands in the canonical counterexample file; the detail names it (kernel-review-reject-log.mts).
  const persisted = (detail, excerpt) =>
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
  const rejected = rejection => {
    const first = rejection.split('\n', 1)[0].slice(0, 200)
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
  if (verdict.kind === 'verdict') {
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

/** `reviewerPostCheck` in the branch worktree; the fix-up session is the active reviewer, attested like its review. */
function postReviewGuard(job, passDeps, headMoved) {
  const { say, opts, reviewer } = passDeps
  const base = KERNEL_REVIEW_BASE
  const fixup = failure => {
    const brief = {
      stream: job.stream,
      branch: job.branch,
      reviewerModel: reviewer.model,
      base,
      failure,
    }
    const rev = runPlacedSession(
      job,
      buildReviewerFixupPrompt(brief),
      'kovo-kernel-fixup-',
      passDeps,
      {
        reviewer,
      },
    )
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
function hostReviewCommit(
  job,
  verdict,
  fixesTrailers,
  { say, spawnSync, opts, reviewer, attestedHead },
  headMoved,
) {
  const outcome = commitReviewVerdict({
    worktree: job.localWorktree,
    verdict,
    reviewerModel: reviewer.model,
    fixesTrailers,
    baseGate: buildKernelCheckCommands()[0],
    parentPostReviews: job.closesPostReviews ?? [], // DAG job `closesPostReviews` (kernel P0 fix-forward)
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
  const closes = outcome.closedPostReviews.join(',') || '-'
  say(
    `[kovo-dispatch] KERNEL_REVIEW_HOST_COMMIT job=${job.stream} case=${id} sha=${outcome.sha.slice(0, 12)} closes=${closes}`,
  )
  const moved = headMoved(attestedHead)
  return moved ? `host review commit failed attestation: ${moved}` : null
}

/**
 * The single author revision session: `{ head }` = the new branch head, a strict descendant of the pre-revision
 * head; `{ problem }` when the session fails, makes no commit, rewrites the branch, or git cannot answer.
 */
function runAuthorRevision(job, prompt, passDeps, scope, expectedHead) {
  const { repoRoot, spawnSync } = passDeps
  const before = branchHeadSha(repoRoot, job.branch, spawnSync)
  if (!before) return { problem: `cannot resolve ${job.branch} before the revision` }
  if (expectedHead && before !== expectedHead)
    return { problem: 'branch moved since the counterexample review' }
  const dirty = () => scope && kernelRepairWorktreeProblem(job.localWorktree, passDeps)
  const beforeProblem = dirty()
  if (beforeProblem) return { problem: beforeProblem }
  const rev = runPlacedSession(job, prompt, 'kovo-kernel-revise-', passDeps, AUTHOR_SESSION_PIN)
  if (rev.status !== 0)
    return { problem: `author revision exit=${rev.status ?? 'signal'}: ${tail(rev)}` }
  const after = branchHeadSha(repoRoot, job.branch, spawnSync)
  if (!after) return { problem: `cannot resolve ${job.branch} after the revision` }
  const afterProblem = dirty()
  if (afterProblem) return { problem: afterProblem }
  if (after === before) return { problem: 'author revision made no new commit', noCommit: true }
  const args = ['-C', repoRoot, 'merge-base', '--is-ancestor', before, after]
  if (spawnSync('git', args, { encoding: 'utf8' }).status !== 0)
    return { problem: `author revision rewrote ${before.slice(0, 12)} -> ${after.slice(0, 12)}` }
  const outside = scope && kernelRepairCommitProblem(before, after, scope, passDeps)
  if (outside) return { problem: outside }
  return { head: after }
}

/**
 * Reviewer-session attestation: null when `to` is `from` or descends from it through commits that ALL carry the
 * ACTIVE reviewer's `Author-model: <model>` trailer (the brief's commit protocol); otherwise the reason the head
 * moved under the review (a foreign commit, another reviewer model, a rewrite, or a git failure) -> fail closed.
 * Commits trusted `main` already holds are not the branch's own, so a merge of `main` needs the trailer only on the
 * merge commit itself; an unresolvable `main` (null) excludes nothing.
 */
export function reviewerHeadMoveProblem(
  repoRoot,
  from,
  to,
  spawnSync,
  model,
  trustedMainSha = branchHeadSha(repoRoot, KERNEL_REVIEW_BASE, spawnSync),
) {
  if (from === to) return null
  const git = args => spawnSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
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
 * Run the chain for one finished job. Returns `{ ok, skipped?, detail?, kernelFiles?, head? }`; for a fresh
 * overlapping review, `head` is where both gates passed, reached from the reviewer session's start only through
 * the reviewer's own commits or the one auto-revise author commit the brand-new review then passed (anything else
 * fails closed), so job-done can tell an attested commit from any other head movement while the pre-enqueue check
 * overlapped the review.
 * `deps`: { repoRoot, env, say, spawnSync, exists, readFile, maxKernelReviewRevisions? (0 | 1, default 1) }.
 * `job.kernelReviewRevisionsUsed` persists the spent revision across chain re-runs (the overlap's serial re-run).
 * A kernel check the pool never placed in its wait budget is `{ ok: false, detail: 'kernel-check-unplaced' }`; a
 * kernel gate that named no verdict (exit 2 / 3 / host fault) is `{ ok: false, detail: 'kernel-check-fault' }`.
 */
export const runKernelReviewChain = (job, deps) =>
  settleKernelCheckUnplaced(
    () => settleKernelCheckFault(() => reviewChain(job, deps), job.stream, deps.say ?? (() => {})),
    job.stream,
    deps.say ?? (() => {}),
  )
function reviewChain(job, deps) {
  const { repoRoot, env = process.env, say = () => {}, maxKernelReviewRevisions = 1 } = deps
  // One revision round at most, by construction (no loop below); any other value is a caller bug.
  if (maxKernelReviewRevisions !== 0 && maxKernelReviewRevisions !== 1)
    throw new Error(`runKernelReviewChain: maxKernelReviewRevisions must be 0 or 1`)
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const exists = deps.exists ?? existsSync
  let counterexampleRepair = false
  const repairEvent = (event, fields = '') =>
    say(`[kovo-dispatch] KERNEL_REVIEW_AUTO_REPAIR_${event} job=${job.stream}${fields}`)
  const fail = detail => {
    if (counterexampleRepair) repairEvent('FAIL', ` reason=${JSON.stringify(detail)}`)
    say(`[kovo-dispatch] KERNEL_REVIEW_FAILED job=${job.stream} ${detail}`)
    return { ok: false, detail: KERNEL_REVIEW_FAILED, reason: detail }
  }
  let kernel
  try {
    kernel = loadKernelManifest(repoRoot, deps.readFile)
  } catch (err) {
    return fail(`manifest: ${err?.message ?? err}`)
  }
  const changed = branchChangedFiles(repoRoot, job.branch, { spawnSync })
  if (!changed) return fail(`cannot diff ${KERNEL_REVIEW_BASE}...${job.branch}`)
  let kernelFiles = kernelLaneFilesTouched(changed, kernel)
  if (kernelFiles.length === 0) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (no confirmation-kernel files touched)`,
    )
    return { ok: true, skipped: true, kernelFiles }
  }
  if (!ensureWorktree(job, { repoRoot, env, spawnSync, exists }))
    return fail('worktree re-attach failed')
  const opts = { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8', maxBuffer: 64 << 20 }
  // Format-equivalent lane: the checker's own fail-closed predicate (the one the train counts as covered).
  if (allKernelFilesFormatEquivalent(job, kernelFiles, { spawnSync, opts })) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (${kernelFiles.length} kernel file(s) format-equivalent to pinned oxfmt)`,
    )
    return { ok: true, skipped: true, kernelFiles }
  }
  const moveTicket = verifiedKernelMoveTicket(job, kernelFiles, { repoRoot, spawnSync, opts })
  if (moveTicket !== null) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (AST-verified pure Kernel-move: ${moveTicket})`,
    )
    return { ok: true, skipped: true, kernelFiles }
  }
  const memoCtx = { repoRoot, branch: job.branch, base: KERNEL_REVIEW_BASE, env, spawnSync, kernel }
  // One reviewer per chain run, chosen lazily (a memo hit selects none); every pass and attestation binds to it.
  const passDeps = {
    repoRoot,
    env,
    say,
    spawnSync,
    opts,
    reviewer: null,
    memoPass: { pass: 'full' },
    reviewedSession: null,
    attestedHead: null, // the head `headMoved` last accepted: the only head a pass may record
  }
  const reviewerOf = () => {
    passDeps.reviewer ??= selectKernelReviewer(job.reviewModel)
    return passDeps.reviewer
  }
  // Overlap binding (auto-merge kernel lane): every reviewer pass may only advance the head by its own commits.
  const overlap = Boolean(job.autoMerge && job.kernelLane)
  let from = overlap ? branchHeadSha(repoRoot, job.branch, spawnSync) : null
  let head = null
  // `since` = the head already attested in this pass: an unbound chain (`from` null) attests the commits after it.
  const headMoved = (since = null) => {
    const at = branchHeadSha(repoRoot, job.branch, spawnSync)
    head = from ? at : null
    const start = from ?? since
    if (start && !at) return `cannot resolve ${job.branch}`
    const problem = start
      ? reviewerHeadMoveProblem(repoRoot, start, at, spawnSync, reviewerOf().model)
      : null
    if (!problem) passDeps.attestedHead = at
    return problem
  }
  const fixesOf = () => branchFixesTrailers(repoRoot, job.branch, { spawnSync })
  const noFixes = `cannot read Fixes trailers on ${KERNEL_REVIEW_BASE}..${job.branch}`
  const reviewPass = (coverageGap, pass, freshHead = null, delta = null) => {
    const { stream, branch } = job
    const fixesTrailers = fixesOf()
    if (!fixesTrailers) return { detail: noFixes, rejection: null }
    // Branch-local `Post-review: pending` IDs the full-range review must close on `pass` (never base IDs).
    const wt = { worktree: job.localWorktree, spawnSync, env: opts.env }
    const open = branchLocalOpenPostReviews(wt, KERNEL_REVIEW_BASE)
    if (typeof open === 'string') return { detail: `post-review scan: ${open}`, rejection: null }
    // <5s pre-R3-05 clean-twin fuzz: a confirming mutant rejects (auto-revise) before any reviewer is spawned.
    const fuzzHead = () => branchHeadSha(repoRoot, branch, spawnSync)
    const fuzzDeps = { say, spawnSync, env: opts.env, head: fuzzHead, clock: wallClock }
    // A spent pool capacity wait throws KernelCheckUnplacedError: runKernelReviewChain settles it.
    const fuzz = cleanTwinFuzzPrecheck(job, {
      ...fuzzDeps,
      scheduler: spawnPoolScheduler,
      timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    })
    if (fuzz) return fuzz
    // Deterministic receipt BEFORE the session: the reviewer never idles on full suites (r305-review-receipt.mts).
    const receiptAt = {
      worktree: job.localWorktree,
      base: KERNEL_REVIEW_BASE,
      env: opts.env,
      spawnSync,
    }
    const receipt = preReviewReceiptLines({ ...receiptAt, head: fuzzHead() ?? branch }).join('\n')
    const fresh = passDeps.reviewer === null
    const { model } = reviewerOf()
    if (fresh) say(kernelReviewerLine(stream, passDeps.reviewer))
    const worktree = job.localWorktree
    const files = delta ? delta.deltaFiles : kernelFiles
    // Advisory host context map, appended after the unchanged brief (reviewer/model/effort untouched).
    const [baseRef, headRef] = delta ? [delta.prior.to, delta.head] : [KERNEL_REVIEW_BASE, branch]
    const packet = buildKernelReviewPacket({
      cwd: repoRoot,
      baseRef,
      headRef,
      kernelFiles: files,
      spawnSync,
    })
    say(kernelReviewPacketLogLine(stream, packet))
    const promptOf = reviewerModel =>
      buildKernelReviewPrompt({
        stream,
        branch,
        kernelFiles,
        fixesTrailers,
        worktree,
        coverageGap,
        reviewerModel,
        delta,
      }) +
      postReviewClosePromptSection(open, KERNEL_REVIEW_BASE, job.closesPostReviews ?? []) +
      receipt +
      packet.markdown
    say(
      `[kovo-dispatch] KERNEL_REVIEW_START job=${stream} files=${files.length} model=${model} pass=${pass}`,
    )
    const scope = delta ? { pass: 'delta', eligibility: delta } : { pass: 'full' }
    return runReviewPass(job, promptOf, passDeps, headMoved, fixesTrailers, freshHead, scope)
  }
  /** The first pass: `pass=delta` on a verified ancestor full pass (kernel-reviewer-sessions.mts), else full. */
  const firstPass = () => {
    const elig = deltaReviewEligibility({
      git: reviewChainGit(repoRoot, spawnSync),
      isKernel: p => kernelLaneFilesTouched([p], kernel).length > 0,
      kernelLines: (from, to) => kernelDeltaLineCount({ repoRoot, spawnSync, kernel }, from, to),
      ledger: readReviewerSessions(env),
      branch: job.branch,
      base: KERNEL_REVIEW_BASE,
      head: branchHeadSha(repoRoot, job.branch, spawnSync),
    })
    const why =
      elig.pass === 'delta'
        ? `prior=${elig.prior.to.slice(0, 12)} files=${elig.deltaFiles.length}`
        : `reason=${JSON.stringify(elig.reason)}`
    say(
      `[kovo-dispatch] KERNEL_REVIEW_DELTA_ELIGIBILITY job=${job.stream} pass=${elig.pass} ${why}`,
    )
    if (elig.pass === 'full') return reviewPass(null, 'full')
    const delta = reviewPass(null, 'delta', null, elig)
    if (!delta?.escalate) return delta
    say(
      `[kovo-dispatch] KERNEL_REVIEW_DELTA_ESCALATED job=${job.stream} reason=${JSON.stringify(delta.escalate)}`,
    )
    return reviewPass(null, 'full')
  }
  /** A review pass, plus the single auto-revise round on a structured rejection; the failure detail or null. */
  const review = (coverageGap = null) => {
    const first = coverageGap ? reviewPass(coverageGap, 'coverage-follow-up') : firstPass()
    if (!first?.rejection) return first?.detail ?? null
    const used = job.kernelReviewRevisionsUsed ?? 0
    const budget = `${used}/${maxKernelReviewRevisions}`
    if (used >= maxKernelReviewRevisions) return `${first.detail} (auto-revise spent ${budget})`
    const scope =
      job.allowKernel === true && Array.isArray(job.lease) ? { lease: job.lease, changed } : null
    if (job.allowKernel === false || (first.counterexampleHead && !scope))
      return `${first.detail} (auto-repair requires allowKernel and a known job lease)`
    const blocked = kernelRepairBlock(env)
    if (blocked) return `${first.detail} (auto-repair blocked: ${blocked})`
    const fixesTrailers = fixesOf()
    if (!fixesTrailers) return `${first.detail}; auto-revise: ${noFixes}`
    job.kernelReviewRevisionsUsed = used + 1
    const attempt = `${used + 1}/${maxKernelReviewRevisions}`
    counterexampleRepair = Boolean(first.counterexampleHead)
    if (counterexampleRepair) {
      say(`[kovo-dispatch] KERNEL_REVIEW_FAILED job=${job.stream} ${first.detail}`)
      repairEvent('START', ` attempt=${attempt}`)
    } else say(`[kovo-dispatch] KERNEL_REVIEW_AUTO_REVISE job=${job.stream} attempt=${attempt}`)
    const prompt = buildKernelRevisionPrompt({
      stream: job.stream,
      branch: job.branch,
      kernelFiles,
      fixesTrailers,
      excerpt: first.rejection,
      attempt: used + 1,
      maxRevisions: maxKernelReviewRevisions,
      scope,
    })
    const revised = runAuthorRevision(job, prompt, passDeps, scope, first.counterexampleHead)
    if (counterexampleRepair && revised.noCommit) {
      repairEvent('UNSOUND_STOP', ' reason=no-new-commit')
      counterexampleRepair = false
    }
    if (revised.problem) return `${first.detail}; auto-revise: ${revised.problem}`
    // The author's commit is covered only by the brand-new review below: re-bind the attestation to it and
    // never consult the memo (the prior review rejected; the fresh one is the only verdict for this head).
    if (overlap || counterexampleRepair) from = revised.head
    if (counterexampleRepair) {
      const paths = branchChangedFiles(repoRoot, job.branch, { spawnSync })
      if (!paths) return `cannot diff ${KERNEL_REVIEW_BASE}...${job.branch} after repair`
      kernelFiles = [...new Set([...kernelFiles, ...kernelLaneFilesTouched(paths, kernel)])]
    }
    say(
      `[kovo-dispatch] KERNEL_REVIEW_REVISED job=${job.stream} head=${revised.head.slice(0, 12)} (memo bypassed; fresh reviewer)`,
    )
    const pass = counterexampleRepair ? 'fresh-after-counterexample-repair' : 'fresh-after-revision'
    const second = reviewPass(coverageGap, pass, counterexampleRepair ? revised.head : null)
    return second ? `fresh re-review after auto-revise: ${second.detail}` : null
  }
  const memoHead = branchHeadSha(repoRoot, job.branch, spawnSync)
  const memoHit = kernelReviewMemoHit(job, memoCtx, { say, spawnSync, opts })
  if (!memoHit) {
    const failure = review()
    if (failure) return fail(failure)
  }
  // Train parity BEFORE KERNEL_REVIEW_PASS (and so before the caller's pre-enqueue-check).
  const gap = trainParityGap(job, kernelFiles, kernel, { say, spawnSync, opts })
  if (gap) {
    const missing = gap.missing.join(',')
    say(`[kovo-dispatch] ${KERNEL_REVIEW_COVERAGE_GAP} job=${job.stream} missing=${missing}`)
    if (counterexampleRepair)
      return fail(`${KERNEL_REVIEW_COVERAGE_GAP} after fresh re-review: ${gap.note}`)
    const failure = review(gap)
    if (failure) return fail(`${KERNEL_REVIEW_COVERAGE_GAP} follow-up review: ${failure}`)
    const still = trainParityGap(job, kernelFiles, kernel, { say, spawnSync, opts })
    if (still)
      return fail(
        `${KERNEL_REVIEW_COVERAGE_GAP} missing=${still.missing.join(',')} after the follow-up review: ${still.note}`,
      )
  }
  // The pass covers exactly the head a reviewer (or the memo) covered: a commit landed since then fails closed.
  const reviewed = passDeps.reviewedSession?.head ?? memoHead
  if (!reviewed || branchHeadSha(repoRoot, job.branch, spawnSync) !== reviewed)
    return fail('branch moved before train parity completed')
  if (memoHit && !gap) return { ok: true, kernelFiles }
  if (counterexampleRepair) {
    job.kernelReviewCounterexampleRepairHead = from
    repairEvent('PASS', ` head=${head.slice(0, 12)}`)
  }
  say(`[kovo-dispatch] KERNEL_REVIEW_PASS job=${job.stream} files=${kernelFiles.length}`)
  const { reviewer, reviewedSession: session } = passDeps
  const attest =
    reviewer && session
      ? {
          kind: 'attest',
          worktree: job.localWorktree,
          reviewerModel: reviewer.model,
          reviewSession: session.range,
          reviewMs: session.ms,
        }
      : { kind: 'unattested' }
  const memo = recordKernelReviewPass(
    memoCtx,
    reviewed,
    undefined,
    undefined,
    passDeps.memoPass,
    attest,
  )
  const hashNote =
    memo.kind === 'recorded' && (memo.hash.ok ? memo.hash.hash : `none (${memo.hash.reason})`)
  say(
    memo.kind === 'recorded'
      ? `[kovo-dispatch] KERNEL_REVIEW_MEMO_RECORDED job=${job.stream} fingerprint=${memo.record.fingerprint} kernel_hash=${hashNote}`
      : `[kovo-dispatch] KERNEL_REVIEW_MEMO_SKIPPED job=${job.stream} (${memo.reason})`,
  )
  return { ok: true, kernelFiles, head }
}

/**
 * `train-parity` child CLI: `node scripts/lib/kovo-dispatch-kernel-review.mjs train-parity --root <worktree>
 * --base <ref> --special <path>[,<path>...] [--script <check-kernel-review>]`. Prints the merge train's
 * `trainKernelReview()` verdict as one JSON line; exit 0 = covered, 1 = gap / violation, 2 = usage.
 */
export function trainParityMain(
  argv,
  io = { out: s => process.stdout.write(s), err: s => process.stderr.write(s) },
) {
  const flag = name => {
    const i = argv.indexOf(name)
    return i >= 0 ? argv[i + 1] : undefined
  }
  const [worktree, baseRef, special, script] = ['--root', '--base', '--special', '--script'].map(
    flag,
  )
  if (argv[0] !== TRAIN_PARITY_CMD || !worktree || !baseRef || special === undefined) {
    io.err(
      `usage: ${TRAIN_PARITY_CMD} --root <worktree> --base <ref> --special <p,...> [--script <f>]\n`,
    )
    return 2
  }
  const list = special.split(',').filter(Boolean)
  const verdict = trainKernelReview({
    worktree,
    baseRef,
    special: list,
    ...(script ? { script } : {}),
  })
  io.out(`${JSON.stringify({ ok: verdict.ok, note: verdict.note, special: list })}\n`)
  return verdict.ok ? 0 : 1
}

const invokedPath = process.argv[1]
if (invokedPath && existsSync(invokedPath) && realpathSync(invokedPath) === realpathSync(SELF)) {
  process.exitCode = trainParityMain(process.argv.slice(2))
}
