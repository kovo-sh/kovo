/**
 * The ONE R3-05 kernel lane (KERNEL-REVIEW-FIRST a): the kovo-dispatch `job-done` hook runs an independent review
 * after a successful `implement` job with `--kernel-review` or `"kernelReview": true`, before the branch may enqueue.
 *   1. Diff `main...agents/<stream>` and number every changed manifest entry, `src/server/kernel/**` path,
 *      and the manifest itself. Missing or invalid manifests fail closed. An empty lane or format-equivalence
 *      proven for every file against main's pinned oxfmt and strict AST logs `KERNEL_REVIEW_SKIP`, as does an
 *      AST-verified pure `Kernel-move: <ticket>` (the checker's verdict: 0 behavioral diffs, 0 demotions) and a lane
 *      whose every file is format- or emit-equivalent (`onlyEquivalentKernelEdits`).
 *   2. A fresh independent reviewer session (KERNEL_REVIEWER_SETTING, kernel-review-spillover-fallback.mts) reviews
 *      the raw diff and oracle spec, commits a rejecting FP pin, and emits
 *      `KERNEL_REVIEW_VERDICT {...}`. Opus permits one `opus-cyber` hop on a genuine pre-commit exit-42 stop. Pool placement returns commits and stdout. On pass, the host validates the pin and
 *      handles the `Reviewed-by:` trailers. A rejection blocks only on a finding whose script this host saw answer
 *      differently with and without the change; one without any gets one follow-up session, its claims as notes.
 *   3. `check-kernel-review.ts --base main` must pass on the pulled head.
 *   4. The `train-parity` child runs `trainKernelReview()` on the exact train `special` list derived from the
 *      reviewed head's net `main...HEAD` diff. A coverage gap gets one focused follow-up with fresh gates and
 *      parity before `KERNEL_REVIEW_PASS` and the caller's pre-enqueue check. A remaining gap fails closed.
 * A memo hit requires a matching branch kernel-diff fingerprint against the current main merge-base, a review that
 * is not stale and the gates passing again; else a PASS of another branch (an `-r2` retry) is reused only on an identical
 * branch-independent `kernelDiffHash` (kernel-lane + parity-pin blobs, admitted reviewer family, <= 24h,
 * `KOVO_FORCE_KERNEL_REVIEW=1` skips), logged `KERNEL_REVIEW_REUSE_KERNEL_HASH`. One structured rejection may trigger one author revision. A non-zero review exit
 * requires a concrete structured counterexample to qualify. A new descendant commit requires a fresh review
 * and gates with memo skip. A retry chained to a host-recorded `pass=full` of an ancestor with a small kernel
 * delta runs as a focused `pass=delta` review (kernel-reviewer-sessions.mts), verified by `--delta-session`; so does a
 * review main made stale by a behavioural edit to a kernel file the branch imports. Infrastructure failures, no-commit
 * revisions and repeat rejections fail closed.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { kernelDeltaLineCount, recordKernelReviewPass } from './kernel-review-memo.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS, trainKernelReview } from './merge-train-kernel-review.mts'
import { settleKernelCheckUnplaced } from './kernel-check-offload.mts'
import { settleKernelCheckFault } from './kernel-gate-verdict.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'
import { kernelReviewPacket } from './kernel-review-packet-ask.mts'
import { kernelReviewPacketLogLine } from './kernel-review-packet-text.mts'
import {
  KERNEL_DIR_PREFIX,
  KERNEL_MANIFEST_REL,
  isTrainSpecialPath,
  kernelLaneFilesTouched,
} from './kernel-lane.mts'
import { poolOpPorts } from './pool-op.mts'
import { wallClock } from './post-job-placement.mts'
import { buildKernelRevisionPrompt, kernelRepairBlock } from './kovo-dispatch-repair-brief.mts'
import {
  deltaReviewEligibility,
  readReviewerSessions,
  reviewChainGit,
} from './kernel-reviewer-sessions.mts'
import { staleKernelImports } from './kernel-review-staleness.mts'
import { agyRecords, opusStandIn } from './kernel-review-spillover-fallback.mts'
import { cleanTwinFuzzPrecheck } from './kernel-clean-twin-precheck.mts'
import { preReviewReceiptLines } from './r305-review-receipt.mts'
import {
  buildKernelReviewPrompt,
  kernelReviewerLine,
  selectKernelReviewer,
} from './kovo-dispatch-kernel-review-brief.mts'
import {
  allKernelFilesFormatEquivalent,
  ensureWorktree,
  onlyEquivalentKernelEdits,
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
import {
  kernelReviewMemoHit,
  reviewerHeadMoveProblem,
} from './kovo-dispatch-kernel-review-guards.mts'
import { runReviewPass } from './kovo-dispatch-kernel-review-pass.mts'
import { runAuthorRevision } from './kovo-dispatch-kernel-review-session.mts'

export {
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
  buildKernelRevisionPrompt,
  reviewerRejection,
} from './kovo-dispatch-repair-brief.mts'
// The kernel-lane rule (one definition, shared with the pre-enqueue kernel guard).
export { KERNEL_DIR_PREFIX, KERNEL_MANIFEST_REL, isTrainSpecialPath, kernelLaneFilesTouched }
export {
  KERNEL_REVIEW_MODEL,
  KERNEL_REVIEW_NEON_MODEL,
} from './kernel-review-spillover-fallback.mts'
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
export { reviewerHeadMoveProblem }
export { AUTHOR_SESSION_PIN } from './kovo-dispatch-kernel-review-session.mts'
export const KERNEL_REVIEW_FAILED = 'kernel-review-failed'
export const KERNEL_REVIEW_COVERAGE_GAP = 'KERNEL_REVIEW_COVERAGE_GAP'
const SELF = fileURLToPath(import.meta.url)

/**
 * Run the chain for one finished job. Returns `{ ok, skipped?, detail?, kernelFiles?, head? }`; for a fresh
 * overlapping review, `head` is where the gates passed, reached from the reviewer session's start only through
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
  if (onlyEquivalentKernelEdits(job, kernelFiles, { repoRoot, spawnSync, opts })) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (${kernelFiles.length} kernel file(s) format- or emit-equivalent)`,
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
    passDeps.reviewer ??= selectKernelReviewer(job.reviewModel, () => agyRecords(env))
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
  const reviewSession = (coverageGap, pass, freshHead, delta, notes) => {
    const { stream, branch } = job
    const fixesTrailers = fixesOf()
    if (!fixesTrailers) return { detail: noFixes, rejection: null }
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
    if (fresh) {
      const { reason } = passDeps.reviewer
      if (reason === 'no_qualified_node') say(opusStandIn(stream, reason, 'at selection').line)
      say(kernelReviewerLine(stream, passDeps.reviewer))
    }
    const worktree = job.localWorktree
    const files = delta ? delta.deltaFiles : kernelFiles
    // Advisory host context map, appended after the unchanged brief (reviewer/model/effort untouched).
    const [baseRef, headRef] = delta ? [delta.prior.to, delta.head] : [KERNEL_REVIEW_BASE, branch]
    const range = { repoRoot, base: baseRef, head: headRef }
    const packet = kernelReviewPacket(range, files, poolOpPorts(env))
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
        notes,
      }) +
      receipt +
      packet.markdown
    say(
      `[kovo-dispatch] KERNEL_REVIEW_START job=${stream} files=${files.length} model=${model} pass=${pass}`,
    )
    const scope = delta ? { pass: 'delta', eligibility: delta } : { pass: 'full' }
    return runReviewPass(job, promptOf, passDeps, headMoved, fixesTrailers, freshHead, scope)
  }
  /**
   * One review: a session, plus ONE follow-up when it rejected without a finding this host could reproduce (such a
   * rejection never blocks, but a kernel change needs a reviewer's pin to land). A second one fails closed.
   */
  const reviewPass = (coverageGap, pass, freshHead = null, delta = null) => {
    const first = reviewSession(coverageGap, pass, freshHead, delta, [])
    if (!first?.notes) return first
    say(
      `[kovo-dispatch] KERNEL_REVIEW_UNREPRODUCED_REJECT job=${job.stream} notes=${first.notes.length} (non-blocking; one follow-up session)`,
    )
    const at = freshHead && branchHeadSha(repoRoot, job.branch, spawnSync)
    const again = reviewSession(coverageGap, `${pass}-follow-up`, at, delta, first.notes)
    if (!again?.notes) return again
    return {
      detail: `reviewer rejected twice without a host-verified repro: ${again.detail}`,
      rejection: null,
    }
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
      staleImports: (reviewedMain, head) =>
        staleKernelImports(
          { repoRoot, base: KERNEL_REVIEW_BASE, reviewedMain, head, kernel },
          poolOpPorts(env),
        ),
    })
    const why =
      elig.pass === 'delta'
        ? `prior=${elig.prior.to.slice(0, 12)} files=${elig.deltaFiles.length} stale=${elig.stale.files.length}`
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
  say(
    `[kovo-dispatch] KERNEL_REVIEW_PASS job=${job.stream} files=${kernelFiles.length} model=${reviewerOf().model}`,
  )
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
