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
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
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
import { runKernelCheckResult, settleKernelCheckUnplaced } from './kernel-check-offload.mts'
import { kernelGateFailure, settleKernelCheckFault } from './kernel-gate-verdict.mts'
import { spawnPoolScheduler } from './post-job-remote-offload.mts'
import { buildKernelReviewPacket, kernelReviewPacketLogLine } from './kernel-review-packet.mts'
import {
  branchLocalOpenPostReviews,
  buildReviewerFixupPrompt,
  commitReviewVerdict,
  coverageGapSection,
  postReviewClosePromptSection,
  REVIEW_VERDICT_MARKER,
  reviewerPostCheck,
  reviewerPreExitChecklist,
  reviewVerdictFromStdout,
  reviewVerdictRejectionText,
  verifiedStaticGuardsSection,
} from './kovo-dispatch-review-commit.mts'
import {
  KERNEL_DIR_PREFIX,
  KERNEL_MANIFEST_REL,
  isTrainSpecialPath,
  kernelLaneFilesTouched,
} from './kernel-lane.mts'
import { tpScenariosReviewLines } from './pre-enqueue-static-ratchets.mts'
import { kernelFastGuardPlaced } from './kovo-dispatch-kernel-overlap.mts'
import { runPostJobSession, wallClock } from './post-job-placement.mts'
import {
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
  boundRejection,
  buildKernelRevisionPrompt,
  fixesProvenanceLines,
  kernelRepairBlock,
  kernelRepairCommitProblem,
  kernelRepairWorktreeProblem,
  reviewerCounterexample,
  reviewerRejection,
} from './kovo-dispatch-repair-brief.mts'
import { OPUS_CYBER_MODEL, workerModelPinArgv } from './dispatch-cyber-env.mts'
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
  deltaReviewScopeLines,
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
import { preReviewReceiptLines, R305_PROMPT_CACHE_TTL } from './r305-review-receipt.mts'
import { join } from 'node:path'

export {
  KERNEL_REVIEW_REJECT,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
  buildKernelRevisionPrompt,
  reviewerRejection,
} from './kovo-dispatch-repair-brief.mts'
// The kernel-lane rule (one definition, shared with the pre-enqueue kernel guard).
export { KERNEL_DIR_PREFIX, KERNEL_MANIFEST_REL, isTrainSpecialPath, kernelLaneFilesTouched }
export { KERNEL_REVIEW_MODEL, KERNEL_REVIEW_NEON_MODEL }
/** Every reviewer ID an R3-05 reviewer commit may attest (`Author-model:`); one per commit / session. */
export const KERNEL_REVIEWER_MODELS = Object.freeze([KERNEL_REVIEW_MODEL, KERNEL_REVIEW_NEON_MODEL])
/** The `buildReviewerArgv` pin of a session that writes the fix instead of reviewing it. */
export const AUTHOR_SESSION_PIN = Object.freeze({ expectedModel: DEFAULT_EXPECTED_MODEL })
export const REVIEW_MODEL_CHOICES = Object.freeze(['opus'])
export const DEFAULT_REVIEW_MODEL = 'opus'
export const KERNEL_REVIEW_BASE = 'main'
export const KERNEL_REVIEW_FAILED = 'kernel-review-failed'
export const KERNEL_REVIEW_COVERAGE_GAP = 'KERNEL_REVIEW_COVERAGE_GAP'
const TRAIN_PARITY_CMD = 'train-parity'
const SELF = fileURLToPath(import.meta.url)
const OUT_TAIL_LINES = 12
/**
 * R3-05 pre-merge kernel review is Opus-only: no Gemini/Neon routing, regardless of Gemini quota. Any other
 * override fails closed (the CLI rejects it earlier with exit 2).
 */
export function selectKernelReviewer(override) {
  if (override != null && !REVIEW_MODEL_CHOICES.includes(override))
    throw new Error(
      `invalid review model ${JSON.stringify(override)}: kernel reviews are Opus-only`,
    )
  return {
    kind: 'opus',
    model: KERNEL_REVIEW_MODEL,
    reason: override == null ? 'default_opus' : 'explicit_opus',
    sumPct: null,
    node: null,
  }
}

/**
 * The ONE reviewer ID a commit's `Author-model:` values attest: >= 1 value, all equal, a KERNEL_REVIEWER_MODELS entry,
 * and `expected` (the chain's active reviewer) when given; else null. Shared by the chain's head-move attestation and
 * the landing gate's reviewer-only partition (kovo-dispatch-dag-lease.mjs), so Opus and Neon attest identically.
 */
export function attestedReviewerModel(values, expected = null) {
  const [m] = values
  if (!m || values.some(v => v !== m) || !KERNEL_REVIEWER_MODELS.includes(m)) return null
  return expected === null || m === expected ? m : null
}

/** The `KERNEL_REVIEW_MODEL_SELECTED` telemetry line of one chain's reviewer. */
export function kernelReviewerLine(stream, r) {
  const at = `sum_pct=${r.sumPct ?? '-'} node=${r.node ?? '-'}`
  return `[kovo-dispatch] KERNEL_REVIEW_MODEL_SELECTED model=${r.model} reason=${r.reason} ${at} job=${stream}`
}

/** Kernel file set from a manifest JSON text; throws (fail closed) when missing/corrupt/empty. */
export function parseKernelManifest(text) {
  const files = JSON.parse(text)?.files
  if (!Array.isArray(files) || files.length === 0 || files.some(f => typeof f !== 'string')) {
    throw new Error(`${KERNEL_MANIFEST_REL}: "files" must be a non-empty string array`)
  }
  return new Set(files)
}

export function loadKernelManifest(root, readFile = p => readFileSync(p, 'utf8')) {
  return parseKernelManifest(readFile(join(root, KERNEL_MANIFEST_REL)))
}

/** Sorted changed paths that are confirmation-kernel files. */
export function kernelFilesTouched(changed, kernel) {
  return [...new Set(changed.map(p => p.trim()).filter(p => p && kernel.has(p)))].sort()
}

/**
 * Paths changed on `branch` since its merge-base with `base` (null when git fails). `--no-renames` reports a move as
 * delete + add, so a kernel file moved out of the kernel tree still names its old kernel path and needs review.
 */
export function branchChangedFiles(
  repoRoot,
  branch,
  { base = KERNEL_REVIEW_BASE, spawnSync = nodeSpawnSync } = {},
) {
  const r = spawnSync(
    'git',
    ['-C', repoRoot, 'diff', '--no-renames', '--name-only', `${base}...${branch}`],
    {
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    },
  )
  if (r.status !== 0) return null
  return String(r.stdout ?? '')
    .split('\n')
    .filter(Boolean)
}

/**
 * Distinct `Fixes:` trailer values on `branch` commits since `base` (log order, verbatim), parsed with the one
 * trailer grammar (`git-commit-trailers.mts`). null when git fails or the log is unparseable (fail closed).
 */
export function branchFixesTrailers(
  repoRoot,
  branch,
  { base = KERNEL_REVIEW_BASE, spawnSync = nodeSpawnSync } = {},
) {
  return branchTrailerValues(repoRoot, branch, 'Fixes', { base, spawnSync })
}

function branchTrailerValues(repoRoot, branch, trailer, { base = KERNEL_REVIEW_BASE, spawnSync }) {
  const r = spawnSync(
    'git',
    ['-C', repoRoot, 'log', ...COMMIT_BODY_LOG_ARGS, `${base}..${branch}`],
    {
      encoding: 'utf8',
      maxBuffer: 64 << 20,
    },
  )
  if (r.status !== 0) return null
  const commits = parseCommitTrailerLog(String(r.stdout ?? ''), trailer)
  if (!commits) return null
  return [...new Set(commits.flatMap(c => c.values).filter(Boolean))]
}

/** The focused R3-05 independent-review brief (no secrets, no raw probe strings). */
export function buildKernelReviewPrompt({
  stream,
  branch,
  kernelFiles,
  fixesTrailers,
  worktree,
  base = KERNEL_REVIEW_BASE,
  coverageGap = null,
  reviewerModel = KERNEL_REVIEW_MODEL,
  delta = null,
}) {
  if (delta) kernelFiles = [...delta.deltaFiles]
  else if (!kernelFiles?.length) throw new Error('buildKernelReviewPrompt: no kernel files touched')
  if (!Array.isArray(fixesTrailers))
    throw new Error('buildKernelReviewPrompt: fixesTrailers must be the branch Fixes trailer list')
  const n = kernelFiles.length
  return [
    `# Independent R3-05 kernel review: \`${branch}\` (stream ${stream})`,
    '',
    `You are an INDEPENDENT fresh-session reviewer (\`${reviewerModel}\`). You did not author this diff.`,
    'Defensive QA framing: verify the confirmation kernel still fails closed (control vs. variant,',
    'clean-twin 0 FP). Follow AGENTS.md "Independent kernel review lane (R3-05)".',
    '',
    ...(delta
      ? deltaReviewScopeLines(delta)
      : [
          '## Scope',
          `- Raw diff: \`git diff ${base}...HEAD\` (read it in full; you are on \`${branch}\`).`,
          `- Kernel-lane files touched (${n}: \`${KERNEL_MANIFEST_REL}\` entries ∪ \`${KERNEL_DIR_PREFIX}**\`).`,
          `  You MUST audit EVERY one of these ${n} files; none may be skipped:`,
          ...kernelFiles.map((f, i) => `  ${i + 1}. \`${f}\``),
          '- Binding oracle spec: `src/server/oracle-spec.ts` plus the oracle/invariant module(s) above.',
          '',
        ]),
    ...coverageGapSection(coverageGap),
    ...verifiedStaticGuardsSection(worktree),
    '## Required',
    `1. Audit ALL ${n} numbered files above against the oracle spec, implementation AND interface/type-only`,
    '   seam edits (AGENTS.md systemic fix #8, `.agents/rules/seam-port-adts.md`: no optional port members or',
    '   silent fallbacks): weakened predicates, new accept paths, dropped controls/readbacks, widened',
    '   matching, or any clean-twin false-positive bypass.',
    '2. Author >= 1 rejecting bypass-variant case `tests/parity/corpus/<case-id>.json` with',
    '   `"side": "fp"` and `"expected": { "confirmed": false }` that pins the strongest FP bypass you found',
    '   (or the closest near-miss the new code must keep rejecting). Describe probes by class only.',
    '   Pin its rejecter signature in `tests/parity/pin-signatures/<case-id>.json` (`{ "id", "signature" }`).',
    '3. If you find a real defect, fix it minimally inside the touched kernel files and pin it with the case.',
    '4. Validate: `node scripts/check-kernel-review.ts --base main` must pass, plus the parity/kernel',
    '   tests for the touched oracle(s) and `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`.',
    ...tpScenariosReviewLines(),
    ...reviewerPreExitChecklist(base),
    '5. COMMIT everything you author (pin, pin signature, tests, any regenerated manifest, kernel fix) yourself,',
    `   every commit carrying \`Author-model: ${reviewerModel}\` (never push / merge / touch main): this`,
    '   session may run on a pool node that returns ONLY your commits and your final message; uncommitted files',
    '   are lost there, and the host fails closed on any uncommitted path.',
    `   End your final message with ONE single-line verdict: \`${REVIEW_VERDICT_MARKER} {"verdict": "pass" | "reject",`,
    '   "bypassCaseId": "<case-id>", "summary": "<one paragraph>", "counterexample": "<required on reject;',
    '   probes by class only>"}`.',
    `   On \`pass\` the host validates your committed pin and adds the \`Reviewed-by:\` commit on \`${branch}\``,
    '   with the exact trailers below, then re-runs the R3-05 checker. To write it yourself, use BOTH trailers:',
    `   \`Reviewed-by: ${reviewerModel} <case-id>\``,
    `   \`Author-model: ${reviewerModel}\``,
    ...fixesProvenanceLines(fixesTrailers),
    `   The review commit + trailers must cover ALL ${n} listed files: the merge train re-runs the R3-05`,
    '   checker on exactly this kernel-lane list and bounces any path left outside the review.',
    '',
    'If the diff is unsafe and cannot be fixed minimally, commit NO `Reviewed-by:` trailer, end with a `"reject"`',
    `verdict line and make the FIRST line of your final message exactly \`${KERNEL_REVIEW_REJECT}\`,`,
    'followed by the concrete counterexample or test mismatch (files, oracle, the rejecting case you expect;',
    'probes by class only), at most ~20 lines.',
    'The dispatcher may hand that excerpt to the author for one revision, then runs a brand-new review;',
    'otherwise it fails the job closed and never merges it.',
    '',
  ].join('\n')
}

/**
 * dispatch-worker argv for the reviewer: pinned Opus, implement mode (it commits the pin), no fallback. The author
 * revision and the preflight self-repair reuse it as separate sessions on `AUTHOR_SESSION_PIN` (authoring stays on
 * the coding default, never the reviewer model). `model: opus-cyber` (the one exit-42 hop) runs on the cyber tier of
 * the reviewer model and keeps `--expected-model`: dispatch-worker pins that tier's model from its custody env file and
 * refuses `proxy-model-mismatch` (a typed Cyber outage, never a verdict) when that pin names another model.
 * `effort` (DAG "reviewEffort" / `--review-effort`) only sets `--effort`; the model pin above never changes.
 * `reviewer.kind === 'neon'`: the AgY review CLI (dispatch-agy.mts, agy `--mode auto`) pinned to the neon reviewer ID.
 */
export function buildReviewerArgv({
  worktree,
  promptFile,
  model = null,
  effort = null,
  reviewer = null,
  expectedModel = KERNEL_REVIEW_MODEL,
}) {
  if (reviewer?.kind === 'neon') {
    const pinNeon = ['--model', 'neon', '--expected-model', KERNEL_REVIEW_NEON_MODEL]
    const at = ['--worktree', worktree, '--prompt-file', promptFile]
    return ['scripts/lib/dispatch-agy.mts', 'review', ...pinNeon, ...at]
  }
  const pin = workerModelPinArgv(expectedModel, model === OPUS_CYBER_MODEL ? model : null)
  return [
    'scripts/dispatch-worker.mjs',
    '--tier',
    'standard',
    '--fallback',
    'handoff',
    '--auto-fallback',
    'none',
    '--mode',
    'implement',
    ...pin,
    ...(effort ? ['--effort', effort] : []),
    '--prompt-cache-ttl',
    R305_PROMPT_CACHE_TTL,
    '--worktree',
    worktree,
    '--prompt-file',
    promptFile,
  ]
}

/**
 * The two post-review gates (run in the branch worktree with Node's native TS); both must exit 0. A `pass=delta`
 * review adds its proposed session record to the range gate (`--delta-session`: the chain must verify at HEAD).
 */
export function buildKernelCheckCommands(base = KERNEL_REVIEW_BASE, deltaSession = null) {
  const delta = deltaSession === null ? [] : ['--delta-session', deltaSession]
  return [
    [process.execPath, 'scripts/check-kernel-review.ts', '--base', base, ...delta],
    // Own-range pending gate: unrelated open reviews on base stay the global flip/release backstop's job.
    [
      process.execPath,
      'scripts/check-kernel-review.ts',
      '--fail-on-pending',
      '--base',
      base,
      '--range-only',
    ],
  ]
}

/**
 * Pre-review format-equivalence check in the branch worktree. `true` ONLY when the CLI exits 0 and its JSON
 * verdict lists every touched kernel file as format-equivalent; anything else keeps the full review.
 */
function allKernelFilesFormatEquivalent(job, kernelFiles, { spawnSync, opts }) {
  const args = ['scripts/lib/kernel-format-equivalence.ts', '--base', KERNEL_REVIEW_BASE, '--json']
  const r = worktreeKernelCheck(job, [process.execPath, ...args, ...kernelFiles], {
    spawnSync,
    opts,
  })
  if (r.status !== 0) return false
  try {
    const verdict = JSON.parse(String(r.stdout ?? ''))
    const proven = new Set(Array.isArray(verdict?.formatEquivalent) ? verdict.formatEquivalent : [])
    return verdict.behavioral?.length === 0 && kernelFiles.every(f => proven.has(f))
  } catch {
    return false // unparseable verdict: fail closed into the full review
  }
}

/**
 * Pre-review `Kernel-move:` lane: `check-kernel-review.ts --base main --json` (the merge gate's own verdict) must exit
 * 0 with an AST-verified `kernelMove` (verifyKernelMoveGit: 0 violations, 0 demotions), a single-token ticket, and
 * every touched kernel file (bar the manifest) among the verified files. Returns the ticket, else `null`.
 */
function verifiedKernelMoveTicket(job, kernelFiles, { repoRoot, spawnSync, opts }) {
  // No `Kernel-move:` trailer on the branch: the checker could not take the move lane (no spawn).
  const moves = branchTrailerValues(repoRoot, job.branch, 'Kernel-move', { spawnSync })
  if (!moves?.length) return null
  const args = ['scripts/check-kernel-review.ts', '--base', KERNEL_REVIEW_BASE, '--json']
  const r = worktreeKernelCheck(job, [process.execPath, ...args], { spawnSync, opts })
  if (r.status !== 0) return null
  try {
    const v = JSON.parse(String(r.stdout ?? ''))
    const move = v?.kernelMove
    const verified = new Set(Array.isArray(move?.verifiedFiles) ? move.verifiedFiles : [])
    const clean = v.ok === true && v.violations?.length === 0 && !(v.kernelMoveFailures?.length > 0)
    const ticket =
      typeof move?.ticket === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:/-]{2,80}$/.test(move.ticket)
    const covered = kernelFiles.every(f => f === KERNEL_MANIFEST_REL || verified.has(f))
    return clean && ticket && covered ? move.ticket : null
  } catch {
    return null // unparseable verdict: fail closed into the full review
  }
}

const tail = r =>
  `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    .trim()
    .split('\n')
    .slice(-OUT_TAIL_LINES)
    .join(' | ')
    .slice(0, 600)

/**
 * One worktree checker child (`node scripts/...` in the branch worktree): offloaded to a pool remote when `local` is
 * disabled, else serialized under the host-wide `kernel-check` post-job lock (kernel-check-offload.mts). A routing miss
 * or frameless remote run is status null (a failed check); a spent capacity wait throws (`kernel-check-unplaced`).
 */
function worktreeKernelCheck(job, argv, { spawnSync, opts }) {
  return runKernelCheckResult({
    label: 'kernel-check',
    cwd: job.localWorktree,
    local: argv,
    remote: argv.slice(1),
    checker: 'worktree',
    pinLocal: argv.includes('--delta-session') ? 'delta_session_host_ledger' : null,
    timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
    clock: wallClock,
    env: opts.env ?? process.env,
    runLocal: (a, cwd, bounds) => {
      const r = spawnSync(a[0], a.slice(1), { ...opts, cwd, ...bounds })
      // The spawn error (a timeout's ETIMEDOUT included) is named in the failed gate's detail.
      const stderr = [r.stderr, r.error?.message].filter(Boolean).join('\n')
      return { status: r.status ?? null, stdout: `${r.stdout ?? ''}`, stderr }
    },
    scheduler: spawnPoolScheduler,
    say: line => void process.stderr.write(`${line}\n`),
  })
}

/** Re-attach the branch worktree when it is absent (remote jobs pull back only the branch). */
function ensureWorktree(job, { repoRoot, env, spawnSync, exists }) {
  if (job.localWorktree && exists(job.localWorktree)) return true
  const args = ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha]
  return (
    spawnSync('bash', args, { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8' })
      .status === 0
  )
}

/**
 * Both post-review gates in the branch worktree; returns the first failure detail, or null when both pass. Each exit
 * is graded through check-kernel-review.ts's declared vocabulary (kernel-gate-verdict.mts): exit 1 is a red gate,
 * a usage (2) / git-read (3) / host fault throws KernelCheckFaultError (settled `kernel-check-fault`, never a pass).
 */
function kernelGatesFailure(job, { spawnSync, opts }, deltaSession = null) {
  for (const cmd of buildKernelCheckCommands(KERNEL_REVIEW_BASE, deltaSession)) {
    const r = worktreeKernelCheck(job, cmd, { spawnSync, opts })
    const failure = kernelGateFailure(cmd, r, tail(r))
    if (failure !== null) return failure
  }
  return null
}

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

/** Commit SHA of `refs/heads/<branch>`, or null when git fails. */
function branchHeadSha(repoRoot, branch, spawnSync) {
  const args = ['-C', repoRoot, 'rev-parse', '--verify', `refs/heads/${branch}^{commit}`]
  const r = spawnSync('git', args, { encoding: 'utf8' })
  const sha = String(r.stdout ?? '').trim()
  return r.status === 0 && sha ? sha : null
}

/** argv (after `node`) of this module's `train-parity` child: the merge train's verdict on `special`. */
export function buildTrainParityArgv({ worktree, special, base = KERNEL_REVIEW_BASE }) {
  return [
    SELF,
    TRAIN_PARITY_CMD,
    '--root',
    worktree,
    '--base',
    base,
    '--special',
    special.join(','),
  ]
}

/** `{ note }` from the child's JSON verdict line, else null (the caller then reports the raw tail). */
function parityVerdictNote(stdout) {
  const line =
    String(stdout ?? '')
      .trim()
      .split('\n')
      .pop() ?? ''
  if (!line.startsWith('{')) return null
  const note = JSON.parse(line)?.note
  return typeof note === 'string' && note ? note : null
}

/**
 * Merge-train parity for the reviewed head: null when `trainKernelReview()` passes on the exact train `special`
 * list, else `{ missing, note }` (`missing` = lane paths the verdict names; every lane path when it names none).
 * The lane is re-derived from the reviewed head's NET diff (`main...HEAD` in the branch worktree, the same
 * merge-base range the checker reads): a path a review / revision round reverted to its merge-base bytes is not
 * in that diff and needs no coverage, while any path with a non-zero net diff (including one a round added)
 * stays required. An unreadable diff fails closed with the pre-review lane as `missing`.
 */
function trainParityGap(job, kernelFiles, kernel, { say, spawnSync, opts }) {
  const changed = branchChangedFiles(job.localWorktree, 'HEAD', { spawnSync })
  if (!changed)
    return {
      missing: kernelFiles,
      note: `cannot diff ${KERNEL_REVIEW_BASE}...HEAD for train parity`,
    }
  const lane = kernelLaneFilesTouched(changed, kernel)
  const netZero = kernelFiles.filter(f => !lane.includes(f))
  if (netZero.length)
    say(`[kovo-dispatch] KERNEL_REVIEW_NET_ZERO job=${job.stream} dropped=${netZero.join(',')}`)
  const special = lane.filter(isTrainSpecialPath)
  const argv = buildTrainParityArgv({ worktree: job.localWorktree, special })
  const r = spawnSync(process.execPath, argv, opts)
  if (r.status === 0) return null
  let note
  try {
    note = parityVerdictNote(r.stdout)
  } catch (err) {
    note = `unparseable verdict (${err?.message ?? err})`
  }
  note ??= `${TRAIN_PARITY_CMD} exit=${r.status ?? 'signal'}: ${tail(r)}`
  const named = lane.filter(f => note.includes(f))
  return { missing: named.length ? named : lane.length ? lane : kernelFiles, note }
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
 * `headMoved()` (the chain's reviewer-commit attestation) runs between the session and the gates, and again after
 * a host review commit (which carries the reviewer's `Author-model:` trailer, so it attests like the reviewer's own).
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
  if (verdict.kind === 'verdict') {
    const hostFailure = hostReviewCommit(job, verdict.verdict, fixesTrailers, passDeps, headMoved)
    if (hostFailure) return failed(hostFailure)
  }
  // The audited head, read ONCE and recorded as `to`: a later commit fails closed, never folded in (QA-A0D3863D2).
  const reviewed = head()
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
  passDeps.reviewedSession = { range: `${before ?? '?'}..${reviewed}`, ms: Date.now() - startedAt }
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
    return rev.status === 0 ? headMoved() : `exit=${rev.status ?? 'signal'}: ${tail(rev)}`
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
  { say, spawnSync, opts, reviewer },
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
  const moved = headMoved()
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
 */
function reviewerHeadMoveProblem(repoRoot, from, to, spawnSync, model) {
  if (from === to) return null
  const git = args => spawnSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  if (git(['merge-base', '--is-ancestor', from, to]).status !== 0)
    return `head ${from.slice(0, 12)} -> ${to.slice(0, 12)} is not a descendant`
  const range = `${from.slice(0, 12)}..${to.slice(0, 12)}`
  const log = git(['log', ...COMMIT_BODY_LOG_ARGS, `${from}..${to}`])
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
  }
  const reviewerOf = () => {
    passDeps.reviewer ??= selectKernelReviewer(job.reviewModel)
    return passDeps.reviewer
  }
  // Overlap binding (auto-merge kernel lane): every reviewer pass may only advance the head by its own commits.
  const overlap = Boolean(job.autoMerge && job.kernelLane)
  let from = overlap ? branchHeadSha(repoRoot, job.branch, spawnSync) : null
  let head = null
  const headMoved = () => {
    head = from ? branchHeadSha(repoRoot, job.branch, spawnSync) : null
    if (from && !head) return `cannot resolve ${job.branch}`
    return from && head
      ? reviewerHeadMoveProblem(repoRoot, from, head, spawnSync, reviewerOf().model)
      : null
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
  } else if (memoHit) return { ok: true, kernelFiles }
  if (counterexampleRepair) {
    if (branchHeadSha(repoRoot, job.branch, spawnSync) !== head)
      return fail('branch moved before train parity completed')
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
  const memo = recordKernelReviewPass(memoCtx, undefined, undefined, passDeps.memoPass, attest)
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
