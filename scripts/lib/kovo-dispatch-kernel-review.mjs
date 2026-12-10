/**
 * Auto-chained independent R3-05 kernel review for kovo-dispatch (`--kernel-review` / per-job
 * `"kernelReview": true`). Runs from the `job-done` hook on an `implement` job that exited 0, BEFORE
 * the pre-gate oxfmt and any merge:
 *   1. `git diff --name-only main...agents/<stream>` ∩ `scripts/kernel-manifest.json` (fail closed on a
 *      missing / corrupt / empty manifest). No intersection -> clean skip (`KERNEL_REVIEW_SKIP`). When EVERY
 *      touched kernel file is format-equivalent (`scripts/lib/kernel-format-equivalence.ts`: head === main's
 *      pinned oxfmt(base) + strict AST) no reviewer is spawned (`KERNEL_REVIEW_SKIP ... format-equivalent`);
 *      any doubt (non-zero exit, unparseable verdict, a behavioral file) runs the full review.
 *   2. A fresh independent Claude Opus 5.5 session (`scripts/dispatch-worker.mjs`, pinned
 *      `--expected-model claude-opus-5-5`, no fallback) reviews the raw diff + oracle spec on the
 *      branch worktree, authors >= 1 rejecting FP corpus pin and commits the `Reviewed-by:` trailers.
 *      It runs on a pool node (`post-job-placement.mts`: remote-exec + pull-back onto the branch), on the
 *      dispatcher host only when no remote is eligible; step 3 always runs here on the pulled head.
 *   3. `check-kernel-review.ts --base main` (range) AND `--fail-on-pending` (backlog) must both pass.
 *   Memoization (`scripts/lib/kernel-review-memo.mts`): a PASS records the kernel-diff fingerprint; a re-run
 *   whose fingerprint (current head vs CURRENT main merge-base) matches a memo record for the same branch
 *   re-runs both step-3 gates and, only when they pass, logs `KERNEL_REVIEW_MEMO_HIT` without re-spawning
 *   the reviewer. Any fingerprint difference, git error, unreadable memo, or failing gate -> fresh review.
 * Any failure returns `{ ok: false }`: the caller fails the job closed and never merges it.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { lookupKernelReviewMemo, recordKernelReviewPass } from './kernel-review-memo.mts'
import { runPostJobSession } from './post-job-placement.mts'
import { join } from 'node:path'

export const KERNEL_MANIFEST_REL = 'scripts/kernel-manifest.json'
export const KERNEL_REVIEW_MODEL = 'claude-opus-5-5'
export const KERNEL_REVIEW_BASE = 'main'
export const KERNEL_REVIEW_FAILED = 'kernel-review-failed'
const MAX_PROMPT_FILES = 40
const OUT_TAIL_LINES = 12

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

/** Paths changed on `branch` since its merge-base with `base` (null when git fails). */
export function branchChangedFiles(
  repoRoot,
  branch,
  { base = KERNEL_REVIEW_BASE, spawnSync = nodeSpawnSync } = {},
) {
  const r = spawnSync('git', ['-C', repoRoot, 'diff', '--name-only', `${base}...${branch}`], {
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0) return null
  return String(r.stdout ?? '')
    .split('\n')
    .filter(Boolean)
}

/** The focused R3-05 independent-review brief (no secrets, no raw probe strings). */
export function buildKernelReviewPrompt({
  stream,
  branch,
  kernelFiles,
  base = KERNEL_REVIEW_BASE,
}) {
  if (!kernelFiles?.length) throw new Error('buildKernelReviewPrompt: no kernel files touched')
  const shown = kernelFiles.slice(0, MAX_PROMPT_FILES)
  const more = kernelFiles.length - shown.length
  return [
    `# Independent R3-05 kernel review: \`${branch}\` (stream ${stream})`,
    '',
    `You are an INDEPENDENT fresh-session reviewer (\`${KERNEL_REVIEW_MODEL}\`). You did not author this diff.`,
    'Defensive QA framing: verify the confirmation kernel still fails closed (control vs. variant,',
    'clean-twin 0 FP). Follow AGENTS.md "Independent kernel review lane (R3-05)".',
    '',
    '## Scope',
    `- Raw diff: \`git diff ${base}...HEAD\` (read it in full; you are on \`${branch}\`).`,
    `- Confirmation-kernel files touched (${kernelFiles.length}, per \`${KERNEL_MANIFEST_REL}\`):`,
    ...shown.map(f => `  - \`${f}\``),
    ...(more > 0 ? [`  - …and ${more} more (see the diff)`] : []),
    '- Binding oracle spec: `src/server/oracle-spec.ts` plus the oracle/invariant module(s) above.',
    '',
    '## Required',
    '1. Audit every behavioral kernel change against the oracle spec: weakened predicates, new accept',
    '   paths, dropped controls/readbacks, widened matching, or any clean-twin false-positive bypass.',
    '2. Author >= 1 rejecting bypass-variant case `tests/parity/corpus/<case-id>.json` with',
    '   `"side": "fp"` and `"expected": { "confirmed": false }` that pins the strongest FP bypass you found',
    '   (or the closest near-miss the new code must keep rejecting). Describe probes by class only.',
    '3. If you find a real defect, fix it minimally inside the touched kernel files and pin it with the case.',
    '4. Validate: `node scripts/check-kernel-review.ts --base main` must pass, plus the parity/kernel',
    '   tests for the touched oracle(s) and `npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo`.',
    `5. Commit on \`${branch}\` (never push / merge / touch main) with BOTH trailers:`,
    `   \`Reviewed-by: ${KERNEL_REVIEW_MODEL} <case-id>\``,
    `   \`Author-model: ${KERNEL_REVIEW_MODEL}\``,
    '',
    'If the diff is unsafe and cannot be fixed minimally, exit non-zero WITHOUT the Reviewed-by trailer:',
    'the dispatcher then fails the job closed and never merges it.',
    '',
  ].join('\n')
}

/** dispatch-worker argv for the reviewer: pinned Opus, implement mode (it commits the pin), no fallback. */
export function buildReviewerArgv({ worktree, promptFile }) {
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
    '--expected-model',
    KERNEL_REVIEW_MODEL,
    '--worktree',
    worktree,
    '--prompt-file',
    promptFile,
  ]
}

/** The two post-review gates (run in the branch worktree with Node's native TS); both must exit 0. */
export function buildKernelCheckCommands(base = KERNEL_REVIEW_BASE) {
  return [
    [process.execPath, 'scripts/check-kernel-review.ts', '--base', base],
    [process.execPath, 'scripts/check-kernel-review.ts', '--fail-on-pending'],
  ]
}

/**
 * Pre-review format-equivalence check in the branch worktree. `true` ONLY when the CLI exits 0 and its JSON
 * verdict lists every touched kernel file as format-equivalent; anything else keeps the full review.
 */
function allKernelFilesFormatEquivalent(job, kernelFiles, { spawnSync, opts }) {
  const args = ['scripts/lib/kernel-format-equivalence.ts', '--base', KERNEL_REVIEW_BASE, '--json']
  const r = spawnSync(process.execPath, [...args, ...kernelFiles], {
    ...opts,
    cwd: job.localWorktree,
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

const tail = r =>
  `${r.stdout ?? ''}\n${r.stderr ?? ''}`
    .trim()
    .split('\n')
    .slice(-OUT_TAIL_LINES)
    .join(' | ')
    .slice(0, 600)

/** Re-attach the branch worktree when it is absent (remote jobs pull back only the branch). */
function ensureWorktree(job, { repoRoot, env, spawnSync, exists }) {
  if (job.localWorktree && exists(job.localWorktree)) return true
  const args = ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha]
  return (
    spawnSync('bash', args, { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8' })
      .status === 0
  )
}

/** Both post-review gates in the branch worktree; returns the first failure detail, or null when both pass. */
function kernelGatesFailure(job, { spawnSync, opts }) {
  for (const cmd of buildKernelCheckCommands()) {
    const r = spawnSync(cmd[0], cmd.slice(1), { ...opts, cwd: job.localWorktree })
    if (r.status !== 0) return `${cmd.slice(1).join(' ')} exit=${r.status ?? 'signal'}: ${tail(r)}`
  }
  return null
}

/** Reuse a passing review whose kernel-diff fingerprint is byte-identical; true = memo hit, gates re-passed. */
function kernelReviewMemoHit(job, memoCtx, { say, spawnSync, opts }) {
  const memo = lookupKernelReviewMemo(memoCtx)
  const gateFailure = memo.kind === 'hit' ? kernelGatesFailure(job, { spawnSync, opts }) : null
  if (memo.kind === 'hit' && gateFailure === null) {
    const { fingerprint, reviewerId } = memo.record
    say(
      `[kovo-dispatch] KERNEL_REVIEW_MEMO_HIT job=${job.stream} fingerprint=${fingerprint} reviewer=${reviewerId}`,
    )
    return true
  }
  const why = memo.kind === 'hit' ? `gate failed: ${gateFailure}` : memo.reason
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

/**
 * Reviewer-session attestation: null when `to` is `from` or descends from it through commits that ALL carry the
 * reviewer's `Author-model: <KERNEL_REVIEW_MODEL>` trailer (the brief's commit protocol); otherwise the reason the
 * head moved under the review (a foreign commit, a rewrite, or a git failure) -> the chain fails closed.
 */
function reviewerHeadMoveProblem(repoRoot, from, to, spawnSync) {
  if (from === to) return null
  const git = args => spawnSync('git', ['-C', repoRoot, ...args], { encoding: 'utf8' })
  if (git(['merge-base', '--is-ancestor', from, to]).status !== 0)
    return `head ${from.slice(0, 12)} -> ${to.slice(0, 12)} is not a descendant`
  const log = git([
    'log',
    '--format=%H %(trailers:key=Author-model,valueonly,separator=%x2C)',
    `${from}..${to}`,
  ])
  if (log.status !== 0) return `cannot list ${from.slice(0, 12)}..${to.slice(0, 12)}`
  const foreign = String(log.stdout ?? '')
    .split('\n')
    .filter(Boolean)
    .filter(l => l.slice(l.indexOf(' ') + 1).trim() !== KERNEL_REVIEW_MODEL)
  return foreign.length
    ? `commit(s) without the reviewer's Author-model trailer: ${foreign.map(l => l.slice(0, 12)).join(',')}`
    : null
}

/**
 * Run the chain for one finished job. Returns `{ ok, skipped?, detail?, kernelFiles?, head? }`; for a fresh
 * overlapping review, `head` is where both gates passed, reached from the reviewer session's start only through
 * the reviewer's own commits (anything else fails closed), so job-done can tell the reviewer's commit from any
 * other head movement while the pre-enqueue check overlapped the review.
 * `deps`: { repoRoot, env, say, spawnSync, exists, readFile }.
 */
export function runKernelReviewChain(job, deps) {
  const { repoRoot, env = process.env, say = () => {} } = deps
  const spawnSync = deps.spawnSync ?? nodeSpawnSync
  const exists = deps.exists ?? existsSync
  const fail = detail => {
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
  const kernelFiles = kernelFilesTouched(changed, kernel)
  if (kernelFiles.length === 0) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (no confirmation-kernel files touched)`,
    )
    return { ok: true, skipped: true, kernelFiles }
  }
  if (!ensureWorktree(job, { repoRoot, env, spawnSync, exists }))
    return fail('worktree re-attach failed')
  const opts = { cwd: repoRoot, env: ensureKovoTmpEnv(env), encoding: 'utf8', maxBuffer: 64 << 20 }
  if (allKernelFilesFormatEquivalent(job, kernelFiles, { spawnSync, opts })) {
    say(
      `[kovo-dispatch] KERNEL_REVIEW_SKIP job=${job.stream} (${kernelFiles.length} kernel file(s) format-equivalent to pinned oxfmt)`,
    )
    return { ok: true, skipped: true, kernelFiles }
  }
  const memoCtx = { repoRoot, branch: job.branch, base: KERNEL_REVIEW_BASE, env, spawnSync, kernel }
  if (kernelReviewMemoHit(job, memoCtx, { say, spawnSync, opts })) return { ok: true, kernelFiles }
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-kernel-review-'))
  try {
    const promptFile = join(tmp, 'review.md')
    const prompt = buildKernelReviewPrompt({ stream: job.stream, branch: job.branch, kernelFiles })
    writeFileSync(promptFile, prompt, { mode: 0o600 })
    say(
      `[kovo-dispatch] KERNEL_REVIEW_START job=${job.stream} files=${kernelFiles.length} model=${KERNEL_REVIEW_MODEL}`,
    )
    // Placed like a coding worker (POST-JOB-PLACEMENT): a remote reviewer's commits are pulled back onto the
    // branch before the gates below run on the pulled head; local only when no remote is eligible.
    const session = {
      prompt,
      argv: buildReviewerArgv,
      runLocal: () =>
        spawnSync(
          process.execPath,
          buildReviewerArgv({ worktree: job.localWorktree, promptFile }),
          opts,
        ),
    }
    const from =
      job.autoMerge && job.kernelLane ? branchHeadSha(repoRoot, job.branch, spawnSync) : null
    const rev = runPostJobSession(job, session, { repoRoot, env: opts.env, say, spawnSync })
    if (rev.status !== 0) return fail(`reviewer exit=${rev.status ?? 'signal'}: ${tail(rev)}`)
    const head = from ? branchHeadSha(repoRoot, job.branch, spawnSync) : null
    const moved = from && head ? reviewerHeadMoveProblem(repoRoot, from, head, spawnSync) : null
    if (moved) return fail(`branch moved during the review: ${moved}`)
    const gateFailure = kernelGatesFailure(job, { spawnSync, opts })
    if (gateFailure) return fail(gateFailure)
    say(`[kovo-dispatch] KERNEL_REVIEW_PASS job=${job.stream} files=${kernelFiles.length}`)
    const memo = recordKernelReviewPass(memoCtx)
    say(
      memo.kind === 'recorded'
        ? `[kovo-dispatch] KERNEL_REVIEW_MEMO_RECORDED job=${job.stream} fingerprint=${memo.record.fingerprint}`
        : `[kovo-dispatch] KERNEL_REVIEW_MEMO_SKIPPED job=${job.stream} (${memo.reason})`,
    )
    return { ok: true, kernelFiles, head }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}
