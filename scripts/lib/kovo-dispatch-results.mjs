/**
 * kovo-dispatch post-job results (extracted from scripts/kovo-dispatch.mjs; never imports it back):
 *   - true-exit resolution and the summary table (re-exports the log markers + parsing, kovo-dispatch-job-log.mts);
 *   - the run-level `job-done` hook (writes --out, re-creates rescued remote handoffs, queues auto-merges);
 *   - re-exports the repo-wide merge lock (kovo-dispatch-merge-lock.mjs: held only for mechanical merge gates);
 *   - `merge-stream.sh` / `merge-batch.mjs` runners + merge-batch `--json` verdict parsing;
 *   - re-exports the merge-failure excerpt + classification (kovo-dispatch-merge-failure.mts);
 *   - `runPreGateOxfmtAll()`: the ONE PRE_GATE_OXFMT implementation (job-done default, worker-exec, scratch
 *     worktree) — formats + commits every oxfmt-drifted changed file before the merge gate, even alongside
 *     unfixable legacy >140-char line failures;
 *   - then the pre-enqueue fast check (pre-enqueue-check.mts) before any merge is enqueued.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { HANDOFF_EXIT_CODE, HANDOFF_FILENAME } from '../dispatch-worker.mjs'
import { parseHandoffRecord } from './dispatch-outcome.mts'
import { rootCauseField } from './kovo-dispatch-compact-output.mts'
import { POOL_UNAVAILABLE_EXIT_CODE, TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { KERNEL_REVIEW_FAILED, runKernelReviewChain } from './kovo-dispatch-kernel-review.mjs'
import { SNIPER_POLL_INTERVAL_MS, runSniperVerifyGate } from './kovo-dispatch-sniper-verify.mts'
import {
  defaultGit,
  runKernelReviewOverlap,
  startPreEnqueueChild,
} from './kovo-dispatch-kernel-overlap.mts'
import { startKernelReview } from './kovo-dispatch-kernel-steps.mts'
import { reviewMemoPreservedLine } from './kovo-dispatch-pre-r305-static-gate.mts'
import { jobDoneHeavyRunner, withPreGateOxfmtLock } from './job-done-offload.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withoutMergeLockLease } from './kovo-dispatch-merge-lock.mjs'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { mergeJobEnv } from './merge-train-operator-drop.mts'
import {
  extractOpusFindings,
  parseOpusFindingsText,
  salvageSummaryHandoff,
} from './kovo-dispatch-velocity.mjs'
import { saveOpusFindings } from './kovo-dispatch-velocity.mjs'
import { TARGET_REF_NOT_FF_DETAIL, syncLocalJobHead } from './kovo-dispatch-target-ref.mts'
import { JOB_DONE_RESULT_SCHEMA, parseJobDoneResultV1 } from './harness-contracts.mts'
import { preEnqueueCheckJob } from './pre-enqueue-check.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'
import { PROVE_FLIP_INFRA_FAULT, runProofGtEnqueueGates } from './proof-gt-enqueue-gates.mts'
import { runEnqueueAutofix } from './enqueue-autofix.mts'
import { recheckPreEnqueueFlake } from './kovo-dispatch-auto-merge.mts'
import { gitReportingWorktreeFailures } from './merge-queue-silent-failures.mts'
import { integrationBranch, isEmptyImplementBranch } from './empty-implement-branch.mts'
import { classifyNoCommits, formatNoCommitsLine, noCommitsResult } from './no-commits-outcome.mts'
import { HANDOFF_OVERRIDE_DETAIL, settleGateOverride } from './gate-override.mts'
import {
  DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
  runHostDeliverableGate,
} from './host-deliverable-gate.mts'
import { planMarkdownFix, writeMarkdownFix } from './pre-gate-markdown-fmt.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import { detectOxfmtDrift, writeOxfmtDrift } from './oxfmt-drift-fix.mts'
import { formattedHead, parsePreGateOxfmtSha, preGateOxfmtBinding } from './pre-gate-oxfmt-sha.mts'
import { hostParked } from './host-parked.mts'
import { preGateOxfmtOnPool } from './pool-oxfmt.mts'
import {
  extractMergeErrorSummary,
  MERGE_FAILED,
  mergeOutcome,
  mergeStatusLine,
  mergeText,
  preEnqueueMerge,
  STILL_QUEUED,
} from './kovo-dispatch-merge-failure.mts'
import {
  parseJobLog,
  readJobLog,
  RESCUE_MARKER,
  resolveJobExit,
  RESULT_MARKER,
} from './kovo-dispatch-job-log.mts'

export const OOM_EXIT_CODE = 137
export const ABORT_EXIT_CODE = 130
export class KovoDispatchUsageError extends Error {}
export {
  MERGE_LOCK_NAME,
  MERGE_LOCK_ORPHAN_MS,
  MERGE_LOCK_POLL_MS,
  MERGE_LOCK_TIMEOUT_MS,
  withMergeLock,
  withMergeLockReleased,
} from './kovo-dispatch-merge-lock.mjs'
export {
  BLOCKED_RED_MAIN,
  classifyMergeFailure,
  classifyMergeResult,
  extractMergeErrorSummary,
  MAX_SUMMARY_LINES,
  MERGE_FAILED,
  mergeFailureDetail,
  preEnqueueMerge,
  STILL_QUEUED,
} from './kovo-dispatch-merge-failure.mts'
export {
  DONE_PREFIX,
  extractFinalResult,
  parseJobLog,
  readJobLog,
  readJobResult,
  RESCUE_MARKER,
  resolveJobExit,
  RESULT_MARKER,
} from './kovo-dispatch-job-log.mts'

export { defaultGit }

export const readOr = (path, fallback) => {
  try {
    return readFileSync(path, 'utf8')
  } catch {
    return fallback
  }
}

export const MERGE_REMOTE_GATE = 'auto'
export const MERGE_BATCH_SCRIPT = 'scripts/merge-batch.mjs'
/** merge-batch.mjs per-branch statuses that count as landed. */
export const MERGE_BATCH_OK = Object.freeze(['MERGED', 'WOULD_MERGE', 'NOOP'])

export function buildMergeCommand(branch) {
  return ['bash', 'scripts/merge-stream.sh', branch, '--remote-gate', MERGE_REMOTE_GATE]
}

export function buildMergeBatchCommand(branches) {
  return ['node', MERGE_BATCH_SCRIPT, ...branches, '--remote-gate', MERGE_REMOTE_GATE, '--json']
}

/**
 * One `merge-stream.sh <branch>` run. NEVER wrap it in `withMergeLock`: merge-stream.sh runs its
 * speculative pre-gate outside the repo-wide merge lock and takes that lock itself only to land
 * (a lease handed to it would be inherited and serialize the whole gate; ancestry alone never is).
 */
export function runMergeStream(
  branch,
  { repoRoot, env, spawnSync = nodeSpawnSync, say = () => {}, label },
) {
  const r = spawnSync(...mergeStreamSpawnArgs(branch, { repoRoot, env, say, label }))
  return mergeStreamOutcome(branch, r, { env, say })
}

/** `[file, args, options]` of one `merge-stream.sh <branch>` child (lease-free env), logging MERGE_START. */
export function mergeStreamSpawnArgs(branch, { repoRoot, env, say, label }) {
  const cmd = buildMergeCommand(branch)
  say(`[kovo-dispatch] MERGE_START ${label ?? `branch=${branch}`} cmd=${cmd.join(' ')}`)
  const env1 = mergeJobEnv(ensureKovoTmpEnv(withoutMergeLockLease(env)), branch) // an operator drop since we started holds
  return [cmd[0], cmd.slice(1), { cwd: repoRoot, env: env1, encoding: 'utf8', maxBuffer: 64 << 20 }]
}

/** The ONE merge-stream outcome: a finished child's spawnSync-shaped result -> merge row (+ saved findings). */
export function mergeStreamOutcome(branch, r, { env, say }) {
  const out = mergeOutcome(r, 'merge-stream:')
  const findings = out.exit !== 0 ? parseOpusFindingsText(mergeText(r), branch) : []
  return findings.length
    ? withSavedFindings({ [branch]: { ...out, opusFindings: findings } }, { env, say })[branch]
    : out
}

/** Persist each failed row's structured opus findings (compact JSON under the Kovo tmp dir) + log it. */
export function withSavedFindings(out, { env, say }) {
  for (const [branch, m] of Object.entries(out)) {
    if (!m.opusFindings?.length) continue
    const path = saveOpusFindings(branch, m.opusFindings, { env, say })
    if (path) m.opusFindingsPath = path
    say(
      `[kovo-dispatch] OPUS_FINDINGS branch=${branch} count=${m.opusFindings.length} path=${path ?? '-'}`,
    )
  }
  return out
}

/**
 * Map one merge-batch.mjs `--json` run to `{ [branch]: { exit, status, line, logPath?, summary? } }`
 * (unparseable -> every branch fails). Failed rows carry a secret-free `summary` (status line + the
 * gate log excerpt from the row's `logPath`) so `--auto-repair` can classify the bounce.
 */
export function parseMergeBatchResult(
  r,
  branches,
  { readFile = p => readFileSync(p, 'utf8') } = {},
) {
  let summary = null
  try {
    summary = JSON.parse(
      String(r.stdout ?? '')
        .trim()
        .split('\n')
        .pop() || 'null',
    )
  } catch {
    summary = null
  }
  const out = {}
  for (const b of branches) {
    const rows = Array.isArray(summary?.results) ? summary.results : []
    const row = rows.find(x => x?.branch === b)
    if (!row) {
      const why = `no verdict for ${b} (exit ${r.status ?? 'signal'}) ${mergeStatusLine(r, 'merge-batch:')}`
      const line = `merge-batch: ${why}`.slice(0, 400)
      const summary = extractMergeErrorSummary(`${line}\n${mergeText(r)}`)
      out[b] = { exit: r.status || 1, status: 'UNKNOWN', line, summary }
      continue
    }
    const ok = MERGE_BATCH_OK.includes(row.status)
    const sha = row.sha ? ` ${String(row.sha).slice(0, 8)}` : ''
    const line = `merge-batch: ${row.status} ${b}${sha}${row.note ? ` — ${row.note}` : ''}`.slice(
      0,
      400,
    )
    out[b] = { exit: ok ? 0 : 1, status: row.status, line }
    if (row.logPath) out[b].logPath = String(row.logPath)
    if (typeof row.mainRed === 'string' && row.mainRed) out[b].mainRed = row.mainRed // structured red-main fact
    const findings = row.status === 'BLOCKED_OPUS_REVIEW' ? extractOpusFindings(summary, b) : []
    if (findings.length) out[b].opusFindings = findings
    if (!ok) {
      let logText = ''
      try {
        logText = row.logPath ? readFile(String(row.logPath)) : ''
      } catch {
        logText = '' // log rotated / unreadable: the status line alone still classifies
      }
      out[b].summary = extractMergeErrorSummary(`${line}\n${logText}`)
    }
  }
  return out
}

export function statusForExit(exit) {
  if (exit === 0) return 'clean'
  if (exit === HANDOFF_EXIT_CODE) return 'handoff'
  if (exit === TIMEOUT_EXIT_CODE) return 'timeout'
  if (exit === OOM_EXIT_CODE) return 'oom'
  if (exit === POOL_UNAVAILABLE_EXIT_CODE) return 'pool-unavailable'
  if (exit === ABORT_EXIT_CODE) return 'aborted'
  return 'failed'
}

/** Batch exit: 0 all clean; 42 if every failure is a handoff; else the first failure (completion order). */
export function finalExitCode(exits) {
  const bad = exits.filter(e => e !== 0)
  if (bad.length === 0) return 0
  if (bad.every(e => e === HANDOFF_EXIT_CODE)) return HANDOFF_EXIT_CODE
  return bad.find(e => e !== HANDOFF_EXIT_CODE)
}

export const PRE_GATE_OXFMT_MSG = 'style: auto-oxfmt before merge gate'
/** Diff base for check-oxfmt-changed: explicit `deps.base`, else the job's integration branch, else `main`. */
export function oxfmtBase(job, base) {
  return base || integrationBranch(job)
}

/**
 * Zero-LLM pre-gate on a CLEAN implement worktree checked out on `job.branch`: if check-oxfmt-changed
 * (diffed against `oxfmtBase(job, deps.base)`) or the gate's Markdown check (pre-gate-markdown-fmt.mts:
 * changed `.md`, never agent docs) reports ANY oxfmt drift, run `--write` on ONLY the drifted files
 * (never non-drifted files), re-check them, and commit `style: auto-oxfmt before merge gate`.
 * Any failure after the write
 * hard-resets to the starting HEAD and verifies the rollback (`<reason>+rollback-failed` if it did not
 * restore a clean tree at that HEAD). Unfixable legacy line failures are reported as `legacy=<n>` for the
 * merge gate. Never throws and never fails the job. Returns `{ fixed, reason, files, legacy }`. Runs under the
 * host-wide `pre-gate-oxfmt` post-job lock.
 * On a parked host (host-parked.mts: no npm packages) one pool node formats `job.branch` instead and the branch
 * moves to its commit (pool-oxfmt.mts); no answer is `reason: FORMATTER_NO_VERDICT`, never `clean`.
 */
export function runPreGateOxfmtAll(job, deps = {}) {
  const { env = process.env, say = () => {}, spawnSync = nodeSpawnSync, git = defaultGit } = deps
  const report = r => {
    const tail = `${r.fixed ? ` files=${r.files.length}` : ''}${r.reason ? ` reason=${r.reason}` : ''}${r.legacy ? ` legacy=${r.legacy}` : ''}`
    say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=${r.fixed ? 1 : 0}${tail}`)
    return r
  }
  const repoRoot = deps.repoRoot ?? job.localWorktree
  // The formatting commit in `cwd`: the host's identity (its own when git has none configured) and message.
  const signed = cwd => ({
    ident: git(cwd, ['config', 'user.email']).stdout
      ? []
      : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost'],
    message: PRE_GATE_OXFMT_MSG,
  })
  // Host-wide concurrency 1 (job-done-offload.mts): a DAG burst never stacks local oxfmt subprocesses.
  const here = () =>
    withPreGateOxfmtLock(() => {
      const exists = deps.exists ?? existsSync
      const wt = job.localWorktree
      let files = []
      let legacy = 0
      const done = (fixed, reason) => ({ fixed, reason, files, legacy })
      if (job.mode !== 'implement' || !job.branch || !wt || !exists(wt))
        return done(false, 'no-worktree')
      if (git(wt, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout !== job.branch)
        return done(false, 'not-on-branch')
      const head = git(wt, ['rev-parse', 'HEAD'])
      if (head.code !== 0 || !head.stdout) return done(false, 'no-head')
      if (git(wt, ['diff', '--quiet', 'HEAD']).code !== 0) return done(false, 'dirty')
      const base = oxfmtBase(job, deps.base)
      // Drift detection, the write + re-check and the kernel-file policy: the ONE shared primitive.
      const plan = detectOxfmtDrift(wt, base, { spawnSync, env })
      if (plan.kind === 'error') return done(false, 'check-error')
      legacy = plan.legacy
      const md = planMarkdownFix(wt, base, { git, spawnSync, env })
      if (!md.ok) return done(false, `markdown-${md.error}`)
      if (plan.drifted.length === 0 && md.drifted.length === 0)
        return done(false, plan.clean ? 'clean' : 'legacy-lines-only')
      // Single rollback path: hard-reset index + tracked files to the starting HEAD, then verify it held.
      const restore = reason => {
        git(wt, ['reset', '-q', '--hard', head.stdout])
        const back =
          git(wt, ['rev-parse', 'HEAD']).stdout === head.stdout &&
          git(wt, ['diff', '--quiet', 'HEAD']).code === 0
        return done(false, back ? reason : `${reason}+rollback-failed`)
      }
      const fmtFailure = writeOxfmtDrift(wt, base, plan.drifted, { spawnSync, env })
      const mdOk = md.drifted.length === 0 || writeMarkdownFix(wt, md.drifted, { spawnSync, env })
      const diff = git(wt, ['diff', '--name-only'])
      if (diff.code !== 0) return restore('diff-failed')
      const changed = diff.stdout.split('\n').filter(Boolean)
      if (changed.length === 0) return done(false, 'write-noop')
      const allowed = new Set([...plan.drifted, ...md.drifted])
      if (changed.some(p => !allowed.has(p))) return restore('touched-non-drifted')
      if (!mdOk || fmtFailure !== null) return restore('still-failing')
      const { ident, message } = signed(wt)
      if (git(wt, ['add', '--', ...changed]).code !== 0) return restore('add-failed')
      if (git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', message]).code !== 0)
        return restore('commit-failed')
      files = changed
      return done(true, null)
    }, env)
  if (job.mode !== 'implement' || !job.branch || !repoRoot || hostParked(env).kind === 'open')
    return report(here())
  const { branch } = job
  const base = oxfmtBase(job, deps.base)
  const asked = { repoRoot, branch, base, env, git, say, signed: () => signed(repoRoot), here }
  return report(preGateOxfmtOnPool(asked, deps.ports))
}

export async function runJobDone(argv, deps = {}) {
  const env = deps.env ?? process.env
  const stderr = deps.stderr ?? process.stderr
  const i = argv.indexOf('--ctx')
  if (i < 0 || !argv[i + 1]) throw new KovoDispatchUsageError('job-done needs --ctx <file>')
  const ctx = JSON.parse(readFileSync(argv[i + 1], 'utf8'))
  const job = ctx.jobs?.[env.JOB_NAME]
  if (!job) return 0
  const node = env.JOB_NODE || 'local'
  // `--resume-from deliverable` (a DAG deliverable infra-fault retry): the first pass already cleared every step
  // before the deliverable check on this job, so the rerun starts there at exit 0 and every later gate runs as usual.
  const resumed = resumeFromDeliverable(argv)
  const log = resumed ? { kind: 'text', text: '' } : readJobLog(env.JOB_LOG)
  const logText = log.kind === 'text' ? log.text : ''
  const markers = parseJobLog(logText)
  // Missing / non-integer JOB_EXIT is a failure (exit 1), never NaN (which JSON-serializes to null).
  const exitArg = String(env.JOB_EXIT ?? '').trim()
  const transportExit = /^\d+$/.test(exitArg) ? Number(exitArg) : 1
  const ended = resumed
    ? { kind: 'named', exit: 0, detail: null }
    : resolveJobExit(transportExit, log)
  /** @type {import('./harness-contracts.mts').JobDoneResultV1} */
  const result = {
    schema: JOB_DONE_RESULT_SCHEMA,
    stream: job.stream,
    node,
    exit: ended.exit,
    detail: ended.detail,
    out: null,
    merge: null,
    worktree: null,
    handoffPath: null,
  }
  const say = line => stderr.write(`${line}\n`)
  if (ended.kind === 'infra_fault')
    say(`[kovo-dispatch] JOB_LOG_INFRA_FAULT job=${job.stream} node=${node} ${ended.reason}`)

  if (result.exit === 0 && job.out && !resumed) {
    if (markers.resultText) {
      mkdirSync(dirname(job.out), { recursive: true })
      writeFileSync(
        job.out,
        markers.resultText.endsWith('\n') ? markers.resultText : `${markers.resultText}\n`,
      )
      result.out = job.out
    } else {
      result.exit = 1
      result.detail = 'no-result-text'
    }
  }

  if (markers.rescue && Number(env.JOB_EXIT) === 0) {
    // Remote implement failure: commits are already on agents/<stream>; re-create the preserved worktree here.
    const setup = nodeSpawnSync(
      'bash',
      ['scripts/wt-new.sh', '--reuse', job.branch, job.localWorktree, job.baseSha],
      { cwd: ctx.repoRoot, env, encoding: 'utf8' },
    )
    if (setup.status === 0) {
      result.worktree = job.localWorktree
      if (markers.rescue.handoff) {
        const record = {
          ...markers.rescue.handoff,
          worktree: job.localWorktree,
          remote: { node, worktree: markers.rescue.handoff.worktree ?? null },
        }
        result.handoffPath = join(job.localWorktree, HANDOFF_FILENAME)
        writeFileSync(result.handoffPath, `${JSON.stringify(record, null, 2)}\n`)
      }
    } else {
      result.detail = `local worktree re-create failed: ${(setup.stderr || '').trim().split('\n').pop()}`
    }
    if (result.exit === HANDOFF_EXIT_CODE) {
      const stop = parseHandoffRecord(markers.rescue.handoff) // fail closed: legacy/corrupt -> stop=<why>
      const head = `HANDOFF_IMMEDIATE job=${job.stream} exit=${HANDOFF_EXIT_CODE} node=${node}`
      const where = `worktree=${result.worktree ?? '-'} handoff=${result.handoffPath ?? '-'}`
      say(
        `[kovo-dispatch] ${head} stop=${stop.stopKind ?? stop.why} ${where} log=${env.JOB_LOG ?? '-'}`,
      )
    } else {
      say(
        `[kovo-dispatch] REMOTE_FAILED_PRESERVED job=${job.stream} exit=${result.exit} node=${node} worktree=${result.worktree ?? '-'} log=${env.JOB_LOG ?? '-'}`,
      )
    }
  }

  // Summary-time exit 42 on an already-committed, tsc + sim-gate green branch: salvage it into the normal
  // pre-merge gates below (R3-05, oxfmt, merge). Any doubt keeps the 42 handoff (fail closed). The
  // SALVAGED_CLEAN_COMMIT line supersedes the HANDOFF_IMMEDIATE already printed for this job.
  if (result.exit === HANDOFF_EXIT_CODE && job.mode === 'implement' && job.branch) {
    const salvageDeps = {
      repoRoot: ctx.repoRoot,
      handoffPath: result.handoffPath,
      env,
      say,
      git: deps.git,
      spawnSync: deps.salvageSpawnSync,
      runHeavy: jobDoneHeavyRunner(), // tsc + sim-gate leave a `local`-disabled host (job-done-offload.mts)
    }
    const salvage = (deps.salvageHandoff ?? salvageSummaryHandoff)(job, salvageDeps)
    if (salvage.salvaged) {
      if (job.localWorktree) rmSync(join(job.localWorktree, HANDOFF_FILENAME), { force: true })
      Object.assign(result, { exit: 0, detail: null, handoffPath: null, salvaged: salvage.sha })
    }
  }

  // A local worktree whose HEAD ran ahead of agents/<stream> (detached): CAS fast-forward the branch first.
  const headAt = { node, repoRoot: ctx.repoRoot, git: deps.git ?? defaultGit, say }
  if (result.exit === 0 && !syncLocalJobHead(job, headAt).ok)
    Object.assign(result, { exit: 1, detail: TARGET_REF_NOT_FF_DETAIL })
  // handoff_override (gate-override.mts): a committed receipt fails closed; a valid one preserves the branch and
  // skips every gate below + the merge train (never auto-merged); an invalid one fails closed.
  const override = settleGateOverride(job, markers.gateOverrideRaw, result.exit === 0, headAt)
  if (override) Object.assign(result, override)
  if (override?.detail === HANDOFF_OVERRIDE_DETAIL) return writeJobDoneResult(ctx, job, result)

  // An exit-0 implement job with no own content is a typed NoCommitsOutcome (no-commits-outcome.mts): only a
  // host-verified `already-on-main` settles exit 0 (no merge: the tree is already there); the rest fail closed (BH43).
  // An inconclusive check (git named no verdict) never settles the branch empty: it proceeds to the gates below,
  // whose own git seams defer on the same fault.
  const content =
    job.mode === 'implement' && result.exit === 0 && job.branch
      ? isEmptyImplementBranch(job, ctx.repoRoot, deps.git ?? defaultGit)
      : null
  if (content?.kind === 'inconclusive')
    say(
      `[kovo-dispatch] EMPTY_BRANCH_CHECK_INCONCLUSIVE job=${job.stream} fault=${content.fault}: ${content.detail}`,
    )
  const branchMissing = content?.kind === 'empty'
  if (branchMissing) {
    const ncDeps = {
      repoRoot: ctx.repoRoot,
      git: deps.git ?? defaultGit,
      env,
      inLease: fileInLease,
      say,
      runHeavy: jobDoneHeavyRunner(), // the brief's exit_commands leave a `local`-disabled host (job-done-offload.mts)
    }
    const outcome = await classifyNoCommits(
      {
        ...job,
        promptFile: job.promptFile ?? null,
        lease: job.lease ?? null,
        alreadyFixedAfterSha: job.alreadyFixedAfterSha ?? null,
      },
      markers.resultText,
      ncDeps,
    )
    say(formatNoCommitsLine(job.stream, outcome))
    Object.assign(result, noCommitsResult(outcome))
  }
  // The brief's `## Deliverable Check` (static rules + exit_commands) on the branch tip, fail closed before any gate.
  // Its detail is typed: `deliverable-check-failed` (the checker's exit-1 verdict) or `deliverable-check-infra-fault`
  // (the run named no verdict: exit INFRA_FAULT_EXIT, not landed, not blamed; a DAG node retries it, dag-runner.mts).
  if (result.exit === 0 && job.mode === 'implement' && job.branch && !branchMissing) {
    const gateDeps = { repoRoot: ctx.repoRoot, env, git: deps.git ?? defaultGit, say }
    const verdict = (deps.hostDeliverableGate ?? runHostDeliverableGate)(job, {
      ...gateDeps,
      runHeavy: jobDoneHeavyRunner(),
    })
    if (!verdict.ok) {
      const fault = verdict.detail === DELIVERABLE_CHECK_INFRA_FAULT_DETAIL
      Object.assign(result, { exit: fault ? INFRA_FAULT_EXIT : 1, detail: verdict.detail })
    }
  }

  // Warm-farm sniper check (sniperVerify): the branch head must confirm live BEFORE R3-05 / pre-enqueue / merge.
  if (result.exit === 0 && job.mode === 'implement' && job.branch && job.sniperVerify) {
    const sniperDeps = {
      repoRoot: ctx.repoRoot,
      git: deps.git ?? defaultGit,
      env,
      say,
      pollIntervalMs: SNIPER_POLL_INTERVAL_MS,
    }
    const sniper = await (deps.runSniperVerify ?? runSniperVerifyGate)(job, sniperDeps)
    if (!sniper.ok) Object.assign(result, { exit: 1, detail: sniper.detail })
  }

  // Pre-merge gates on a clean exit-0 implement branch: oxfmt + review chain (fail closed) + pre-enqueue check.
  // R3-05 kernel lane with auto-merge: oxfmt runs FIRST (reviewed bytes === merged bytes), then the review chain
  // and every other check run concurrently on that head and ALL must pass (kovo-dispatch-kernel-overlap).
  if (result.exit === 0 && job.mode === 'implement' && job.branch && !branchMissing) {
    // A critical job's review session and pre-enqueue picks take the P0 placement path (pool-scheduler-priority).
    const laneEnv = withPlacementLane(env, job.placementLane)
    const gateDeps = {
      repoRoot: ctx.repoRoot,
      env: laneEnv,
      say,
      spawnSync: deps.spawnSync,
      exists: deps.exists,
    }
    // Scratch-worktree failures (pre-gate oxfmt / pre-enqueue) report git's own exit + stderr, never just "failed".
    const git = gitReportingWorktreeFailures(deps.git ?? defaultGit, job.stream, say)
    // worker-exec already formatted exactly this tip (PRE_GATE_OXFMT_SHA): no scratch worktree + oxfmt re-run here.
    // Its formatted head goes on to the enqueue autofix, which never formats that head again.
    let formatted = null
    const preGate = () => {
      const bound = preGateOxfmtBinding(job, parsePreGateOxfmtSha(logText), {
        git,
        repoRoot: ctx.repoRoot,
      })
      const at = { git, repoRoot: ctx.repoRoot }
      if (bound.kind === 'skip') {
        say(bound.line)
        const base = job.baseSha ?? oxfmtBase(job)
        formatted = formattedHead({ fixed: true, reason: null }, job.branch, base, at)
        return
      }
      const outcome = (deps.preGateOxfmt ?? runPreGateOxfmtAll)(job, { ...gateDeps, git })
      formatted = formattedHead(outcome, job.branch, oxfmtBase(job), at)
    }
    const runReview = () => (deps.runKernelReview ?? runKernelReviewChain)(job, gateDeps)
    const preDeps = {
      repoRoot: ctx.repoRoot,
      git,
      say,
      env: laneEnv,
    }
    // $0 isolated retry of untouched fast-test files: a transient flake enqueues instead of AUTO_REPAIR. One
    // verdict per failed result: the R3-05 overlap's pre-review recheck and failPre never re-run the same files.
    const recheckFn = deps.recheckPreEnqueueFlake ?? recheckPreEnqueueFlake
    const flakeVerdicts = new WeakMap()
    const recheckFlake = pre => {
      if (!flakeVerdicts.has(pre)) flakeVerdicts.set(pre, recheckFn(job, pre, preDeps))
      return flakeVerdicts.get(pre)
    }
    // A conflict, tsc error, or impacted-test failure becomes a merge-failed row for --auto-repair.
    const failPre = pre => {
      if (!pre || pre.ok) return
      // Only a recovered recheck (a ledgered pass) or a load flake (a ledgered merge-gate deferral) enqueues; anything
      // else (incl. capacity-timeout) is a repairable merge-failed row: a same-head enqueue would be refused on the
      // ledgered FAIL and dropped.
      const { kind } = recheckFlake(pre)
      if (kind !== 'recovered' && kind !== 'load-flake') mergeFailedRow(pre)
    }
    const mergeFailedRow = pre =>
      Object.assign(result, {
        exit: 1,
        detail: MERGE_FAILED,
        merge: preEnqueueMerge(job.stream, pre),
      })
    // A passing seam names the one head every pre-merge lane ran on: the --target-branch landing merges exactly it.
    const failReview = review => Object.assign(result, { exit: 1, detail: review.detail })
    const attest = review => {
      if (review.ok && typeof review.head === 'string') result.attestedHead = review.head
    }
    // Proof-GT gates fail closed BEFORE R3-05 + pre-enqueue; a fault (no verdict) never lands, never a merge-failed row.
    const proofGt = job.autoMerge
      ? (deps.proofGtEnqueueGates ?? runProofGtEnqueueGates)(job, preDeps)
      : { kind: 'pass' }
    const formatFirst = Boolean(job.autoMerge && job.kernelLane)
    if (formatFirst && proofGt.kind === 'pass') {
      preGate()
      // ENQUEUE_AUTOFIX may move the branch (a style(autofix) commit), so it runs BEFORE the review attests a head: the
      // tip the merge admission compares is the attested one (never MERGE_REFUSED_UNATTESTED).
      const autofix = deps.enqueueAutofix ?? runEnqueueAutofix
      autofix({ ...preDeps, branch: job.branch, sha: null, formatted })
    }
    if (proofGt.kind === 'fail') mergeFailedRow(proofGt.failure)
    else if (proofGt.kind !== 'pass')
      Object.assign(result, { exit: 1, detail: PROVE_FLIP_INFRA_FAULT })
    else if (formatFirst) {
      const startPre = deps.startPreEnqueue ?? startPreEnqueueChild
      const reviewDeps = { ...gateDeps, git, reviewFailureDetail: KERNEL_REVIEW_FAILED }
      const both = await runKernelReviewOverlap(job, {
        startReview: () => (deps.startKernelReview ?? startKernelReview)(job, reviewDeps),
        startPreEnqueue: lineSay => startPre(job, { ...preDeps, say: lineSay }),
        preReviewGuard: deps.preReviewGuard,
        preR305StaticGate: deps.preR305StaticGate,
        recheckFlake,
        reviewFailureDetail: KERNEL_REVIEW_FAILED,
        git,
        repoRoot: ctx.repoRoot,
        env: laneEnv,
        say,
      })
      switch (both.preReview.kind) {
        case 'failed': // confirmed (already rechecked): the typed pre-enqueue row auto-repair routes; no review ran
          mergeFailedRow(both.preReview.failure)
          break
        case 'passed':
        case 'recovered-after-flake': // a recovered recheck was reviewed like a first-try pass
        case 'load-flake-deferred': // a wall-cap load flake was reviewed; the merge gate re-gates its tests
          failPre(both.pre)
          const memoKept = reviewMemoPreservedLine(
            job.stream,
            both.review,
            result.exit ? both.pre : null,
          )
          if (memoKept) say(memoKept)
          if (!both.review.ok) failReview(both.review) // the review detail wins when both fail
          else attest(both.review)
          break
        default:
          throw new Error(`job-done: unknown pre-review outcome ${JSON.stringify(both.preReview)}`)
      }
    } else {
      const review = job.kernelReview ? await runReview() : null
      if (review && !review.ok) failReview(review)
      else if (review) attest(review)
      if (result.exit === 0 && job.autoMerge) {
        preGate()
        failPre(preEnqueueCheckJob(job, { ...preDeps, formatted }))
      }
    }
  }

  if (result.exit === 0 && job.autoMerge && !branchMissing) {
    // Every main auto-merge lands through the parent's merge train (kovo-dispatch.mjs mainMergeTrain);
    // an auto-merge job without one is an illegal ctx: fail the hook closed (job-done-hook-failed).
    if (!job.deferMerge)
      throw new Error(
        `job-done: auto-merge job ${job.stream} has no merge train (deferMerge=false)`,
      )
    result.mergePending = true
    say(
      `[kovo-dispatch] MERGE_DEFERRED job=${job.stream} branch=${job.branch} (lands with the batch via ${MERGE_BATCH_SCRIPT})`,
    )
  }
  return writeJobDoneResult(ctx, job, result)
}

/** `--resume-from <step>`: null (a first pass) or `deliverable`; any other step is a usage error. */
function resumeFromDeliverable(argv) {
  const i = argv.indexOf('--resume-from')
  if (i < 0) return false
  if (argv[i + 1] !== 'deliverable')
    throw new KovoDispatchUsageError(`job-done --resume-from supports only 'deliverable'`)
  return true
}

/** Writer-side contract check (never emit an off-contract file), then the job's result file; returns 0. */
function writeJobDoneResult(ctx, job, result) {
  const checked = parseJobDoneResultV1(result)
  if (!checked.ok)
    throw new Error(
      `job-done: result for ${job.stream} violates JobDoneResultV1 (${checked.reason})`,
    )
  writeFileSync(join(ctx.resultsDir, `${job.stream}.json`), JSON.stringify(checked.value))
  return 0
}

/** Merge outcome word: a merge attempt landed / is still queued / failed; `-` when the job never reached a merge. */
function outcomeFields(r) {
  const merge = !r.merge
    ? '-'
    : r.merge.exit === 0
      ? 'landed'
      : r.detail === STILL_QUEUED
        ? 'queued'
        : 'failed'
  const checks = r.exit === 0 || r.merge ? 'ok' : 'fail' // a merge attempt means the post-job checks passed
  const sha = r.sha ? `sha=${String(r.sha).slice(0, 8)}` : ''
  return [
    r.merge || r.branch ? `merge=${merge}` : '',
    `checks=${checks}`,
    r.branch ? `branch=${r.branch}` : '',
    sha,
  ]
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

export function formatSummary(rows, exitCode) {
  const overridden = r => r.exit === 0 && r.detail === HANDOFF_OVERRIDE_DETAIL
  const handoffOverride = rows.filter(overridden).length
  const ok = rows.filter(r => r.exit === 0).length - handoffOverride
  const handoff = rows.filter(r => r.exit === HANDOFF_EXIT_CODE).length
  const merged = rows.filter(r => r.merge?.exit === 0).length
  const failed = rows.length - ok - handoff - handoffOverride
  const lines = [
    `[kovo-dispatch] DONE exit=${exitCode} jobs=${rows.length} ok=${ok} handoff=${handoff} ` +
      `handoff_override=${handoffOverride} failed=${failed} merged=${merged}`,
  ]
  lines.push('STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG')
  for (const r of rows) {
    const tail = String(r.tail ?? '')
      .split('\n')
      .filter(l => l.trim() && !l.startsWith(RESULT_MARKER) && !l.startsWith(RESCUE_MARKER))
    const g = overridden(r) ? r.gateOverride : null
    const status = [
      g
        ? `state=${HANDOFF_OVERRIDE_DETAIL} rule_id=${g.ruleId} reason=${g.reason} sha=${String(g.sha ?? '-').slice(0, 8)}`
        : (r.detail ?? statusForExit(r.exit)),
      rootCauseField({ ...r, tail: tail.join('\n') }, l => extractMergeErrorSummary(l, 1)), // 1st: clip-safe
      ...outcomeFields(r), // compact facts: merge=landed|queued|failed checks=ok|fail branch=<b> sha=<sha8>
      r.repaired ? `repaired=${r.repaired}` : '',
      r.out ? `out=${r.out}` : '',
      r.worktree ? `worktree=${r.worktree}` : '',
    ]
      .filter(Boolean)
      .join(' ')
    lines.push(
      `${r.stream} | ${r.mode} | ${r.model} | ${r.node ?? '-'} | ${r.exit} | ${clip(status, 320)} | ${r.log ?? '-'}`,
    )
    if (r.exit !== 0) for (const t of tail.slice(-8)) lines.push(`    ${clip(t, 300)}`)
  }
  return `${lines.join('\n')}\n`
}
