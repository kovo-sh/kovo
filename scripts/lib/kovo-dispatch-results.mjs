/**
 * kovo-dispatch post-job results (extracted from scripts/kovo-dispatch.mjs; never imports it back):
 *   - worker-exec log markers (RESULT / RESCUE / DONE), true-exit resolution and the summary table;
 *   - the run-level `job-done` hook (writes --out, re-creates rescued remote handoffs, queues auto-merges);
 *   - re-exports the repo-wide merge lock (kovo-dispatch-merge-lock.mjs: held only for mechanical merge gates);
 *   - `merge-stream.sh` / `merge-batch.mjs` runners + merge-batch `--json` verdict parsing;
 *   - `extractMergeErrorSummary()`: concise (<= 60 lines), secret-redacted failure excerpt of a merge log;
 *   - `classifyMergeFailure()`: mechanical (auto-repairable) bounces vs. hard stops (R3-05); a red main is decided
 *     only from a result's structured fields (`classifyMergeResult` -> kovo-dispatch-red-main.mts), never from text;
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
import { kernelLaneChain, kernelReviewModeOf } from './kernel-async-post-review.mts'
import { SNIPER_POLL_INTERVAL_MS, runSniperVerifyGate } from './kovo-dispatch-sniper-verify.mts'
import {
  defaultGit,
  runKernelReviewOverlap,
  startPreEnqueueChild,
} from './kovo-dispatch-kernel-overlap.mts'
import { reviewMemoPreservedLine } from './kovo-dispatch-pre-r305-static-gate.mts'
import { jobDoneHeavyRunner, withPreGateOxfmtLock } from './job-done-offload.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withoutMergeLockLease } from './kovo-dispatch-merge-lock.mjs'
import { closeExit, exitFault, exitStatus, INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { isNoVerdictRecord } from './merge-train-terminal-state.mts'
import {
  extractOpusFindings,
  parseOpusFindingsText,
  salvageSummaryHandoff,
} from './kovo-dispatch-velocity.mjs'
import { saveOpusFindings } from './kovo-dispatch-velocity.mjs'
import { TARGET_REF_NOT_FF_DETAIL, syncLocalJobHead } from './kovo-dispatch-target-ref.mts'
import { JOB_DONE_RESULT_SCHEMA, parseJobDoneResultV1 } from './harness-contracts.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { classifyGatePhases, KERNEL_REVIEW } from './merge-gate-phases.mts'
import { redMainVerdict, structuredMergeVerdict } from './kovo-dispatch-red-main.mts'
import { formatPreEnqueueFailure, preEnqueueCheckJob } from './pre-enqueue-check.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'
import { PROVE_FLIP_INFRA_FAULT, runProofGtEnqueueGates } from './proof-gt-enqueue-gates.mts'
import { runEnqueueAutofix } from './enqueue-autofix.mts'
import { recheckPreEnqueueFlake } from './kovo-dispatch-auto-merge.mts'
import { gitReportingWorktreeFailures } from './merge-queue-silent-failures.mts'
import { integrationBranch, isEmptyImplementBranch } from './empty-implement-branch.mts'
import { classifyNoCommits, formatNoCommitsLine, noCommitsResult } from './no-commits-outcome.mts'
import {
  GATE_OVERRIDE_MARKER,
  HANDOFF_OVERRIDE_DETAIL,
  settleGateOverride,
} from './gate-override.mts'
import {
  DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
  runHostDeliverableGate,
} from './host-deliverable-gate.mts'
import { planMarkdownFix, writeMarkdownFix } from './pre-gate-markdown-fmt.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import { detectOxfmtDrift, writeOxfmtDrift } from './oxfmt-drift-fix.mts'
import { parsePreGateOxfmtSha, preGateOxfmtBinding } from './pre-gate-oxfmt-sha.mts'
import {
  UNKNOWN_BRANCH_FILES,
  unrelatedGateFlakeVerdict,
} from './kovo-dispatch-unrelated-flake.mts'

export const OOM_EXIT_CODE = 137
export const ABORT_EXIT_CODE = 130
export const RESULT_MARKER = '[kovo-dispatch] RESULT b64='
export const RESCUE_MARKER = '[kovo-dispatch] RESCUE '
export const DONE_PREFIX = '[kovo-dispatch] DONE'
export class KovoDispatchUsageError extends Error {}
export {
  MERGE_LOCK_NAME,
  MERGE_LOCK_ORPHAN_MS,
  MERGE_LOCK_POLL_MS,
  MERGE_LOCK_TIMEOUT_MS,
  withMergeLock,
  withMergeLockReleased,
} from './kovo-dispatch-merge-lock.mjs'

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
export const MAX_SUMMARY_LINES = 60
const MAX_SUMMARY_LINE_CHARS = 240

export function buildMergeCommand(branch) {
  return ['bash', 'scripts/merge-stream.sh', branch, '--remote-gate', MERGE_REMOTE_GATE]
}

export function buildMergeBatchCommand(branches) {
  return ['node', MERGE_BATCH_SCRIPT, ...branches, '--remote-gate', MERGE_REMOTE_GATE, '--json']
}

const mergeText = r => `${r.stdout ?? ''}\n${r.stderr ?? ''}`

/** Last `<prefix>` line (else the last non-empty line) of a merge command's combined output, clipped. */
function mergeStatusLine(r, prefix) {
  const text = mergeText(r)
  const line =
    text
      .split('\n')
      .filter(l => l.startsWith(prefix))
      .pop() ??
    text.trim().split('\n').pop() ??
    ''
  return line.slice(0, 400)
}

const SECRET_RES = [
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{12,}/g,
  /\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{12,}/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{12,}/g,
  /\b(Bearer|token|apikey|api_key|password|secret)([=:\s]+)\S+/gi,
  /\b[A-Za-z0-9+/_-]{48,}={0,2}/g,
]
const SIGNAL_RE =
  /merge-stream:|merge-batch:|first-failing-test|^\s*\|\s|error TS\d+|not ok|✖|FAIL|fail(?:ed|ure)?\b|ABORTED|KILLED|CONFLICT|conflict|oxfmt|check-[a-z-]+|BLOCKED_|KERNEL_REVIEW|Reviewed-by|R3-05|error:/i
const FAILED_PHASES_PREFIX = 'worker-gate: FAILED_PHASES='
/** worker-gate.sh prints these right after FAILED_PHASES= (merge-gate-phases.mts `parseFailedPhases` reads them). */
const COLLATERAL_PHASES_RE = /^worker-gate: (?:ABORTED|INFRA)_PHASES=/

/**
 * Concise, secret-free failure excerpt of a merge run's output (signal lines first, else the tail). The
 * last `worker-gate: FAILED_PHASES=` line and the ABORTED_PHASES= / INFRA_PHASES= lines right after it are always
 * kept, in order: `classifyMergeFailure` reads them first.
 */
export function extractMergeErrorSummary(text, maxLines = MAX_SUMMARY_LINES) {
  const lines = String(text ?? '')
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
  const picked = lines.filter(l => SIGNAL_RE.test(l) || COLLATERAL_PHASES_RE.test(l))
  const seen = new Set()
  const out = []
  for (const raw of (picked.length ? picked : lines).slice(-4 * maxLines)) {
    let l = raw
    for (const re of SECRET_RES)
      l = l.replace(re, (m, k, sep) => (sep ? `${k}${sep}<redacted>` : '<redacted>'))
    l = l.length > MAX_SUMMARY_LINE_CHARS ? `${l.slice(0, MAX_SUMMARY_LINE_CHARS - 1)}…` : l
    if (seen.has(l)) continue
    seen.add(l)
    out.push(l)
  }
  const at = out.findLastIndex(l => l.startsWith(FAILED_PHASES_PREFIX))
  let end = at + 1
  while (at >= 0 && end < out.length && COLLATERAL_PHASES_RE.test(out[end])) end += 1
  const phases = at < 0 ? [] : out.slice(at, end)
  const kept = out.slice(-maxLines)
  // Only a full window can clip it (wholly or partly): then the whole block, in order, heads the window and the
  // newest other lines fill the rest. Splicing just the dropped lines over the oldest kept ones could overwrite the
  // block's own surviving tail (a window starting at its INFRA_PHASES= line).
  if (phases.every(l => kept.includes(l))) return kept.join('\n')
  const rest = out.filter(l => !phases.includes(l))
  const room = Math.max(0, maxLines - phases.length)
  return [...phases, ...(room ? rest.slice(-room) : [])].join('\n')
}

/**
 * Hard stops (never auto-repaired; the structured red-main stop precedes them in classifyMergeResult), then
 * mechanical gate / rebase bounces in priority order.
 */
const HARD_STOPS = [
  [
    'kernel-review',
    /BLOCKED_KERNEL_REVIEW|KERNEL_REVIEW_FAILED|check-kernel-review|Reviewed-by|R3-05|kernel review lane/i,
  ],
  ['opus-review', /BLOCKED_OPUS_REVIEW/],
]
const MECHANICAL = [
  [
    'conflict',
    /merge-stream: CONFLICT|TRAIN_EJECT_CONFLICT|CONFLICT_DEFERRED|merge conflict|CONFLICT \(/,
  ],
  ['base-moved', /BASE_MOVED/],
  // Without a FAILED_PHASES line only an actual FAIL line counts (a passing `oxfmt-changed: ...: OK` never).
  [
    'oxfmt',
    /^.*\bFAIL(?:ED)?\b.*(?:oxfmt|Markdown formatting)|added line is \d+ chars .*wrap to/im,
  ],
  ['unwired', /check-unwired/],
  ['architecture-ratchets', /check-architecture-ratchets/],
  // `tsc=<state>` is the PRE_ENQUEUE_CHECK summary of a PASSING check (ok=1 ... tsc=ok), never a failure signal.
  ['tsc', /error TS\d+|\btsc\b(?!=)/],
  ['fast-test', /first-failing-test|not ok \d+|✖|tests\/\S+\.test\.(?:ts|mjs|js)/],
]

/** Unknown kernel scope: assume the branch touches kernel files (R3-05 hard stops stay armed). */
const KERNEL_SCOPE_UNKNOWN = Object.freeze({ touchesKernel: true })

/**
 * -> { repairable, reason }: only mechanical gate/rebase failures are hot-resumed by --auto-repair. Hard
 * stops win; then the authoritative `worker-gate: FAILED_PHASES=` phases (merge-gate-phases.mts); only a
 * log without that line (rebase / merge-stream bounce) falls back to the MECHANICAL signal regexes.
 * `scope.touchesKernel === false` (the branch's own diff touches no kernel-manifest file) never yields
 * `kernel-review`.
 */
export function classifyMergeFailure(text, scope = KERNEL_SCOPE_UNKNOWN) {
  const s = String(text ?? '')
  for (const [reason, re] of HARD_STOPS) {
    if (reason === KERNEL_REVIEW && !scope.touchesKernel) continue
    if (re.test(s)) return { repairable: false, reason }
  }
  const gate = classifyGatePhases(s, scope)
  if (gate) return gate
  for (const [reason, re] of MECHANICAL) if (re.test(s)) return { repairable: true, reason }
  return { repairable: false, reason: 'unknown' }
}

/**
 * Verdict of a merge-failed row's `merge` result: a red main first (never repaired), then a pre-enqueue bounce
 * from its structured `preEnqueueReason`, any other bounce from its gate / merge text (`classifyMergeFailure`),
 * narrowed to `unrelated_gate_flake` when only flaky test files the branch never touched failed (`branchFiles`
 * thunk; unknown files keep the gate verdict).
 */
export function classifyMergeResult(merge, scope, branchFiles = () => UNKNOWN_BRANCH_FILES) {
  const structured = structuredMergeVerdict(merge) // red main first, then a pre-enqueue `preEnqueueReason`
  // A structured pre-enqueue bounce is never narrowed to a flake: its isolated recheck already ran (job-done) and
  // did not recover, and the train refuses a same-head flake re-merge on the ledgered FAIL (preEnqueueStanding).
  if (structured) return structured
  const text = merge?.summary || merge?.line || ''
  const verdict = classifyMergeFailure(text, scope)
  return unrelatedGateFlakeVerdict(text, verdict, branchFiles) ?? verdict
}

/** Wire status token of a merge command's status line (`merge-stream: <STATUS> ...`): the result's `status`. */
const MERGE_LINE_STATUS = /^merge-stream: ([A-Z_]+)\b/
function mergeOutcome(r, prefix) {
  // Shell-convention status (a kill is 128 + n, a spawn failure 127), never `?? 1`: mergeFailureDetail classifies it.
  const spawnFault =
    r.error && r.status == null ? { kind: 'spawn_error', message: r.error.message } : null
  const exit = exitStatus(spawnFault ?? closeExit(r.status ?? null, r.signal ?? null, ''))
  const line = mergeStatusLine(r, prefix)
  // No status line (crashed before emit_result): UNRESOLVED, which is never a red-main status.
  const status = MERGE_LINE_STATUS.exec(line)?.[1] ?? MERGE_STATUS.UNRESOLVED
  return exit === 0
    ? { exit, status, line }
    : { exit, status, line, summary: extractMergeErrorSummary(mergeText(r)) }
}

/**
 * Merge-failure `detail` of a job row: a red-main block is reported distinctly (`blocked-red-main`) so
 * `--dag` can wait for `main-red.lock` to clear and re-merge instead of skipping every dependent. A
 * merge-train ticket still queued at the wait deadline (`still-queued`) is not landed (dependents skip) but
 * is never `merge-failed`: auto-repair must not re-dispatch a branch the queue still owns. Nor is a ticket the train
 * retired unlanded (`dropped`: operator drop / re-slice): it failed to land, but repairing it would resurrect it.
 */
export const MERGE_FAILED = 'merge-failed'

/**
 * The merge record of a failed pre-enqueue check (the merge-failed row auto-repair routes): structured
 * `preEnqueueReason` + `preEnqueueFailedFiles` (kovo-dispatch-red-main.mts attributes a held main-red.lock from them,
 * never from text), plus the PRE_ENQUEUE_FAIL head line and failure body for the repair brief.
 */
export function preEnqueueMerge(stream, pre) {
  const text = formatPreEnqueueFailure(stream, pre)
  const head = text.split('\n', 1)[0] // the PRE_ENQUEUE_FAIL line: failed=<files> first_error=...
  const [body, safeHead] = [extractMergeErrorSummary(text), extractMergeErrorSummary(head)]
  const summary = body.split('\n').includes(safeHead) ? body : `${safeHead}\n${body}`
  const line = `pre-enqueue: FAIL reason=${pre.reason} elapsed_ms=${pre.elapsedMs}`
  return {
    exit: 1,
    line,
    summary,
    preEnqueueReason: pre.reason,
    preEnqueueFailedFiles: pre.failedFiles,
  }
}
export const BLOCKED_RED_MAIN = 'blocked-red-main'
export const STILL_QUEUED = 'still-queued'
/** QA 12c462955: a merge that named no verdict (merge lock busy / base moved, or the merge child itself exited 75,
 *  timed out, was killed or never ran) is not landed but is never `merge-failed` (no auto-repair re-dispatch). */
const MERGE_UNSETTLED = 'merge-unsettled'
const DROPPED = 'dropped'
export function mergeFailureDetail(merge) {
  const status = merge?.status // every producer (merge-train / merge-batch / mergeOutcome) carries it
  if (status === MERGE_STATUS.STILL_QUEUED) return STILL_QUEUED
  if (status === MERGE_STATUS.DROPPED) return DROPPED
  if (redMainVerdict(merge).red) return BLOCKED_RED_MAIN
  const rc = merge?.exit // the merge child's own exit: 75 / 76 / 124 / 126 / 127 / 128+n named no verdict
  const childFault = Number.isInteger(rc) && exitFault(rc, 'merge') !== null
  return childFault || isNoVerdictRecord(merge) ? MERGE_UNSETTLED : MERGE_FAILED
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
  const env1 = ensureKovoTmpEnv(withoutMergeLockLease(env))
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

/** Final `result` text of a claude stream-json log (last `type:"result"` frame with a string result). */
export function extractFinalResult(text) {
  let result = null
  for (const line of String(text ?? '').split('\n')) {
    const t = line.trim()
    if (!t.startsWith('{')) continue
    try {
      const frame = JSON.parse(t)
      if (frame && frame.type === 'result' && typeof frame.result === 'string')
        result = frame.result
    } catch {
      // not a JSON frame (interleaved stderr / progress note)
    }
  }
  return result
}

const decodeB64 = s => (s && s !== '-' ? Buffer.from(s, 'base64').toString('utf8') : null)

/** Parse the kovo-dispatch markers a worker-exec job leaves in its run-batch log. */
export function parseJobLog(text) {
  const out = { resultText: null, rescue: null, done: null, gateOverrideRaw: null }
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith(RESULT_MARKER))
      out.resultText = decodeB64(line.slice(RESULT_MARKER.length).trim())
    else if (line.startsWith(GATE_OVERRIDE_MARKER))
      out.gateOverrideRaw = decodeB64(line.slice(GATE_OVERRIDE_MARKER.length).trim())
    else if (line.startsWith(RESCUE_MARKER)) {
      const kv = Object.fromEntries(
        line
          .slice(RESCUE_MARKER.length)
          .trim()
          .split(/\s+/)
          .map(p => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]),
      )
      const exitCode = Number(kv.exit)
      if (Number.isInteger(exitCode)) {
        let handoff = null
        try {
          handoff = kv.handoff_b64 ? JSON.parse(decodeB64(kv.handoff_b64) ?? 'null') : null
        } catch {
          handoff = null
        }
        out.rescue = { exitCode, committed: kv.committed === '1', handoff }
      }
    } else if (line.startsWith(DONE_PREFIX)) out.done = line
  }
  return out
}

/**
 * A job's untruncated final result: the RESULT marker worker-exec relays into its run-batch log (local and remote
 * nodes alike). `{ kind: 'result', text }` or `{ kind: 'missing', reason }`, never a silent null.
 */
export function readJobResult(jobLog) {
  let text
  try {
    text = readFileSync(jobLog, 'utf8')
  } catch (err) {
    return { kind: 'missing', reason: `job log ${jobLog} unreadable: ${err?.code ?? err}` }
  }
  const result = parseJobLog(text).resultText
  return result === null
    ? { kind: 'missing', reason: `job log ${jobLog} has no RESULT marker` }
    : { kind: 'result', text: result }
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

/** True exit of a job: a remote RESCUE (transport exit 0) carries the worker's real exit code. */
export function resolveJobExit(transportExit, markers) {
  if (transportExit === 0 && markers?.rescue) return markers.rescue.exitCode
  return transportExit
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
 */
export function runPreGateOxfmtAll(job, deps = {}) {
  const { env = process.env, say = () => {}, spawnSync = nodeSpawnSync, git = defaultGit } = deps
  // Host-wide concurrency 1 (job-done-offload.mts): a DAG burst never stacks local oxfmt subprocesses.
  return withPreGateOxfmtLock(() => {
    const exists = deps.exists ?? existsSync
    const wt = job.localWorktree
    let files = []
    let legacy = 0
    const done = (fixed, reason) => {
      const tail = `${fixed ? ` files=${files.length}` : ''}${reason ? ` reason=${reason}` : ''}${legacy ? ` legacy=${legacy}` : ''}`
      say(`[kovo-dispatch] PRE_GATE_OXFMT job=${job.stream} fixed=${fixed ? 1 : 0}${tail}`)
      return { fixed, reason, files, legacy }
    }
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
    const ident = git(wt, ['config', 'user.email']).stdout
      ? []
      : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
    if (git(wt, ['add', '--', ...changed]).code !== 0) return restore('add-failed')
    if (git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', PRE_GATE_OXFMT_MSG]).code !== 0)
      return restore('commit-failed')
    files = changed
    return done(true, null)
  }, env)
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
  let logText = ''
  try {
    logText = env.JOB_LOG && !resumed ? readFileSync(env.JOB_LOG, 'utf8') : ''
  } catch {
    logText = ''
  }
  const markers = parseJobLog(logText)
  // Missing / non-integer JOB_EXIT is a failure (exit 1), never NaN (which JSON-serializes to null).
  const exitArg = String(env.JOB_EXIT ?? '').trim()
  const transportExit = resumed ? 0 : /^\d+$/.test(exitArg) ? Number(exitArg) : 1
  /** @type {import('./harness-contracts.mts').JobDoneResultV1} */
  const result = {
    schema: JOB_DONE_RESULT_SCHEMA,
    stream: job.stream,
    node,
    exit: resolveJobExit(transportExit, markers),
    detail: null,
    out: null,
    merge: null,
    worktree: null,
    handoffPath: null,
  }
  const say = line => stderr.write(`${line}\n`)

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
    }
    const outcome = await classifyNoCommits(
      { ...job, promptFile: job.promptFile ?? null, lease: job.lease ?? null },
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
  // and the pre-enqueue check run concurrently on that head and BOTH must pass (kovo-dispatch-kernel-overlap).
  if (result.exit === 0 && job.mode === 'implement' && job.branch && !branchMissing) {
    const gateDeps = {
      repoRoot: ctx.repoRoot,
      env,
      say,
      spawnSync: deps.spawnSync,
      exists: deps.exists,
    }
    // Scratch-worktree failures (pre-gate oxfmt / pre-enqueue) report git's own exit + stderr, never just "failed".
    const git = gitReportingWorktreeFailures(deps.git ?? defaultGit, job.stream, say)
    // worker-exec already formatted exactly this tip (PRE_GATE_OXFMT_SHA): no scratch worktree + oxfmt re-run here.
    const preGate = () => {
      const bound = preGateOxfmtBinding(job, parsePreGateOxfmtSha(logText), {
        git,
        repoRoot: ctx.repoRoot,
      })
      if (bound.kind === 'skip') return say(bound.line)
      return (deps.preGateOxfmt ?? runPreGateOxfmtAll)(job, { ...gateDeps, git })
    }
    const runReview = () =>
      (deps.runKernelReview ?? kernelLaneChain(job, runKernelReviewChain))(job, gateDeps)
    // A critical job's pre-enqueue picks take the P0 placement path (pool-scheduler-priority `withPlacementLane`).
    const preDeps = {
      repoRoot: ctx.repoRoot,
      git,
      say,
      env: withPlacementLane(env, job.mergePriority),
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
    if (formatFirst && proofGt.kind === 'pass') preGate()
    // The ~seconds post-merge lane (R305-POST-MERGE-POLICY a) runs serially: only a synchronous reviewer overlaps.
    const overlap = formatFirst && kernelReviewModeOf(job) === 'sync'
    if (proofGt.kind === 'fail') mergeFailedRow(proofGt.failure)
    else if (proofGt.kind !== 'pass')
      Object.assign(result, { exit: 1, detail: PROVE_FLIP_INFRA_FAULT })
    else if (job.kernelReview && overlap) {
      const startPre = deps.startPreEnqueue ?? startPreEnqueueChild
      const both = await runKernelReviewOverlap(job, {
        runReview,
        startPreEnqueue: lineSay => startPre(job, { ...preDeps, say: lineSay }),
        preReviewGuard: deps.preReviewGuard,
        preR305StaticGate: deps.preR305StaticGate,
        recheckFlake,
        reviewFailureDetail: KERNEL_REVIEW_FAILED,
        git,
        repoRoot: ctx.repoRoot,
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
      // ENQUEUE_AUTOFIX may move the branch (a style(autofix) commit): on the kernel lane it runs BEFORE the lane
      // attests a head, and the pre-enqueue check is then bound to that head (a head-bound check never autofixes),
      // so the tip the merge admission compares is the attested one (never MERGE_REFUSED_UNATTESTED).
      if (formatFirst)
        (deps.enqueueAutofix ?? runEnqueueAutofix)({ ...preDeps, branch: job.branch, sha: null })
      const review = job.kernelReview ? await runReview() : null
      if (review && !review.ok) failReview(review)
      else if (review) attest(review)
      if (result.exit === 0 && job.autoMerge) {
        if (!formatFirst) preGate()
        const bound = formatFirst && result.attestedHead ? { sha: result.attestedHead } : {}
        failPre(preEnqueueCheckJob(job, { ...preDeps, ...bound }))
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
