/**
 * kovo-dispatch post-job results (extracted from scripts/kovo-dispatch.mjs; never imports it back):
 *   - worker-exec log markers (RESULT / RESCUE / DONE), true-exit resolution and the summary table;
 *   - the run-level `job-done` hook (writes --out, re-creates rescued remote handoffs, auto-merges);
 *   - re-exports the repo-wide merge lock (kovo-dispatch-merge-lock.mjs: held only for mechanical merge gates);
 *   - `merge-stream.sh` / `merge-batch.mjs` runners + merge-batch `--json` verdict parsing;
 *   - `extractMergeErrorSummary()`: concise (<= 60 lines), secret-redacted failure excerpt of a merge log;
 *   - `classifyMergeFailure()`: mechanical (auto-repairable) bounces vs. hard stops (red main, R3-05);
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
import { POOL_UNAVAILABLE_EXIT_CODE, TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import { runKernelReviewChain } from './kovo-dispatch-kernel-review.mjs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withMergeLock } from './kovo-dispatch-merge-lock.mjs'
import {
  extractOpusFindings,
  parseOpusFindingsText,
  salvageSummaryHandoff,
} from './kovo-dispatch-velocity.mjs'
import { saveOpusFindings } from './kovo-dispatch-velocity.mjs'
import { JOB_DONE_RESULT_SCHEMA, parseJobDoneResultV1 } from './harness-contracts.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { classifyGatePhases, KERNEL_REVIEW, preEnqueueVerdict } from './merge-gate-phases.mts'
import { formatPreEnqueueFailure, preEnqueueCheckJob } from './pre-enqueue-check.mts'
import { planMarkdownFix, writeMarkdownFix } from './pre-gate-markdown-fmt.mts'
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

export function defaultGit(cwd, args, timeout) {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout,
    killSignal: 'SIGKILL',
  })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() }
}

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

/**
 * Concise, secret-free failure excerpt of a merge run's output (signal lines first, else the tail). The
 * last `worker-gate: FAILED_PHASES=` line is always kept: `classifyMergeFailure` reads it first.
 */
export function extractMergeErrorSummary(text, maxLines = MAX_SUMMARY_LINES) {
  const lines = String(text ?? '')
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
  const picked = lines.filter(l => SIGNAL_RE.test(l))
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
  const phases = out.filter(l => l.startsWith(FAILED_PHASES_PREFIX)).at(-1)
  const kept = out.slice(-maxLines)
  if (phases && !kept.includes(phases)) kept.splice(0, 1, phases) // only a full window can drop it
  return kept.join('\n')
}

/** Hard stops first (never auto-repaired), then mechanical gate / rebase bounces in priority order. */
const HARD_STOPS = [
  ['red-main', /BLOCKED_RED_MAIN|LOCKED_RED|\bMAIN_RED\b|locked red/],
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
  ['function-growth', /check-function-growth/],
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
 * Verdict of a merge-failed row's `merge` result: a pre-enqueue bounce from its structured
 * `preEnqueueReason`, any other bounce from its gate / merge text (`classifyMergeFailure`), narrowed to
 * `unrelated_gate_flake` when only flaky test files the branch never touched failed (`branchFiles` thunk;
 * unknown files keep the gate verdict).
 */
export function classifyMergeResult(merge, scope, branchFiles = () => UNKNOWN_BRANCH_FILES) {
  if (merge?.preEnqueueReason !== undefined) return preEnqueueVerdict(merge.preEnqueueReason)
  const text = merge?.summary || merge?.line || ''
  const verdict = classifyMergeFailure(text, scope)
  return unrelatedGateFlakeVerdict(text, verdict, branchFiles) ?? verdict
}

function mergeOutcome(r, prefix) {
  const exit = r.status ?? 1
  const line = mergeStatusLine(r, prefix)
  return exit === 0
    ? { exit, line }
    : { exit, line, summary: extractMergeErrorSummary(mergeText(r)) }
}

/**
 * Merge-failure `detail` of a job row: a red-main block is reported distinctly (`blocked-red-main`) so
 * `--dag` can wait for `main-red.lock` to clear and re-merge instead of skipping every dependent. A
 * merge-train ticket still queued at the wait deadline (`still-queued`) is not landed (dependents skip) but
 * is never `merge-failed`: auto-repair must not re-dispatch a branch the queue still owns.
 */
export const MERGE_FAILED = 'merge-failed'
export const BLOCKED_RED_MAIN = 'blocked-red-main'
export const STILL_QUEUED = 'still-queued'
/** Wire status token of a merge result line (`merge-stream: <STATUS> ...` / `merge-train: <STATUS> ...`). */
const MERGE_LINE_STATUS = /^merge-(?:stream|train): ([A-Z_]+)\b/
export function mergeFailureDetail(merge) {
  // A merge-train outcome carries `status`; a merge-stream.sh result carries only its status line.
  const status = merge?.status ?? MERGE_LINE_STATUS.exec(merge?.line ?? '')?.[1]
  if (status === MERGE_STATUS.STILL_QUEUED) return STILL_QUEUED
  const text = `${merge?.line ?? ''}\n${merge?.summary ?? ''}`
  return classifyMergeFailure(text).reason === 'red-main' ? BLOCKED_RED_MAIN : MERGE_FAILED
}

/**
 * One `merge-stream.sh <branch>` run. NEVER wrap it in `withMergeLock`: merge-stream.sh runs its
 * speculative pre-gate outside the repo-wide merge lock and takes that lock itself only to land
 * (an ancestor-held lock would be inherited and serialize the whole gate).
 */
export function runMergeStream(
  branch,
  { repoRoot, env, spawnSync = nodeSpawnSync, say = () => {}, label },
) {
  const cmd = buildMergeCommand(branch)
  say(`[kovo-dispatch] MERGE_START ${label ?? `branch=${branch}`} cmd=${cmd.join(' ')}`)
  const r = spawnSync(cmd[0], cmd.slice(1), {
    cwd: repoRoot,
    env: ensureKovoTmpEnv(env),
    encoding: 'utf8',
    maxBuffer: 64 << 20,
  })
  const out = mergeOutcome(r, 'merge-stream:')
  const findings = out.exit !== 0 ? parseOpusFindingsText(mergeText(r), branch) : []
  return findings.length
    ? withSavedFindings({ [branch]: { ...out, opusFindings: findings } }, { env, say })[branch]
    : out
}

/** Persist each failed row's structured opus findings (compact JSON under the Kovo tmp dir) + log it. */
function withSavedFindings(out, { env, say }) {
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

/**
 * Land the green branches of a deferred --batch auto-merge run: >= 2 -> ONE merge-batch.mjs under the
 * repo-wide merge lock (one gate + O(log N) bisect); 1 -> merge-stream.sh WITHOUT the outer lock (it
 * pre-gates speculatively and locks only to land). When the repo has no
 * merge-batch.mjs yet, falls back to serial merge-stream.sh calls with an explicit MERGE_BATCH_UNAVAILABLE.
 * `requireBatch` (opus-review repairs) forces merge-batch.mjs even for 1 branch and fails closed without it.
 * Returns `{ [branch]: { exit, line, status?, summary? } }`.
 */
export async function runDeferredMerges(branches, deps = {}) {
  const {
    repoRoot,
    lockDir,
    env = process.env,
    spawnSync = nodeSpawnSync,
    exists = existsSync,
  } = deps
  const { say = () => {}, lockDeps, requireBatch = false } = deps
  if (branches.length === 0) return {}
  const spawn = (cmd, args, o) => spawnSync(cmd === 'node' ? process.execPath : cmd, args, o)
  const serial = () =>
    Object.fromEntries(
      branches.map(b => [b, runMergeStream(b, { repoRoot, env, spawnSync: spawn, say })]),
    )
  const onWait = () => say(`[kovo-dispatch] MERGE_WAIT batch=${branches.length} lock=${lockDir}`)
  if (branches.length < 2 && !requireBatch) return serial()
  if (!exists(join(repoRoot, MERGE_BATCH_SCRIPT))) {
    if (requireBatch) {
      // The 8-Rule Opus seam gate lives only in merge-batch.mjs: never fall back to merge-stream.sh here.
      const line = `merge-batch: UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing (seam review required)`
      say(
        `[kovo-dispatch] MERGE_BATCH_REQUIRED_UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing in ${repoRoot}`,
      )
      return Object.fromEntries(branches.map(b => [b, { exit: 1, line, summary: line }]))
    }
    say(
      `[kovo-dispatch] MERGE_BATCH_UNAVAILABLE ${MERGE_BATCH_SCRIPT} missing in ${repoRoot}; ` +
        `falling back to ${branches.length} serial merge-stream.sh runs`,
    )
    return serial()
  }
  return withMergeLock(
    lockDir,
    () => {
      const cmd = buildMergeBatchCommand(branches)
      say(`[kovo-dispatch] MERGE_BATCH_START branches=${branches.length} cmd=${cmd.join(' ')}`)
      const r = spawn(cmd[0], cmd.slice(1), {
        cwd: repoRoot,
        env: ensureKovoTmpEnv(env),
        encoding: 'utf8',
        maxBuffer: 64 << 20,
      })
      const out = withSavedFindings(parseMergeBatchResult(r, branches), { env, say })
      const landed = Object.values(out).filter(m => m.exit === 0).length
      say(
        `[kovo-dispatch] MERGE_BATCH_DONE exit=${r.status ?? 'signal'} landed=${landed}/${branches.length}`,
      )
      return out
    },
    { ...lockDeps, onWait },
  )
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
  const out = { resultText: null, rescue: null, done: null }
  for (const line of String(text ?? '').split('\n')) {
    if (line.startsWith(RESULT_MARKER))
      out.resultText = decodeB64(line.slice(RESULT_MARKER.length).trim())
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
const OXFMT_CHECK_SCRIPT = 'scripts/check-oxfmt-changed.mjs'
/** Diff base for check-oxfmt-changed: explicit `deps.base`, else the job's integration branch, else `main`. */
export function oxfmtBase(job, base) {
  return base || job.targetBranch || job.targetMerge?.into || 'main'
}

/**
 * Drifted (oxfmt-fixable) paths in a check-oxfmt-changed `--json` report: failures without a `line`
 * (canonical-tier format misses), deduped. Confirmation-kernel files are canonical (KERNEL-OXFMT PR-3)
 * and format like any file. Legacy line-length failures are counted in `legacy` (oxfmt never
 * reformats legacy files; they need a manual wrap).
 */
export function planOxfmtFix(report) {
  const failures = Array.isArray(report?.failures) ? report.failures : []
  const drifted = new Set()
  let legacy = 0
  for (const f of failures) {
    if (!f || typeof f.path !== 'string') continue
    if (f.line) legacy++
    else drifted.add(f.path)
  }
  return { drifted: [...drifted].sort(), legacy }
}

/**
 * Zero-LLM pre-gate on a CLEAN implement worktree checked out on `job.branch`: if check-oxfmt-changed
 * (diffed against `oxfmtBase(job, deps.base)`) or the gate's Markdown check (pre-gate-markdown-fmt.mts:
 * changed `.md`, never agent docs) reports ANY oxfmt drift, run `--write` on ONLY the drifted files
 * (never non-drifted files), re-check them, and commit `style: auto-oxfmt before merge gate`.
 * Any failure after the write
 * hard-resets to the starting HEAD and verifies the rollback (`<reason>+rollback-failed` if it did not
 * restore a clean tree at that HEAD). Unfixable legacy line failures are reported as `legacy=<n>` for the
 * merge gate. Never throws and never fails the job. Returns `{ fixed, reason, files, legacy }`.
 */
export function runPreGateOxfmtAll(job, deps = {}) {
  const { env = process.env, say = () => {}, spawnSync = nodeSpawnSync, git = defaultGit } = deps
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
  const check = extra => {
    const r = spawnSync(process.execPath, [OXFMT_CHECK_SCRIPT, '--base', base, ...extra], {
      cwd: wt,
      env: ensureKovoTmpEnv(env),
      encoding: 'utf8',
      maxBuffer: 16 << 20,
    })
    let json = null
    try {
      json = JSON.parse(r.stdout ?? '')
    } catch {
      json = null
    }
    return { code: r.status ?? 1, json }
  }
  const first = check(['--json'])
  const codeClean = first.code === 0
  if (!codeClean && (first.code !== 1 || !Array.isArray(first.json?.failures)))
    return done(false, 'check-error')
  const plan = planOxfmtFix(codeClean ? null : first.json)
  legacy = plan.legacy
  const md = planMarkdownFix(wt, base, { git, spawnSync, env })
  if (!md.ok) return done(false, `markdown-${md.error}`)
  if (plan.drifted.length === 0 && md.drifted.length === 0)
    return done(false, codeClean ? 'clean' : 'legacy-lines-only')
  const only = ['--files', plan.drifted.join(',')]
  // Single rollback path: hard-reset index + tracked files to the starting HEAD, then verify it held.
  const restore = reason => {
    git(wt, ['reset', '-q', '--hard', head.stdout])
    const back =
      git(wt, ['rev-parse', 'HEAD']).stdout === head.stdout &&
      git(wt, ['diff', '--quiet', 'HEAD']).code === 0
    return done(false, back ? reason : `${reason}+rollback-failed`)
  }
  if (plan.drifted.length) check([...only, '--write'])
  const mdOk = md.drifted.length === 0 || writeMarkdownFix(wt, md.drifted, { spawnSync, env })
  const diff = git(wt, ['diff', '--name-only'])
  if (diff.code !== 0) return restore('diff-failed')
  const changed = diff.stdout.split('\n').filter(Boolean)
  if (changed.length === 0) return done(false, 'write-noop')
  const allowed = new Set([...plan.drifted, ...md.drifted])
  if (changed.some(p => !allowed.has(p))) return restore('touched-non-drifted')
  if (!mdOk || (plan.drifted.length && check(only).code !== 0)) return restore('still-failing')
  const ident = git(wt, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
  if (git(wt, ['add', '--', ...changed]).code !== 0) return restore('add-failed')
  if (git(wt, [...ident, 'commit', '--no-verify', '-q', '-m', PRE_GATE_OXFMT_MSG]).code !== 0)
    return restore('commit-failed')
  files = changed
  return done(true, null)
}

/** True when `job.branch` is absent, or resolves with exactly zero commits past `job.baseSha`. An unresolvable
 * base (rev-list error) cannot prove emptiness, so the branch proceeds to the normal pre-merge gates. */
function isEmptyImplementBranch(job, ctx, deps) {
  const git = deps.git ?? defaultGit
  const ref = `refs/heads/${job.branch}`
  if (git(ctx.repoRoot, ['show-ref', '--verify', '--quiet', ref]).code !== 0) return true
  if (!job.baseSha) return false
  const ahead = git(ctx.repoRoot, ['rev-list', '--count', `${job.baseSha}..${ref}`])
  return ahead.code === 0 && ahead.stdout.trim() === '0'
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
  let logText = ''
  try {
    logText = env.JOB_LOG ? readFileSync(env.JOB_LOG, 'utf8') : ''
  } catch {
    logText = ''
  }
  const markers = parseJobLog(logText)
  // Missing / non-integer JOB_EXIT is a failure (exit 1), never NaN (which JSON-serializes to null).
  const transportExit = /^\d+$/.test(String(env.JOB_EXIT ?? '').trim()) ? Number(env.JOB_EXIT) : 1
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

  if (result.exit === 0 && job.out) {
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
    }
    const salvage = (deps.salvageHandoff ?? salvageSummaryHandoff)(job, salvageDeps)
    if (salvage.salvaged) {
      if (job.localWorktree) rmSync(join(job.localWorktree, HANDOFF_FILENAME), { force: true })
      Object.assign(result, { exit: 0, detail: null, handoffPath: null, salvaged: salvage.sha })
    }
  }

  // An exit-0 implement job with no branch (remote pulled nothing back) or zero commits ahead of its base is a
  // silent no-op: fail closed (BH43) so the merge is never skipped as "clean" and DAG dependents never unlock.
  const branchMissing =
    job.mode === 'implement' &&
    result.exit === 0 &&
    job.branch &&
    isEmptyImplementBranch(job, ctx, deps)
  if (branchMissing) Object.assign(result, { exit: 1, detail: 'no-commits' })

  // Pre-merge gates on a clean exit-0 implement branch: oxfmt + R3-05 kernel review (fail closed). On the
  // R3-05 kernel lane oxfmt runs FIRST so the reviewed bytes are exactly the merged bytes.
  if (result.exit === 0 && job.mode === 'implement' && job.branch && !branchMissing) {
    const gateDeps = {
      repoRoot: ctx.repoRoot,
      env,
      say,
      spawnSync: deps.spawnSync,
      exists: deps.exists,
    }
    const git = deps.git ?? defaultGit
    const preGate = () => (deps.preGateOxfmt ?? runPreGateOxfmtAll)(job, { ...gateDeps, git })
    const formatFirst = Boolean(job.autoMerge && job.kernelLane)
    if (formatFirst) preGate()
    const review = job.kernelReview
      ? (deps.runKernelReview ?? runKernelReviewChain)(job, gateDeps)
      : null
    if (review && !review.ok) {
      result.exit = 1
      result.detail = review.detail
    } else if (job.autoMerge) {
      if (!formatFirst) preGate()
      // Pre-enqueue check (merged with main): a conflict / tsc / impacted-test failure becomes a merge-failed row.
      const pre = preEnqueueCheckJob(job, {
        repoRoot: ctx.repoRoot,
        git,
        say,
        env,
      })
      if (!pre.ok) {
        const text = formatPreEnqueueFailure(job.stream, pre)
        const head = text.split('\n', 1)[0] // the PRE_ENQUEUE_FAIL line: failed=<files> first_error=...
        const [body, safeHead] = [extractMergeErrorSummary(text), extractMergeErrorSummary(head)]
        const summary = body.split('\n').includes(safeHead) ? body : `${safeHead}\n${body}`
        const line = `pre-enqueue: FAIL reason=${pre.reason} elapsed_ms=${pre.elapsedMs}`
        const merge = { exit: 1, line, summary, preEnqueueReason: pre.reason }
        Object.assign(result, { exit: 1, detail: MERGE_FAILED, merge })
      }
    }
  }

  if (result.exit === 0 && job.autoMerge && !branchMissing && job.deferMerge) {
    result.mergePending = true
    say(
      `[kovo-dispatch] MERGE_DEFERRED job=${job.stream} branch=${job.branch} (lands with the batch via ${MERGE_BATCH_SCRIPT})`,
    )
  } else if (result.exit === 0 && job.autoMerge && !branchMissing) {
    // No outer withMergeLock: merge-stream.sh takes the repo-wide lock itself only to land (BH7-06).
    const merged = runMergeStream(job.branch, {
      repoRoot: ctx.repoRoot,
      env,
      spawnSync: deps.spawnSync,
      say,
      label: `job=${job.stream}`,
    })
    result.merge = merged
    say(`[kovo-dispatch] MERGE_DONE job=${job.stream} exit=${merged.exit} ${merged.line}`)
    if (merged.exit !== 0) {
      result.exit = merged.exit
      result.detail = mergeFailureDetail(merged)
    }
  }
  const checked = parseJobDoneResultV1(result) // writer-side contract check: never emit an off-contract file
  if (!checked.ok)
    throw new Error(
      `job-done: result for ${job.stream} violates JobDoneResultV1 (${checked.reason})`,
    )
  writeFileSync(join(ctx.resultsDir, `${job.stream}.json`), JSON.stringify(checked.value))
  return 0
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

export function formatSummary(rows, exitCode) {
  const ok = rows.filter(r => r.exit === 0).length
  const handoff = rows.filter(r => r.exit === HANDOFF_EXIT_CODE).length
  const merged = rows.filter(r => r.merge?.exit === 0).length
  const lines = [
    `[kovo-dispatch] DONE exit=${exitCode} jobs=${rows.length} ok=${ok} handoff=${handoff} failed=${rows.length - ok - handoff} merged=${merged}`,
  ]
  lines.push('STREAM | MODE | MODEL | NODE | EXIT | STATUS | LOG')
  for (const r of rows) {
    const status = [
      r.detail ?? statusForExit(r.exit),
      r.merge ? `merge=${r.merge.exit}` : '',
      r.repaired ? `repaired=${r.repaired}` : '',
      r.out ? `out=${r.out}` : '',
      r.worktree ? `worktree=${r.worktree}` : '',
    ]
      .filter(Boolean)
      .join(' ')
    lines.push(
      `${r.stream} | ${r.mode} | ${r.model} | ${r.node ?? '-'} | ${r.exit} | ${clip(status, 240)} | ${r.log ?? '-'}`,
    )
    if (r.exit !== 0 && r.tail) {
      const tail = r.tail
        .split('\n')
        .filter(l => l.trim() && !l.startsWith(RESULT_MARKER) && !l.startsWith(RESCUE_MARKER))
        .slice(-8)
      for (const t of tail) lines.push(`    ${clip(t, 300)}`)
    }
  }
  return `${lines.join('\n')}\n`
}
