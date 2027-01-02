/**
 * dispatch-worker logs and summary: where the raw worker stream goes, its log sink and the compact stdout summary of
 * `scripts/dispatch-worker.mjs` (which re-exports the public names).
 *
 * Quiet output (token budget): the raw worker stream (claude `stream-json`, opencode stdout, child stderr) goes to a log
 * file OUTSIDE the repo (`$KOVO_DISPATCH_LOG_DIR`, default the `worker-logs` dir of the state root;
 * `<branch>-<timestamp>-<pid>-<salt>.log`; `--log <path>`). stdout gets `[dispatch-worker] PROGRESS` heartbeats, then a
 * compact (<= ~25 line) summary whose first line is machine-readable
 * (`[dispatch-worker] DONE status=... exit=... log=...`). `--stream` restores full passthrough. A kernel reviewer's
 * verdict line and the answer of an absence proof's review are data for the host, so they always come last, never cut.
 */
import { closeSync, mkdirSync, openSync, writeSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { AUTH_MISSING } from './dispatch-claude-auth.mts'
import {
  ABSENCE_REVIEW_MARKER,
  DISPATCH_DONE_MARKER,
  REVIEW_VERDICT_MARKER,
} from './dispatch-summary-marker.mts'
import {
  CLEAN_FALLBACK_STATUS,
  type Env,
  SUMMARY_MAX_LINES,
  SUMMARY_RESULT_MAX_CHARS,
  SUMMARY_TRUNCATION_MARKER,
  WORKER_LOG_DIRNAME,
} from './dispatch-worker-options.mts'
import { HANDOFF_POSTCOMMIT_STATUS } from './kovo-dispatch-timeout-rescue.mjs'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { formatWorkerCost, workerCost, type WorkerCost } from './worker-cost.mts'
import { HANDOFF_EXIT_CODE, workerLogLabel, workerStreamName } from './worker-registry.mjs'

/** A text stream (stdout, stderr or a log sink). */
export interface TextSink {
  write?(chunk: string | Uint8Array): unknown
}

/** The dispatch result fields the summary reads. */
export interface DispatchSummaryResult {
  readonly exitCode: number
  readonly action?: string
  readonly reason?: string | null
  readonly handoffPath?: string | null
  readonly oom?: boolean
  readonly oomUnit?: string | null
  readonly oomEvidence?: string | null
  readonly memPeak?: number | null
  readonly postCommit?: unknown
  readonly autoFallback?: {
    readonly tool: string
    readonly outcome: string
    readonly stopClass: string
    readonly detail?: string | null
  }
}

/** One line to `stream` (a newline is added when missing). */
export function writeLine(stream: TextSink | null | undefined, text: string): void {
  stream?.write?.(text.endsWith('\n') ? text : `${text}\n`)
}

function compactTimestamp(now: number): string {
  return new Date(now)
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.(\d{3})Z$/, '$1Z')
}

/** 4-char base36 collision salt for worker log names (padded: `Math.random()` may yield a short base36 tail). */
function logNameSalt(random: () => number = Math.random): string {
  return random().toString(36).slice(2, 6).padEnd(4, '0')
}

/**
 * Where the raw worker stream is logged. `--log` wins, then `$KOVO_DISPATCH_LOG_DIR`, then
 * `${KOVO_STATE_DIR:-~/.config/kovo}/worker-logs/`. File name:
 * `<label>-<timestamp>-<pid>-<salt>.log` (label: `$KOVO_JOB_STREAM` for shared-checkout modes, else
 * branch/worktree) — the pid + random salt keep concurrent dispatches started in the
 * same millisecond on the same branch (e.g. parallel `--mode research` jobs on `main`) from appending into one log.
 * Under `node --test` without an explicit state/log dir it falls back to `$TMPDIR` (hermetic).
 */
export function resolveWorkerLogPath({
  opts = {},
  worktree,
  branch = null,
  env = process.env,
  now = Date.now(),
  pid = process.pid,
  random = Math.random,
}: {
  opts?: { readonly log?: string | undefined; readonly mode?: string }
  worktree?: string
  branch?: string | null
  env?: Env
  now?: number
  pid?: number
  random?: () => number
} = {}): string {
  if (opts.log) return resolve(opts.log)
  let dir = env?.KOVO_DISPATCH_LOG_DIR?.trim()
  if (!dir) {
    const hermetic =
      (env?.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) && !env?.KOVO_STATE_DIR
    dir = hermetic
      ? join(tmpdir(), `kovo-${WORKER_LOG_DIRNAME}`)
      : join(resolveKovoStateDir(env ?? {}), WORKER_LOG_DIRNAME)
  }
  const named = workerLogLabel({
    mode: opts.mode,
    branch: branch !== 'HEAD' ? branch : null,
    stream: workerStreamName(env),
  })
  const label =
    String(named || basename(worktree ?? 'worker'))
      .replace(/[^A-Za-z0-9._-]+/g, '_')
      .slice(0, 80) || 'worker'
  return join(resolve(dir), `${label}-${compactTimestamp(now)}-${pid}-${logNameSalt(random)}.log`)
}

/** Append-only synchronous log sink (owner-only). Never throws on write after a failed open. */
export function createLogSink(path: string): {
  readonly path: string | null
  write(chunk: string | Uint8Array): boolean
  close(): void
} {
  let fd: number | null = null
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    fd = openSync(path, 'a', 0o600)
  } catch {
    fd = null
  }
  return {
    path: fd === null ? null : path,
    write(chunk) {
      if (fd === null) return true
      try {
        if (typeof chunk === 'string') writeSync(fd, chunk)
        else writeSync(fd, Buffer.from(chunk))
      } catch {
        // log is best-effort; the watchdog never depends on it
      }
      return true
    },
    close() {
      if (fd !== null) {
        try {
          closeSync(fd)
        } catch {
          // already closed
        }
        fd = null
      }
    },
  }
}

/** Write to every defined stream (passthrough + log). */
export function teeStreams(...streams: readonly (TextSink | null | undefined)[]): {
  write(chunk: string | Uint8Array): boolean
} {
  const targets = streams.filter(s => s != null)
  return {
    write: chunk => {
      for (const t of targets) t.write?.(chunk)
      return true
    },
  }
}

/** Keep the head of `text` within `maxChars` / `maxLines`, appending the `…(see log)` marker when cut. */
export function truncateResultText(
  text: string | null | undefined,
  {
    maxChars = SUMMARY_RESULT_MAX_CHARS,
    maxLines = SUMMARY_MAX_LINES - 3,
  }: { maxChars?: number; maxLines?: number } = {},
): string {
  const raw = String(text ?? '')
    .replace(/\r\n?/g, '\n')
    .trim()
  if (!raw) return ''
  let out = raw
  let cut = false
  const lines = out.split('\n')
  if (lines.length > maxLines) {
    out = lines.slice(0, Math.max(1, maxLines)).join('\n')
    cut = true
  }
  if (out.length > maxChars) {
    out = out.slice(0, maxChars)
    cut = true
  }
  return cut ? `${out.trimEnd()}${SUMMARY_TRUNCATION_MARKER}` : out
}

/** Map a dispatch result to the summary status keyword. */
export function summaryStatus(
  res: Pick<DispatchSummaryResult, 'oom' | 'action' | 'exitCode' | 'postCommit'>,
): string {
  if (res.oom) return 'oom'
  if (res.action === 'claude' && res.exitCode === 0) return 'clean'
  if (res.action === AUTH_MISSING) return AUTH_MISSING
  if (res.action === 'auto-fallback' && res.exitCode === 0) return CLEAN_FALLBACK_STATUS
  const handoff = res.postCommit ? HANDOFF_POSTCOMMIT_STATUS : 'handoff' // exit-42 stop after a commit on a clean tree
  if (res.action === 'handoff') return handoff
  if (res.action === 'handoff+opencode')
    return res.exitCode === HANDOFF_EXIT_CODE ? handoff : 'opencode'
  return 'error'
}

function formatDuration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000))
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`
}

/**
 * The compact stdout summary (<= SUMMARY_MAX_LINES lines). Line 1 is machine-readable:
 * `[dispatch-worker] DONE status=<clean|handoff|opencode|error> exit=<n> mode=<m> model=<..> branch=<b> head=<sha> dur=<d>
 * subagents=<n> mem_peak=<..> mem_cap=<..> log=<path> <worker-cost.mts tokens>`.
 */
export function formatDispatchSummary({
  res,
  mode,
  models = [],
  branch,
  head,
  durationMs = 0,
  logPath,
  resultText,
  memCap = 'off',
  subagents = 0,
  cost = workerCost(null, []),
}: {
  res: DispatchSummaryResult
  mode: string
  models?: readonly string[]
  branch?: string | null
  head?: string | null
  durationMs?: number
  logPath?: string | null
  resultText?: string | null | undefined
  memCap?: string
  subagents?: number
  cost?: WorkerCost
}): string {
  const one = (v: unknown): string => String(v ?? '').replace(/\s+/g, '_') || '-'
  const memPeak = Number.isFinite(res.memPeak) ? String(res.memPeak) : '-'
  const af = res.autoFallback
  const afSuffix =
    af?.outcome === CLEAN_FALLBACK_STATUS
      ? ''
      : af?.outcome === 'interrupted'
        ? '-interrupted'
        : '-failed'
  const fallbackToken = af ? ` fallback=${af.tool}${afSuffix}` : ''
  const subagentCount = Number.isInteger(subagents) && subagents > 0 ? subagents : 0
  const lines = [
    `${DISPATCH_DONE_MARKER} status=${summaryStatus(res)} exit=${res.exitCode}${fallbackToken} mode=${one(mode)}` +
      ` model=${models.length ? models.map(one).join(',') : 'none'} branch=${one(branch)} head=${one(head)}` +
      ` dur=${formatDuration(durationMs)} subagents=${subagentCount} mem_peak=${memPeak} mem_cap=${one(memCap)}` +
      ` log=${logPath ?? '-'} ${formatWorkerCost(cost)}`,
  ]
  if (res.oom) {
    lines.push(
      `oom: worker scope ${res.oomUnit ?? '-'} killed at MemoryMax=${one(memCap)} (${res.oomEvidence ?? 'oom'}); worktree ` +
        `preserved, no escalation — split the task or re-dispatch with --mem-tier heavy`,
    )
  }
  if (af)
    lines.push(
      `auto-fallback: ${af.tool} outcome=${af.outcome} stop=${af.stopClass}` +
        `${af.detail ? ` detail=${one(af.detail)}` : ''} (single job, not sticky)`,
    )
  if (res.handoffPath)
    lines.push(`handoff: ${res.handoffPath} reason=${String(res.reason ?? '').slice(0, 300)}`)
  else if (res.reason && res.action !== 'claude' && !res.oom)
    lines.push(`reason: ${String(res.reason).slice(0, 300)}`)
  const result = String(resultText ?? '').split(/\r\n?|\n/)
  const at = result.findLastIndex(l => l.trimStart().startsWith(`${REVIEW_VERDICT_MARKER} `))
  const isData = (l: string, i: number): boolean =>
    i === at || l.trimStart().startsWith(ABSENCE_REVIEW_MARKER)
  const data = result.filter(isData)
  const prose = result.filter((l, i) => !isData(l, i)).join('\n')
  const maxLines = Math.max(lines.length + 1, SUMMARY_MAX_LINES - data.length)
  const body = truncateResultText(prose, { maxLines: maxLines - lines.length - 1 })
  if (body || data.length) lines.push('--- result ---', ...(body ? body.split('\n') : []))
  return `${[...lines.slice(0, maxLines), ...data].join('\n')}\n`
}
