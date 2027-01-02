/**
 * Merge-failure reading for kovo-dispatch job rows (split from kovo-dispatch-results.mjs, which re-exports the public
 * symbols; never imports it back):
 *   - `extractMergeErrorSummary()`: concise (<= 60 lines), secret-redacted failure excerpt of a merge log;
 *   - `classifyMergeFailure()`: mechanical (auto-repairable) bounces vs. hard stops (R3-05); a red main is decided
 *     only from a result's structured fields (`classifyMergeResult` -> kovo-dispatch-red-main.mts), never from text;
 *   - `mergeOutcome()` / `preEnqueueMerge()`: the merge record of a finished merge child / a failed pre-enqueue check;
 *   - `mergeFailureDetail()`: the row `detail` of a merge that did not land.
 */
import { redact } from './log-redact.mts'
import { closeExit, exitFault, exitStatus } from './merge-infra-verdict.mts'
import { isNoVerdictRecord } from './merge-train-terminal-state.mts'
import { MERGE_STATUS } from './merge-status.mts'
import {
  classifyGatePhases,
  KERNEL_REVIEW,
  type GateVerdict,
  type KernelScope,
} from './merge-gate-phases.mts'
import { redMainVerdict, structuredMergeVerdict } from './kovo-dispatch-red-main.mts'
import { slowTestLines } from './pre-enqueue-slow-tests.mts'
import { formatPreEnqueueFailure, type PreEnqueueResult } from './pre-enqueue-check.mts'
import {
  UNKNOWN_BRANCH_FILES,
  unrelatedGateFlakeVerdict,
  type BranchFiles,
  type UnrelatedGateFlakeVerdict,
} from './kovo-dispatch-unrelated-flake.mts'

/** The captured output of a merge child (`spawnSync`-shaped). */
interface MergeChildOutput {
  readonly stdout?: string | null
  readonly stderr?: string | null
}
interface MergeChildRun extends MergeChildOutput {
  readonly error?: Error
  readonly status?: number | null
  readonly signal?: string | null
}
/** The merge record fields the classifiers read (rows are built in untyped .mjs). */
type MergeRecord = NonNullable<Parameters<typeof structuredMergeVerdict>[0]> & {
  readonly exit?: number
  readonly line?: string
  readonly summary?: string
}
type FailureSignal = readonly [reason: string, re: RegExp]

export const MAX_SUMMARY_LINES = 60
const MAX_SUMMARY_LINE_CHARS = 240

export const mergeText = (r: MergeChildOutput): string => `${r.stdout ?? ''}\n${r.stderr ?? ''}`

/** Last `<prefix>` line (else the last non-empty line) of a merge command's combined output, clipped. */
export function mergeStatusLine(r: MergeChildOutput, prefix: string): string {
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

const SIGNAL_RE =
  /merge-stream:|merge-batch:|first-failing-test|^\s*\|\s|^\s*STALE |error TS\d+|not ok|✖|FAIL|fail(?:ed|ure)?\b|ABORTED|KILLED|CONFLICT|conflict|oxfmt|check-[a-z-]+|BLOCKED_|KERNEL_REVIEW|Reviewed-by|R3-05|error:/i
const FAILED_PHASES_PREFIX = 'worker-gate: FAILED_PHASES='
/** worker-gate.sh prints these right after FAILED_PHASES= (merge-gate-phases.mts `parseFailedPhases` reads them). */
const COLLATERAL_PHASES_RE = /^worker-gate: (?:ABORTED|INFRA)_PHASES=/

/**
 * Concise, secret-free failure excerpt of a merge run's output (signal lines first, else the tail). The
 * last `worker-gate: FAILED_PHASES=` line and the ABORTED_PHASES= / INFRA_PHASES= lines right after it are always
 * kept, in order: `classifyMergeFailure` reads them first.
 */
export function extractMergeErrorSummary(
  text: unknown,
  maxLines: number = MAX_SUMMARY_LINES,
): string {
  const lines = String(text ?? '')
    .split('\n')
    .map(l => l.replace(/\s+$/, ''))
    .filter(l => l.trim())
  const picked = lines.filter(l => SIGNAL_RE.test(l) || COLLATERAL_PHASES_RE.test(l))
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of (picked.length ? picked : lines).slice(-4 * maxLines)) {
    const clean = redact(raw)
    // Phase lines are parsed back label by label: never clipped.
    const isPhaseLine = clean.startsWith(FAILED_PHASES_PREFIX) || COLLATERAL_PHASES_RE.test(clean)
    const l =
      !isPhaseLine && clean.length > MAX_SUMMARY_LINE_CHARS
        ? `${clean.slice(0, MAX_SUMMARY_LINE_CHARS - 1)}…`
        : clean
    if (seen.has(l)) continue
    seen.add(l)
    out.push(l)
  }
  const at = out.findLastIndex(l => l.startsWith(FAILED_PHASES_PREFIX))
  let end = at + 1
  while (at >= 0 && end < out.length && COLLATERAL_PHASES_RE.test(out[end]!)) end += 1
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
const HARD_STOPS: readonly FailureSignal[] = [
  [
    'kernel-review',
    /BLOCKED_KERNEL_REVIEW|KERNEL_REVIEW_FAILED|check-kernel-review|Reviewed-by|R3-05|kernel review lane/i,
  ],
  ['opus-review', /BLOCKED_OPUS_REVIEW/],
]
const MECHANICAL: readonly FailureSignal[] = [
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
const KERNEL_SCOPE_UNKNOWN: KernelScope = Object.freeze({ touchesKernel: true })

/**
 * -> { repairable, reason }: only mechanical gate/rebase failures are hot-resumed by --auto-repair. Hard
 * stops win; then the authoritative `worker-gate: FAILED_PHASES=` phases (merge-gate-phases.mts); only a
 * log without that line (rebase / merge-stream bounce) falls back to the MECHANICAL signal regexes.
 * `scope.touchesKernel === false` (the branch's own diff touches no kernel-manifest file) never yields
 * `kernel-review`.
 */
export function classifyMergeFailure(
  text: unknown,
  scope: KernelScope = KERNEL_SCOPE_UNKNOWN,
): GateVerdict {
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
export function classifyMergeResult(
  merge: MergeRecord | null | undefined,
  scope?: KernelScope,
  branchFiles: () => BranchFiles = () => UNKNOWN_BRANCH_FILES,
): GateVerdict | UnrelatedGateFlakeVerdict {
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
export function mergeOutcome(r: MergeChildRun, prefix: string) {
  // Shell-convention status (a kill is 128 + n, a spawn failure 127), never `?? 1`: mergeFailureDetail classifies it.
  const spawnFault =
    r.error && r.status == null
      ? ({ kind: 'spawn_error', message: r.error.message } as const)
      : null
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
export function preEnqueueMerge(stream: string, pre: Extract<PreEnqueueResult, { ok: false }>) {
  const text = formatPreEnqueueFailure(stream, pre)
  const head = text.split('\n', 1)[0]! // the PRE_ENQUEUE_FAIL line: failed=<files> first_error=...
  const [body, safeHead] = [extractMergeErrorSummary(text), extractMergeErrorSummary(head)]
  const summary = body.split('\n').includes(safeHead) ? body : `${safeHead}\n${body}`
  const line = `pre-enqueue: FAIL reason=${pre.reason} elapsed_ms=${pre.elapsedMs}`
  return {
    exit: 1,
    line,
    summary,
    preEnqueueReason: pre.reason,
    preEnqueueFailedFiles: pre.failedFiles,
    // Beside the summary, never in it: every test file the summary names is read as a failing one.
    ...(pre.slowTests
      ? { preEnqueueSlowTests: slowTestLines(`job=${stream}`, pre.slowTests) }
      : {}),
  }
}
export const BLOCKED_RED_MAIN = 'blocked-red-main'
export const STILL_QUEUED = 'still-queued'
/** QA 12c462955: a merge that named no verdict (merge lock busy / base moved, or the merge child itself exited 75,
 *  timed out, was killed or never ran) is not landed but is never `merge-failed` (no auto-repair re-dispatch). */
const MERGE_UNSETTLED = 'merge-unsettled'
const DROPPED = 'dropped'
export function mergeFailureDetail(merge: MergeRecord): string {
  const status = merge?.status // every producer (merge-train / merge-batch / mergeOutcome) carries it
  if (status === MERGE_STATUS.STILL_QUEUED) return STILL_QUEUED
  if (status === MERGE_STATUS.DROPPED) return DROPPED
  if (redMainVerdict(merge).red) return BLOCKED_RED_MAIN
  const rc = merge?.exit // the merge child's own exit: 75 / 76 / 124 / 126 / 127 / 128+n named no verdict
  const childFault = Number.isInteger(rc) && exitFault(rc as number, 'merge') !== null
  return childFault || isNoVerdictRecord(merge as Parameters<typeof isNoVerdictRecord>[0])
    ? MERGE_UNSETTLED
    : MERGE_FAILED
}
