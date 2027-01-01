/**
 * Which failures of a gate output name a test file, and which do not. A verdict about a WHOLE red gate ("flaky", "main
 * is red", "cleared on another host") holds only when every failure is attributed to a named file: one that is not (a
 * STALE quarantine entry, a runner-level `FAIL:`, a fast run that counts more failed files than it names) is the
 * branch's own until something explains it. `readGateFailures` is the one reader such a verdict may use; the guard
 * scripts/static-invariants/gate-verdict-reads-unattributed.mts holds every other reader of the failing-file list.
 */
import { hostTimeoutClearedFiles, SINGLE_NODE_GATE_LINE } from './merge-batch-gate-log-lines.mts'
import { GATE_SUMMARY_RE, gateFailFile } from './merge-train-red-lock.mts'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** worker-gate / pre-enqueue phase-tail prefix (`   | <line>`): the runner line follows it verbatim. */
const TAIL_PREFIX_RE = /^\s*\| ?/

/** Start of one fast run's output: a shard section's header, or a run's own start banner (always at line start). */
const FAST_RUN_SPLIT_RE =
  /^(?===== shard \S+ @ \S+ \(exit |Scoped fast-test run: |Discovered \d+ test files )/m

/** run-fast-tests failures that name no test file: a stale quarantine entry (`  STALE <entry>`) and a runner-level
 *  verdict (`FAIL: benchmarks/results/ drift ...`, `FAIL: pool shard error(s):`, `FAIL: fast-test validation ...`). */
const STALE_ENTRY_RE = /^ {2}STALE (.+)$/gm
const RUNNER_FAIL_RE = /^FAIL: (.+)$/gm

/**
 * What the text is: a whole gate `log`, or an `excerpt` of one (kovo-dispatch-merge-failure.mts
 * `extractMergeErrorSummary`): picked lines, some of them phase-tail copies, without the lines that separate its runs.
 */
export type GateTextForm = 'log' | 'excerpt'

export interface GateFailures {
  /** Sorted unique failing test files the output names (`failingTestFilesFromGateLog`). */
  readonly named: readonly string[]
  /** One line per failure no named file accounts for; empty: every failure is attributed to a named file. */
  readonly unattributed: readonly string[]
}

/** Gate output lines with ANSI codes and the phase-tail `| ` prefix stripped. */
export function gateExcerptLines(text: string): string[] {
  return text.split('\n').map(l => l.replace(ANSI_RE, '').replace(TAIL_PREFIX_RE, ''))
}

/** Sorted unique failing test files named by a gate log (no traversal segments). Pure. */
export function failingTestFilesFromGateLog(text: string): string[] {
  const log = String(text || '')
  let cleared = hostTimeoutClearedFiles(log)
  const files = new Set<string>()
  for (const raw of log.split('\n')) {
    if (raw === SINGLE_NODE_GATE_LINE) cleared = new Set()
    const file = gateFailFile(raw)
    if (file && !cleared.has(file)) files.add(file)
  }
  return [...files].sort()
}

const failedCount = (line: string) => Number(GATE_SUMMARY_RE.exec(line)?.[1] ?? 0)

/**
 * Fast runs whose summary counts more failed files than the run names. In a log each run is counted on its own: a
 * sharded log also holds cross-host retries, so one file can fail, and be counted, in several runs. An excerpt does not
 * separate its runs, so each summary is held against every file the excerpt names.
 */
function shortCounts(text: string, form: GateTextForm): string[] {
  const runs = form === 'log' ? text.split(FAST_RUN_SPLIT_RE) : [text]
  return runs.flatMap(run => {
    const lines = run.split('\n')
    // Every file a FAIL line names, one a cross-host retry cleared included: this run's summary counts it too.
    const named = new Set(lines.flatMap(l => gateFailFile(l) ?? [])).size
    const counts = lines.map(failedCount)
    const counted = counts.reduce((a, n) => (form === 'log' ? a + n : Math.max(a, n)), 0)
    return counted > named
      ? [`fast-test summaries count ${counted} failed file(s), ${named} named`]
      : []
  })
}

/** The failures of a gate output: the test files it names, and every failure none of them accounts for. Pure. */
export function readGateFailures(text: string, form: GateTextForm): GateFailures {
  const log = form === 'log' ? text : gateExcerptLines(text).join('\n')
  const unattributed = [
    ...[...log.matchAll(STALE_ENTRY_RE)].map(m => `STALE ${m[1].trim()}`),
    ...[...log.matchAll(RUNNER_FAIL_RE)].map(m => `FAIL: ${m[1].trim()}`),
    ...shortCounts(log, form),
  ]
  return { named: failingTestFilesFromGateLog(log), unattributed: [...new Set(unattributed)] }
}
