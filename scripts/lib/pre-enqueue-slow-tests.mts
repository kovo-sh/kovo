/**
 * The pre-queue check's warning about a slow test file: one line per test file the branch adds or changes whose own run
 * in that check took more than half of its limit in wall time. Such a file holds up a merge gate, longer still on a
 * loaded node. It is a warning: no exit code, verdict, ticket or timings ledger reads it.
 *
 *   node         run-fast-tests.sh `--json` reports each file's wall ms, its own limit and the host load when it ended;
 *                the receipt carries the files over the share (`slowTestsField`), whoever changed them;
 *   coordinator  knows the branch's diff and keeps the changed ones (pre-enqueue-check.mts `runPrepared`);
 *   author       reads the lines where the check's own result is printed: under the PRE_ENQUEUE_CHECK / PRE_ENQUEUE_FAIL
 *                line of an enqueue or a dispatch, and in the repair brief of a failed check.
 *
 * The same rows carry the changed files whose processor time the check could not judge (`unjudged`), one line each. A file
 * above its whole limit in processor time may be refused as well (pre-enqueue-test-cpu.mts).
 */
/** First word of the line that refuses a file (pre-enqueue-test-cpu.mts). */
export const TEST_TOO_SLOW = 'PRE_ENQUEUE_TEST_TOO_SLOW'

export interface SlowTest {
  readonly file: string
  readonly ms: number
  /** The runner's own limit of this file (backend: wall time minus waits for a core; UI: wall cap). */
  readonly limitMs: number
  /** Host load average (1 min) per core when the file ended; null: not sampled. */
  readonly loadPerCore: number | null
  /** Why nothing says whether the file needs too much processor time; absent: it was judged, or is none of the branch's. */
  readonly unjudged?: string
}

/** The share of its limit a run must exceed to get the line. It refuses and stops nothing, so it is no cap: it only
 *  picks which files are worth a line, and nothing else may read it. */
const SLOW_SHARE_OF_LIMIT = 0.5 // kovo-cap: render:lane=slow-test-warning

/** 0: a stored pass, which ran nothing. */
const isMs = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0

/** The well-formed `SlowTest`s of a runner report's `files` or of a receipt; [] for anything else. */
function readTimed(v: unknown): SlowTest[] {
  if (!Array.isArray(v)) return []
  return v.flatMap((o: Partial<SlowTest> | null) => {
    if (typeof o?.file !== 'string' || !isMs(o.ms) || !isMs(o.limitMs) || !o.limitMs) return []
    const { file, ms, limitMs, unjudged } = o
    const loadPerCore = typeof o.loadPerCore === 'number' ? o.loadPerCore : null
    return [
      { file, ms, limitMs, loadPerCore, ...(typeof unjudged === 'string' ? { unjudged } : {}) },
    ]
  })
}

const overShare = (s: SlowTest): boolean => s.ms > s.limitMs * SLOW_SHARE_OF_LIMIT

/** The receipt field of a run or a receipt's `files`: absent when no file is slow or unjudged. */
export function slowTestsField(files: unknown): { slowTests?: SlowTest[] } {
  const slowTests = readTimed(files).filter(f => overShare(f) || f.unjudged !== undefined)
  return slowTests.length ? { slowTests } : {}
}

/** One line per slow test file, and one per file that could not be judged; `who` is the summary line's own `job=` / `branch=` field. */
export function slowTestLines(who: string, slow: readonly SlowTest[] | undefined): string[] {
  return (slow ?? []).flatMap(s => [
    ...(overShare(s)
      ? [
          `PRE_ENQUEUE_SLOW_TEST ${who} file=${s.file} took=${(s.ms / 1000).toFixed(1)}s ` +
            `limit=${Math.round(s.limitMs / 1000)}s load_per_core=${s.loadPerCore?.toFixed(2) ?? 'unknown'} ` +
            '(warning only: over half of its limit; a load above 1 slows any test, else make it faster or split it)',
        ]
      : []),
    ...(s.unjudged === undefined
      ? []
      : [
          `PRE_ENQUEUE_TEST_CPU_UNKNOWN ${who} file=${s.file} (not refused, its processor time is not known: ${s.unjudged})`,
        ]),
  ])
}

/** One finished file of a runner report (run-fast-tests.sh `files`). */
interface FinishedFile extends SlowTest {
  readonly ok: boolean
  /** User + system CPU time; null: not measured. */
  readonly cpuMs: number | null
}

/**
 * One line per file that passed after more than its limit in wall time: `GATE_FILE_SLOW` and a JSON row with the wall and
 * CPU ms, in the shape `slowTestsField` reads. The run's GATE_FILE_MS / GATE_FILE_CPU_MS maps carry the same numbers to
 * the timing reports.
 */
export function slowPassLines(files: readonly FinishedFile[]): string[] {
  return files
    .filter(f => f.ok && f.ms > f.limitMs)
    .map(({ file, ms, cpuMs, limitMs, loadPerCore }) => {
      return `GATE_FILE_SLOW ${JSON.stringify({ file, ms, cpuMs, limitMs, loadPerCore })}`
    })
}
