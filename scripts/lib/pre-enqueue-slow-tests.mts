/**
 * The pre-queue check's warning about a slow test file: one line per test file the branch adds or changes whose own run
 * in that check used more than half of its wall limit. A file that close to the limit times out in a merge gate on a
 * loaded node. It is a warning: no exit code, verdict, ticket or timings ledger reads it.
 *
 *   node         run-fast-tests.sh `--json` reports each file's wall ms, its own limit and the host load when it ended;
 *                the receipt carries the files over the share (`slowTestsField`), whoever changed them;
 *   coordinator  knows the branch's diff and keeps the changed ones (pre-enqueue-check.mts `runPrepared`);
 *   author       reads the lines where the check's own result is printed: under the PRE_ENQUEUE_CHECK / PRE_ENQUEUE_FAIL
 *                line of an enqueue or a dispatch, and in the repair brief of a failed check.
 */
export interface SlowTest {
  readonly file: string
  readonly ms: number
  /** The runner's own wall limit of this file. */
  readonly limitMs: number
  /** Host load average (1 min) per core when the file ended; null: not sampled. */
  readonly loadPerCore: number | null
}

/** The share of its limit a run must exceed to get the line. It refuses and stops nothing, so it is no cap: it only
 *  picks which files are worth a line, and nothing else may read it. */
const SLOW_SHARE_OF_LIMIT = 0.5 // kovo-cap: render:lane=slow-test-warning

const isMs = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v > 0

/** The well-formed `SlowTest`s of a runner report's `files` or of a receipt; [] for anything else. */
function readTimed(v: unknown): SlowTest[] {
  if (!Array.isArray(v)) return []
  return v.flatMap((o: Partial<SlowTest> | null) => {
    if (typeof o?.file !== 'string' || !isMs(o.ms) || !isMs(o.limitMs)) return []
    const { file, ms, limitMs, loadPerCore } = o
    return [
      { file, ms, limitMs, loadPerCore: typeof loadPerCore === 'number' ? loadPerCore : null },
    ]
  })
}

/** The receipt field of a run or a receipt's `files`: absent when no file is slow. */
export function slowTestsField(files: unknown): { slowTests?: SlowTest[] } {
  const slowTests = readTimed(files).filter(f => f.ms > f.limitMs * SLOW_SHARE_OF_LIMIT)
  return slowTests.length ? { slowTests } : {}
}

/** One line per slow test file; `who` is the summary line's own `job=` / `branch=` field. */
export function slowTestLines(who: string, slow: readonly SlowTest[] | undefined): string[] {
  return (slow ?? []).map(
    s =>
      `PRE_ENQUEUE_SLOW_TEST ${who} file=${s.file} took=${(s.ms / 1000).toFixed(1)}s ` +
      `limit=${Math.round(s.limitMs / 1000)}s load_per_core=${s.loadPerCore?.toFixed(2) ?? 'unknown'} ` +
      '(warning only: over half of its wall limit; a load above 1 slows any test, else make it faster or split it)',
  )
}
