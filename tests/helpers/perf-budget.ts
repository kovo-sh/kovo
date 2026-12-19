/**
 * Wall-clock speed budgets for tests. A shared runner (fast suite, CI, merge gate) only records the measurement as
 * one `PERF_BUDGET file=… name=… ms=… budget=…` line and never fails: a loaded host is not a regression. The
 * performance lane (`KOVO_PERF_LANE=1`, run on our pool) asserts the budget. Behaviour checks (results, ordering,
 * call counts) stay hard assertions in the caller; only the duration-vs-budget comparison goes through here.
 *
 * tests/perf-budget-guard.test.ts flags measured-duration comparisons against a literal budget outside this file.
 */
import assert from 'node:assert/strict'
import { basename } from 'node:path'

export const PERF_LANE_ENV = 'KOVO_PERF_LANE'

export type PerfBudgetCheck = {
  /** The calling test file (`import.meta.filename` or a repo-relative path); logged by basename. */
  readonly file: string
  /** A short label for the measurement (no whitespace needed; it is quoted when it has any). */
  readonly name: string
  readonly ms: number
  readonly budgetMs: number
}

export type PerfBudgetVerdict =
  | { readonly kind: 'within'; readonly line: string }
  | { readonly kind: 'over_recorded'; readonly line: string }

const field = (s: string) => (/\s/.test(s) ? JSON.stringify(s) : s)

export function perfBudgetLine(c: PerfBudgetCheck): string {
  return `PERF_BUDGET file=${field(basename(c.file))} name=${field(c.name)} ms=${Math.round(c.ms)} budget=${c.budgetMs}`
}

/**
 * Record `ms` against `budgetMs`. Under `KOVO_PERF_LANE=1` an over-budget measurement fails the test; anywhere else
 * it only logs. `env` is injectable so the helper's own test can pin both lanes without mutating process.env.
 */
export function checkPerfBudget(
  c: PerfBudgetCheck,
  env: NodeJS.ProcessEnv = process.env,
  log: (line: string) => void = line => console.log(line),
): PerfBudgetVerdict {
  const line = perfBudgetLine(c)
  log(line)
  const within = c.ms < c.budgetMs
  if (env[PERF_LANE_ENV] === '1')
    assert.ok(within, `${line}: over the wall-clock budget (${PERF_LANE_ENV}=1)`)
  return within ? { kind: 'within', line } : { kind: 'over_recorded', line }
}
