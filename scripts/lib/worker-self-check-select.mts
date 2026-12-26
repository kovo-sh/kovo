#!/usr/bin/env node
/**
 * The test selection of `scripts/worker-self-check.sh`, and the recorded gate failures the dispatcher hands a worker.
 *
 * Selection: `selectPreflightTests`, the function the pre-enqueue check selects with (`preflightPick`,
 * pre-enqueue-test-scope.mts), under the self-check's smaller wall-clock budget. It never adds the check's floor suites
 * or the whole impact graph: the pool runs those right after the worker exits, and running them here too costs a
 * worker minutes per run. What it adds to the budget is the selector's own must-run set, which needs the train's
 * failure history: a suite that keeps failing other branches ranks far from most diffs, so the budget alone defers it.
 *
 * Every selected test carries its class (`classByTest`); `worker-self-check-run.mts` runs them and holds the budget by
 * the clock.
 *
 * History: a pool node holds no train state. At plan time the dispatcher resolves the branch's history on the
 * coordinator (`resolveSentGateFailures`, as for a placed pre-enqueue check) and exports it on the job command as
 * `KOVO_JOB_GATE_FAILURES`; worker-exec hands it to the worker as `KOVO_WORKER_GATE_FAILURES`. A worker-exec older than
 * the variable ignores it. With none (nothing recorded, or a run outside a dispatch) the selection reads this host's
 * own state. A malformed value is an error, never an empty history.
 *
 * CLI (one JSON `PreflightTestSelection`; exit 2 on a usage error):
 *   node scripts/lib/worker-self-check-select.mts --changed a.ts,b.ts --budget-ms N
 */
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { readGateFailureHistory, type GateFailureHistory } from './gate-failure-history.mts'
import { parseSentGateFailures, resolveSentGateFailures } from './pre-enqueue-gate-failures.mts'
import { forkDiff, type Git } from './pre-enqueue-remote-plan.mts'
import {
  readExpectedTimings,
  resolveFastTestJobs,
  selectPreflightTests,
} from './preflight-test-select.ts'
import { shellQuote } from './shell-quote.mts'

type Env = Readonly<Record<string, string | undefined>>

const JOB_GATE_FAILURES_ENV = 'KOVO_JOB_GATE_FAILURES'
const WORKER_GATE_FAILURES_ENV = 'KOVO_WORKER_GATE_FAILURES'

/**
 * Coordinator: the job-command lines exporting the recorded gate failures for `branch` (none when nothing is recorded).
 * `tip` is an existing branch's tip: its diff against `main` also promotes the open failures it overlaps.
 */
export function jobGateFailureLines(o: {
  readonly repoRoot: string
  readonly env: Env
  readonly branch: string
  readonly main: string
  readonly tip: string | null
  readonly git: Git
}): string[] {
  const changed = o.tip === null ? [] : forkDiff(o.git, o.repoRoot, o.main, o.tip).changed
  const sent = resolveSentGateFailures(o.repoRoot, o.env, o.branch, changed)
  if (sent.overlap.length + sent.recent.length + sent.recentOnce.length === 0) return []
  const value = shellQuote(JSON.stringify(sent))
  return [`${JOB_GATE_FAILURES_ENV}=${value}; export ${JOB_GATE_FAILURES_ENV}`]
}

/** worker-exec: the worker env entry carrying the dispatcher's history (every `KOVO_JOB_*` is dropped at the spawn). */
export function workerGateFailuresEnv(env: Env): Record<string, string> {
  const sent = env[JOB_GATE_FAILURES_ENV]
  return sent ? { [WORKER_GATE_FAILURES_ENV]: sent } : {}
}

function historyOf(root: string, env: Env): GateFailureHistory {
  const raw = env[WORKER_GATE_FAILURES_ENV]
  if (!raw) return readGateFailureHistory(root, env)
  const sent = parseSentGateFailures(JSON.parse(raw))
  if (!sent) throw new Error(`malformed ${WORKER_GATE_FAILURES_ENV}`)
  return sent
}

function main(argv: readonly string[], env: Env): number {
  const { values } = parseArgs({
    args: [...argv],
    options: { changed: { type: 'string' }, 'budget-ms': { type: 'string' } },
  })
  const budgetMs = Number(values['budget-ms'])
  if (!values.changed || !(budgetMs > 0))
    throw new Error('--changed <files> and a positive --budget-ms are required')
  const root = process.cwd()
  const selection = selectPreflightTests(root, values.changed.split(','), {
    budgetMs,
    jobs: resolveFastTestJobs(root, env),
    expectedMs: readExpectedTimings(root, env),
    gateFailures: historyOf(root, env),
  })
  process.stdout.write(`${JSON.stringify(selection)}\n`)
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exitCode = main(process.argv.slice(2), process.env)
  } catch (err) {
    process.stderr.write(`worker-self-check-select: ${err instanceof Error ? err.message : err}\n`)
    process.exitCode = 2
  }
}
