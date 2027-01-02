#!/usr/bin/env node
/**
 * The test selection of `scripts/worker-self-check.sh`, and the recorded gate failures the dispatcher hands a worker.
 *
 * Selection: `selectPreflightTests`, the nearest tests under the self-check's wall-clock budget. It never adds what the
 * check before queueing always runs (gate-graph-select.mts): the pool runs that right after the worker exits, and running
 * it here too costs a worker minutes per run. What it adds to the budget is the selector's own must-run set, which needs
 * the train's failure history: a suite this change already failed. A suite that only failed two or more OTHER branches
 * gets no such place here (`recent` is dropped; the check before queueing runs it by the same rule): on 2 Jan 2027 eleven
 * such suites took 64% of the self-checks' test time and were never red.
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
 *   node scripts/lib/worker-self-check-select.mts --changed-from <file, one path per line> --budget-ms N
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import {
  promotableGateFailures,
  readGateFailureHistory,
  type GateFailureHistory,
} from './gate-failure-history.mts'
import { parseSentGateFailures } from './pre-enqueue-gate-failures.mts'
import {
  readExpectedTimings,
  resolveFastTestJobs,
  selectPreflightTests,
} from './preflight-test-select.ts'
import { WORKER_GATE_FAILURES_ENV } from './worker-gate-failures-env.mts'

type Env = Readonly<Record<string, string | undefined>>

function historyOf(root: string, env: Env): GateFailureHistory {
  const raw = env[WORKER_GATE_FAILURES_ENV]
  if (!raw) return readGateFailureHistory(root, env)
  const sent = parseSentGateFailures(JSON.parse(raw))
  if (!sent) throw new Error(`malformed ${WORKER_GATE_FAILURES_ENV}`)
  return sent
}

/** What `history` holds for `changed`, without the suites that failed two or more other branches (module doc). */
const withoutRepeats = (history: GateFailureHistory, changed: readonly string[]) =>
  ({ ...promotableGateFailures(history, changed), kind: 'sent', recent: [] }) as const

/** The changed paths in `file`, one per line; none without a file. */
export const readChangedList = (file: string | undefined): readonly string[] =>
  file ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : []

function main(argv: readonly string[], env: Env): number {
  const { values } = parseArgs({
    args: [...argv],
    options: { 'changed-from': { type: 'string' }, 'budget-ms': { type: 'string' } },
  })
  const budgetMs = Number(values['budget-ms'])
  const changed = readChangedList(values['changed-from'])
  if (changed.length === 0 || !(budgetMs > 0))
    throw new Error('a non-empty --changed-from <file> and a positive --budget-ms are required')
  const root = process.cwd()
  const selection = selectPreflightTests(root, changed, {
    budgetMs,
    jobs: resolveFastTestJobs(root, env),
    expectedMs: readExpectedTimings(root, env),
    gateFailures: withoutRepeats(historyOf(root, env), changed),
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
