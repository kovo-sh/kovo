/**
 * How the recorded gate failures of a branch (its last failed pre-enqueue check included) reach its worker (consumer:
 * worker-self-check-select.mts, whose header tells the whole path): the dispatcher's job-command lines and worker-exec's env entry. No test selection here.
 */
import { type Git, forkDiff } from './fork-diff.mts'
import { resolveSentGateFailures } from './pre-enqueue-gate-failures.mts'
import { shellQuote } from './shell-quote.mts'

type Env = Readonly<Record<string, string | undefined>>

const JOB_GATE_FAILURES_ENV = 'KOVO_JOB_GATE_FAILURES'
export const WORKER_GATE_FAILURES_ENV = 'KOVO_WORKER_GATE_FAILURES'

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
