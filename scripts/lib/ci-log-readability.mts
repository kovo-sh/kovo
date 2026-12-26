/**
 * Is a `gh run view --log-failed` read complete enough to judge a red verify.yml run from? A truncated log that shows
 * only job A's timeout would read as a pure-timeout flake while job B's real regression got no heal and no alert.
 * Any doubt (non-zero exit, empty output, the MAX_LOG_BYTES buffer ceiling hit, a failed job absent from the log)
 * is `unreadable`: ci-auto-heal then never draws a flake verdict (pure timeout / transient) or a green re-run proof
 * from it, ledgers one `ci_log_unreadable` row per run attempt and takes the real-failure path (heal, escalation).
 */
import { failedJobsOf, splitLogLine } from './ci-heal-local-verify.mts'
import { redact } from './log-redact.mts'
import { type ChildExit, closeExit } from './merge-infra-verdict.mts'

export type CiLogUnreadableReason = 'exit' | 'empty' | 'truncated' | 'job_missing'

export type CiLogRead =
  | { readonly kind: 'readable' }
  | {
      readonly kind: 'unreadable'
      readonly reason: CiLogUnreadableReason
      /** Failed jobs of `--json jobs` with no line in the log (every one for exit / empty / truncated). */
      readonly missingJobs: readonly string[]
    }

/** The `--log-failed` exec result: `bufferExceeded` is spawnSync's ENOBUFS (stdout cut at the ceiling). */
export interface FailedLogExec {
  readonly code: number
  readonly stdout: string
  readonly bufferExceeded: boolean
}

/** Classify one `--log-failed` read against the run's failed jobs. Pure. */
export function classifyFailedLogRead({
  logRes,
  jobsJson,
  maxBytes,
}: {
  logRes: FailedLogExec
  jobsJson: unknown
  maxBytes: number
}): CiLogRead {
  const failed = failedJobsOf(jobsJson).map(j => j.jobName)
  const unreadable = (reason: CiLogUnreadableReason, missingJobs = failed): CiLogRead => ({
    kind: 'unreadable',
    reason,
    missingJobs,
  })
  if (logRes.bufferExceeded || Buffer.byteLength(logRes.stdout, 'utf8') >= maxBytes)
    return unreadable('truncated')
  if (logRes.code !== 0) return unreadable('exit')
  if (logRes.stdout.trim() === '') return unreadable('empty')
  const logged = new Set(logRes.stdout.split('\n').map(l => splitLogLine(l).job))
  const missing = failed.filter(name => !logged.has(name))
  return missing.length > 0 ? unreadable('job_missing', missing) : { kind: 'readable' }
}

/**
 * Does an unreadable read still let the runner_lost dossier stand? A runner that lost its job before any step failed
 * writes NO `--log-failed` line: an `empty` read of a run whose failed jobs report no failed step is exactly the
 * runner_lost signature (buildDossier), not a partial log that could hide a real regression. Every other unreadable
 * read clears the transient verdict. Pure.
 */
export function keepsRunnerLost(read: CiLogRead, transientReason: string | null): boolean {
  return read.kind === 'unreadable' && read.reason === 'empty' && transientReason === 'runner_lost'
}

const clip = (s: string, n: number): string => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

export type JobsRead =
  | { readonly kind: 'ok'; readonly value: { readonly jobs: readonly unknown[] } }
  | { readonly kind: 'fault'; readonly detail: string }

/**
 * `gh run view --json jobs` -> its parsed `{ jobs: [...] }`, or a fault: a non-zero / killed / timed-out gh or output
 * that is no jobs document is no answer about the run (never an empty dossier).
 */
export function readJobsJson(res: {
  readonly code: number
  readonly stdout: string
  readonly stderr: string
  /** Absent from an injected exec that only reports a code. */
  readonly childExit?: ChildExit
}): JobsRead {
  const fault = (what: string): JobsRead => ({
    kind: 'fault',
    detail: `gh run view --json jobs: ${what}`,
  })
  const exit = res.childExit ?? closeExit(res.code, null, '')
  if (exit.kind !== 'exited' || exit.code !== 0) {
    const how = exit.kind === 'exited' ? `exit ${exit.code}` : exit.kind
    const why = clip(
      redact(
        String(res.stderr ?? '')
          .trim()
          .split('\n')
          .pop() ?? '',
      ),
      200,
    )
    return fault(`${how}${why ? `: ${why}` : ''}`)
  }
  let doc: unknown
  try {
    doc = JSON.parse(res.stdout)
  } catch (err) {
    return fault(`unparsable output: ${clip((err as Error).message, 120)}`)
  }
  const jobs = (doc as { jobs?: unknown } | null)?.jobs
  return Array.isArray(jobs) ? { kind: 'ok', value: { jobs } } : fault('no jobs array')
}
