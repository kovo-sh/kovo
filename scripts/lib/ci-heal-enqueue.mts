/**
 * ci-auto-heal landing on a green main: hand the heal branch to the merge train instead of waiting on its lock.
 *
 * `scripts/merge-stream.sh` waits on `merge-queue.lock`, which the standing train consumer holds for as long as its
 * queue is non-empty; a heal landing through it on a busy train blocked for the whole lock wait. When no red lock is
 * on disk (`waiveLock === 'none'`) the heal branch is enqueued on the train (`merge-train-queue.mjs enqueue`, which
 * gates, lands and pushes it), and the heal job ends handed off. Only merge-stream can waive a red lock, so a lock id
 * keeps the merge-stream landing. One path per case, no fallback between them.
 */
import { type ExecResult, execVerdict } from './ci-heal-local-verify.mts'
import { type InfraVerdict, verdictExits } from './merge-infra-verdict.mts'
import { mergeJobEnv } from './merge-train-operator-drop.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'

export const MERGE_TRAIN_QUEUE_CLI = 'scripts/lib/merge-train-queue.mjs'

/** How a heal branch lands: merge-stream waives the observed red lock; a green main enqueues on the train. */
export type HealLanding =
  | { readonly kind: 'merge_stream'; readonly waiveLock: string }
  | { readonly kind: 'enqueue' }

export function healLandingFor(waiveLock: string): HealLanding {
  return waiveLock === 'none' ? { kind: 'enqueue' } : { kind: 'merge_stream', waiveLock }
}

type Exec<R extends ExecResult> = (
  cmd: string,
  args: string[],
  opts?: { cwd: string; maxBuffer?: number; env?: NodeJS.ProcessEnv },
) => R

/** merge-train-queue.mjs enqueue's verdict exits: 0 queued, 1 refused, 2 usage; 75 (being landed, not checked for
 *  private content) and every crash / kill exit name none. `git rev-parse` of a missing branch is 1 as well. */
const ENQUEUE_EXITS = verdictExits({ 0: 0, 1: 1, 2: 2 })

export type HealEnqueue<R extends ExecResult> =
  | { readonly kind: 'enqueued'; readonly sha: string; readonly ticket: unknown }
  | {
      readonly kind: 'failed'
      readonly step: 'resolve_sha' | 'enqueue'
      readonly run: R
      /** What `run` says about the heal branch; `inconclusive`: nothing. */
      readonly verdict: InfraVerdict<number>
      readonly output: string
    }

export function enqueueArgv(branch: string, sha: string, priority: string): string[] {
  return [
    MERGE_TRAIN_QUEUE_CLI,
    'enqueue',
    '--branch',
    branch,
    '--sha',
    sha,
    '--priority',
    priority,
  ]
}

const tailOf = (r: ExecResult) =>
  `${r.stderr ?? ''}\n${r.stdout}`.trim().split('\n').slice(-20).join('\n') || `exit ${r.code}`

/** The enqueue CLI's last stdout line is the ticket JSON; an unparsable line is kept verbatim. */
function ticketOf(stdout: string): unknown {
  const last = stdout.trim().split('\n').at(-1) ?? ''
  try {
    return JSON.parse(last)
  } catch {
    return { raw: last }
  }
}

/**
 * Enqueue `branch` at its full head sha. A failed sha read or any non-zero enqueue exit (refused pre-enqueue check,
 * same-head refusal, crash) is `failed` with its verdict and the output tail; the caller settles the heal job with them.
 */
export function enqueueHealBranch<R extends ExecResult>({
  exec,
  root,
  branch,
  priority,
  placementLane,
}: {
  exec: Exec<R>
  root: string
  branch: string
  priority: string
  /** Fleet lane of the pre-enqueue check: `critical` for a red-main heal, whose merge lane is capped (GitHub never locks main). */
  placementLane: TicketPriority
}): HealEnqueue<R> {
  const failed = (step: 'resolve_sha' | 'enqueue', run: R): HealEnqueue<R> => {
    const verdict = execVerdict(run, `heal ${step}`, ENQUEUE_EXITS)
    return { kind: 'failed', step, run, verdict, output: tailOf(run) }
  }
  const rev = exec(
    'git',
    ['-C', root, 'rev-parse', '--verify', '--quiet', `refs/heads/${branch}^{commit}`],
    {
      cwd: root,
    },
  )
  const sha = rev.stdout.trim()
  if (rev.code !== 0 || !/^[0-9a-f]{40}$/.test(sha)) return failed('resolve_sha', rev)
  const r = exec('node', enqueueArgv(branch, sha, priority), {
    cwd: root,
    maxBuffer: 8 * 1024 * 1024,
    env: mergeJobEnv(withPlacementLane(process.env, placementLane), branch), // an operator drop since we started holds
  })
  if (r.code !== 0) return failed('enqueue', r)
  return { kind: 'enqueued', sha, ticket: ticketOf(r.stdout) }
}
