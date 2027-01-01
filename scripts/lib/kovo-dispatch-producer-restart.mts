/**
 * A waiting job outlives a quick restart of the job it waits for (kovo-dispatch-resume.mts `watchProducers`).
 *
 * A producer that failed is often started again at once, and the new run is visible only after it registered. So a
 * `failed` verdict is held for PRODUCER_RESTART_MS and judged again on every poll meanwhile:
 *   - a verdict of `waiting` (the producer runs again, its ticket is queued, its branch landed) ends the hold;
 *   - a failure of ANOTHER run of the same producer starts a hold of its own;
 *   - `undecided` (a check threw or could not be read) is no recovery: the hold keeps running, and the failure stands
 *     when its time is up.
 * Every awaited branch has its own hold, so one producer's restart never excuses another one's failure.
 */
import { QUEUE_POLL_MS } from './kovo-dispatch-lease-queue.mts'
import { assertNever } from './merge-infra-verdict.mts'

/**
 * How long a failure is held. Measured 2027-01-01: a producer failed at 05:27:05Z, was started again at 05:27:11Z and
 * registered at 05:28:08Z, 63 s after the failure. Eight default polls (120 s) leave about as much again for a loaded
 * host. Not scaled by `--queue-poll-ms`: how fast a waiter polls does not change how fast a dispatcher starts.
 */
export const PRODUCER_RESTART_MS = 8 * QUEUE_POLL_MS

const PRE = '[kovo-dispatch]'

export type FailedVerdict = {
  readonly kind: 'failed'
  readonly branch: string
  readonly stream: string
  readonly pid: number
  /** When this run of the producer was armed: with `pid`, which run failed. */
  readonly startedAt: string
  readonly state: 'running' | 'landed' | 'failed' | 'cancelled'
  readonly reason: string
}
/** `undecided` keeps a wait going like `waiting`, but proves nothing about a producer that already failed. */
export type ProducerVerdict =
  | { readonly kind: 'waiting'; readonly why: string }
  | { readonly kind: 'undecided'; readonly why: string }
  | FailedVerdict

interface ProducerRestartHold {
  /** Take one verdict on `branch`: the failure that stands now, else null. */
  judge(branch: string, v: ProducerVerdict): FailedVerdict | null
  /** Time until the first held failure is due, or null when none is held. */
  dueInMs(): number | null
}

export function createProducerRestartHold(deps: {
  readonly say: (line: string) => void
  /** ` id=<node>` of a per-node wait, else empty. */
  readonly label: string
  /** A monotonic clock in ms. */
  readonly now: () => number
}): ProducerRestartHold {
  const { say, label, now } = deps
  const held = new Map<string, { readonly verdict: FailedVerdict; readonly dueAt: number }>()
  const back = (branch: string, why: string) => {
    held.delete(branch)
    say(
      `${PRE} AFTER_BRANCH_PRODUCER_BACK${label} branch=${branch} reason=${JSON.stringify(why)} (the wait goes on)`,
    )
  }
  return {
    judge(branch, v) {
      let h = held.get(branch)
      switch (v.kind) {
        case 'waiting':
          if (h) back(branch, v.why)
          return null
        case 'undecided':
          return h && now() >= h.dueAt ? h.verdict : null
        case 'failed':
          if (h && (h.verdict.pid !== v.pid || h.verdict.startedAt !== v.startedAt)) {
            back(branch, `ran again as pid=${v.pid}, which failed too`)
            h = undefined
          }
          if (h) return now() >= h.dueAt ? v : null
          held.set(branch, { verdict: v, dueAt: now() + PRODUCER_RESTART_MS })
          say(
            `${PRE} AFTER_BRANCH_PRODUCER_RESTART_WAIT${label} branch=${branch} state=${v.state} pid=${v.pid} ` +
              `reason=${JSON.stringify(v.reason)} wait_s=${PRODUCER_RESTART_MS / 1000} (dropped unless it runs again)`,
          )
          return null
        default:
          return assertNever(v)
      }
    },
    dueInMs() {
      if (held.size === 0) return null
      return Math.max(0, Math.min(...[...held.values()].map(h => h.dueAt)) - now())
    },
  }
}

interface DropNode {
  readonly id: string
  readonly job?: { readonly stream: string }
}

/** The jobs a dispatcher dropped because a producer failed: `line` is the last thing it prints (null: none dropped). */
export function createDropReport(): {
  add(nodeId: string | null, branch: string): void
  line(opts: {
    readonly jobs: readonly { readonly stream: string }[]
    readonly dag?: readonly DropNode[] | null
  }): string | null
} {
  const drops: { readonly nodeId: string | null; readonly branch: string }[] = []
  return {
    add: (nodeId, branch) => void drops.push({ nodeId, branch }),
    line({ jobs, dag }) {
      if (drops.length === 0) return null
      const nodes: readonly DropNode[] = dag ?? jobs.map(job => ({ id: job.stream, job }))
      const named = drops.flatMap(({ nodeId, branch }) => {
        // A dispatch-wide wait (no node) drops every job of the dispatch.
        const dropped = nodeId === null ? nodes : nodes.filter(n => n.id === nodeId)
        return dropped.map(n => `${n.job?.stream ?? n.id} (waited for ${branch})`)
      })
      return `${PRE} AFTER_BRANCH_DROPPED jobs=${named.length}: ${named.join(', ')}`
    },
  }
}
