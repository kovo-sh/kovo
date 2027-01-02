/**
 * How long a placement that may only run remote (`local` parked) waits for a machine (post-job-placement `awaitRemote`).
 *
 *  - The preflight gate: without its verdict a finished job ends, so a full pool is waited out, however long, until a
 *    machine takes the gate or the process is stopped. `no_eligible_node` / a `refuse` (no machine can ever take it) ends
 *    the wait at once. Anything else is a pool fault (ledger, scheduler): it ends the wait once it has lasted `maxMs`
 *    without a break, however long the pool was full before.
 *  - Every other kind: `maxMs` from the start of the wait, whatever the picks answer. A pre-queue check then goes to the
 *    merge gate without a verdict.
 */
import { CAPACITY_WAIT_REASONS } from './pool-headroom-limits.mts'
import type { PostJobKind } from './post-job-placement.mts'

type Decision = Readonly<Record<string, unknown>> | null
/** `wait`: pick again, at the latest at `at` (clock ms). */
type WaitStop =
  | { readonly kind: 'wait'; readonly at: number }
  | { readonly kind: 'end'; readonly why: string }

const GATE: PostJobKind = 'preflight-review'
const DEADLINE = 'remote wait deadline'
const until = (at: number, now: number): WaitStop =>
  now >= at ? { kind: 'end', why: DEADLINE } : { kind: 'wait', at }

/** The limit of one wait of `kind` that began at `start`; ask it after each refused pick. */
export function waitLimitOf(
  kind: PostJobKind,
  start: number,
  maxMs: number,
): (refused: Decision, now: number) => WaitStop {
  if (kind !== GATE) return (_refused, now) => until(start + maxMs, now)
  let faultSince: number | null = null
  return (refused, now) => {
    if (refused?.action === 'refuse' || refused?.reason === 'no_eligible_node')
      return { kind: 'end', why: 'no machine can take it' }
    if (CAPACITY_WAIT_REASONS.includes(String(refused?.reason))) {
      faultSince = null
      return { kind: 'wait', at: Number.POSITIVE_INFINITY }
    }
    faultSince ??= now
    return until(faultSince + maxMs, now)
  }
}
