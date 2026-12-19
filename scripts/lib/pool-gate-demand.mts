/**
 * pool-gate-demand: gate-first admission pause (GATE-CAPACITY=a). Pure rules over the `gateDemand` record that
 * pool-leases keeps in THE placement ledger (`{ ts, label }`), updated inside the same locked transaction as every
 * placement (pool-leases `transactPlacement`), so the demand and the leases it protects never drift apart.
 *
 *  - Record: a tracked merge-gate pick (pool-scheduler `pick --job merge-gate` over a candidate set that includes an
 *    online remote admitted for the gate) that ends in a wait or a `local` placement records a demand (ts = now, label
 *    = the job kind). Offline / refused remotes alone never record: no gate could drain to them, so the pause would
 *    renew forever.
 *  - Pause: while a demand is fresh, pool-admission-order `priorityHold` answers every `worker`-class,
 *    non-lightweight job with the `gate_priority` capacity wait (no `bestNode`, so no progress floor or lightweight
 *    force bypasses it), so remote headroom drains back and the next gate places remotely. Static checks are not
 *    held; they only yield the merge-gate reservation (`admitByPriorityReservation`).
 *  - Clear: any merge-gate placement on a remote node (pick, headless rescue, sharded gate) clears the demand; an
 *    unrefreshed demand expires after GATE_DEMAND_TTL_MS, the merge-gate placement lease TTL (the same bound on how
 *    long a gate may hold capacity without renewing), so workers never starve behind a vanished gate.
 *
 * Zero dependencies beyond the sibling pool libs.
 */

import { leaseTtlMs } from './pool-profiles.mjs'

export type GateDemand = { readonly ts: number; readonly label: string }
type PlacementDecision = { readonly action?: unknown; readonly local?: unknown } | null | undefined

/** The capacity wait reason a paused job receives (pool-headroom CAPACITY_WAIT_REASONS). */
export const GATE_PRIORITY_REASON = 'gate_priority'

/** Gate demand lifetime: the merge-gate placement lease TTL (pool-profiles LEASE_TTL_MS), no separate cap. */
export const GATE_DEMAND_TTL_MS = leaseTtlMs('merge-gate')

const LABEL_RE = /^[\w.:-]{1,64}$/

/** Ledger value -> `{ ts, label }` or null (a hand-edited / malformed record never pauses anyone). */
export function parseGateDemand(raw: unknown): GateDemand | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const rec = raw as { ts?: unknown; label?: unknown }
  const ts = Number(rec.ts)
  if (!Number.isFinite(ts) || ts <= 0) return null
  const label = typeof rec.label === 'string' && LABEL_RE.test(rec.label) ? rec.label : 'merge-gate'
  return { ts, label }
}

/** The demand while it is fresh (now - ts < GATE_DEMAND_TTL_MS), else null. */
export function freshGateDemand(
  demand: unknown,
  now: number = Date.now(),
  ttlMs: number = GATE_DEMAND_TTL_MS,
): GateDemand | null {
  const d = parseGateDemand(demand)
  return d && now - d.ts < ttlMs ? d : null
}

/**
 * The ledger's next `gateDemand` after one placement decision: null clears it (a merge-gate placed on a remote
 * node), `{ ts, label }` records it (a tracked merge-gate pick that waited or landed on `local`), undefined keeps it.
 */
export function nextGateDemand({
  decision,
  jobKind,
  track = false,
  now = Date.now(),
}: {
  decision: PlacementDecision
  jobKind: unknown
  track?: boolean
  now?: number
}): GateDemand | null | undefined {
  if (jobKind !== 'merge-gate' || !decision) return undefined
  const placed = decision.action === 'place'
  if (placed && decision.local === false) return null
  if (!track || (placed && decision.local !== true)) return undefined
  return { ts: now, label: 'merge-gate' }
}

/** One stderr line for a paused placement. */
export function formatGatePause(
  jobKind: unknown,
  demand: GateDemand,
  now: number = Date.now(),
): string {
  const why = GATE_PRIORITY_REASON
  const age = Math.max(0, Math.round((now - demand.ts) / 1000))
  const ttl = Math.round(GATE_DEMAND_TTL_MS / 1000)
  return `GATE_PRIORITY_PAUSE reason=${why} job=${String(jobKind ?? 'unknown')} demand=${demand.label} age=${age}s/${ttl}s; waiting for a remote gate placement`
}

/** Status line for an active (or absent) demand. */
export function formatGateDemandStatus(
  demand: GateDemand | null,
  now: number = Date.now(),
): string {
  if (!demand) return 'gate demand: none'
  const left = Math.max(0, Math.round((demand.ts + GATE_DEMAND_TTL_MS - now) / 1000))
  return `gate demand: ACTIVE (${demand.label}, expires in ${left}s): non-gate heavy admissions paused`
}
