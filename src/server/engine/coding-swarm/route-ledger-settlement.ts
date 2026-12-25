/**
 * Which posted wire anomalies the run's settled proves answer: each verdict (`confirmed` / operation-scoped
 * `not_applicable`) retires the anomalies in its scope. Fed solely by `proveDispositionOf`; a prove that settled nothing
 * (a gap, a refused actor, a transient failure) retires nothing. Also which status splits a route's sightings show
 * (`statusSplitsOf`).
 */
import { statusBucketOf } from './kovo-run-render.ts'
import { settlesOperation, type ProveDisposition } from './prove-rejection-disposition.ts'
import { sameOperation } from './route-ledger-operation.ts'
import { assertNever } from './seam-contracts.ts'
import type { RouteSighting, StatusSplitKind, WireAnomalyKind } from './swarm-route-ledger-types.ts'

/** The first sighting per status bucket (`2xx`, `4xx`, ...); a split when two or more. */
function firstPerBucket(sightings: readonly RouteSighting[]): RouteSighting[] {
  const byBucket = new Map<string, RouteSighting>()
  for (const s of sightings) {
    const bucket = statusBucketOf(s.status)
    if (!byBucket.has(bucket)) byBucket.set(bucket, s)
  }
  return [...byBucket.values()]
}

/** A route's status splits by whose answers differ (`StatusSplitKind`), each in sighting order. */
export function statusSplitsOf(
  sightings: readonly RouteSighting[],
): { readonly kind: StatusSplitKind; readonly split: RouteSighting[] }[] {
  const unauth = sightings.find(s => !s.authenticated)
  // The unauthenticated answer represents its own bucket, whoever drew that bucket first.
  const apart =
    unauth === undefined
      ? []
      : firstPerBucket([unauth, ...sightings]).sort(
          (a, b) => sightings.indexOf(a) - sightings.indexOf(b),
        )
  return [
    { kind: 'authentication_split' as const, split: apart },
    {
      kind: 'principal_split' as const,
      split: firstPerBucket(sightings.filter(s => s.authenticated)),
    },
  ].filter(({ split }) => split.length >= 2)
}

/**
 * Which settled verdicts retire an anomaly (and keep it from posting): `any_oracle`, a raw differential fact any
 * oracle's confirmation explains (one oracle's `not_applicable` says nothing about the others); `oracle`, an auto-matrix
 * wire leak only its own oracle's verdict answers; `never`, a host canary that crossed principals on the wire.
 */
export type AnomalyRetirement =
  | { readonly kind: 'any_oracle' }
  | { readonly kind: 'oracle'; readonly oracle: string }
  | { readonly kind: 'never' }
export const ANY_ORACLE: AnomalyRetirement = { kind: 'any_oracle' }
export const CANARY_WITNESS: AnomalyRetirement = { kind: 'never' }

/** The verdict one oracle settled an operation with (`settlesOperation`). */
type SettledVerdict = 'confirmed' | 'not_applicable'

function retiredBy(r: AnomalyRetirement, oracle: string, verdict: SettledVerdict): boolean {
  switch (r.kind) {
    case 'any_oracle':
      return verdict === 'confirmed'
    case 'oracle':
      return r.oracle === oracle
    case 'never':
      return false
    default:
      return assertNever(r, 'AnomalyRetirement')
  }
}

/** A handed-off anomaly's operation, its retirement scope, and whether a settled verdict retired it since. */
interface AnomalyState {
  readonly kind: WireAnomalyKind
  readonly route: string
  readonly retirement: AnomalyRetirement
  retired: boolean
}

/** Run-scoped settlement state of one `SwarmRouteLedger` (disposed with it). */
export class RouteLedgerSettlement {
  /** `METHOD /template` -> each oracle that settled it and its strongest verdict. */
  private readonly settledOps = new Map<string, Map<string, SettledVerdict>>()
  /** Every anomaly handed off, keyed `kind METHOD template` (one entry per kind and route). */
  private readonly anomalies = new Map<string, AnomalyState>()
  private readonly counter: (name: string) => void

  constructor(counter: (name: string) => void) {
    this.counter = counter
  }

  /** One settled prove: records its operation and retires every handed-off anomaly in its scope. */
  settle(d: ProveDisposition): void {
    if (d.operationKey === null || !settlesOperation(d)) return
    // `METHOD /template oracle` (`proveDispositionOf`): the template carries no space.
    const [method, template, ...rest] = d.operationKey.split(' ') as [string, string, ...string[]]
    const oracle = rest.join(' ')
    const verdict: SettledVerdict = d.kind === 'confirmed' ? 'confirmed' : 'not_applicable'
    const op = `${method} ${template}`
    const oracles = this.settledOps.get(op) ?? new Map<string, SettledVerdict>()
    this.settledOps.set(op, oracles)
    // A later confirmation still upgrades the same oracle's `not_applicable`; it is never downgraded.
    const known = oracles.get(oracle)
    if (known === verdict || known === 'confirmed') return
    oracles.set(oracle, verdict)
    for (const a of this.anomalies.values()) {
      if (a.retired || !sameOperation(op, a.route) || !retiredBy(a.retirement, oracle, verdict))
        continue
      a.retired = true
      this.counter(`wire_lead.retired.${a.kind}`)
    }
  }

  /** Whether an anomaly is new and no settled verdict in its scope already answered it (then it is recorded). */
  admit(kind: WireAnomalyKind, route: string, retirement: AnomalyRetirement): boolean {
    const key = `${kind} ${route}`
    if (this.anomalies.has(key)) return false
    const settled = [...this.settledOps].some(
      ([op, oracles]) =>
        sameOperation(op, route) && [...oracles].some(([o, v]) => retiredBy(retirement, o, v)),
    )
    if (settled) {
      this.counter('wire_lead.settled_before_post')
      return false
    }
    this.anomalies.set(key, { kind, route, retirement, retired: false })
    return true
  }
}
