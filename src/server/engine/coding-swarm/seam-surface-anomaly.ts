/**
 * The wire anomalies the run's surface shows (`RunSurfaceAdapter` finds them): what one is, which differentials an
 * operation's answers hold, which posted anomalies the run's settled proves answer, and the lead text of one. A verdict
 * (`confirmed` / operation-scoped `not_applicable`, fed solely by `proveDispositionOf`) retires the anomalies in its
 * scope; a prove that settled nothing (a gap, a refused actor, a transient failure) retires nothing.
 */
import type { OperationIdentity } from '../../core/coverage/operation-identity.ts'
import type { SurfaceAnswer } from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { operationPartsOf, type CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { statusBucketOf } from './kovo-run-render.ts'
import { settlesOperation, type ProveDisposition } from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'

export type WireAnomalyKind =
  | StatusSplitKind
  | 'multi_persona_write'
  | 'foreign_canary'
  | 'redirect_canary'
  | 'vertical_canary'
  | 'unexplored_template'

/**
 * Where an anomaly's wire evidence lives: an explore round (replayed `--from w<N>:r<M>`), the completing hop
 * of a differential when no explore round sent it (floor, proof round, direct send: no script to replay), or a browser capture line.
 */
export type WireAnomalyOrigin =
  | { readonly kind: 'round'; readonly workerId: string; readonly roundId: string }
  | { readonly kind: 'settled_hop'; readonly workerId: string; readonly roundId: string }
  | { readonly kind: 'browser'; readonly visit: string; readonly line: number }

/** The origin that served an operation; `target`: it is the run's own target. */
export interface ServingOrigin {
  readonly origin: CanonicalOrigin
  readonly target: boolean
}

/** One bound, unretired wire anomaly on one exact operation (raw wire values, never a verdict). */
export interface WireAnomaly {
  readonly kind: WireAnomalyKind
  readonly servedBy: ServingOrigin
  readonly route: CanonicalOperationKey
  /** Host fact-log exchange ids (browser: `<visit>#L<line>` capture refs) the anomaly rests on; never empty. */
  readonly exchangeIds: readonly string[]
  readonly origin: WireAnomalyOrigin
  /** Raw wire values: sightings with their attested auth tag, canary owners, redirect origin. */
  readonly detail: string
}

/**
 * Whose answers a status split sets apart, each its own fact and lead (one never consumes the other's):
 * `authentication_split`, an unauthenticated sighting against one in another status bucket; `principal_split`,
 * attested authenticated sightings only.
 */
export type StatusSplitKind = 'authentication_split' | 'principal_split'

export type RouteLedgerFactKind = StatusSplitKind | 'multi_persona_write'

/** The first sighting per status bucket (`2xx`, `4xx`, ...); a split when two or more. */
function firstPerBucket(sightings: readonly SurfaceAnswer[]): SurfaceAnswer[] {
  const byBucket = new Map<string, SurfaceAnswer>()
  for (const s of sightings) {
    const bucket = statusBucketOf(s.status)
    if (!byBucket.has(bucket)) byBucket.set(bucket, s)
  }
  return [...byBucket.values()]
}

/** A route's status splits by whose answers differ (`StatusSplitKind`), each in sighting order. */
function statusSplitsOf(
  sightings: readonly SurfaceAnswer[],
): { readonly kind: StatusSplitKind; readonly split: SurfaceAnswer[] }[] {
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
 * oracle's confirmation explains (one oracle's `not_applicable` says nothing about the
 * others); `never`, a host canary that crossed principals on the wire.
 */
export type AnomalyRetirement = { readonly kind: 'any_oracle' } | { readonly kind: 'never' }
export const ANY_ORACLE: AnomalyRetirement = { kind: 'any_oracle' }
export const CANARY_WITNESS: AnomalyRetirement = { kind: 'never' }

/** The verdict one oracle settled an operation with (`settlesOperation`). */
type SettledVerdict = 'confirmed' | 'not_applicable'

function retiredBy(r: AnomalyRetirement, verdict: SettledVerdict): boolean {
  switch (r.kind) {
    case 'any_oracle':
      return verdict === 'confirmed'
    case 'never':
      return false
    default:
      return assertNever(r, 'AnomalyRetirement')
  }
}

/** One operation on one origin, as an anomaly or a settled verdict names it. */
interface PlacedOperation {
  readonly origin: CanonicalOrigin
  readonly route: CanonicalOperationKey
}

const anomalyKeyOf = (kind: WireAnomalyKind, at: PlacedOperation): string =>
  `${kind} ${at.origin} ${at.route}`

/** Whether two placed operations are one: origin, method, dispatch and protocol op exact, templates matching. */
function sameOperation(a: PlacedOperation, b: PlacedOperation): boolean {
  const [x, y] = [operationPartsOf(a.route), operationPartsOf(b.route)]
  return (
    x.opId === y.opId &&
    x.dispatch === y.dispatch &&
    operationMatchesLeadRoute(a, { origin: b.origin, operationKey: b.route })
  )
}

/** A handed-off anomaly's operation, its retirement scope, and whether a settled verdict retired it since. */
interface AnomalyState {
  readonly kind: WireAnomalyKind
  readonly at: PlacedOperation
  readonly retirement: AnomalyRetirement
  retired: boolean
}

/** Run-scoped settlement state of one `RunSurfaceAdapter` (disposed with it). */
export class RouteLedgerSettlement {
  /** `<origin> METHOD /template` -> each oracle that settled it and its strongest verdict. */
  private readonly settledOps = new Map<
    string,
    { readonly at: PlacedOperation; readonly oracles: Map<string, SettledVerdict> }
  >()
  /** Every anomaly handed off, keyed `kind <origin> METHOD template` (one entry per kind and operation). */
  private readonly anomalies = new Map<string, AnomalyState>()
  private readonly counter: (name: string) => void
  private readonly target: CanonicalOrigin

  /** `target`: the origin of a verdict whose probe attests none (a bare `--op "METHOD /path"` names the target). */
  constructor(target: CanonicalOrigin, counter: (name: string) => void) {
    this.target = target
    this.counter = counter
  }

  /** One settled prove: records its operation and retires every handed-off anomaly in its scope. */
  settle(d: ProveDisposition): void {
    const { operation: route, oracle } = d
    if (route === null || !settlesOperation(d)) return
    const at = { origin: d.origin ?? this.target, route }
    const key = `${at.origin} ${route}`
    const verdict: SettledVerdict = d.kind === 'confirmed' ? 'confirmed' : 'not_applicable'
    const { oracles } = this.settledOps.get(key) ?? { oracles: new Map<string, SettledVerdict>() }
    this.settledOps.set(key, { at, oracles })
    // A later confirmation still upgrades the same oracle's `not_applicable`; it is never downgraded.
    const known = oracles.get(oracle)
    if (known === verdict || known === 'confirmed') return
    oracles.set(oracle, verdict)
    for (const a of this.anomalies.values()) {
      if (a.retired || !sameOperation(at, a.at) || !retiredBy(a.retirement, verdict)) continue
      a.retired = true
      this.counter(`wire_lead.retired.${a.kind}`)
    }
  }

  /** Whether this anomaly was already handed off. */
  holds(kind: WireAnomalyKind, at: PlacedOperation): boolean {
    return this.anomalies.has(anomalyKeyOf(kind, at))
  }

  /** Whether an anomaly is new and no settled verdict in its scope already answered it (then it is recorded). */
  admit(kind: WireAnomalyKind, at: PlacedOperation, retirement: AnomalyRetirement): boolean {
    const key = anomalyKeyOf(kind, at)
    if (this.anomalies.has(key)) return false
    const settled = [...this.settledOps.values()].some(
      s => sameOperation(s.at, at) && [...s.oracles.values()].some(v => retiredBy(retirement, v)),
    )
    if (settled) {
      this.counter('wire_lead.settled_before_post')
      return false
    }
    this.anomalies.set(key, { kind, at, retirement, retired: false })
    return true
  }
}

/** The `2xx` answers of a state-changing operation when two or more personas drew one (`null` otherwise). */
function multiPersonaWritesOf(
  { operation }: OperationIdentity,
  answers: readonly SurfaceAnswer[],
  personaCount: number,
): SurfaceAnswer[] | null {
  if (personaCount < 2 || !isStateChangingMethod(operation.method)) return null
  const writes = answers.filter(s => statusBucketOf(s.status) === '2xx')
  return new Set(writes.map(s => s.persona)).size >= 2 ? writes : null
}

/** Every differential an operation's answers hold, each with the answers it rests on. */
export function differentialsOf(
  identity: OperationIdentity,
  answers: readonly SurfaceAnswer[],
  personaCount: number,
): { readonly kind: RouteLedgerFactKind; readonly sightings: readonly SurfaceAnswer[] }[] {
  const writes = multiPersonaWritesOf(identity, answers, personaCount)
  return [
    ...statusSplitsOf(answers).map(({ kind, split }) => ({ kind, sightings: split })),
    ...(writes === null ? [] : [{ kind: 'multi_persona_write' as const, sightings: writes }]),
  ]
}

/** `persona:auth|unauth status worker:round ex=<id>`: one sighting with its attested auth tag. */
export function renderSighting(s: SurfaceAnswer): string {
  const auth = s.authenticated ? 'auth' : 'unauth'
  const to = s.locationTemplate === null ? '' : ` -> ${s.locationTemplate}`
  return `${s.persona}:${auth} ${s.status}${to} ${s.workerId}:${s.roundId} ex=${s.exchangeId}`
}

/**
 * The host-authored board lead text of one anomaly: kind, route, serving origin, raw detail, the exchange ids it rests on
 * and where it was seen: the replay handle (`--from w<N>:r<M>`), the completing hop's lane, or the browser capture line.
 */
export function renderWireAnomaly(a: WireAnomaly): string {
  const head =
    `[wire_fact ${a.kind}] ${a.route} · origin=${a.servedBy.origin} · ${a.detail} · ` +
    `exchanges=${a.exchangeIds.join(',')}`
  switch (a.origin.kind) {
    case 'round':
      return `${head} · round ${a.origin.workerId}:${a.origin.roundId} · a proof replays it with --from ${a.origin.workerId}:${a.origin.roundId}`
    case 'settled_hop':
      return `${head} · completed by a hop sent by ${a.origin.workerId}:${a.origin.roundId} (no explore script to replay)`
    case 'browser':
      return `${head} · capture ${a.origin.visit}#L${a.origin.line} (never sent by an explore round)`
    default:
      return assertNever(a.origin, 'WireAnomalyOrigin')
  }
}
