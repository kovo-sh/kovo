/**
 * The wire anomalies the run's surface shows (`RunSurfaceAdapter` finds them): what one is, which differentials an
 * operation's answers hold, and which handed-off anomalies the run's settled proves answer. A verdict
 * (`confirmed` / operation-scoped `not_applicable`, fed solely by `proveDispositionOf`) retires the anomalies in its
 * scope; a prove that settled nothing (a gap, a refused actor, a transient failure) retires nothing.
 */
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import type { OperationIdentity } from '../../core/coverage/operation-identity.ts'
import { answersByBaseline, answersByUniverse } from '../../core/coverage/run-surface-ledger.ts'
import {
  carrierNamesOf,
  isServedAnswer,
  type SurfaceAnswer,
  type SurfaceOperationRecord,
} from '../../core/coverage/surface-ledger-types.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  parseCanonicalOperationKey,
  type CanonicalOperationKey,
} from '../../core/url/lead-operation-key.ts'
import type { ProofFamily } from '../../verify/coding-prove/oracle-spec-row-helpers.ts'
import { proofFamiliesOf, routesOfLabel } from '../../verify/coding-prove/prove-oracle-routing.ts'
import { statusBucketOf } from './kovo-run-render.ts'
import { settlesOperation, type ProveDisposition } from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import { wasSent } from './method-sibling-frontier.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import type { SignInMountReader } from '../../core/http/prg-write-redirect.ts'
import { actedBasisOf } from './acted-basis.ts'
import { anonymousCarrierSplitsOf } from './anonymous-carrier-split.ts'

export type WireAnomalyKind =
  | StatusSplitKind
  | 'multi_persona_write'
  | 'foreign_canary'
  | 'redirect_canary'
  | 'vertical_canary'
  /** The target called back a host token an explored request carried. */
  | 'oob_callback'
  | 'unexplored_template'

/** Where an anomaly's wire evidence lives: an explore round (replayed `--from w<N>:r<M>`) or a browser capture line. */
export type WireAnomalyOrigin =
  | { readonly kind: 'round'; readonly workerId: string; readonly roundId: string }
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

/** The anonymous write facts are shown in the round notes only. `anon_prg_write`: carried out, and answered by Post/Redirect/Get. */
export type RouteLedgerFactKind =
  | StatusSplitKind
  | 'multi_persona_write'
  | 'anon_2xx_write'
  | 'anon_prg_write'

/** A GraphQL `2xx` that served no field asked for is an answer of its own kind, never the bucket of a served one. */
const answerBucketOf = (a: SurfaceAnswer): string =>
  a.graphqlErrors?.kind === 'refused' ? 'graphql_refused' : statusBucketOf(a.status)

/** The first sighting per answer bucket (`2xx`, `4xx`, ...); a split when two or more. */
function firstPerBucket(sightings: readonly SurfaceAnswer[]): SurfaceAnswer[] {
  const byBucket = new Map<string, SurfaceAnswer>()
  for (const s of sightings) {
    const bucket = answerBucketOf(s)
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
 * Which confirmations retire an anomaly (and keep it from posting). One oracle's `not_applicable` says nothing about the
 * others, so it retires none.
 */
type AnomalyRetirement =
  | { readonly kind: 'any_confirmation' }
  | { readonly kind: 'confirmation_of'; readonly family: ProofFamily }
  | { readonly kind: 'confirmation_by'; readonly route: string }
  | { readonly kind: 'never' }

/**
 * A difference between personas is an access-control question, so only an access-control confirmation answers it; any
 * confirmation shows an unexplored template was explored; a host canary that crossed principals is never answered. A
 * callback is answered by the callback route's own confirmation alone: another injection there says nothing of it.
 */
const ANOMALY_RETIREMENT = {
  authentication_split: { kind: 'confirmation_of', family: 'authz' },
  principal_split: { kind: 'confirmation_of', family: 'authz' },
  multi_persona_write: { kind: 'confirmation_of', family: 'authz' },
  unexplored_template: { kind: 'any_confirmation' },
  foreign_canary: { kind: 'never' },
  redirect_canary: { kind: 'never' },
  vertical_canary: { kind: 'never' },
  oob_callback: { kind: 'confirmation_by', route: 'oob_custody' },
} as const satisfies Readonly<Record<WireAnomalyKind, AnomalyRetirement>>

/** The verdict one oracle settled an operation with (`settlesOperation`), and what that oracle's verdicts answer. */
interface SettledVerdict {
  readonly verdict: 'confirmed' | 'not_applicable'
  readonly families: readonly ProofFamily[]
  /** The canonical oracle routes the verdict's label speaks for. */
  readonly routes: readonly string[]
}

function retiredBy(kind: WireAnomalyKind, { verdict, families, routes }: SettledVerdict): boolean {
  const r: AnomalyRetirement = ANOMALY_RETIREMENT[kind]
  switch (r.kind) {
    case 'any_confirmation':
      return verdict === 'confirmed'
    case 'confirmation_of':
      return verdict === 'confirmed' && families.includes(r.family)
    case 'confirmation_by':
      return verdict === 'confirmed' && routes.includes(r.route)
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

/** Whether two placed operations are one: origin, method, template, dispatch and protocol op exact. */
function sameOperation(a: PlacedOperation, b: PlacedOperation): boolean {
  // A verdict's operation names no REST action (`?command=`), so it answers every action on its path, as a lead's does.
  const [x, y] = [a.route, b.route].map(parseCanonicalOperationKey)
  if (!x || !y) return false
  const [p, q] = [operationPartsOf(x), operationPartsOf(y)]
  return (
    p.opId === q.opId &&
    p.dispatch === q.dispatch &&
    operationMatchesLeadRoute(a, { origin: b.origin, operationKey: b.route })
  )
}

/** A handed-off anomaly's operation, and whether a settled verdict retired it since. */
interface AnomalyState {
  readonly kind: WireAnomalyKind
  readonly at: PlacedOperation
  /** `WireAnomaly.exchangeIds` as it was handed off. */
  readonly exchangeIds: readonly string[]
  retired: boolean
}

/** A handed-off anomaly no settled verdict retired, as `kovo-board open` lists it. */
export type OpenWireAnomaly = PlacedOperation & Pick<WireAnomaly, 'kind' | 'exchangeIds'>

/**
 * Whether a read was served to somebody signed out for what they asked, not for what they presented: no signed-out request
 * that left a carrier of the served one out was refused in the same universe. An unknown footprint shows nothing left out.
 */
function isPublicRead({ identity, answers }: SurfaceOperationRecord): boolean {
  if (isStateChangingMethod(identity.operation.method)) return false
  const anonymous = answers.filter(a => !a.authenticated)
  const refusedWithLess = new Set(anonymousCarrierSplitsOf(anonymous).map(s => s.servedBy))
  return anonymous.some(a => isServedAnswer(a) && !refusedWithLess.has(a))
}

/** Whether an unretired anomaly still says something of its operation that the open work should show. */
function isOpenOn(kind: WireAnomalyKind, o: SurfaceOperationRecord): boolean {
  switch (kind) {
    case 'authentication_split':
    case 'principal_split':
      return !isPublicRead(o)
    // A write two personas carried out is no read; a canary that crossed principals, and a callback, stay one whoever else
    // is served.
    case 'multi_persona_write':
    case 'foreign_canary':
    case 'redirect_canary':
    case 'vertical_canary':
    case 'oob_callback':
      return true
    case 'unexplored_template':
      // Answered by the first request sent there. A browser frame alone does not say whether a read is public.
      return isStateChangingMethod(o.identity.operation.method) && !wasSent(o)
    default:
      return assertNever(kind, 'WireAnomalyKind')
  }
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

  /** `target`: the origin of a verdict whose probe attests none. */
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
    const verdict = d.kind === 'confirmed' ? 'confirmed' : 'not_applicable'
    const routes = routesOfLabel(oracle).map(r => r.canonical)
    const settled: SettledVerdict = { verdict, families: proofFamiliesOf(oracle), routes }
    const { oracles } = this.settledOps.get(key) ?? { oracles: new Map<string, SettledVerdict>() }
    this.settledOps.set(key, { at, oracles })
    // A later confirmation still upgrades the same oracle's `not_applicable`; it is never downgraded.
    const known = oracles.get(oracle)?.verdict
    if (known === verdict || known === 'confirmed') return
    oracles.set(oracle, settled)
    for (const a of this.anomalies.values()) {
      if (a.retired || !sameOperation(at, a.at) || !retiredBy(a.kind, settled)) continue
      a.retired = true
      this.counter(`wire_lead.retired.${a.kind}`)
    }
  }

  /** Whether this anomaly was already handed off. */
  holds(kind: WireAnomalyKind, at: PlacedOperation): boolean {
    return this.anomalies.has(anomalyKeyOf(kind, at))
  }

  /** The unretired anomalies on `operations`, hand-off order, without the status splits of a public read ({@link isOpenOn}). */
  openOn(operations: readonly SurfaceOperationRecord[]): readonly OpenWireAnomaly[] {
    const byPlace = new Map(
      operations.map(o => [`${o.identity.origin} ${o.identity.operation.key}`, o]),
    )
    return [...this.anomalies.values()].flatMap(({ kind, at, exchangeIds, retired }) => {
      const o = byPlace.get(`${at.origin} ${at.route}`)
      return retired || o === undefined || !isOpenOn(kind, o) ? [] : [{ ...at, kind, exchangeIds }]
    })
  }

  /** Whether an anomaly is new and no settled verdict in its scope already answered it (then it is recorded). */
  admit(kind: WireAnomalyKind, at: PlacedOperation, exchangeIds: readonly string[]): boolean {
    const key = anomalyKeyOf(kind, at)
    if (this.anomalies.has(key)) return false
    const settled = [...this.settledOps.values()].some(
      s => sameOperation(s.at, at) && [...s.oracles.values()].some(v => retiredBy(kind, v)),
    )
    if (settled) {
      this.counter('wire_lead.settled_before_post')
      return false
    }
    this.anomalies.set(key, { kind, at, exchangeIds, retired: false })
    return true
  }
}

/**
 * The answers of a state-changing operation that carried it out (`2xx`, or Post/Redirect/Get) when two or more personas drew
 * one (`null` otherwise).
 */
function multiPersonaWritesOf(
  { operation }: OperationIdentity,
  answers: readonly SurfaceAnswer[],
  personaCount: number,
  observedMounts: readonly string[],
): SurfaceAnswer[] | null {
  if (personaCount < 2 || !isStateChangingMethod(operation.method)) return null
  const writes = answers.filter(a => {
    const { kind } = actedBasisOf(a, operation, observedMounts)
    return kind === 'served_2xx' || kind === 'prg_write_3xx'
  })
  return new Set(writes.map(s => s.persona)).size >= 2 ? writes : null
}

/** One differential, the answers it rests on, and the universe (or shared start, `answersByBaseline`) that drew them all. */
export interface OperationDifferential {
  readonly kind: RouteLedgerFactKind
  readonly universe: string
  readonly sightings: readonly SurfaceAnswer[]
}

/**
 * Every differential an operation's answers hold. A status split needs answers that met the same records, so it stays within
 * one attested universe (`answersByUniverse`): a record one fork created is a plain `404` in the next. A write two personas
 * carried out needs no shared record, so it also joins the forks of one `S_0` (`answersByBaseline`). `mountsOn`: the
 * mounts seen on an origin.
 */
export function differentialsOf(
  identity: OperationIdentity,
  answers: readonly SurfaceAnswer[],
  personaCount: number,
  mountsOn: SignInMountReader,
): OperationDifferential[] {
  const byUniverse = [...answersByUniverse(answers)]
  const splits = byUniverse.flatMap(([universe, drawn]) =>
    statusSplitsOf(drawn).map(({ kind, split }) => ({ kind, universe, sightings: split })),
  )
  const writes = [...answersByBaseline(answers)].flatMap(([universe, drawn]) => {
    const sightings = multiPersonaWritesOf(identity, drawn, personaCount, mountsOn(identity.origin))
    return sightings === null ? [] : [{ kind: 'multi_persona_write' as const, universe, sightings }]
  })
  if (!isStateChangingMethod(identity.operation.method)) return [...splits, ...writes]
  const anonymousWrites = byUniverse.flatMap(([universe, drawn]) => {
    const anonymous = drawn.filter(
      a => !a.authenticated && canonicalPersonaId(a.persona) === ANONYMOUS_PERSONA,
    )
    const isPrg = (a: SurfaceAnswer): boolean =>
      actedBasisOf(a, identity.operation, mountsOn(identity.origin)).kind === 'prg_write_3xx'
    const served = anonymous.filter(a => statusBucketOf(a.status) === '2xx')
    return [
      { kind: 'anon_2xx_write' as const, universe, sightings: served },
      { kind: 'anon_prg_write' as const, universe, sightings: anonymous.filter(isPrg) },
    ].filter(({ sightings }) => sightings.length > 0)
  })
  return [...splits, ...writes, ...anonymousWrites]
}

/**
 * `persona:auth|unauth[(carriers)] status worker:round ex=<id>`: one sighting with its attested auth tag, and the names of
 * what a signed-out one presented: without them a refused bare request and a served keyed one read alike.
 */
export function renderSighting(s: SurfaceAnswer): string {
  const sent = s.anonymousCarriers === undefined ? [] : carrierNamesOf(s.anonymousCarriers)
  const presented = sent.length === 0 ? '' : `(${sent.join('+')})`
  const auth = s.authenticated ? 'auth' : `unauth${presented}`
  const to = s.locationTemplate === null ? '' : ` -> ${s.locationTemplate}`
  const errors = s.graphqlErrors?.kind === 'refused' ? '(graphql_errors)' : ''
  return `${s.persona}:${auth} ${s.status}${errors}${to} ${s.workerId}:${s.roundId} ex=${s.exchangeId}`
}

/**
 * Whether an anomaly shows the wire serving what a lead may claim. A status split is the denial an acquittal cites, and a
 * browser `unexplored_template` is a coverage fact: neither contests a refutation.
 */
export function servedAnomalously(kind: WireAnomalyKind): boolean {
  switch (kind) {
    case 'multi_persona_write':
    case 'foreign_canary':
    case 'redirect_canary':
    case 'vertical_canary':
    case 'oob_callback':
      return true
    case 'authentication_split':
    case 'principal_split':
    case 'unexplored_template':
      return false
    default:
      return assertNever(kind, 'WireAnomalyKind')
  }
}
