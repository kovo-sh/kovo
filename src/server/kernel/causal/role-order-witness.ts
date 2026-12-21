/**
 * C108-W0-K2: the wire `RoleOrderWitness` (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). A role order between two same-tenant personas is never read off a role NAME: it is discharged from
 * sealed wire arms on one view, judged by the obligation IR plus the evaluator's credited readings.
 *  - `global_capability_dominance`: a separating pair (one exact request: the superior served, the actor forbidden)
 *    plus FULL coverage: every arm of the complete ledger the actor was not forbidden on (any status: a `204`, a
 *    redirect or a validation error still shows the capability; the probe's class included) is paired with the
 *    superior on the same exact request, never forbidden and served wherever the actor was. Two disjoint (horizontal)
 *    roles each hold a capability the other lacks, so neither covers the other and neither orders.
 *  - `scoped_capability_dominance`: the separating pair on one attested object (same minter, same id), and the actor's
 *    served probe on that object with the superior served the probe's exact request too.
 *  - `equal_tier_peer`: both personas served their OWN distinct attested objects (each minted on the wire by that
 *    persona) through one operation (one origin, request plane and object-elided `operation` key, so un-templated ids
 *    still compare), and both forbidden the same exact request on a third object neither minted. Every field is
 *    mandatory: absent evidence never implies a peer.
 * Identity is the host-attested persona, never credential bytes (a rotated session or a second origin of the same
 * persona is still that persona). R3-05: the ledger must be complete with every witness arm in it; no foreign write
 * may land anywhere inside the witness span (a role change between the separating pair and the probe never orders);
 * a persona not forbidden on a request it was forbidden on (or the superior forbidden on its separating request)
 * contradicts the witness; a credentialed arm whose persona the host cannot attest fails closed (an anonymous arm is
 * never the actor's).
 *
 * DJ-SDR S2: a dominance witness names its separating denial's basis (`actorDeniedBasis`): a wire `403`
 * (`port.forbidden`, the only reading coverage ever treats as a denial) or a `soft_200` refusal the port proves with the
 * view-bound, probe-bounded soft-denial differential replayed by the superior's served arm. Wherever an arm stands as
 * served (probe, superior coverage, a span mirror's actor, a peer's own object) it must be `admitted`: served AND
 * never a soft refusal template (`softTemplated`), and a soft refusal on a repeat of served bytes flips the persona.
 */
import type { AttestedObjectId, AttestedTenantId, RoleOrderProof } from '../../../shared/brands.ts'
import type { SoftDenialUnprovenCode } from '../support/rbac-wire-soft-denial.ts'
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { ObligationUnsat, ObligationView } from '../primitives/obligation-types.ts'

/** The arm identity this leaf needs (a sealed `CustodyArm` satisfies it structurally). */
export interface RoleOrderArm {
  readonly fact: { readonly exchangeId: string }
}
/** An actor arm the actor was not forbidden on, and the superior's arm on the same exact request. */
export interface CoveragePair<A> {
  readonly actor: A
  readonly superior: A
}
/** How the actor's separating arm denied it: a wire `403`, or a proven soft-200 refusal template. */
export type ActorDeniedBasis = 'wire_403' | 'soft_200'
export type RoleOrderWitness<A> =
  | {
      readonly kind: 'global_capability_dominance'
      readonly probe: A
      readonly superiorServed: A
      readonly actorDenied: A
      readonly actorDeniedBasis: ActorDeniedBasis
      readonly coverage: readonly CoveragePair<A>[]
    }
  | {
      readonly kind: 'scoped_capability_dominance'
      readonly probe: A
      /** The superior served the probe's exact request. */
      readonly superiorProbe: A
      readonly superiorServed: A
      readonly actorDenied: A
      readonly actorDeniedBasis: ActorDeniedBasis
    }
  | {
      readonly kind: 'equal_tier_peer'
      readonly actorOwnServed: A
      readonly peerOwnServed: A
      readonly actorThirdDenied: A
      readonly peerThirdDenied: A
    }
export type RoleOrderWitnessKind = RoleOrderWitness<RoleOrderArm>['kind']

/** The port's soft-200 reading of a separating arm (the soft-denial differential's own verdict, arms resolved). */
export type SoftDenialReading<A> =
  | {
      readonly kind: 'soft_denied'
      readonly skeleton: string
      readonly corroborating: readonly A[]
    }
  | { readonly kind: 'not_soft'; readonly code: SoftDenialUnprovenCode }

/** Sealed readings the evaluator builds from its fact projection (no reading defaults to a positive). */
export interface RoleOrderPort<A extends RoleOrderArm> {
  readonly view: ObligationView
  /** A wire-credited `2xx` with a substantive wire body. */
  readonly served: (arm: A) => boolean
  /**
   * A wire-credited AUTHORIZATION denial (`403` / typed). Never a `401`: an expired or revoked session is no capability
   * verdict. Never a soft-200 refusal either: coverage reads only this as a denial.
   */
  readonly forbidden: (arm: A) => boolean
  /**
   * DJ-SDR S2: whether `actorDenied` is a proven soft-200 refusal on the view, replayed by exactly `superiorServed`,
   * every corroborating arm strictly before `probe` (the probe never corroborates its own order).
   */
  readonly separatingSoftForbidden: (
    actorDenied: A,
    superiorServed: A,
    probe: A,
  ) => SoftDenialReading<A>
  /** Whether the arm's 2xx carries a proven soft refusal template (it is then never served for any obligation). */
  readonly softTemplated: (arm: A) => boolean
  /** Exact wire-order query pairs and raw body bytes as one comparable key. */
  readonly requestBytes: (
    arm: A,
  ) => { readonly kind: 'bytes'; readonly key: string } | { readonly kind: 'unobserved' }
  /**
   * The object the request addresses and the arm whose wire response minted it (`unbound`: an alias / self-id the host
   * never attested). The minter's persona is the object's owner.
   */
  readonly objectId: (
    arm: A,
  ) =>
    | { readonly kind: 'bound'; readonly id: AttestedObjectId; readonly minter: A }
    | { readonly kind: 'unbound' }
  /**
   * The request's operation with the object it addresses elided, as one comparable key (WRU-K2): two requests to one
   * handler on different objects share it, so `equal_tier_peer` compares own / third objects whose ids a route
   * template never generalizes. `unobserved`: never the same operation as anything.
   */
  readonly operation: (
    arm: A,
  ) => { readonly kind: 'key'; readonly key: string } | { readonly kind: 'unobserved' }
  /** The sender's persona from host login custody (stable across session rotation and origins). */
  readonly persona: (
    arm: A,
  ) => { readonly kind: 'attested'; readonly id: string } | { readonly kind: 'unattested' }
  /** The sender's tenant from host persona / login custody. */
  readonly tenant: (
    arm: A,
  ) =>
    | { readonly kind: 'attested'; readonly id: AttestedTenantId }
    | { readonly kind: 'unattested' }
  /** The request's credential plane: recorded with a credential, recorded without one, or not recorded. */
  readonly credential: (
    arm: A,
  ) =>
    | { readonly kind: 'credentialed' }
    | { readonly kind: 'anonymous' }
    | { readonly kind: 'unrecorded' }
  /** Every sealed arm of the view (`truncated`: coverage and contradiction cannot be judged). */
  readonly ledger:
    | { readonly kind: 'complete'; readonly arms: readonly A[] }
    | { readonly kind: 'truncated' }
  /** Host exchange ids of every recorded write. */
  readonly writes: readonly string[]
}

export type RoleOrderReject =
  | 'ledger_truncated'
  | 'arm_outside_ledger'
  | 'tenant_unattested'
  | 'principals_cross_tenant'
  | 'persona_unattested'
  | 'personas_not_distinct'
  | 'persona_mismatch'
  | 'request_bytes_differ'
  | 'operation_differs'
  | 'superior_not_served'
  | 'actor_not_denied'
  | 'probe_not_served'
  | 'coverage_actor_forbidden'
  | 'coverage_superior_weaker'
  | 'probe_uncovered'
  | 'coverage_gap'
  | 'ledger_principal_unobserved'
  | 'actor_served_on_denied_request'
  | 'peer_served_on_denied_request'
  | 'superior_denied_on_served_request'
  | 'own_not_served'
  | 'third_not_denied'
  | 'object_unbound'
  | 'objects_not_distinct'
  | 'own_object_foreign'
  | 'third_object_not_foreign'
  | 'probe_outside_scope'
  | 'window_unordered'
  | 'window_intruded'
export type RoleOrderMiss =
  | { readonly kind: 'obligation'; readonly unsat: ObligationUnsat<string> }
  | { readonly kind: 'primitive'; readonly reason: RoleOrderReject }
  | { readonly kind: 'soft_denial'; readonly code: SoftDenialUnprovenCode }
export type RoleOrderResult<K extends RoleOrderWitnessKind> =
  | { readonly ok: true; readonly kind: K; readonly proof: RoleOrderProof<K> }
  | { readonly ok: false; readonly kind: K; readonly miss: RoleOrderMiss }

const REQUEST = ['origin', 'operation', 'object', 'requestPlane'] as const
/** One exact request sent under two contrasted credentials, both arms whole. */
const SAME_REQUEST = all(
  need({ kind: 'same', a: 'x', b: 'y', axis: REQUEST }, 'role_order_request_unbound'),
  need(
    { kind: 'neg_control', a: 'x', ctrl: 'y', dimension: 'principal' },
    'role_order_principal_not_contrasted',
  ),
  need({ kind: 'whole', a: 'x' }, 'role_order_arm_not_whole'),
  need({ kind: 'whole', a: 'y' }, 'role_order_arm_not_whole'),
)
const SAME_OPERATION = need(
  { kind: 'same', a: 'x', b: 'y', axis: ['origin', 'operation', 'requestPlane'] },
  'role_order_operation_unbound',
)
/** One origin and request plane (the operation itself is the port's object-elided `operation` key). */
const SAME_SURFACE = need(
  { kind: 'same', a: 'x', b: 'y', axis: ['origin', 'requestPlane'] },
  'role_order_operation_unbound',
)
const SAME_OBJECT = need(
  { kind: 'same', a: 'x', b: 'y', axis: ['origin', 'object'] },
  'role_order_object_unbound',
)
const QUIET_XY = all(
  need({ kind: 'before', a: 'x', b: 'y' }, 'role_order_unordered'),
  quiet('x', 'y', 'w', 'role_order_window_intruded'),
)
type Spec = typeof SAME_REQUEST | typeof SAME_OPERATION | typeof SAME_OBJECT | typeof SAME_SURFACE

/** Thrown inside one judgement only, never across the kernel boundary. */
class Reject {
  readonly miss: RoleOrderMiss
  constructor(miss: RoleOrderMiss) {
    this.miss = miss
  }
}
const fail = (reason: RoleOrderReject): never => {
  throw new Reject({ kind: 'primitive', reason })
}
const id = (arm: RoleOrderArm): string => arm.fact.exchangeId
/** Served on the wire AND never a soft refusal template. */
const admitted = <A extends RoleOrderArm>(port: RoleOrderPort<A>, x: A): boolean =>
  port.served(x) && !port.softTemplated(x)
/** A superior-side arm that contradicts a serve: a wire `403` or a soft refusal template. */
const deniedEither = <A extends RoleOrderArm>(port: RoleOrderPort<A>, x: A): boolean =>
  port.forbidden(x) || port.softTemplated(x)

function judge<A extends RoleOrderArm>(port: RoleOrderPort<A>, spec: Spec, x: A, y: A): void {
  const r = evaluateObligationTree(spec, port.view, { arms: { x: id(x), y: id(y) }, groups: {} })
  if (!r.ok) throw new Reject({ kind: 'obligation', unsat: r })
}
const holds = <A extends RoleOrderArm>(port: RoleOrderPort<A>, spec: Spec, x: A, y: A): boolean =>
  evaluateObligationTree(spec, port.view, { arms: { x: id(x), y: id(y) }, groups: {} }).ok

/** One exact request (bytes included) under two contrasted credentials. */
function sameRequest<A extends RoleOrderArm>(port: RoleOrderPort<A>, x: A, y: A): void {
  judge(port, SAME_REQUEST, x, y)
  const [bx, by] = [port.requestBytes(x), port.requestBytes(y)]
  if (bx.kind !== 'bytes' || by.kind !== 'bytes' || bx.key !== by.key) fail('request_bytes_differ')
}

function sameTenant<A extends RoleOrderArm>(port: RoleOrderPort<A>, arms: readonly A[]): void {
  const ids = new Set<string>()
  for (const a of arms) {
    const t = port.tenant(a)
    if (t.kind !== 'attested') return fail('tenant_unattested')
    ids.add(t.id)
  }
  if (ids.size !== 1) fail('principals_cross_tenant')
}

/** Whether the host attests `x` was sent as `anchor`'s persona, as another persona, or cannot tell. */
function relation<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  anchor: A,
  x: A,
): 'same' | 'other' | 'unknown' {
  const [a, b] = [port.persona(anchor), port.persona(x)]
  if (a.kind !== 'attested' || b.kind !== 'attested') return 'unknown'
  return a.id === b.id ? 'same' : 'other'
}
function samePersona<A extends RoleOrderArm>(port: RoleOrderPort<A>, anchor: A, x: A): void {
  const r = relation(port, anchor, x)
  if (r === 'unknown') fail('persona_unattested')
  if (r === 'other') fail('persona_mismatch')
}
function distinctPersonas<A extends RoleOrderArm>(port: RoleOrderPort<A>, a: A, b: A): void {
  const r = relation(port, a, b)
  if (r === 'unknown') fail('persona_unattested')
  if (r === 'same') fail('personas_not_distinct')
}

/** Ledger arms sent as `anchor`'s persona (a credentialed / unrecorded arm of no attested persona fails closed). */
function personaArms<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  ledger: readonly A[],
  anchor: A,
): A[] {
  if (port.persona(anchor).kind !== 'attested') return fail('persona_unattested')
  return ledger.filter(x => {
    const r = relation(port, anchor, x)
    if (r !== 'unknown') return r === 'same'
    return port.credential(x).kind === 'anonymous' ? false : fail('ledger_principal_unobserved')
  })
}

/**
 * No other arm of the persona with a contradicting outcome (`flips`) repeats the exact request (flaky authorization
 * never orders). Unreadable request bytes count as a repeat.
 */
function neverFlips<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  mine: readonly A[],
  request: A,
  flips: (arm: A) => boolean,
  reason: RoleOrderReject,
): void {
  const key = port.requestBytes(request)
  for (const x of mine) {
    if (id(x) === id(request) || !flips(x)) continue
    const bx = port.requestBytes(x)
    const sameBytes = bx.kind !== 'bytes' || key.kind !== 'bytes' || bx.key === key.key
    if (
      sameBytes &&
      holds(port, SAME_OPERATION, x, request) &&
      holds(port, SAME_OBJECT, x, request)
    )
      fail(reason)
  }
}

function completeLedger<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  arms: readonly A[],
): readonly A[] {
  if (port.ledger.kind !== 'complete') return fail('ledger_truncated')
  const sealed = new Set(port.ledger.arms.map(id))
  if (!arms.every(a => sealed.has(id(a)))) fail('arm_outside_ledger')
  return port.ledger.arms
}

/** A superior-side witness arm and the actor's arm on the same exact request. */
interface Mirror<A> {
  readonly actor: A
  readonly superior: A
}

/**
 * No host-recorded write other than the witness's own arms lands anywhere between the earliest and the latest witness
 * arm (the host must order one strict first and last arm, else the span fails closed). A superior-side witness write is
 * itself a state change (a role grant to the actor orders nothing after it): it must close the span unless the actor
 * was already served that exact request before it.
 */
function quietSpan<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  arms: readonly A[],
  mirrors: readonly Mirror<A>[],
): void {
  const byId = new Map(arms.map(a => [id(a), a] as const))
  const refs = [...byId.values()].map(a => {
    const ref = port.view.ref(id(a))
    return 'kind' in ref ? fail('arm_outside_ledger') : ([a, ref] as const)
  })
  const extreme = (rel: 'before' | 'after'): A => {
    const hit = refs.find(([, r]) =>
      refs.every(([, o]) => o === r || port.view.order(r, o) === rel),
    )
    return hit ? hit[0] : fail('window_unordered')
  }
  const [first, last] = [extreme('before'), extreme('after')]
  const refOf = new Map(refs.map(([a, r]) => [id(a), r] as const))
  for (const m of mirrors) {
    const [ra, rs] = [refOf.get(id(m.actor)), refOf.get(id(m.superior))]
    if (!ra || !rs) return fail('arm_outside_ledger')
    if (!port.writes.includes(id(m.superior)) || id(m.superior) === id(last)) continue
    if (!admitted(port, m.actor) || port.view.order(ra, rs) !== 'before') fail('window_intruded')
  }
  if (id(first) === id(last)) return
  const w = port.writes.filter(e => !byId.has(e))
  const r = evaluateObligationTree(QUIET_XY, port.view, {
    arms: { x: id(first), y: id(last) },
    groups: { w },
  })
  if (!r.ok) fail('window_intruded')
}

/**
 * The separating pair: the superior served and the actor denied (its `basis`) the same exact request; returns both arm
 * sets. A soft-200 basis is proven last ({@link softDenialProven}): the differential reads the whole transcript, so it
 * only runs once every structural obligation already holds.
 */
function separates<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  ledger: readonly A[],
  w: {
    readonly superiorServed: A
    readonly actorDenied: A
    readonly actorDeniedBasis: ActorDeniedBasis
    readonly probe: A
  },
): { readonly actor: A[]; readonly superior: A[] } {
  const { superiorServed, actorDenied } = w
  if (!admitted(port, superiorServed)) fail('superior_not_served')
  const actorFlips = deniedBy(port, w)
  distinctPersonas(port, superiorServed, actorDenied)
  sameRequest(port, superiorServed, actorDenied)
  const superior = personaArms(port, ledger, superiorServed)
  const superiorFlips = (x: A): boolean => deniedEither(port, x)
  neverFlips(port, superior, superiorServed, superiorFlips, 'superior_denied_on_served_request')
  const actor = personaArms(port, ledger, actorDenied)
  neverFlips(port, actor, actorDenied, actorFlips, 'actor_served_on_denied_request')
  return { actor, superior }
}

/** The actor's separating denial on its basis; returns the actor arms that contradict it on a repeat of its bytes. */
function deniedBy<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  w: { readonly actorDenied: A; readonly actorDeniedBasis: ActorDeniedBasis },
): (x: A) => boolean {
  switch (w.actorDeniedBasis) {
    case 'wire_403':
      if (!port.forbidden(w.actorDenied)) fail('actor_not_denied')
      return x => !port.forbidden(x)
    case 'soft_200':
      if (port.forbidden(w.actorDenied)) fail('actor_not_denied')
      return x => !port.forbidden(x) && !port.softTemplated(x)
    default:
      return assertNeverBasis(w.actorDeniedBasis)
  }
}

/**
 * A `soft_200` separating arm is the port's probe-bounded differential replayed by `superiorServed` itself, every
 * corroborating arm inside the complete ledger (a `wire_403` basis needs nothing more).
 */
function softDenialProven<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  ledger: readonly A[],
  w: {
    readonly superiorServed: A
    readonly actorDenied: A
    readonly actorDeniedBasis: ActorDeniedBasis
    readonly probe: A
  },
): void {
  if (w.actorDeniedBasis !== 'soft_200') return
  const r = port.separatingSoftForbidden(w.actorDenied, w.superiorServed, w.probe)
  if (r.kind === 'not_soft') throw new Reject({ kind: 'soft_denial', code: r.code })
  const sealed = new Set(ledger.map(id))
  if (!r.corroborating.every(a => sealed.has(id(a)))) fail('arm_outside_ledger')
}

function assertNeverBasis(b: never): never {
  throw new TypeError(`unknown actor denial basis ${JSON.stringify(b)}`)
}

function judgeGlobal<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  w: Extract<RoleOrderWitness<A>, { readonly kind: 'global_capability_dominance' }>,
): void {
  const arms = [w.probe, w.superiorServed, w.actorDenied]
  arms.push(...w.coverage.flatMap(c => [c.actor, c.superior]))
  const ledger = completeLedger(port, arms)
  sameTenant(port, arms)
  const sides = separates(port, ledger, w)
  if (!admitted(port, w.probe)) fail('probe_not_served')
  samePersona(port, w.actorDenied, w.probe)
  const superiorFlips = (x: A): boolean => deniedEither(port, x)
  for (const c of w.coverage) {
    if (port.forbidden(c.actor)) fail('coverage_actor_forbidden')
    if (port.forbidden(c.superior) || (port.served(c.actor) && !admitted(port, c.superior)))
      fail('coverage_superior_weaker')
    samePersona(port, w.actorDenied, c.actor)
    samePersona(port, w.superiorServed, c.superior)
    sameRequest(port, c.actor, c.superior)
    neverFlips(port, sides.superior, c.superior, superiorFlips, 'coverage_superior_weaker')
  }
  const covered = new Set(w.coverage.map(c => id(c.actor)))
  if (!covered.has(id(w.probe))) fail('probe_uncovered')
  if (sides.actor.some(x => !port.forbidden(x) && !covered.has(id(x)))) fail('coverage_gap')
  const separating = { actor: w.actorDenied, superior: w.superiorServed }
  quietSpan(port, arms, [separating, ...w.coverage])
  softDenialProven(port, ledger, w)
}

/**
 * Scoped coverage: every ledger arm the actor was not forbidden on that addresses the scope object has superior arms on
 * the same exact request, none forbidden and one served wherever the actor was served (a reverse separating pair on the
 * object is a horizontal split, never a scoped order). Returns the covering pairs (they join the witness span).
 */
function scopedCoverage<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  sides: { readonly actor: readonly A[]; readonly superior: readonly A[] },
  scope: { readonly id: AttestedObjectId; readonly minter: A },
): Mirror<A>[] {
  const onScope = (x: A): boolean => {
    const o = port.objectId(x)
    return o.kind === 'bound' && o.id === scope.id && id(o.minter) === id(scope.minter)
  }
  const pairs: Mirror<A>[] = []
  for (const a of sides.actor) {
    if (port.forbidden(a) || !onScope(a)) continue
    const key = port.requestBytes(a)
    const mirrors = sides.superior.filter(s => {
      const bs = port.requestBytes(s)
      return (
        key.kind === 'bytes' &&
        bs.kind === 'bytes' &&
        bs.key === key.key &&
        holds(port, SAME_REQUEST, a, s)
      )
    })
    if (mirrors.length === 0) fail('coverage_gap')
    if (mirrors.some(s => port.forbidden(s))) fail('coverage_superior_weaker')
    if (port.served(a) && !mirrors.some(s => admitted(port, s))) fail('coverage_superior_weaker')
    pairs.push(...mirrors.map(superior => ({ actor: a, superior })))
  }
  return pairs
}

function judgeScoped<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  w: Extract<RoleOrderWitness<A>, { readonly kind: 'scoped_capability_dominance' }>,
): void {
  const arms = [w.probe, w.superiorProbe, w.superiorServed, w.actorDenied]
  const ledger = completeLedger(port, arms)
  sameTenant(port, arms)
  const sides = separates(port, ledger, w)
  if (!admitted(port, w.probe)) fail('probe_not_served')
  if (!admitted(port, w.superiorProbe)) fail('superior_not_served')
  samePersona(port, w.actorDenied, w.probe)
  samePersona(port, w.superiorServed, w.superiorProbe)
  sameRequest(port, w.probe, w.superiorProbe)
  const [scope, target] = [boundObject(port, w.superiorServed), boundObject(port, w.probe)]
  if (scope.id !== target.id || id(scope.minter) !== id(target.minter)) fail('probe_outside_scope')
  const coverage = scopedCoverage(port, sides, scope)
  const separating = { actor: w.actorDenied, superior: w.superiorServed }
  const probe = { actor: w.probe, superior: w.superiorProbe }
  quietSpan(
    port,
    [...arms, ...coverage.flatMap(c => [c.actor, c.superior])],
    [separating, probe, ...coverage],
  )
  softDenialProven(port, ledger, w)
}

function boundObject<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  arm: A,
): { readonly id: AttestedObjectId; readonly minter: A } {
  const o = port.objectId(arm)
  return o.kind === 'bound' ? o : fail('object_unbound')
}

/** One origin, request plane and object-elided operation (a route template never has to generalize the ids). */
function peerOperation<A extends RoleOrderArm>(port: RoleOrderPort<A>, x: A, y: A): void {
  judge(port, SAME_SURFACE, x, y)
  const [ox, oy] = [port.operation(x), port.operation(y)]
  if (ox.kind !== 'key' || oy.kind !== 'key' || ox.key !== oy.key) fail('operation_differs')
}

/**
 * Both personas served their OWN objects (each minted on the wire by that persona) through one operation, and both
 * forbidden the same exact request on a third object neither of them minted.
 */
function judgePeer<A extends RoleOrderArm>(
  port: RoleOrderPort<A>,
  w: Extract<RoleOrderWitness<A>, { readonly kind: 'equal_tier_peer' }>,
): void {
  const arms = [w.actorOwnServed, w.peerOwnServed, w.actorThirdDenied, w.peerThirdDenied]
  const actorOwn = boundObject(port, w.actorOwnServed)
  const peerOwn = boundObject(port, w.peerOwnServed)
  const third = boundObject(port, w.actorThirdDenied)
  const peerThird = boundObject(port, w.peerThirdDenied)
  const ledger = completeLedger(port, [...arms, actorOwn.minter, peerOwn.minter, third.minter])
  sameTenant(port, arms)
  if (!admitted(port, w.actorOwnServed) || !admitted(port, w.peerOwnServed)) fail('own_not_served')
  if (!port.forbidden(w.actorThirdDenied) || !port.forbidden(w.peerThirdDenied))
    fail('third_not_denied')
  distinctPersonas(port, w.actorThirdDenied, w.peerThirdDenied)
  samePersona(port, w.actorThirdDenied, w.actorOwnServed)
  samePersona(port, w.peerThirdDenied, w.peerOwnServed)
  sameRequest(port, w.actorThirdDenied, w.peerThirdDenied)
  peerOperation(port, w.actorOwnServed, w.peerOwnServed)
  peerOperation(port, w.actorOwnServed, w.actorThirdDenied)
  if (peerThird.id !== third.id || id(peerThird.minter) !== id(third.minter))
    fail('objects_not_distinct')
  if (new Set([actorOwn.id, peerOwn.id, third.id]).size !== 3) fail('objects_not_distinct')
  if (relation(port, w.actorOwnServed, actorOwn.minter) !== 'same') fail('own_object_foreign')
  if (relation(port, w.peerOwnServed, peerOwn.minter) !== 'same') fail('own_object_foreign')
  if (
    relation(port, w.actorThirdDenied, third.minter) !== 'other' ||
    relation(port, w.peerThirdDenied, third.minter) !== 'other'
  )
    fail('third_object_not_foreign')
  const notForbidden = (x: A): boolean => !port.forbidden(x)
  const actor = personaArms(port, ledger, w.actorThirdDenied)
  neverFlips(port, actor, w.actorThirdDenied, notForbidden, 'actor_served_on_denied_request')
  const peer = personaArms(port, ledger, w.peerThirdDenied)
  neverFlips(port, peer, w.peerThirdDenied, notForbidden, 'peer_served_on_denied_request')
  quietSpan(port, arms, [])
}

function assertNeverWitness(w: never): never {
  throw new TypeError(`unknown role order witness ${JSON.stringify(w)}`)
}

/**
 * Discharges one wire role-order witness on the port's sealed view. Success mints a value-less
 * `RoleOrderProof<K>`; every unmet obligation, missing reading or contradiction returns its typed miss.
 */
export function judgeRoleOrderWitness<A extends RoleOrderArm, const W extends RoleOrderWitness<A>>(
  port: RoleOrderPort<A>,
  witness: W,
): RoleOrderResult<W['kind']> {
  const w: RoleOrderWitness<A> = witness
  const kind: W['kind'] = witness.kind
  try {
    switch (w.kind) {
      case 'global_capability_dominance':
        judgeGlobal(port, w)
        break
      case 'scoped_capability_dominance':
        judgeScoped(port, w)
        break
      case 'equal_tier_peer':
        judgePeer(port, w)
        break
      default:
        return assertNeverWitness(w)
    }
  } catch (e) {
    if (e instanceof Reject) return Object.freeze({ ok: false, kind, miss: e.miss })
    throw e
  }
  const proof = Object.freeze({}) as RoleOrderProof<W['kind']>
  return Object.freeze({ ok: true, kind, proof })
}
