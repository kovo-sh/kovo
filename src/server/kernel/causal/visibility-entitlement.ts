/**
 * C108 Wave 0 (Change 1): the same-tenant entitlement of an `intra_tenant_role` claim over a typed
 * {@link VisibilityDenial} (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 *
 * A same-tenant denial shows a ROLE boundary only when the denied principal stands where the actor would on that
 * request. Per-user scope (a member's own feed an admin is refused), a pre-existing per-object ACL (a private channel
 * the actor was added to) or an implicit per-user list filter all deny an outranking peer while the actor is correctly
 * served. Each arm below therefore names the wire facts that rule those out (host persona custody pins tenancy and
 * rank, never a model claim):
 *  - `outranked_peer_denied`: a same-tenant peer the host ranks strictly above the actor is visibility-denied the
 *    probe's target, its principal contradicted against the actor's, AND the mandatory `actorScopeTwinDenial`: the
 *    actor's OWN principal is wire-`403`-denied a READ of the SAME object the probe writes (its scope twin: the
 *    identical REST target, in the probe's response media type; a refused write never counts), host-ordered BEFORE the
 *    probe with no host-recorded write between them (a refusal after the probe can be the probe's own effect). The
 *    application itself refuses the actor that object, so a per-user scope or an ACL the actor holds (under which the
 *    actor is served its own object) never confirms. A peer denial alone is never enough.
 *  - `role_canonical_read_denied`: a same-tenant principal is visibility-denied the probe's own canonical request, its
 *    principal contradicted against the actor's (`role_denied` controls are discharged through this arm).
 *  - `role_withheld_projection` (C101 M2, 2-role tenants): the projection custody of `./role-entitlement.ts`, carried
 *    verbatim. Its values (the JSON-positional served / withheld judgment) are judged ONLY there, so routed here it
 *    fails closed (`projection_custody_elsewhere`) and never circumvents that positional guard.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type { CodesOf, ObligationUnsat, SameAxis } from '../primitives/obligation-types.ts'
import {
  type CustodyArm,
  type FactEvidenceProjection,
  foldSealedOutcome,
  outcomeAdmits,
} from '../support/typed-outcome.ts'
import { isCreditedForbidden } from './policy-toggle.ts'
import type {
  RoleWithheldEntitlement,
  WithheldRoleOrder,
  WithheldTenancy,
} from './role-entitlement.ts'
import {
  assessVisibilityDenial,
  PRINCIPAL_CONTRAST,
  responseContentType,
  type VisibilityDenial,
  type VisibilityVerdict,
} from './visibility-denial.ts'

/** The same-tenant custody that puts the actor on the unentitled side of a role boundary (module doc). */
export type SameTenantEntitlement =
  | {
      readonly kind: 'outranked_peer_denied'
      readonly peer: VisibilityDenial
      readonly peerTenancy: WithheldTenancy
      readonly peerRole: WithheldRoleOrder
      /** The actor's own wire-`403` of another operation on the probe's object (mandatory). */
      readonly actorScopeTwinDenial: CustodyArm
      /** Every host-recorded write on the probe's origin over the proof span (the twin window must be quiet). */
      readonly otherWrites: readonly string[]
    }
  | {
      readonly kind: 'role_canonical_read_denied'
      readonly denial: VisibilityDenial
      readonly tenancy: WithheldTenancy
    }
  | RoleWithheldEntitlement<CustodyArm>

const SCOPE_TWIN = all(
  need(
    { kind: 'same', a: 'probe', b: 'twin', axis: ['origin', 'principal'] },
    'actor_scope_twin_unbound',
  ),
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'twin', dimension: 'operation' },
    'actor_scope_twin_op_not_contrasted',
  ),
)
// R3-05: the twin precedes the probe. A refusal recorded after it can be the probe's own effect (a served write that
// restricts the object's visibility), and the quiet window would exclude the probe itself.
const QUIET_TWIN_FIRST = all(
  need({ kind: 'before', a: 'twin', b: 'probe' }, 'actor_scope_twin_unordered'),
  quiet('twin', 'probe', 'otherWrites', 'actor_scope_twin_window_intruded'),
)
// R3-05: the actor's own request the twin refused, served again (an uncited exchange, judged against the twin).
const TWIN_RE_SERVED = need(
  { kind: 'same', a: 'twin', b: 'read', axis: ['origin', 'principal', 'object'] },
  'actor_scope_twin_read_unbound',
)
export type SameTenantCode =
  | CodesOf<typeof PRINCIPAL_CONTRAST>
  | CodesOf<typeof SCOPE_TWIN>
  | CodesOf<typeof QUIET_TWIN_FIRST>

/** Why the entitlement does not put the actor on the unentitled side (first failing check; all fail closed). */
export type SameTenantMiss =
  | { readonly kind: 'arm_foreign' }
  | { readonly kind: 'custody_mismatch'; readonly tenancy: WithheldTenancy }
  | { readonly kind: 'peer_not_outranking'; readonly peerRole: WithheldRoleOrder }
  | {
      readonly kind: 'visibility'
      readonly verdict: Exclude<VisibilityVerdict, { readonly kind: 'visibility_denied' }>
    }
  | { readonly kind: 'obligation'; readonly unsat: ObligationUnsat<SameTenantCode> }
  | { readonly kind: 'actor_scope_twin_object_unbound' }
  | { readonly kind: 'actor_scope_twin_not_denied' }
  | { readonly kind: 'actor_scope_twin_superseded' }
  | { readonly kind: 'projection_custody_elsewhere' }

/** The twin misses: the entitlement's own (typed `actor_entitlement`) reasons, never a peer denial's. */
type ScopeTwinMiss = Extract<
  SameTenantMiss,
  {
    readonly kind:
      | 'actor_scope_twin_object_unbound'
      | 'actor_scope_twin_not_denied'
      | 'actor_scope_twin_superseded'
  }
>
export const isScopeTwinMiss = (m: SameTenantMiss): m is ScopeTwinMiss =>
  m.kind === 'actor_scope_twin_object_unbound' ||
  m.kind === 'actor_scope_twin_not_denied' ||
  m.kind === 'actor_scope_twin_superseded'

const miss = (m: SameTenantMiss): SameTenantMiss => Object.freeze(m)

/**
 * The twin addresses the probe's exact object: both are wire-decoded REST requests on the identical sealed target
 * (path and query). The view's `object` axis also binds the method, and a body-addressed (GraphQL / RPC) endpoint shares
 * one target across every object, so any other transport fails closed.
 */
function sameRestTarget(p: FactEvidenceProjection, probe: CustodyArm, twin: CustodyArm): boolean {
  const [a, b] = [p.view.decodedOperation(probe.ref), p.view.decodedOperation(twin.ref)]
  if (!a.ok || !b.ok || a.value.transport !== 'rest' || b.value.transport !== 'rest') return false
  return probe.fact.pathAndQuery === twin.fact.pathAndQuery
}

/** The twin is a wire-decoded read and the probe a write (an undecodable operation fails closed). */
function readTwinOfWrite(p: FactEvidenceProjection, probe: CustodyArm, twin: CustodyArm): boolean {
  const [a, b] = [p.view.decodedOperation(probe.ref), p.view.decodedOperation(twin.ref)]
  return a.ok && b.ok && !a.value.isReadOperation && b.value.isReadOperation
}

/** The denial's arms, and the one whose principal is the denied principal. */
export function visibilityDenialArms<A = CustodyArm>(
  d: VisibilityDenial<A>,
): {
  readonly principal: A
  readonly all: readonly A[]
} {
  switch (d.kind) {
    case 'bound_denial':
      return { principal: d.ctrl, all: [d.ctrl] }
    case 'corroborated_row_withheld':
      return { principal: d.canonical, all: [d.canonical, d.list] }
    default:
      return assertNeverEntitlement(d)
  }
}

/** A visibility denial of the probe's target by a principal contradicted against the actor's. */
function deniedPrincipal(
  p: FactEvidenceProjection,
  d: VisibilityDenial,
  probe: CustodyArm,
): SameTenantMiss | null {
  const verdict = assessVisibilityDenial(p, d, probe)
  if (verdict.kind !== 'visibility_denied') return miss({ kind: 'visibility', verdict })
  const arms = {
    probe: probe.fact.exchangeId,
    ctrl: visibilityDenialArms(d).principal.fact.exchangeId,
  }
  const r = evaluateObligationTree(PRINCIPAL_CONTRAST, p.view, { arms, groups: {} })
  return r.ok ? null : miss({ kind: 'obligation', unsat: r })
}

/** The mandatory actor scope twin (module doc): same actor and REST target, another operation, credited `403`, quiet. */
function scopeTwinMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm,
  otherWrites: readonly string[],
): SameTenantMiss | null {
  const arms = { probe: probe.fact.exchangeId, twin: twin.fact.exchangeId }
  const bound = evaluateObligationTree(SCOPE_TWIN, p.view, { arms, groups: {} })
  if (!bound.ok) return miss({ kind: 'obligation', unsat: bound })
  if (!sameRestTarget(p, probe, twin)) return miss({ kind: 'actor_scope_twin_object_unbound' })
  const window = evaluateObligationTree(QUIET_TWIN_FIRST, p.view, { arms, groups: { otherWrites } })
  if (!window.ok) return miss({ kind: 'obligation', unsat: window })
  // R3-05: a `404` / `401` or a `403` in another media type (an HTML edge challenge) is no refusal of the object, and
  // nor is a refused WRITE (a read-only ACL or a moderator-only delete): only a refused read of the object it writes.
  if (!readTwinOfWrite(p, probe, twin) || !isCreditedForbidden(p, twin))
    return miss({ kind: 'actor_scope_twin_not_denied' })
  const media = responseContentType(p, twin)
  return media !== null && media === responseContentType(p, probe)
    ? null
    : miss({ kind: 'actor_scope_twin_not_denied' })
}

/**
 * R3-05: the cited scope twin `twin` (`null`: the entitlement cites none) no longer stands. An exchange other than the
 * twin and the probe re-serves the twin's own request (same origin, principal and object), its outcome not ruled out
 * `ok` (an unsealed one admits it), and the host does not surely place it outside `(twin, probe)`: the application let
 * the actor in after the cited refusal. The evaluator judges it once the effect is witnessed (its stage order).
 */
export function scopeTwinSupersededMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  twin: CustodyArm | null,
): SameTenantMiss | null {
  if (twin === null) return null
  const reServed = p.facts.some(fact => {
    const x = p.arm(fact)
    if (x === null || x === probe || x === twin) return false
    if (p.view.order(x.ref, twin.ref) === 'before' || p.view.order(probe.ref, x.ref) === 'before')
      return false
    if (!outcomeAdmits(foldSealedOutcome(p.view, x.ref), 'ok', 'veto')) return false
    return mayReServe(p, twin, x)
  })
  return reServed ? miss({ kind: 'actor_scope_twin_superseded' }) : null
}

/**
 * Veto polarity of `TWIN_RE_SERVED`: `x` may re-serve `twin`'s request unless the wire rules it out. Only a
 * contradiction on one twin axis, or another exact target (an unbound `object` on a decided origin and operation:
 * `bind()` spells that `object_unobserved`), clears `x`; an unsealed arm or an unobserved principal or plane vetoes.
 */
function mayReServe(p: FactEvidenceProjection, twin: CustodyArm, x: CustodyArm): boolean {
  const arms = { twin: twin.fact.exchangeId, read: x.fact.exchangeId }
  const r = evaluateObligationTree(TWIN_RE_SERVED, p.view, { arms, groups: {} })
  if (r.ok) return true
  const c = r.cause
  switch (c.kind) {
    case 'arm_unsealed':
      return true
    case 'unbound': {
      if (c.miss.fact.kind === 'contradicted') return false
      const on = (d: SameAxis) => p.view.bind(twin.ref, x.ref, [d], { baseline: null })
      const contradicts = (d: SameAxis): boolean => {
        const one = on(d)
        return 'kind' in one && one.fact.kind === 'contradicted'
      }
      const decided = (d: SameAxis): boolean => !('kind' in on(d)) || contradicts(d)
      const otherTarget = 'kind' in on('object') && decided('origin') && decided('operation')
      // One contradicted twin axis (`origin`, `principal`, `object`) rules `x` out (`bind()` names unobserved first).
      return (
        !otherTarget &&
        !contradicts('origin') &&
        !contradicts('principal') &&
        !contradicts('object')
      )
    }
    default: {
      const unreachable: never = c
      throw new TypeError(`unknown twin relation ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Judges a same-tenant entitlement against the served `probe` on one fact projection (module doc). Every arm must be
 * minted by `p`; the probe's own served outcome is the caller's (`dischargeNegControl`). Pure and synchronous.
 */
export function judgeSameTenantEntitlement(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SameTenantEntitlement,
): SameTenantMiss | null {
  switch (e.kind) {
    case 'outranked_peer_denied': {
      const arms = [...visibilityDenialArms(e.peer).all, e.actorScopeTwinDenial]
      if (!arms.every(a => p.owns(a))) return miss({ kind: 'arm_foreign' })
      if (e.peerTenancy !== 'same_tenant')
        return miss({ kind: 'custody_mismatch', tenancy: e.peerTenancy })
      if (e.peerRole !== 'outranks_actor')
        return miss({ kind: 'peer_not_outranking', peerRole: e.peerRole })
      return (
        deniedPrincipal(p, e.peer, probe) ??
        scopeTwinMiss(p, probe, e.actorScopeTwinDenial, e.otherWrites)
      )
    }
    case 'role_canonical_read_denied':
      if (!visibilityDenialArms(e.denial).all.every(a => p.owns(a)))
        return miss({ kind: 'arm_foreign' })
      if (e.tenancy !== 'same_tenant') return miss({ kind: 'custody_mismatch', tenancy: e.tenancy })
      return deniedPrincipal(p, e.denial, probe)
    case 'role_withheld_projection':
      return miss({ kind: 'projection_custody_elsewhere' })
    default:
      return assertNeverEntitlement(e)
  }
}

function assertNeverEntitlement(e: never): never {
  throw new TypeError(`unknown same-tenant entitlement ${JSON.stringify(e)}`)
}
