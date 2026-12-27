/**
 * R3-05 (`causal-prior-grant-names-actor`): the cross-tenant `sensitive_disclosure` grant provenance (`layer: kernel`
 * k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). A confirmed cross-tenant disclosure settles only when
 * nothing on the sealed round could have granted the actor the victim's object: the shared M5 + H2 classifier
 * (`causalGrantProvenanceVeto`, values never names) runs over every sealed exchange, exactly as the cross-tenant delta
 * path's run-wide provenance does. An owner write (a group seat, a share) that names a value the server issued to the
 * actor (`GET /api/me -> {"id": ...}`), at any point before the probe, vetoes as `prober_identity_in_window_write`;
 * a value the server volunteered to the actor that an owner exchange also carries vetoes as an unattested link.
 *
 * Principals are sealed bindings ({@link provenancePrincipal}, which `runWideMiss` shares). The cited victim arm is the
 * anchor. No fresh-tenant attestation rides a disclosure request, so the round is always unattested (fail closed). It
 * only ever adds a veto.
 */
import { evaluateObligationTree } from '../../primitives/obligation-core.ts'
import {
  unauthenticatedReadCustody,
  type UnauthenticatedReadCustody,
} from '../../support/request-credentials.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import {
  foldSealedOutcome,
  outcomeIsClientRejection,
  outcomeIsRedirect,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import type { ThirdTenantControl } from '../cross-tenant-control.ts'
import { disclosureArms, type ReadDisclosureEffect } from '../effects/read-disclosure-effect.ts'
import type { BoundaryDimension } from '../neg-control.ts'
import { OTHER_PRINCIPAL, primitiveMiss, SAME_PRINCIPAL } from './authz-causal-bridge.ts'
import { bodyText, sealedResponseJson, type Fail } from './authz-causal-bridge-helpers.ts'
import { offWireHandleHop, withDecoded } from './off-wire-handle-hop.ts'

const premiseMiss = (reason: string): Fail =>
  primitiveMiss('causal_premise_unmet', 'premise_chain', reason)

/**
 * The sealer's cited boundary and citation, by the members read here (naming the sealer's own types would close an
 * import cycle: it settles through the cross-tenant bridge, which reads {@link provenancePrincipal}).
 */
type CitedRound =
  | {
      readonly dimension: 'cross_tenant'
      readonly probe: string
      readonly control: ThirdTenantControl<string>
      readonly entitlement: { readonly victim: string }
    }
  | { readonly dimension: Exclude<BoundaryDimension, 'cross_tenant'> }
interface ArmCitation {
  readonly arm: (id: string) => CustodyArm
}

/** Every arm the disclosure proof cites (the boundary's probe, victim and control, the effect's own reads / plant). */
function citedArms(
  b: Extract<CitedRound, { readonly dimension: 'cross_tenant' }>,
  disclosure: ReadDisclosureEffect,
  cite: ArmCitation,
): readonly CustodyArm[] {
  const control =
    b.control.kind === 'canonical_op_denied'
      ? [b.control.ctrl, b.control.peerOwn]
      : [b.control.ctrl]
  return [
    ...[b.probe, b.entitlement.victim, ...control].map(id => cite.arm(id)),
    ...disclosureArms(disclosure),
  ]
}

/**
 * Whose exchange each arm is, for the grant provenance of a round between `probe` (the actor's) and `owner` (the cited
 * victim arm, or the entity's create). In order: the actor's own credential; the cited owner arm; a served read no
 * credential rode (`public`: it contradicts no principal, so it is asked before the owner); what the wire does not
 * contradict against the owner, then the actor (an unattributed exchange is never a third party: fail closed); then
 * `public` for a signed-out visitor's host-stamped guest jar, which by now shares no credential value with either, else
 * `outsider`. A write or a refused hop never reads as public (recall-cf7fe12448).
 *
 * A jar is a session: a visitor who redeemed an invite in it reads members' data while still signed out. So a guest-jar
 * read is public only when no hop nobody signed in sent, not surely after it, may have redeemed a grant (the join may
 * itself have minted the jar, so no shared cookie value is asked for). A read with no credential carries no such state.
 *
 * Such a hop is an unrefused write, a redirect, or (R3-05 P0 cb14f72fc53c) a served read presenting a handle no earlier
 * public read issued: an invite or share link is a capability in the request itself, whatever status, method or cookie
 * answers it. That read is not public either, with or without a jar, and what it shows issues nothing publicly.
 */
export function provenancePrincipal(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  owner: CustodyArm,
): (arm: CustodyArm) => ProvenanceExchange['principal'] {
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const hasProjectedCustody = p.facts.some(f => f.wireAuthCustody !== null)
  const answerOf = (arm: CustodyArm): 'refused' | 'served_read' | 'may_act' => {
    const outcome = foldSealedOutcome(p.view, arm.ref)
    if (outcome.kind === 'unsealed') return 'may_act'
    if (outcomeIsClientRejection(outcome.outcome)) return 'refused'
    const op = p.view.decodedOperation(arm.ref)
    return op.ok && op.value.isReadOperation && !outcomeIsRedirect(outcome.outcome)
      ? 'served_read'
      : 'may_act'
  }
  const signedOut = new Set(p.facts.filter(f => f.canonicalActor === null).map(p.arm))
  const visitorActs = new Set(
    [...signedOut].filter(arm => arm === null || answerOf(arm) === 'may_act'),
  )
  const readCustody = (arm: CustodyArm): UnauthenticatedReadCustody => {
    if (visitorActs.has(arm) || answerOf(arm) !== 'served_read') return 'credentialed'
    const custody = unauthenticatedReadCustody(arm.fact, hasProjectedCustody)
    return custody === 'guest_bound' &&
      [...visitorActs].some(act => act === null || p.view.order(arm.ref, act.ref) !== 'before')
      ? 'credentialed'
      : custody
  }
  const principal = (arm: CustodyArm): ProvenanceExchange['principal'] => {
    if (arm === probe || holds(SAME_PRINCIPAL, arm, probe)) return 'prober'
    if (arm === owner) return 'owner'
    const anon = readCustody(arm)
    if (anon === 'credential_free') return 'public'
    if (!holds(OTHER_PRINCIPAL, arm, owner)) return 'owner'
    if (!holds(OTHER_PRINCIPAL, arm, probe)) return 'prober'
    return anon === 'guest_bound' ? 'public' : 'outsider'
  }
  // The shared off-wire hop rule, asked of every signed-out served read, where only a public read issues a handle. Each
  // hit stops being public, which may unissue a later read's handle: repeat until none is left (one arm per turn).
  const arms = new Map(
    p.facts
      .map(p.arm)
      .filter(arm => arm !== null)
      .map(arm => [arm.fact.exchangeId, arm] as const),
  )
  const visitorHandleHop = (): CustodyArm | null => {
    const ports = [...arms].map(([id, arm]): ProvenanceExchange => {
      const isPublic = readCustody(arm) !== 'credentialed' && principal(arm) === 'public'
      const res = isPublic ? bodyText(p, arm, 'response') : ''
      return {
        id,
        role: 'timeline',
        scope: 'run',
        sameOperationAsProbe: false,
        sameTargetAsRunOwner: false,
        principal: signedOut.has(arm) && !visitorActs.has(arm) ? 'prober' : 'outsider',
        refused: answerOf(arm) === 'refused',
        committedWrite: false,
        requestText: null,
        responseJson: undefined,
        responseText: res && [res, ...Object.values(arm.fact.responseHeaders)].join('\n'),
      }
    })
    const before = (x: ProvenanceExchange, y: ProvenanceExchange) =>
      p.view.order(arms.get(x.id)!.ref, arms.get(y.id)!.ref) === 'before'
    const round = { create: owner, cited: new Set([probe.fact.exchangeId]) }
    const hop = offWireHandleHop(p, arms, ports, before, new Set(), round)
    return hop === null ? null : arms.get(hop)!
  }
  for (let hop = visitorHandleHop(); hop !== null; hop = visitorHandleHop()) visitorActs.add(hop)
  return principal
}

/** The veto a confirmed cross-tenant disclosure owes its sealed round (`null`: the wire grants the actor nothing). */
export function disclosureGrantMiss(
  b: CitedRound,
  disclosure: ReadDisclosureEffect,
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  cite: ArmCitation,
): Fail | null {
  if (b.dimension !== 'cross_tenant') return null
  const probe = cite.arm(b.probe)
  const victim = cite.arm(b.entitlement.victim)
  const principal = provenancePrincipal(p, probe, victim)
  const planes = new Map(ledger.map(arm => [arm, sealedResponseJson(p, arm)] as const))
  // A repeated JSON key folds a leaf away (an actor identity value may hide there): the round is unsealable.
  if ([...planes.values()].some(j => j.kind === 'repeated_key'))
    return premiseMiss('causal_prior_grant_unproven:repeated_json_key')
  const byId = new Map(ledger.map(arm => [arm.fact.exchangeId, arm] as const))
  const exchanges = ledger.map((arm): ProvenanceExchange => {
    const op = p.view.decodedOperation(arm.ref)
    const outcome = foldSealedOutcome(p.view, arm.ref)
    const refused = outcome.kind !== 'unsealed' && outcomeIsClientRejection(outcome.outcome)
    const [req, res] = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const json = planes.get(arm)
    return {
      id: arm.fact.exchangeId,
      role: arm === probe ? 'probe' : arm === victim ? 'anchor' : 'timeline',
      scope: 'proof',
      // Both only ever exempt a hop from a veto: never claimed here.
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: principal(arm),
      refused,
      committedWrite: !refused && (!op.ok || !op.value.isReadOperation),
      requestText:
        req === null
          ? null
          : withDecoded([
              arm.fact.pathAndQuery,
              req,
              ...Object.values(arm.fact.requestHeaders),
            ]).join('\n'),
      responseJson: json?.kind === 'json' ? json.root : undefined,
      responseText:
        res === null ? null : [res, ...Object.values(arm.fact.responseHeaders)].join('\n'),
    }
  })
  const before = (x: ProvenanceExchange, y: ProvenanceExchange) =>
    p.view.order(byId.get(x.id)!.ref, byId.get(y.id)!.ref) === 'before'
  // Only the host's own high-entropy secret mint is surely host-issued (a projection differential mints none).
  const hostMinted = new Set(disclosure.kind === 'secret_mint' ? [disclosure.mint.value] : [])
  const veto = causalGrantProvenanceVeto({
    exchanges,
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted,
    // No entity handle path rides a disclosure: no post-probe hop takes the probed-leaf exemption (fail closed).
    probedObjectIds: new Set(),
  })
  if (veto === null) {
    // R3-05 (c60-2ee0219f3b): no value links, yet an uncited poisoning prober hop not surely after the cited victim arm
    // (the disclosure analogue of the delta path's entity create) that presents a handle no sealed response issued and
    // the host never minted may have redeemed an off-wire grant (an emailed invite code): fail closed.
    const cited = new Set(citedArms(b, disclosure, cite).map(arm => arm.fact.exchangeId))
    const hop = offWireHandleHop(p, byId, exchanges, before, hostMinted, { create: victim, cited })
    return hop === null
      ? null
      : premiseMiss('causal_prior_grant_unproven:off_wire_handle_presented')
  }
  const tag =
    veto.kind === 'unsealable' || veto.kind === 'unattested_cross_tenant_link'
      ? 'causal_prior_grant_unproven'
      : 'causal_intervening_grant'
  return premiseMiss(`${tag}:${veto.kind}`)
}
