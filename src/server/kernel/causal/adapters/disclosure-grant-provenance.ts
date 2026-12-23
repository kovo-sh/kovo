/**
 * R3-05 (`causal-prior-grant-names-actor`): the cross-tenant `sensitive_disclosure` grant provenance (`layer: kernel`
 * k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). A confirmed cross-tenant disclosure settles only when
 * nothing on the sealed round could have granted the actor the victim's object: the shared M5 + H2 classifier
 * (`causalGrantProvenanceVeto`, values never names) runs over every sealed exchange, exactly as the cross-tenant delta
 * path's run-wide provenance does. An owner write (a group seat, a share) that names a value the server issued to the
 * actor (`GET /api/me -> {"id": ...}`), at any point before the probe, vetoes as `prober_identity_in_window_write`;
 * a value the server volunteered to the actor that an owner exchange also carries vetoes as an unattested link.
 *
 * Principals are sealed bindings (as `runWideMiss` reads them): the probe's, else (not contradicted against the cited
 * victim arm) the owner's, else credential-free public, else a third party only when contradicted against the probe too
 * (an unattributed exchange stays the actor's: fail closed). The cited victim arm is the anchor. No fresh-tenant
 * attestation rides a disclosure request, so the round is always unattested (fail closed). It only ever adds a veto.
 */
import { evaluateObligationTree } from '../../primitives/obligation-core.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import {
  foldSealedOutcome,
  outcomeIsClientRejection,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import type { ReadDisclosureEffect } from '../effects/read-disclosure-effect.ts'
import { OTHER_PRINCIPAL, primitiveMiss, SAME_PRINCIPAL } from './authz-causal-bridge.ts'
import { bodyText, sealedResponseJson, type Fail } from './authz-causal-bridge-helpers.ts'
import type { Citation, CitedBoundary } from './intra-tenant-causal-sealer.ts'
import { offWireHandleHop, withDecoded } from './off-wire-handle-hop.ts'

const premiseMiss = (reason: string): Fail =>
  primitiveMiss('causal_premise_unmet', 'premise_chain', reason)

/** Every arm the disclosure proof cites (the boundary's probe, victim and control, the effect's own reads / plant). */
function citedArms(
  b: Extract<CitedBoundary, { readonly dimension: 'cross_tenant' }>,
  disclosure: ReadDisclosureEffect,
  cite: Citation,
): readonly CustodyArm[] {
  const control =
    b.control.kind === 'canonical_op_denied'
      ? [b.control.ctrl, b.control.peerOwn]
      : [b.control.ctrl]
  const effect =
    disclosure.kind === 'secret_mint'
      ? [disclosure.plant, disclosure.lowBefore, disclosure.exposure, disclosure.anonControl]
      : disclosure.targets.flatMap(t => [t.privileged, t.lowBefore, t.exposure, t.anonControl])
  return [...[b.probe, b.entitlement.victim, ...control].map(id => cite.arm(id)), ...effect]
}

/** The veto a confirmed cross-tenant disclosure owes its sealed round (`null`: the wire grants the actor nothing). */
export function disclosureGrantMiss(
  b: CitedBoundary,
  disclosure: ReadDisclosureEffect,
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  cite: Citation,
): Fail | null {
  if (b.dimension !== 'cross_tenant') return null
  const probe = cite.arm(b.probe)
  const victim = cite.arm(b.entitlement.victim)
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const principal = (arm: CustodyArm): ProvenanceExchange['principal'] =>
    arm === probe || holds(SAME_PRINCIPAL, arm, probe)
      ? 'prober'
      : arm === victim || !holds(OTHER_PRINCIPAL, arm, victim)
        ? 'owner'
        : credentialHeaderEntries(arm.fact).length === 0
          ? 'public'
          : holds(OTHER_PRINCIPAL, arm, probe)
            ? 'outsider'
            : 'prober'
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
