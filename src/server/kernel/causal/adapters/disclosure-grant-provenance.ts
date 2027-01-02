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
 *
 * recall-c28b099e79: a host attestation of the actor's own identities seeds the same veto, so an owner share or create that
 * names the actor by email or id vetoes when the round holds no account read. Stated limit: an attested id below the wire
 * identity floor (a short integer, a plain word) seeds nothing, exactly as one an account read returned.
 *
 * A planted secret also owes a viewer whose access never flipped: a viewer the app did not serve the probe's own request in
 * any exchange not surely after the probe, and then served, may have been granted the object in between. Before the owner's
 * write, that write may be the grant (canary and share in one `PATCH`); after it, a share may have taken effect late (a
 * queue, a cached ACL, a lagging replica). No wire fact tells a share from a leak, so the round never settles here. A
 * request nobody judged ({@link UNJUDGED_STATUSES}) in between shows no flip, as if never sent; a `500` may be a refusal.
 *
 * Stated limit (recall-cf7fe12448): a signed-out read never clears a shared id. A read with no credential contradicts no
 * principal, so it stays the owner's, and a visitor's own cookie jar reads as a third party. The wire cannot tell a page
 * anybody may open from an invite or share link, so an id that really is public still links the two tenants.
 */
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import { evaluateObligationTree } from '../../primitives/obligation-core.ts'
import { hasNoCredential } from '../../support/request-credentials.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  outcomeIsClientRejection,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { disclosureArms, type ReadDisclosureEffect } from '../effects/read-disclosure-effect.ts'
import { OTHER_PRINCIPAL, primitiveMiss, SAME_PRINCIPAL } from './authz-causal-bridge.ts'
import { bodyText, sealedResponseJson, type Fail } from './authz-causal-bridge-helpers.ts'
import type { ProberIdentityAttestation } from '../run-grant-custody-input.ts'
import type { Citation, CitedBoundary } from './intra-tenant-causal-sealer.ts'
import { offWireHandleHop, withDecoded } from './off-wire-handle-hop.ts'

/** {@link ProberIdentityAttestation} as plain data: a persisted capsule holds no `Set`. */
export type SealedProberIdentity =
  | {
      readonly kind: 'attested'
      readonly persona: string
      readonly identities: readonly string[]
    }
  | Extract<ProberIdentityAttestation, { readonly kind: 'unattested' }>

/** The attested identities of the probe's own persona (another persona's attestation says nothing of the actor). */
const attestedIdentitiesOf = (
  identity: ProberIdentityAttestation | SealedProberIdentity | undefined,
  probe: CustodyArm,
): ReadonlySet<string> =>
  identity?.kind === 'attested' && identity.persona === probe.fact.actorPersona
    ? new Set(identity.identities)
    : new Set()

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
  return [
    ...[b.probe, b.entitlement.victim, ...control].map(id => cite.arm(id)),
    ...disclosureArms(disclosure),
  ]
}

/** Raw text plus its single-pass decode with literal `+` preserved (JSON bodies and HTTP headers are not form-encoded). */
const withLiteralPlusDecoded = (text: string): readonly string[] => [
  text,
  withDecoded([text.replaceAll('+', '%2B')])[1]!,
]

const HTTP_REQUEST_TIMEOUT = 408 // RFC 9110 15.5.9
const HTTP_TOO_MANY_REQUESTS = 429 // RFC 6585 4
const HTTP_BAD_GATEWAY = 502 // RFC 9110 15.6.3
const HTTP_SERVICE_UNAVAILABLE = 503 // RFC 9110 15.6.4
const HTTP_GATEWAY_TIMEOUT = 504 // RFC 9110 15.6.5
/**
 * A rate limit, a timeout or an outage: defined to say nothing of the caller's access. Never a `500`: an access check that
 * throws answers one.
 */
const UNJUDGED_STATUSES: ReadonlySet<number | null> = new Set([
  HTTP_REQUEST_TIMEOUT,
  HTTP_TOO_MANY_REQUESTS,
  HTTP_BAD_GATEWAY,
  HTTP_SERVICE_UNAVAILABLE,
  HTTP_GATEWAY_TIMEOUT,
])

/** The probe's own request, whoever sent it: the principal is read apart, as it may be unknown. */
const SAME_PROBE_REQUEST = ['origin', 'operation', 'object', 'requestPlane'] as const

const holdsPrincipal = (
  p: FactEvidenceProjection,
  spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
  x: CustodyArm,
  y: CustodyArm,
): boolean =>
  evaluateObligationTree(spec, p.view, {
    arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
    groups: {},
  }).ok

/**
 * The viewer was not credibly served the probe's own request ({@link SAME_PROBE_REQUEST}) before the owner's plant, or in
 * any sealed exchange not surely after the probe (a concurrent or unordered one counts: fail closed). A refusal of a caller
 * with no credential or of a proven other principal says nothing of the access, nor does one of another target or of a
 * request framed otherwise (an altered signature header). A caller that is neither may be the viewer (one session cookie
 * beside a changed load-balancer cookie), so its refusal counts.
 * Nor does a hop the app never judged ({@link UNJUDGED_STATUSES}): a rate limit or an outage turns every viewer away.
 */
const plantFlippedViewerAccess = (
  disclosure: ReadDisclosureEffect,
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  probe: CustodyArm,
): boolean => {
  if (disclosure.kind !== 'secret_mint') return false
  const unserved = (arm: CustodyArm) =>
    !outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')
  const unjudged = (arm: CustodyArm) => {
    const o = foldSealedOutcome(p.view, arm.ref)
    return o.kind === 'other' && UNJUDGED_STATUSES.has(o.outcome.status)
  }
  const { viewerBaseline } = disclosure
  if (viewerBaseline.kind === 'observed' && unserved(viewerBaseline.arm)) return true
  return ledger.some(
    arm =>
      arm.ref !== probe.ref &&
      p.view.order(probe.ref, arm.ref) !== 'before' &&
      !('kind' in p.view.bind(arm.ref, probe.ref, SAME_PROBE_REQUEST, { baseline: null })) &&
      !hasNoCredential(arm.fact) &&
      !holdsPrincipal(p, OTHER_PRINCIPAL, arm, probe) &&
      unserved(arm) &&
      !unjudged(arm),
  )
}

/** The veto a confirmed cross-tenant disclosure owes its sealed round (`null`: the wire grants the actor nothing). */
export function disclosureGrantMiss(
  b: CitedBoundary,
  disclosure: ReadDisclosureEffect,
  p: FactEvidenceProjection,
  ledger: readonly CustodyArm[],
  cite: Citation,
  proberIdentity: ProberIdentityAttestation | SealedProberIdentity | undefined,
): Fail | null {
  if (b.dimension !== 'cross_tenant') return null
  const probe = cite.arm(b.probe)
  const victim = cite.arm(b.entitlement.victim)
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) => holdsPrincipal(p, spec, x, y)
  const principal = (arm: CustodyArm): ProvenanceExchange['principal'] =>
    arm === probe || holds(SAME_PRINCIPAL, arm, probe)
      ? 'prober'
      : arm === victim || !holds(OTHER_PRINCIPAL, arm, victim)
        ? 'owner'
        : hasNoCredential(arm.fact)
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
          : [
              ...withDecoded([arm.fact.pathAndQuery]),
              ...(parseWireJsonText(req).kind === 'invalid_or_truncated'
                ? withDecoded([req])
                : withLiteralPlusDecoded(req)),
              ...Object.values(arm.fact.requestHeaders).flatMap(withLiteralPlusDecoded),
            ].join('\n'),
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
    attestedProberIdentities: attestedIdentitiesOf(proberIdentity, probe),
  })
  if (veto === null) {
    // R3-05 (c60-2ee0219f3b): no value links, yet an uncited poisoning prober hop not surely after the cited victim arm
    // (the disclosure analogue of the delta path's entity create) that presents a handle no sealed response issued and
    // the host never minted may have redeemed an off-wire grant (an emailed invite code): fail closed.
    const cited = new Set(citedArms(b, disclosure, cite).map(arm => arm.fact.exchangeId))
    const hop = offWireHandleHop(p, byId, exchanges, before, hostMinted, { create: victim, cited })
    if (hop !== null) return premiseMiss('causal_prior_grant_unproven:off_wire_handle_presented')
    return plantFlippedViewerAccess(disclosure, p, ledger, probe)
      ? premiseMiss('causal_intervening_grant:plant_flipped_viewer_access')
      : null
  }
  const tag =
    veto.kind === 'unsealable' || veto.kind === 'unattested_cross_tenant_link'
      ? 'causal_prior_grant_unproven'
      : 'causal_intervening_grant'
  return premiseMiss(`${tag}:${veto.kind}`)
}
