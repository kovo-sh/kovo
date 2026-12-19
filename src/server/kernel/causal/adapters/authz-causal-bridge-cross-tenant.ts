/**
 * C95-S4 / PGT5-K6: the cross-tenant entry points of the authorization convergence bridge (`layer: kernel` k2; pure,
 * sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). Both settle through the bridge (`authz-causal-bridge.ts`)
 * unchanged and only ADD vetoes over the run's ONE sealed projection:
 *  - `settleCrossTenantDeltaRequest`: an id-addressed cross-tenant typed-state delta, sealed with the run's prior
 *    exchanges, then the round pre-anchor poison veto (host-planted anchors), the entity tenant binding and the CE-03
 *    run-wide grant provenance, then the cross-tenant grant window;
 *  - `settleCrossTenantSmallDomain`: a canary-less cross-tenant small-domain transition (`evaluateCausalProof` first),
 *    then stale controls, the effect window, owner reads, the REQUIRED entity tenant binding, run-wide provenance and
 *    the grant window.
 */
import { evaluateObligationTree } from '../../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeIsClientRejection,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import {
  boundedContains,
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  isHostFreshTenantAttestation,
  type FreshTenantAttestation,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import { decodeOnce } from '../../support/compute-expr-wire.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import type { CodecPath } from '../entity-binding.ts'
import { crossTenantControlArms } from '../cross-tenant-control.ts'
import { createdLocationNames } from '../entity-request-custody.ts'
import {
  evaluateCausalProof,
  type CausalProofEvaluation,
  type SmallDomainTransitionEffect,
} from '../evaluator.ts'
import type { PersonaTenancy } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import {
  poisons,
  sealedResponseJson,
  sealedLeafAt,
  citeDelta,
  entityOriginOf,
  bodyText,
  isPlantedReadAnchor,
  type AuthzFamily,
  type AuthzCausalInput,
  type AuthzCausalSettlement,
  type Fail,
  type EffectWindow,
  type EntityTenantBinding,
  type CrossTenantDeltaRequest,
  type Arms,
} from './authz-causal-bridge-helpers.ts'
import {
  effectWindowMiss,
  entityMiss,
  grantWindowMiss,
  obligation,
  OTHER_PRINCIPAL,
  OWNER_READBACK,
  plantedMiss,
  primitiveMiss,
  SAME_PRINCIPAL,
  sealLedger,
  settleCausalAuthzVetoes,
  staleControlMiss,
  withGrantWindow,
} from './authz-causal-bridge.ts'

const settlementMiss = (family: AuthzFamily, reason: string): AuthzCausalSettlement =>
  Object.freeze({ family, ...primitiveMiss('causal_spec_malformed', 'spec', reason) })

/** R3-05 review: raw wire texts plus their single-pass form / percent decode (an encoded value still matches). */
const withDecoded = (texts: readonly string[]): readonly string[] =>
  texts.flatMap(t => [t, decodeOnce(t)])

/** The victim entity the C95-S4 vetoes bind: its create, the owner's reads of it, its handle path and host mints. */
interface VictimEntity {
  readonly create: CustodyArm
  readonly reads: readonly CustodyArm[]
  readonly entityPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
}

/**
 * C95-S4 entity custody: the create response holds exactly the victim's tenant handle at `tenantPath`, and the actor's
 * tenant handle sits on no target, request header or body of the create or any round read (an entry a cross-tenant
 * owner files INTO the actor's workspace or inbox names it; an unreadable body may, so it fails closed).
 */
function entityTenantMiss(
  p: FactEvidenceProjection,
  b: EntityTenantBinding,
  effect: VictimEntity,
): Fail | null {
  const [victim, actor] = [b.victimTenant, b.actorTenant]
  if (victim.kind === actor.kind && victim.value === actor.value)
    return primitiveMiss('causal_spec_malformed', 'spec', 'entity_tenants_unnamed')
  // Gap 2A W1: a `303` create holds no document; its owner's read of the `Location` target holds the entity's.
  const [anchor] = effect.reads
  const holder =
    anchor !== undefined && createdLocationNames(p, effect.create, anchor) ? anchor : effect.create
  const leaf = sealedLeafAt(p, holder, b.tenantPath)
  if (leaf === null || leaf.kind !== victim.kind || leaf.value !== victim.value)
    return entityMiss('entity_tenant_unbound')
  const needle = String(actor.value)
  for (const arm of [effect.create, ...effect.reads]) {
    const bodies = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const texts = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders), ...bodies]
    if (texts.some(t => t === null || withDecoded([t]).some(d => boundedContains(d, needle))))
      return entityMiss('entity_in_actor_tenant')
  }
  return null
}

/**
 * C95-S4 run-wide provenance: `causalGrantProvenanceVeto` (the shared M5 + H2 classifier, values never names) over
 * every sealed exchange of the run. Principals are sealed bindings: the probe's, else (not contradicted against the
 * victim's create) the owner's, else credential-free public, else a third party only when contradicted against the
 * probe too (an unattributed exchange stays the prober's: its values are identity, fail closed).
 */
function runWideMiss(
  p: FactEvidenceProjection,
  arms: Arms,
  round: ReadonlySet<string>,
  effect: VictimEntity,
  probe: CustodyArm,
  freshTenant: FreshTenantAttestation,
): Fail | null {
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const create = effect.create
  const principal = (arm: CustodyArm): ProvenanceExchange['principal'] =>
    arm === probe || holds(SAME_PRINCIPAL, arm, probe)
      ? 'prober'
      : arm === create || !holds(OTHER_PRINCIPAL, arm, create)
        ? 'owner'
        : credentialHeaderEntries(arm.fact).length === 0
          ? 'public'
          : holds(OTHER_PRINCIPAL, arm, probe)
            ? 'outsider'
            : 'prober'
  const premiseMiss = (reason: string): Fail =>
    primitiveMiss('causal_premise_unmet', 'premise_chain', reason)
  const planes = new Map([...arms.values()].map(arm => [arm, sealedResponseJson(p, arm)] as const))
  // A repeated JSON key folds a leaf away (a prober identity value may hide there): the run is unsealable.
  if ([...planes.values()].some(j => j.kind === 'repeated_key'))
    return premiseMiss('causal_prior_grant_unproven:repeated_json_key')
  const ports = [...arms].map(([id, arm]): ProvenanceExchange => {
    const op = p.view.decodedOperation(arm.ref)
    const outcome = foldSealedOutcome(p.view, arm.ref)
    const refused = outcome.kind !== 'unsealed' && outcomeIsClientRejection(outcome.outcome)
    const [req, res] = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const json = planes.get(arm)
    return {
      id,
      role: arm === probe ? 'probe' : arm === create ? 'anchor' : 'timeline',
      scope: round.has(id) ? 'proof' : 'run',
      // Both only ever exempt a hop from a veto: never claimed here.
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: principal(arm),
      refused,
      committedWrite: !refused && (!op.ok || !op.value.isReadOperation),
      // R3-05 review: a form-encoded seat (`email=<local>%40<domain>`) still names the prober identity value.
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
  const handle = sealedLeafAt(p, create, effect.entityPath)
  const base = {
    exchanges: ports,
    before: (a: ProvenanceExchange, b: ProvenanceExchange) =>
      p.view.order(arms.get(a.id)!.ref, arms.get(b.id)!.ref) === 'before',
    attestation: FRESH_TENANTS_UNATTESTED,
    // Only a high-entropy string mint is surely host-issued (a small integer / enum / boolean draw is not).
    hostMinted: new Set(effect.hostMints.flatMap(m => (m.kind === 'string' ? [m.value] : []))),
    probedObjectIds: new Set(
      handle?.kind === 'string'
        ? [handle.value]
        : handle?.kind === 'number'
          ? [String(handle.value)]
          : [],
    ),
  }
  const unattested = causalGrantProvenanceVeto(base)
  // R3-05 review: the attestation rules out PRE-RUN links only, and every sealed exchange here is in-run. An attested
  // H2 link re-runs unattested over the in-run grant plane (as the legacy tenancy scope does): owner / third-party
  // reads other than the anchor become refused third-party hops, so a directory read never exonerates a prober
  // identity value an in-run owner write then seats; an owner write sending a volunteered value still links.
  // Sealed (R3-05): only the host provisioning boundary's own frozen attestation counts. A structurally identical record
  // (a JSON-decoded replay capsule, agent args, a spread copy) is never that object, so it stays unattested.
  const attested = isHostFreshTenantAttestation(freshTenant)
  const veto =
    attested && unattested?.kind === 'unattested_cross_tenant_link'
      ? causalGrantProvenanceVeto({
          ...base,
          exchanges: ports.map(x =>
            (x.principal === 'owner' || x.principal === 'outsider') &&
            !x.committedWrite &&
            x.role !== 'anchor'
              ? { ...x, principal: 'outsider' as const, refused: true }
              : x,
          ),
        })
      : unattested
  if (veto === null) return null
  const tag =
    veto.kind === 'unsealable' || veto.kind === 'unattested_cross_tenant_link'
      ? 'causal_prior_grant_unproven'
      : 'causal_intervening_grant'
  return premiseMiss(`${tag}:${veto.kind}`)
}

/**
 * Seals the request's ledger (with the run's prior exchanges when `runWide` is present) and settles it through
 * the bridge vetoes (`settleCausalAuthzVetoes`), then the C95-S4 entity custody and run-wide provenance vetoes. Fails
 * closed as `causal_spec_malformed` when the seal refuses the exchanges or a cited id is not a sealed arm.
 */
export function settleCrossTenantDeltaRequest(req: CrossTenantDeltaRequest): AuthzCausalSettlement {
  // A decoded request that omits the run-wide provenance never settles round-scoped (CE-03).
  if (req.runWide === undefined) return settlementMiss(req.family, 'run_wide_unattested')
  // Gap 2A Blocker 2: nor one naming no host canary custody (no silent veto-only or standalone default).
  const custody: { readonly kind?: unknown } | undefined = req.canaryCustody
  if (custody?.kind !== 'owner_canary_veto' && custody?.kind !== 'standalone')
    return settlementMiss(req.family, 'canary_custody_unattested')
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  if (sealed === null) return settlementMiss(req.family, 'ledger_unsealed')
  const { p, arms } = sealed
  const [probe, outsider, anon] = [
    arms.get(req.probe),
    arms.get(req.outsider.exchangeId),
    arms.get(req.anon),
  ]
  const effect = citeDelta(req, arms, entityOriginOf(req.anchor))
  if (!probe || !outsider || !anon || effect === null)
    return settlementMiss(req.family, 'arm_uncited')
  const input: AuthzCausalInput = {
    dimension: 'cross_tenant',
    family: req.family,
    probe,
    effect,
    premises: [],
    // The whole sealed run: a prior-run exchange inside a proof window poisons it like a round exchange.
    ledger: [...arms.values()],
    outsider: { kind: 'peer_denied', ctrl: outsider, tenancy: req.outsider.tenancy },
    anon,
    victimTenancy: req.victimTenancy,
    anchor: req.anchor,
    canaryCustody: req.canaryCustody,
  }
  const settled = settleCausalAuthzVetoes(input, p)
  if (!settled.ok) return settled
  const round = new Set(req.ledger.map(raw => raw.exchangeId))
  const named = new Set([
    probe.fact.exchangeId,
    outsider.fact.exchangeId,
    anon.fact.exchangeId,
    effect.create.fact.exchangeId,
    ...effect.rounds.flatMap(r => [r.baseline, r.write, r.readback].map(a => a.fact.exchangeId)),
  ])
  // R3-05: a host-planted read-anchored round has no creation moment inside the round, so any in-round poisoning
  // exchange not surely after `anchor` (even a tenant-level share or 3xx invite redemption not naming `pk`) vetoes.
  const roundPreAnchorPoison =
    isPlantedReadAnchor(p, effect) &&
    [...arms.values()].some(
      arm =>
        round.has(arm.fact.exchangeId) &&
        !named.has(arm.fact.exchangeId) &&
        poisons(p, arm) &&
        p.view.order(effect.create.ref, arm.ref) !== 'before',
    )
      ? plantedMiss('planted_entity_pre_anchor_poisoned')
      : null
  const entity: VictimEntity = {
    create: effect.create,
    reads: effect.rounds.flatMap(r => [r.baseline, r.readback]),
    entityPath: effect.entityPath,
    hostMints: effect.hostMints,
  }
  const veto =
    roundPreAnchorPoison ??
    (req.entityTenant === undefined ? null : entityTenantMiss(p, req.entityTenant, entity)) ??
    runWideMiss(p, arms, round, entity, probe, req.runWide.freshTenant)
  return veto === null
    ? withGrantWindow(input, p, settled)
    : Object.freeze({ family: req.family, ...veto })
}

/** PGT5-K6: a canary-less cross-tenant small-domain transition, every arm sealed on the run's ONE projection. */
export interface CrossTenantSmallDomainInput {
  /** The sealed transition: `write` is the probe, `otherWrites` already unions every ledger-derived poisoning write. */
  readonly effect: SmallDomainTransitionEffect
  /** Host persona custody: the owner's tenant relative to the actor's (only `cross_tenant` credits). */
  readonly victimTenancy: PersonaTenancy
  readonly premises: readonly PremiseHandoff[]
  /** Every sealed exchange of the run (prior-run exchanges included), by id. */
  readonly arms: Arms
  /** The round's own exchange ids (every other sealed exchange is prior-run scope). */
  readonly round: ReadonlySet<string>
  readonly freshTenant: FreshTenantAttestation
  /** REQUIRED to confirm (R3-05): absent fails closed `entity_tenant_unattested`. */
  readonly entityTenant: EntityTenantBinding | undefined
}

/**
 * PGT5-K6: settles a canary-less cross-tenant small-domain transition. `evaluateCausalProof` judges it first and
 * unchanged across `cross_tenant` (the third-tenant `peer_denied` control, the owner's `victim_tenancy`, then
 * `smallDomainStage`: strict order, own-target whole owner reads with the re-read, anon + outsider denials, values);
 * the bridge then only adds the cross-tenant delta's vetoes over the derived poisoning set: stale controls, the effect
 * window, every owner read the creator's own (`OWNER_READBACK`), the entity's own tenant (REQUIRED: unbound fails
 * closed) and the CE-03 run-wide grant provenance (a small-domain flip carries no host mint, so no value is ever
 * exempted as host-issued).
 */
export function settleCrossTenantSmallDomain(
  input: CrossTenantSmallDomainInput,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  const e = input.effect
  const probe = e.write
  if (e.stability.kind !== 're_read')
    return primitiveMiss('causal_spec_malformed', 'spec', 'stability_unread')
  const evaluation = evaluateCausalProof(
    {
      claim: { dimension: 'cross_tenant', probe },
      control: e.outsider,
      entitlement: {
        kind: 'victim_tenancy',
        victim: e.create,
        tenancy: input.victimTenancy,
        canaryCustody: { kind: 'standalone' },
      },
      effect: e,
      premises: input.premises,
    },
    p,
  )
  if (!evaluation.ok) return evaluation
  const reads = [e.ownerBefore, e.stability.arm, e.ownerAfter]
  // CC-R3 K3: a `canonical_op_denied` twin is cited (the stage orders it before the probe and the re-read), never poison.
  const outsider = crossTenantControlArms(e.outsider)
  const cited = [probe, e.create, ...reads, e.anonControl, ...outsider]
  const named = new Set(cited.map(a => a.fact.exchangeId))
  const poison = [...input.arms.values()]
    .filter(arm => !named.has(arm.fact.exchangeId) && poisons(p, arm))
    .map(arm => arm.fact.exchangeId)
  const window: EffectWindow = {
    victim: e.create,
    create: e.create,
    baseline: e.ownerBefore,
    readback: e.ownerAfter,
    reads,
    named: [...named],
  }
  const entity: VictimEntity = { create: e.create, reads, entityPath: e.entityPath, hostMints: [] }
  const ownerRead = (read: CustodyArm) =>
    obligation(
      p,
      'causal_effect_unwitnessed',
      OWNER_READBACK,
      { create: e.create.fact.exchangeId, readback: read.fact.exchangeId },
      [],
    )
  return (
    staleControlMiss(p, probe, [e.outsider.ctrl, e.anonControl], window, poison) ??
    effectWindowMiss(p, window, poison) ??
    reads.map(ownerRead).find(miss => miss !== null) ??
    // R3-05: this arm confirms alone (no legacy canary kernel behind it), so principal tenancy never credits by itself:
    // an entry a cross-tenant owner files INTO the actor's tenant (a submission inbox) is the actor's own entity.
    (input.entityTenant === undefined
      ? entityMiss('entity_tenant_unattested')
      : entityTenantMiss(p, input.entityTenant, entity)) ??
    runWideMiss(p, input.arms, input.round, entity, probe, input.freshTenant) ??
    // c111 W2-A: the grant window, conjunctive with `poisons()` and judged last.
    grantWindowMiss(
      p,
      { ...entity, anchor: e.create, probe, ledger: [...input.arms.values()] },
      'small_domain_transition',
    ) ??
    evaluation
  )
}
