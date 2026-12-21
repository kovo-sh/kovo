/**
 * V10-W7 cross-tenant secondary-FK write oracle, Stage 1 (C95-S4 strangler split of `tenancy-secondary-fk.ts`):
 * `admitSecondaryFkClaim` binds the FK field, the host-minted principal_b FK id and mutation canary, the tenant / persona
 * attribution, the sealed transcript and the verified principal_b anchor (preceding the probe), then hands the admitted
 * claim on as `admitted_baseline_id` or (CANARY10, after its in-run `mintedIntProof`) `admitted_small_int_fk`.
 */
import { freezeJarLineage } from '../../core/ports/kernel-host-ports.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../support/entity-handle.ts'
import { canonicalFormKeyPath } from '../support/form-bracket-path.ts'
import type { MintedIntRefusal } from '../support/object-binding-minted-int-legs.ts'
import { isSmallIntKey as isSmallIntFkId, mintedIntProof } from '../support/object-binding-scope.ts'
import { sealedResponseHeaderValues } from '../support/object-binding-types.ts'
import type { BindingExchange } from '../support/object-binding-types.ts'
import {
  anchorFkColumns,
  fkLeafPathOf,
  type AnchorFkWitness,
  type FkLeafPath,
} from '../support/secondary-fk-leaf.ts'
import { graphNodeRefutation } from '../support/tenancy-graph-binding.ts'
import type { VictimNodeRefutation } from '../support/tenancy-graph-binding.ts'
import {
  namesTenantValue,
  stripErrorSubtrees,
} from '../support/tenancy-response-leaf-primitives.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../support/tenancy-types.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
  boundarySideOf,
  hierarchyOf,
  isAncestorTenant,
  proberSealReject,
  onOwnerSide,
  type AdmittedBoundaryRelation,
} from '../support/tenant-boundary-relation.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { isHighEntropyTenancyCanary, isValidBaselineObjectId } from '../support/value-provenance.ts'
import {
  factPrincipalKey,
  sealFactTranscript,
  sealedAddressRequest,
} from './tenancy-location-id.ts'
import { buildOracleFactGraph, isShareOrGrantFact } from './tenancy-visibility.ts'
import {
  custodyOrder,
  secondaryFkFail,
  secondaryFkRejected,
  secondaryFkStageFail,
  withOrderUnsat,
  type CustodyOrder,
  type SecondaryFkFail,
  type SecondaryFkStageRejected,
} from './tenancy-secondary-fk-primitives.ts'

/*
 * DJ-K2 G1a: the oracle's object-binding ledger and its two graph consumers: the CANARY10 small-int FK legs
 * (`mintedIntProof`) and `graphRefutesFkNode`, the principal_b FK node minted at the principal_b anchor with the probe's
 * reference write as its effect, replayed through the sole tenancy graph authority (`graphNodeRefutation`,
 * `tenancy-graph-binding.ts`) in REFUTATION polarity only: a graph code that refutes there (the prober owns the FK
 * object or minted its id itself, ...) rejects the claim; every other graph verdict leaves the oracle's own legs to
 * decide, so the graph never buys recall.
 */
/**
 * Every graph fact as one sealed ledger row (`null` = the seal refused one: the whole ledger fails closed). The
 * credential plane is the host fingerprint plus the sent `authorization` / `cookie` values; a superseded generation or a
 * repeated header name (duplicate-aware fold) records none (never a prober / owner plane). DJ-RCP S1: a fresh row also
 * carries its sealed session-jar lineage when attested (`freezeJarLineage`); pending repeats that disagree on it, a
 * stale row, or an unattested lineage carry none (exact-plane credit only).
 */
function bindingLedger(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
): readonly BindingExchange[] | null {
  const exOf = new Map(pending.map(x => [oracleFactId(x), x] as const))
  const lineageOf = new Map<string, Readonly<JarLineage> | null>()
  for (const x of pending) {
    const id = oracleFactId(x),
      l = freezeJarLineage(x.jarLineage),
      had = lineageOf.get(id)
    lineageOf.set(id, had === undefined || JSON.stringify(had) === JSON.stringify(l) ? l : null)
  }
  const ledger: BindingExchange[] = []
  for (const f of graph.exchanges) {
    const ref = view.ref(f.exchangeId),
      ex = exOf.get(f.exchangeId),
      request = sealedAddressRequest(view, f)
    if ('kind' in ref) return null
    const h = request.headers.kind === 'folded' ? request.headers.entries : null
    const plane = [ex?.credentialFingerprint, h?.get('authorization'), h?.get('cookie')]
    const stale = !ex || isStaleGenerationEvidence(ex) || h === null
    const lineage = stale ? null : (lineageOf.get(f.exchangeId) ?? null)
    ledger.push({
      ref,
      principal: factPrincipalKey(f),
      credentialFingerprint: stale ? null : plane.map(v => normStr(v)).join('\n'),
      tenant: hostTenantHandle(f.tenant),
      roleTier: f.role === null ? { kind: 'absent' } : { kind: 'host_attested', tier: f.role },
      origin: f.origin,
      request,
      generation: !ex || isStaleGenerationEvidence(ex) ? 'superseded' : 'current',
      responseHeaderValues: sealedResponseHeaderValues(view, ref, Object.keys(f.responseHeaders)),
      ...(lineage?.kind === 'attested' ? { jarLineage: lineage } : {}),
    })
  }
  return ledger
}

/** The anchor / probe ledger rows, the owner's custody key and the FK id's attested key (`null` = unplaced). */
function placed(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  probeKey: string,
  id: string,
) {
  const ledger = bindingLedger(view, graph, pending)
  if (ledger === null) return null
  const at = (k: string) => ledger.find(x => x.ref === view.ref(k)) ?? null
  const probe = at(probeKey),
    anchor = at(anchorKey),
    owner = graph.exchangesById.get(anchorKey)
  const ownerKey = owner ? factPrincipalKey(owner) : null
  const key = objectBindingKey(victimPrivateObjectHandle(id))
  if (!probe || !anchor || ownerKey === null || key === null) return null
  return { ledger, probe, anchor, owner: ownerKey, key, at }
}

const SMALL_INT_UNPLACED: MintedIntRefusal = {
  rejection: { kind: 'rejected', code: 'baseline_id_invalid', detail: 'small-int FK unplaced' },
  proof: 'missing',
}

/** CANARY10: the small-int FK legs (a)-(d) on the object-binding ledger (`mintedIntProof`); unplaced fails closed. */
function smallIntFkRefusal(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  probeKey: string,
  id: string,
): MintedIntRefusal | null {
  const p = placed(view, graph, pending, anchorKey, probeKey, id)
  if (p === null) return SMALL_INT_UNPLACED
  return mintedIntProof(view, p.ledger, {
    probe: p.probe,
    anchor: p.anchor,
    owner: p.owner,
    key: p.key,
  })
}

/** The FK-node legs of the secondary-FK claim the graph reads (every member required). */
interface FkNodeClaim {
  readonly anchorKey: string
  readonly probeKey: string
  /** Fact id of the post-probe readback the probe's mutation canary must land on. */
  readonly afterKey: string
  readonly victimFkId: string
  readonly mutationCanary: string
}

/** The graph's refutation of the principal_b FK node (see the module header), or `null`: never a credit. */
function graphRefutesFkNode(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  c: FkNodeClaim,
): VictimNodeRefutation | null {
  const p = placed(view, graph, pending, c.anchorKey, c.probeKey, c.victimFkId)
  const after = p?.at(c.afterKey) ?? null
  if (p === null || after === null) return null
  return graphNodeRefutation({
    view,
    ledger: p.ledger,
    probe: p.probe,
    owner: p.owner,
    mint: p.anchor,
    node: p.key,
    canary: c.victimFkId,
    anchors: [],
    effect: { kind: 'write', mutationCanary: c.mutationCanary, ownerAfter: after.ref },
    // Refutation polarity only: a share flag can never turn a graph rejection into a refutation.
    isShareFlag: () => false,
  })
}
export interface CanonicalReadChecks {
  readonly isCanonicalSingle: (
    ex: TenancyCanaryExchange,
    fact: FactExchange,
    forbidden: readonly string[],
  ) => boolean
  readonly isCanonicalPair: (opts: {
    readonly victimEx: TenancyCanaryExchange
    readonly victimFact: FactExchange
    readonly attackerEx: TenancyCanaryExchange
    readonly attackerFact: FactExchange
    readonly victimTenant: string
    readonly attackerTenant: string
    readonly forbiddenTokens: readonly string[]
    readonly restParentPath?: string | null
  }) => boolean
}

/** The admitted secondary-FK claim every later stage reads (every member bound and verified by Stage 1). */
export interface AdmittedSecondaryFkFacts {
  readonly input: TenancyCanaryInput
  readonly fail: SecondaryFkFail
  readonly fkField: string
  readonly fkLeafPath: FkLeafPath
  readonly victimFkId: string
  readonly victimTenant: string
  readonly attackerTenant: string
  /** DJ6-S3: the owner / prober boundary (`cross_tenant`, or a claimed `same_tenant_peer`). */
  readonly relation: Extract<
    AdmittedBoundaryRelation,
    { kind: 'cross_tenant' | 'same_tenant_peer' }
  >
  readonly mutationCanary: string
  readonly ev: Partial<TenancyCanaryEvidence>
  readonly anchor: TenancyCanaryExchange
  readonly before: TenancyCanaryExchange
  readonly after: TenancyCanaryExchange
  readonly witness: TenancyCanaryInput['secondaryFkAttachWitness']
  /** The host transcript (an array: Stage 1 rejects any other shape). */
  readonly transcript: readonly TenancyCanaryExchange[]
  readonly pending: readonly TenancyCanaryExchange[]
  readonly anchorKey: string
  readonly probeKey: string
  readonly beforeKey: string
  readonly afterKey: string
  readonly graph: EvidenceFactGraph
  readonly view: EvidenceView
  readonly order: CustodyOrder
  readonly anchorFact: FactExchange
  readonly probeFact: FactExchange
  readonly beforeFact: FactExchange
  readonly afterFact: FactExchange
  readonly anchorData: unknown
  readonly fkColumns: AnchorFkWitness
}
/** Stage 1 outcome: a typed reject, or the admitted claim keyed by its principal_b FK id class. */
export type AdmittedSecondaryFkClaim =
  | SecondaryFkStageRejected
  | { readonly kind: 'admitted_baseline_id'; readonly claim: AdmittedSecondaryFkFacts }
  | { readonly kind: 'admitted_small_int_fk'; readonly claim: AdmittedSecondaryFkFacts }

/** Stage 1: admit the secondary-FK claim (see the module header); the first failing check rejects it. */
export function admitSecondaryFkClaim(
  input: TenancyCanaryInput,
  probeFact0: FactExchange,
  readChecks: CanonicalReadChecks,
): AdmittedSecondaryFkClaim {
  const verdictOf = secondaryFkFail(probeFact0),
    fail = secondaryFkStageFail(verdictOf)
  const probe = input.probeExchange,
    fkField =
      canonicalFormKeyPath(
        typeof input.secondaryFkField === 'string' ? input.secondaryFkField.trim() : '',
      ) ?? '' // GEN10-W1: a form bracket field `a[b]` names the dotted `a.b`; malformed / prototype keys never bind
  const fkLeafPath = fkLeafPathOf(fkField) // DJ-K2 G1a: the host's verbatim `fkLeafPath`, dotted
  if (fkLeafPath === null)
    return fail('missing_secondary_fk_field', 'valid secondaryFkField required')
  // CANARY10: a small-int FK id defers to the fail-closed in-run proof (`mintedIntProof`) once the graph is built.
  const intFk = !isValidBaselineObjectId(input.victimCanary) && isSmallIntFkId(input.victimCanary)
  if (!intFk && !isValidBaselineObjectId(input.victimCanary))
    return fail('baseline_id_invalid', 'victim FK id invalid')
  const victimFkId = input.victimCanary
  const victimMint = input.hostMintLedger.find(
    m => m.canary === victimFkId && m.purpose === 'victim_baseline_id',
  )
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victim FK id unminted')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant),
    attackerTenant = normStr(probe.actorTenant),
    attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'non-public tenants required', {
      victimTenant: victimTenant || null,
      attackerTenant: attackerTenant || null,
    })
  }
  // DJ6-S3: the one tenant boundary relation (principal_b = the FK mint's owner at the setup's declared role). A
  // same-tenant pair settles only as a claimed equal peer (`peerIsolation`); holder custody never attaches.
  const relation = assessTenantBoundaryRelation(
    {
      actorPersona: victimMint.ownerPersona,
      actorTenant: victimMint.ownerTenant,
      actorRole: input.victimSetupExchange?.actorRole ?? null,
    },
    probe,
    { sameTenantPeer: input.peerIsolation === true ? 'claimed' : 'not_claimed' },
    input.tenantHierarchy ?? UNATTESTED_TENANT_HIERARCHY,
  )
  if (relation.kind === 'rejected')
    return fail(relation.code, relation.detail, { victimTenant, attackerTenant })
  if (relation.kind === 'same_tenant_holder_custody')
    return fail('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  // DJ-GFT S3: the one round-wide + priorRunGrants prober seal `admitTenancyClaim` runs (c60-558613707e).
  const seal =
    relation.kind === 'cross_tenant'
      ? proberSealReject(input, isAncestorTenant(attackerTenant, victimTenant, hierarchyOf(input)))
      : null
  if (seal) return fail(seal.code, seal.detail, { victimTenant, attackerTenant })
  const baseEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
  if (!isHighEntropyTenancyCanary(input.mutationCanary))
    return fail('mutation_canary_missing_or_weak', '128-bit mutationCanary required', baseEv)
  if (input.mutationCanary === victimFkId)
    return fail('mutation_canary_not_distinct', 'mutationCanary matches victimFkId', baseEv)
  if (
    !input.hostMintLedger.some(
      m =>
        m.canary === input.mutationCanary &&
        m.purpose === 'attacker_mutation' &&
        normStr(m.ownerTenant) === attackerTenant &&
        // A same-tenant peer shares the tenant key: the mutation mint is the prober persona's own.
        (relation.kind === 'cross_tenant' || normStr(m.ownerPersona) === attackerPersona),
    )
  ) {
    return fail('unminted_mutation_canary', 'mutationCanary unminted', baseEv)
  }
  const mutationCanary = input.mutationCanary,
    ev: Partial<TenancyCanaryEvidence> = { ...baseEv, mutationCanaryVerified: true }
  const anchor = input.victimSetupExchange
  if (!anchor) return fail('missing_victim_setup_exchange', 'victim setup required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant)
    return fail('victim_anchor_tenant_mismatch', 'setup tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona)
    return fail('same_persona_victim_and_attacker', 'probe persona matches setup', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona))
    return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (victimMint.mintedInExchangeId !== anchor.exchangeId)
    return fail('victim_setup_exchange_id_mismatch', 'victim FK unbound', ev)
  const before = input.beforeReadExchange,
    after = input.afterReadExchange
  if (!before) return fail('missing_before_readback', 'beforeRead required', ev)
  if (!after) return fail('missing_or_invalid_after_readback', 'afterRead required', ev)
  if (!Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'transcript required', ev)
  const witness = input.secondaryFkAttachWitness // pmr-ffcab819c9df: judged like every recorded exchange
  const witnessArms = witness
    ? [witness.ownWrites[0].exchange, witness.ownWrites[1].exchange, witness.controlAfterRead]
    : []
  const pending = [
    anchor,
    probe,
    before,
    after,
    ...witnessArms,
    ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...input.transcript,
  ]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq)))
    return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if (
    [
      anchor,
      probe,
      before,
      ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ].some(isStaleGenerationEvidence)
  )
    return fail('stale_generation_evidence', 'anchor / probe / readback / baseline superseded', ev)
  const anchorKey = oracleFactId(anchor),
    probeKey = oracleFactId(probe),
    beforeKey = oracleFactId(before),
    afterKey = oracleFactId(after)
  const graph = buildOracleFactGraph(pending, [
    {
      value: victimFkId,
      tenant: victimTenant,
      persona: victimMint.ownerPersona,
      mintExchangeId: anchorKey,
      mintSeq: victimMint.mintedSeq ?? null,
    },
  ])
  const view = graph.integrity.ok ? sealFactTranscript(graph.exchanges) : null
  if (!view) return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const order = custodyOrder(view)
  const anchorFact = graph.exchangesById.get(anchorKey)!,
    probeFact = graph.exchangesById.get(probeKey)!
  const beforeFact = graph.exchangesById.get(beforeKey)!,
    afterFact = graph.exchangesById.get(afterKey)!
  // CANARY10 (e): a small-int FK binds only through principal_b before / after readback; legs (a)-(d): `mintedIntProof`.
  const intRej: MintedIntRefusal | null = !intFk
    ? null
    : !onOwnerSide(relation, boundarySideOf(relation, before))
      ? {
          rejection: {
            kind: 'rejected',
            code: 'baseline_id_invalid',
            detail: 'small-int FK id requires victim readback binding',
          },
          proof: 'missing',
        }
      : smallIntFkRefusal(view, graph, pending, anchorKey, probeKey, victimFkId)
  // C74 M2: every small-int reject carries its typed `subReason` (never parsed from prose).
  if (intRej) {
    const sub = intRej.proof === 'unproven' ? 'small_int_fk_unproven' : 'small_int_fk'
    return secondaryFkRejected({
      ...verdictOf(intRej.rejection.code, intRej.rejection.detail, ev),
      subReason: sub,
    })
  }
  // DJ-K2 G1a: the anchor binds the FK id through an FK-reference or own-row column witness (no key-name reading).
  const anchorData = stripErrorSubtrees(anchorFact.responseJson)
  const fkColumns = anchorFkColumns(
    anchorData,
    fkLeafPath,
    victimFkId,
    victimTenant,
    isValidBaselineObjectId,
  )
  const anchorOk =
    readChecks.isCanonicalSingle(anchor, anchorFact, [victimFkId]) &&
    isHttp2xx(anchorFact.status) &&
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    isSubstantiveSuccess(anchorFact) &&
    fkColumns.bound.length > 0
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim setup unverified', ev)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation, true, victimFkId))
    return fail('victim_anchor_public_or_shared', 'setup public/shared', ev)
  // DJ-K2 G1a: the object-binding graph refutes an FK object the prober owns or minted itself (refutation only).
  const graphRefuted = graphRefutesFkNode(view, graph, pending, {
    anchorKey,
    probeKey,
    afterKey,
    victimFkId,
    mutationCanary,
  })
  if (graphRefuted) return fail('baseline_object_belongs_to_attacker', graphRefuted.detail, ev)
  // A same-tenant peer's tenant value names principal_b's own tenant too: only a cross-tenant anchor can name the prober's.
  if (relation.kind === 'cross_tenant' && namesTenantValue(anchorData, attackerTenant))
    return fail(
      'baseline_object_belongs_to_attacker',
      'victim anchor names the attacker tenant',
      ev,
    )
  const anchorFirst = order.beforeObligation(anchorFact, probeFact)
  if (anchorFirst.kind !== 'discharged')
    return secondaryFkRejected(
      withOrderUnsat(
        anchorFirst,
        verdictOf('probe_precedes_victim_anchor', 'probe precedes setup', ev),
      ),
    )
  const claim: AdmittedSecondaryFkFacts = {
    input,
    fail: verdictOf,
    fkField,
    fkLeafPath,
    victimFkId,
    victimTenant,
    attackerTenant,
    relation,
    mutationCanary,
    ev,
    anchor,
    before,
    after,
    witness,
    transcript: input.transcript,
    pending,
    anchorKey,
    probeKey,
    beforeKey,
    afterKey,
    graph,
    view,
    order,
    anchorFact,
    probeFact,
    beforeFact,
    afterFact,
    anchorData,
    fkColumns,
  }
  return intFk ? { kind: 'admitted_small_int_fk', claim } : { kind: 'admitted_baseline_id', claim }
}
