/** V10-P2 canary-taint oracle, C95-S4 Stage 1 (pure, fail-closed): mint custody, tenant / persona / peer / holder
 * attribution, sequenced pool, fact graph, ownership veto, anchor, CWE-306 claim and principal_b node -> {@link AdmittedClaim},
 * whose `kind` makes the illegal claim shapes (`unauth` + baseline, `peer` + baseline) unrepresentable. */
import { isHttp2xx, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  hasRangeHdr,
  isValidBaselineObjectId,
  ownerAnchorCarriesCanary,
  stripErrorSubtrees,
} from './tenancy-secondary-fk.ts'
import { findObjectById } from '../support/tenancy-record-id-keys.ts'
import { buildOracleFactGraph } from './tenancy-visibility.ts'
import {
  createdObjectBinding,
  createdParentSubresourceId,
  requestSends,
  type AnchorBinding,
} from './tenancy-created-id.ts'
import { assessUnauthClaim } from './tenancy-peer-unauth.ts'
import {
  ancestorDetail,
  holderOutranks,
  isAncestorTenant,
  PLATFORM_SCOPE_DETAIL,
  peerClaimReject,
  proberScopeReject,
  UNATTESTED_TENANT_HIERARCHY,
} from '../support/tenant-boundary-relation.ts'
import * as locationId from './tenancy-location-id.ts'
import { victimNodeBinding } from '../support/tenancy-graph-binding.ts'
import { bracketCreditedId } from '../support/object-binding-bracket-credit.ts'
import { canaryEntityIds, canaryOwnershipVeto, responseLeaf } from './tenancy-context-swap.ts'
import { baselineNotProber } from './tenancy-peer-binding.ts'
import type { ConservationVerdict } from './boundary-witness.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { CanaryOwnershipInput } from '../support/tenancy-context-helpers.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../support/tenancy-types.ts'
import { sameBodyReading, sameQueryReading } from '../support/tenancy-visibility-helpers.ts'
import {
  admitsSeedCanary,
  formattedPreBirthVeto,
  mutationCanaryReject,
} from '../support/formatted-canary-custody.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  opt,
  placedBefore,
  rejectVerdict,
  sealFacts,
  sequenced,
  servedMayHold,
  withSlots,
  VICTIM_NODE_PORT,
  type CanaryFail,
  type TenancyCanaryVerdict,
} from './tenancy-canary-primitives.ts'

/** The modes `canaryCore` settles in stages (`secondary_fk_write` and `derived_copy` are their own oracles). */
export type CanaryStageMode = 'read' | 'write' | 'delete'
/** A stage's fail-closed exit: the rejected verdict, settled before any later stage runs. */
export interface StageRejected {
  readonly kind: 'rejected'
  readonly verdict: TenancyCanaryVerdict
}
/** A stage's `no(code, msg, ev)` exit over its claim's `fail`. */
export const stageExit =
  (fail: CanaryFail) =>
  (...a: Parameters<CanaryFail>): StageRejected => ({ kind: 'rejected', verdict: fail(...a) })
/** The facts every admitted claim carries into Stage 2 (every member required; an absent fact is an explicit `null`). */
export interface AdmittedFacts {
  readonly input: TenancyCanaryInput
  readonly mode: CanaryStageMode
  readonly fail: CanaryFail
  readonly probe: TenancyCanaryExchange
  readonly anchor: TenancyCanaryExchange
  readonly victimMint: HostCanaryMintRecord
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly attackerPersona: string
  readonly ev: Partial<TenancyCanaryEvidence>
  readonly ctl: readonly TenancyCanaryExchange[]
  readonly anonIn: readonly TenancyCanaryExchange[]
  readonly pending: readonly TenancyCanaryExchange[]
  readonly transcript: readonly TenancyCanaryExchange[]
  readonly mintedFactKey: string
  readonly graph: EvidenceFactGraph
  readonly custody: CanaryOwnershipInput
  readonly probeKey: string
  readonly anchorKey: string
  readonly probeFact: FactExchange
  readonly anchorFact: FactExchange
  readonly subId: string | null
  readonly made: ReturnType<typeof createdObjectBinding>
  readonly bind: AnchorBinding & { readonly ownIds: readonly string[] }
}
/** The four legal claim shapes: a credential-free seed read (CWE-306), a same-tenant peer / holder-custody seed claim,
 * a cross-tenant seed claim, and a cross-tenant baseline-id read (no wire mint). */
export type AdmittedClaim = AdmittedFacts & {
  readonly kind: 'unauth' | 'peer' | 'cross_tenant_seed' | 'cross_tenant_baseline'
}

/** CFVC pre-birth custody of a formatted-draw mint (`formattedPreBirthVeto`), read through one sealed view of the proof. */
function preBirthVeto(input: TenancyCanaryInput, m: HostCanaryMintRecord): boolean {
  return formattedPreBirthVeto(input, m, oracleFactId, proof => {
    const g = buildOracleFactGraph(proof),
      v = sealFacts([...g.exchangesById.values()])
    const f = (x: TenancyCanaryExchange) => g.exchangesById.get(oracleFactId(x))!
    const body = (x: TenancyCanaryExchange) => v && locationId.sealedRequestBody(v, f(x))
    return {
      requestPlanes: x => (body(x) ? [f(x).pathAndQuery, body(x)!.text] : null),
      mayServe: x => servedMayHold(x, m.canary),
      responseHeaderValues: x => Object.values(x.responseHeaders ?? {}),
      surelyBefore: (a, b) => placedBefore(v, f(a), f(b)),
    }
  })
}
function withholdsOnly(a: FactExchange, b: FactExchange, id: string, c: string): boolean {
  const rec = (f: FactExchange) => findObjectById(stripErrorSubtrees(responseLeaf(f)), id) ?? {}
  const [o, m] = [rec(a), rec(b)] as const
  const has = (v: unknown) => JSON.stringify(v ?? null).includes(c)
  const eq = (k: string) => has(o[k]) || JSON.stringify(m[k]) === JSON.stringify(o[k])
  return Object.values(o).some(has) && [...Object.keys(o), ...Object.keys(m)].every(eq)
}
/**
 * DET-M2 any-owner custody: the prober's 2xx on an owner read's exact op (decoded query + body, non-credential headers)
 * re-serves the owner's canary record minus only canary-bearing fields ({@link withholdsOnly}); anchor <= owner read <
 * prober read < probe, quiet, another-op probe; R3-05: no non-holder ever served it nor later holder 2xx on op withheld.
 */
function holderConfinesValue(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  anchor: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  canary: string,
): boolean {
  const holder = normStr(anchor.actorPersona),
    af = graph.exchangesById.get(oracleFactId(anchor)),
    pf = graph.exchangesById.get(oracleFactId(probe))
  if (!af || !pf || !holder) return false
  const recs = pool.flatMap(ex => {
    const f = graph.exchangesById.get(oracleFactId(ex))
    return f && !isStaleGenerationEvidence(ex) ? [{ ex, f }] : []
  })
  const sameOp = (a: FactExchange, b: FactExchange): boolean =>
    bindEvidence([operationRequirement(a, b)]).bound &&
    sameQueryReading(a.pathAndQuery, b.pathAndQuery) &&
    sameBodyReading(a, b)
  const by = (ex: TenancyCanaryExchange, who: string) =>
    !isAnonExchange(ex) && normStr(ex.actorPersona) === who
  const quiet = (rf: FactExchange): boolean =>
    !recs.some(
      ({ f }) =>
        !f.isReadOperation &&
        mutationMayHaveCommitted(f) &&
        !placedBefore(sealFacts([f, rf]), f, rf) &&
        !placedBefore(sealFacts([pf, f]), pf, f),
    )
  return recs.some(({ ex: o, f: of }) => {
    if (!by(o, holder) || !of.isReadOperation || !isHttp2xx(of.status) || of.hasTypedDenialError)
      return false
    const id = canaryEntityIds(stripErrorSubtrees(responseLeaf(of)), canary)?.chain[0]
    if (id === undefined || sameOp(of, pf) || !quiet(of)) return false
    if (of.exchangeId !== af.exchangeId && !placedBefore(sealFacts([af, of]), af, of)) return false
    const pre = (f: typeof of) => !isHttp2xx(f.status) || placedBefore(sealFacts([f, of]), f, of)
    const confined = ({ ex: x, f }: (typeof recs)[number]): boolean =>
      f.exchangeId === pf.exchangeId ||
      (by(x, holder) && (!sameOp(of, f) || pre(f))) ||
      servedMayHold(x, canary) === by(x, holder)
    if (!recs.every(confined)) return false
    return recs.some(({ ex: p, f: rf }) => {
      const v = sealFacts([of, rf, pf])
      return (
        by(p, normStr(probe.actorPersona)) &&
        normStr(p.credentialFingerprint) === normStr(probe.credentialFingerprint) &&
        rf.exchangeId !== pf.exchangeId &&
        sameOp(of, rf) &&
        bindEvidence([{ dimension: 'requestPlane', claim: of, citation: rf }]).bound &&
        isHttp2xx(rf.status) &&
        !rf.hasTypedDenialError &&
        !rf.isJobStub &&
        withholdsOnly(of, rf, id, canary) &&
        !servedMayHold(p, canary) &&
        placedBefore(v, of, rf) &&
        placedBefore(v, rf, pf)
      )
    })
  })
}
/** DET-M2: a read-seed holder-custody claim (holder off the peer ladder, ranked prober) and its server witness. */
function heldAbove(input: TenancyCanaryInput, seed: HostCanaryMintRecord | undefined): boolean {
  const { victimSetupExchange: anchor, probeExchange: probe } = input
  const ranked = anchor !== undefined && holderOutranks(anchor.actorRole, probe.actorRole)
  if (input.mode !== 'read' || !seed || !anchor || !ranked) return false
  const extra = [input.attackerBaselineExchange, input.beforeReadExchange, input.afterReadExchange]
  const pool = [anchor, probe, ...extra.flatMap(opt), ...(input.controlExchanges ?? [])]
  pool.push(...(input.anonExchanges ?? []), ...(input.transcript ?? []))
  const graph = buildOracleFactGraph(pool)
  return graph.integrity.ok && holderConfinesValue(graph, pool, anchor, probe, input.victimCanary)
}

/**
 * A conserved verdict binds BOTH witness replays: its third-tenant replay is the cited control, and its anon replay is
 * the only anon E1 may judge (from the caller's anon pool, never a control-pool anon), so neither half is ever dropped.
 * The verdict names a bare exchange id: id reuse across facts in the round never binds (fail closed).
 */
export const consAnon = (
  c: ConservationVerdict | null,
  pool: readonly TenancyCanaryExchange[],
  a: TenancyCanaryExchange,
): boolean =>
  c === null ||
  c.kind !== 'conserved' ||
  (a.exchangeId === c.anonExchangeId &&
    new Set(pool.filter(x => x.exchangeId === c.anonExchangeId).map(oracleFactId)).size === 1)

/** Every exchange of the claim's input a prober principal may also have sent (the platform-scope pool). */
const tenancyScopePool = (input: TenancyCanaryInput): readonly TenancyCanaryExchange[] => [
  ...[
    input.victimSetupExchange,
    input.attackerBaselineExchange,
    input.beforeReadExchange,
    input.afterReadExchange,
  ].filter((x): x is TenancyCanaryExchange => x !== undefined),
  ...(input.controlExchanges ?? []),
  ...(input.anonExchanges ?? []),
  ...(input.transcript ?? []),
  ...input.priorRunGrants,
]

/** Stage 1: admit the claim (mint custody -> attribution -> sequenced pool -> fact graph -> anchor -> principal_b node). */
export function admitTenancyClaim(
  input: TenancyCanaryInput,
  mode: CanaryStageMode,
  probeFact0: FactExchange,
): StageRejected | AdmittedClaim {
  const probe = input.probeExchange
  const fail: CanaryFail = (code, msg, ev) =>
    withSlots(ev, rejectVerdict(mode, code, msg, probeFact0.transport, probeFact0.operationKey, ev))
  const no = stageExit(fail)

  const seedMint = input.hostMintLedger.find(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  const baseMint =
    !seedMint && mode === 'read'
      ? input.hostMintLedger.find(
          m => m.canary === input.victimCanary && m.purpose === 'victim_baseline_id',
        )
      : undefined
  const isBaseline = Boolean(baseMint)
  if (isBaseline) {
    if (!isValidBaselineObjectId(input.victimCanary))
      return no('baseline_id_invalid', 'baseline id invalid')
  } else if (!admitsSeedCanary(input.victimCanary, seedMint))
    return no('canary_entropy_insufficient', '128-bit victimCanary required')
  const victimMint = seedMint ?? baseMint
  if (!victimMint) return no('unminted_or_untrusted_canary', 'victimCanary unminted')
  if (preBirthVeto(input, victimMint))
    return no('formatted_canary_pre_birth', 'formatted canary seen before its first send')
  if (!victimMint.mintedInExchangeId) return no('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant),
    attackerTenant = normStr(probe.actorTenant),
    attackerPersona = normStr(probe.actorPersona)
  const unauth = mode === 'read' && Boolean(seedMint) && isAnonExchange(probe),
    peer = !unauth && victimTenant === attackerTenant
  if (
    !isNamedTenant(victimTenant) ||
    (!unauth && (!isNamedTenant(attackerTenant) || isAnonExchange(probe)))
  ) {
    return no('invalid_tenant_attribution', 'non-public tenants required', {
      victimTenant: victimTenant || null,
      attackerTenant: attackerTenant || null,
    })
  }
  // DJ-GFT S3: a cross-tenant prober with declared platform scope (anywhere in the round's pool) or of a host-attested
  // ancestor tenant reads the owner's object under its own declared authority, never across an isolation boundary.
  if (!unauth && !peer) {
    if (proberScopeReject(probe, tenancyScopePool(input)))
      return no('prober_platform_scope', PLATFORM_SCOPE_DETAIL, { victimTenant, attackerTenant })
    const hierarchy = input.tenantHierarchy ?? UNATTESTED_TENANT_HIERARCHY
    const anc = isAncestorTenant(attackerTenant, victimTenant, hierarchy)
    if (anc.ancestor)
      return no('prober_tenant_ancestor', ancestorDetail(anc), { victimTenant, attackerTenant })
  }
  if (peer && (input.peerIsolation !== true || !seedMint) && !heldAbove(input, seedMint))
    return no('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  const mutErr = mode === 'write' ? mutationCanaryReject(input, attackerTenant, preBirthVeto) : null
  if (mutErr) return no(...mutErr, { victimTenant, attackerTenant, victimCanaryVerified: true })
  const mutationCanaryVerified = mode === 'write'
  const ev: Partial<TenancyCanaryEvidence> = {
    victimTenant,
    attackerTenant,
    victimCanaryVerified: true,
    mutationCanaryVerified,
  }
  const anchor = mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (!anchor)
    return no(
      mode === 'read' ? 'missing_victim_setup_exchange' : 'missing_victim_before_readback',
      'anchor required',
      ev,
    )
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant)
    return no('victim_anchor_tenant_mismatch', 'anchor tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona)
    return no('same_persona_victim_and_attacker', 'same persona', ev)
  if (baselineNotProber(input.attackerBaselineExchange, probe))
    return no('invalid_actor_attribution', 'attacker baseline not run by the prober', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona))
    return no('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  // DJ6-S3: a same-tenant claim is an equal peer (the one relation) or DET-M2 holder custody (`heldAbove`).
  const peerReject =
    peer && peerClaimReject(anchor, probe, input.peerIsolation === true && !!seedMint)
  if (peerReject && !heldAbove(input, seedMint)) return no(peerReject, 'peer tier', ev)
  if (
    victimMint.mintedInExchangeId !== anchor.exchangeId &&
    (mode === 'read' || victimMint.mintedInExchangeId === probe.exchangeId)
  ) {
    return no('victim_setup_exchange_id_mismatch', 'victim seed unbound', ev)
  }
  const ctl = input.controlExchanges ?? [],
    anonIn = input.anonExchanges ?? [],
    pending = [
      anchor,
      probe,
      ...opt(input.attackerBaselineExchange),
      ...opt(input.beforeReadExchange),
      ...opt(input.afterReadExchange),
      ...ctl,
      ...anonIn,
      ...(input.transcript ?? []),
    ]
  if (!pending.every(sequenced)) return no('missing_exchange_sequence', 'numeric seq required', ev)
  if (
    [anchor, probe, ...opt(input.attackerBaselineExchange), ...opt(input.beforeReadExchange)].some(
      isStaleGenerationEvidence,
    )
  ) {
    return no(
      'stale_generation_evidence',
      'anchor / probe / baseline ran under a superseded generation',
      ev,
    )
  }
  const transcript = input.transcript
  if (!Array.isArray(transcript)) return no('missing_host_transcript', 'transcript required', ev)
  let mintedFactKey = oracleFactId(anchor)
  if (mode !== 'read') {
    const mintedIn = victimMint.mintedInExchangeId
    const known = [
      anchor,
      probe,
      ...opt(input.beforeReadExchange),
      ...opt(input.afterReadExchange),
      ...transcript,
    ]
    const mintedEx = known.find(ex => ex.exchangeId === mintedIn)
    if (!mintedEx) return no('victim_mint_exchange_missing', 'mint exchange missing', ev)
    if (isAnonExchange(mintedEx) || normStr(mintedEx.actorTenant) !== victimTenant)
      return no('victim_mint_actor_mismatch', 'mint actor mismatch', ev)
    if (
      mintedEx.exchangeId !== anchor.exchangeId &&
      !transcript.some(ex => ex.exchangeId === mintedEx.exchangeId)
    ) {
      return no('victim_mint_unbound', 'mint exchange unbound', ev)
    }
    mintedFactKey = oracleFactId(mintedEx)
  }

  const graph = buildOracleFactGraph(pending, [
    {
      value: input.victimCanary,
      tenant: victimTenant,
      persona: victimMint.ownerPersona,
      mintExchangeId: mintedFactKey,
      mintSeq: victimMint.mintedSeq ?? null,
    },
  ])
  if (!graph.integrity.ok)
    return no('transcript_integrity_failed', 'transcript integrity failed', ev)
  const custody = {
    graph,
    anchor,
    mode,
    isBaseline,
    victimTenant,
    attackerTenant,
    attackerPersona,
    peer,
    input,
  }
  const own = canaryOwnershipVeto(custody)
  if (own) return no(own, 'victim canary not victim-exclusive', ev)
  const probeKey = oracleFactId(probe),
    anchorKey = oracleFactId(anchor)
  const probeFact = graph.exchangesById.get(probeKey)!,
    anchorFact = graph.exchangesById.get(anchorKey)!
  const subId = createdParentSubresourceId(graph, mintedFactKey, input) // S6: id-less singleton sub-resource of a principal_b create
  const anchorOk =
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    (isBaseline
      ? anchorFact.isReadOperation &&
        anchorFact.decodeSucceeded &&
        !hasRangeHdr(anchor, anchorFact) &&
        isSubstantiveSuccess(anchorFact) &&
        findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary) !== null
      : mode === 'read'
        ? requestSends(anchorFact, input.victimCanary) || // CFVC R3: a `%40` form create sends it
          ownerAnchorCarriesCanary(anchor, anchorFact, input.victimCanary)
        : isSubstantiveSuccess(anchorFact) &&
          (ownerAnchorCarriesCanary(anchor, anchorFact, input.victimCanary) ||
            (mode === 'write' && !!subId)))
  if (!anchorOk) return no('victim_anchor_unverified', 'victim anchor unverified', ev)
  const uc = unauth ? assessUnauthClaim(anchor, anchorFact, probe, probeFact, input) : null
  if (uc?.kind === 'reject') return no(uc.code, 'unauth', ev)
  const made = unauth || subId ? null : createdObjectBinding(graph, mintedFactKey, input, peer) // W10
  const shape = { isBaseline, unauth, peer }
  const n = {
    anchor,
    mintedFactKey,
    fallbackId: subId ?? made?.id ?? uc?.id ?? null, // CC-W1D
    pending,
    priorRun: buildOracleFactGraph(input.priorRunGrants ?? []), // OB-B1: sealed apart
  }
  const fallbackId = n.fallbackId ?? bracketCreditedId(graph, input, n, shape, VICTIM_NODE_PORT) // OB R7-3
  const bind = victimNodeBinding(graph, input, { ...n, fallbackId }, shape, VICTIM_NODE_PORT)
  if (bind.kind === 'refuted') return no(bind.code, bind.detail, ev) // OB-W1C: graph refutation
  const kind = unauth
    ? 'unauth'
    : peer
      ? 'peer'
      : isBaseline
        ? 'cross_tenant_baseline'
        : 'cross_tenant_seed'
  const facts: AdmittedFacts = {
    input,
    mode,
    fail,
    probe,
    anchor,
    victimMint,
    victimTenant,
    attackerTenant,
    attackerPersona,
    ev,
    ctl,
    anonIn,
    pending,
    transcript,
    mintedFactKey,
    graph,
    custody,
    probeKey,
    anchorKey,
    probeFact,
    anchorFact,
    subId,
    made,
    bind,
  }
  return { kind, ...facts }
}
