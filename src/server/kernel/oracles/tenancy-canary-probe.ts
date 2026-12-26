/** V10-P2 canary-taint oracle, C95-S4 Stage 2 (pure, fail-closed): anchor < probe, GraphQL partial data,
 * anchor publicness & carrier veto, anti-reflection vs write / delete guards, non-null principal_b id + non-empty target
 * tuple, handle-flow veto, and the principal_a baseline sweep vs seed provenance taint -> {@link ProbedClaim}. */
import { gqlPartialSurvivingData, mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { dataBesideError } from '../../protocol/operation-ir.ts'
import {
  hasReflectionInRequest,
  hasSubstantiveJson,
  isHttp2xx,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  dataPayloadContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { probeCanaryAbsenceCode } from './tenancy-secondary-fk-primitives.ts'
import { findObjectById } from '../support/tenancy-record-id-keys.ts'
import { isShareOrGrantFact } from './tenancy-visibility.ts'
import {
  anchorPublicOrShared,
  wireRefutedVisibilityPairs,
} from './tenancy-visibility-wire-control.ts'
import {
  attackerCarrierVeto,
  deleteParentFk,
  deleteResultMayDeclareZero,
  objectBoundCanary,
  responseLeaf,
  tenantContextSwap,
} from './tenancy-context-swap.ts'
import { verifyBaselineAttribution } from './tenancy-peer-binding.ts'
import { hostMinted, victimIssuedHandle } from './tenancy-handle-veto.ts'
import type { KernelHandleCollision } from '../primitives/index.ts'
import {
  baselineHostBound,
  baselineWindowOf,
  getProbeReject,
  surelyAfter,
} from './tenancy-probe-window.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { subtreeContainsCanary } from '../support/tenancy-context-helpers.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../support/tenancy-types.ts'
import { statusAdmitsOk } from '../support/typed-outcome.ts'
import { ambiguousTarget, sameConcreteTarget } from '../support/tenancy-visibility-helpers.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import {
  cited,
  isCanonicalUnfilteredCollectionRead,
  isCanonicalUnfilteredReadSingle,
  opt,
  orderGap,
  probePublicOrShared,
  placedBefore,
  sealedBodies,
  sealFacts,
  sequenced,
  servedMayHold,
  tenantArgSwap,
  wireControlMode,
  type CiteSlot,
} from './tenancy-canary-primitives.ts'
import { stageExit, type AdmittedClaim, type StageRejected } from './tenancy-canary-admission.ts'
import { requestSends } from './tenancy-created-id.ts'

/** An admitted claim whose probe verified: a bound principal_b id, its non-empty target tuple, and the listing shape. */
export type ProbedClaim = AdmittedClaim & {
  readonly victimId: string
  readonly targetIds: readonly [string, ...string[]]
  readonly seedCollection: boolean
}

/**
 * BH95 / C60: an principal_a collection read between anchor and probe. `bound` (a crediting baseline) needs a canonical
 * pair placed by sealed host order surely after the anchor and surely before the probe (`baselineHostBound`); `scan`
 * (only opens the post-baseline veto window) is any read the view does not place outside anchor -> probe, and a GraphQL
 * pair whose request body is unobservable. Veto polarity: an unplaceable order or body keeps scanning (fail closed).
 */
function isBoundAttackerBaseline(
  ex: TenancyCanaryExchange,
  f: FactExchange,
  anchor: TenancyCanaryExchange,
  anchorF: FactExchange,
  probe: TenancyCanaryExchange,
  probeF: FactExchange,
  victimT: string,
  attackerT: string,
  victimId: string,
): 'bound' | 'scan' | null {
  if (
    isAnonExchange(ex) ||
    normStr(ex.actorTenant) !== attackerT ||
    normStr(ex.origin) !== normStr(probeF.origin)
  )
    return null
  const v = sealFacts([anchorF, f, probeF])
  if (placedBefore(v, f, anchorF) || placedBefore(v, probeF, f)) return null
  if (
    !isHttp2xx(f.status) ||
    f.semanticOutcome !== 'ok' ||
    f.hasTypedDenialError ||
    targetsExactObject(ex, victimId, f)
  )
    return null
  const segs = probeF.pathTemplate.split('/').filter(Boolean),
    last = segs[segs.length - 1] ?? ''
  const parent =
    segs.length >= 2 && (last.startsWith('{') || last.startsWith(':'))
      ? `/${segs.slice(0, -1).join('/')}`
      : null
  const canonical = isCanonicalUnfilteredCollectionRead({
    victimEx: anchor,
    victimFact: anchorF,
    attackerEx: ex,
    attackerFact: f,
    victimTenant: victimT,
    attackerTenant: attackerT,
    forbiddenTokens: [victimId],
    restParentPath: parent,
  })
  if (!canonical) return f.transport === 'graphql' && !sealedBodies(anchorF, f) ? 'scan' : null
  const seqs = [anchor, ex, probe].every(sequenced)
  return seqs && baselineHostBound(anchorF, f, probeF) ? 'bound' : 'scan'
}
const anyAnchorPublicOrShared = (
  vq: Omit<Parameters<typeof anchorPublicOrShared>[0], 'victimId'>,
  ids: readonly string[],
  refuted: ReadonlySet<string> | null,
  peer: boolean,
  explicit: boolean | undefined,
): boolean =>
  (ids.length > 0 ? ids : [null]).some(victimId =>
    anchorPublicOrShared({ ...vq, victimId }, refuted, peer, explicit),
  )
/**
 * BH4-03: canonical unfiltered collection read binding the seed canary to the victim object, or an HTML PRG tenant-selector /
 * query-carried id listing (`made.collection`, `tenancy-created-id.ts`); both face the B10a collection audience witness.
 */
function isSeedCollectionProbe(
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  victimId: string,
  canary: string,
  gqlPartial: unknown,
  declaredListing: boolean,
): boolean {
  if (declaredListing) return true
  const last = pf.pathTemplate.split(/[?#]/, 1)[0]!.split('/').filter(Boolean).pop() ?? ''
  if (/[:{[*]/.test(last[0] ?? '') || /[;#%]/.test(probe.path) || ambiguousTarget(probe.path))
    return false
  if (
    [probe.path, pf.pathAndQuery].some(s => s.includes(victimId)) ||
    !isCanonicalUnfilteredReadSingle(probe, pf, [victimId, canary])
  )
    return false
  return objectBoundCanary(gqlPartial ?? stripErrorSubtrees(responseLeaf(pf)), victimId, canary)
}
/** Seed modes: the first transcript / control / anon exchange outside `skip` whose request reflects the victim canary. */
function provenanceTaint(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  skip: readonly string[],
): string | null {
  const canary = input.victimCanary
  for (const ex of [
    ...(input.transcript ?? []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]) {
    const ek = oracleFactId(ex)
    if (skip.includes(ek)) continue
    const ef = graph.exchangesById.get(ek)
    if (
      ef &&
      (graph.reflectedCanaries.get(ek)?.includes(canary) || hasReflectionInRequest(ef, canary))
    )
      return ex.exchangeId
  }
  return null
}
/** The handle veto's reason + citation. FIX-C10V13-P0-2: an issuer outside the round graph was recorded run-wide
 * (`priorRunGrants`): it is cited `run_wide` and the reason names the `run-wide grant` (C74 prose parity). */
function handleVetoReject(
  graph: EvidenceFactGraph,
  hit: KernelHandleCollision,
  ev: Partial<TenancyCanaryEvidence>,
): [string, Partial<TenancyCanaryEvidence> & CiteSlot] {
  const handle = hit.issuerExchangeId,
    runWide = !graph.exchangesById.has(handle)
  return [
    `probe carries a victim-issued handle from ${handle}${runWide ? `: run-wide grant ${handle}` : ''}`,
    { ...cited(ev, 'grant', handle, runWide ? 'run_wide' : undefined), collision: hit },
  ]
}

/**
 * Each `[member, value]` pair under `node` whose string value carries `canary` (an array entry reads under the array's
 * own member; a value under no member names none).
 */
function canaryMembers(
  node: unknown,
  canary: string,
  member: string | null = null,
  d = 0,
): string[] {
  if (typeof node === 'string')
    return member !== null && node.includes(canary) ? [JSON.stringify([member, node])] : []
  if (d > 8 || typeof node !== 'object' || node === null) return []
  const listed = Array.isArray(node)
  return Object.entries(node).flatMap(([k, v]) =>
    canaryMembers(v, canary, listed ? member : k, d + 1),
  )
}

/**
 * The exact position (member names and list indexes from the root) of each string under `node` that is the canary itself.
 * Iterative and total: a slot skipped at some depth would weaken the every-slot check.
 */
function canarySlots(node: unknown, canary: string): string[] {
  const slots: string[] = []
  const work: (readonly [unknown, readonly string[]])[] = [[node, []]]
  for (let w = work.pop(); w; w = work.pop()) {
    const [value, path] = w
    if (value === canary) slots.push(JSON.stringify(path))
    else if (typeof value === 'object' && value !== null)
      for (const [k, v] of Object.entries(value)) work.push([v, [...path, k]])
  }
  return slots
}

/**
 * The probe's data `view` serves a member the owner's admitted (`ok`) anchor was served. An owner reply with an error
 * member at any depth may hold refusal prose of its own, so only a field whose whole value is the canary counts there,
 * never a sentence: a top-level data member, or nested fields when the view serves every canary slot the owner was
 * served (a refusal that repeats one failed sub-entry misses the owner's record itself).
 */
function servesAnchorMember(view: unknown, anchor: FactExchange, canary: string): boolean {
  const served = canaryMembers(view, canary)
  const beside = dataBesideError(anchor.responseJson)
  if (beside === undefined) {
    const owned = isSubstantiveSuccess(anchor) ? canaryMembers(anchor.responseJson, canary) : []
    return owned.some(m => served.includes(m))
  }
  if (!statusAdmitsOk(anchor.status, 'credit') || anchor.isMasked || anchor.isJobStub) return false
  if (typeof beside !== 'object' || beside === null) return false
  const topLevel = Array.isArray(beside) ? [] : Object.entries(beside)
  if (topLevel.some(([k, v]) => v === canary && served.includes(JSON.stringify([k, v]))))
    return true
  const slots = canarySlots(beside, canary)
  const viewSlots = canarySlots(view, canary)
  return slots.length > 0 && slots.every(slot => viewSlots.includes(slot))
}

/**
 * WCC-05: the data view of a whole REST `2xx` read that serves the victim canary beside an error member, else `null`.
 * The view drops error objects and envelope prose, but refusal prose may sit under any member name, so the view credits
 * only a member that repeats, name and exact value, one the owner's anchor sent or was cleanly served: a sentence that
 * names the canary is no record. An anonymous reply of the same shape mints a public veto (`servedBesideRefusal`).
 */
function restDataBesideError(f: FactExchange, anchor: FactExchange, canary: string): unknown {
  if (f.transport !== 'rest' || f.isMasked || f.isJobStub || isSubstantiveSuccess(f)) return null
  if (!statusAdmitsOk(f.status, 'credit')) return null
  const view = dataBesideError(f.responseJson)
  if (!hasSubstantiveJson(view)) return null
  const sent = canaryMembers(anchor.args, canary)
  const repeatsSent = canaryMembers(view, canary).some(m => sent.includes(m))
  return repeatsSent || servesAnchorMember(view, anchor, canary) ? view : null
}

/**
 * WCC-06: the surviving roots of a whole GraphQL `2xx` reply whose every error carries a `path`, else `null`. An `error`
 * outcome (short batch, oversized or unreadable reply) has no trusted slot-to-reply binding, so it never credits. Error
 * subtrees nested in `data` are dropped like on a clean reply. A baseline id keeps the typed-denial shape only.
 */
function gqlDataBesideError(f: FactExchange, isBaseline: boolean): unknown {
  if (f.transport !== 'graphql' || f.isMasked || f.isJobStub) return null
  if (!statusAdmitsOk(f.status, 'credit') || f.semanticOutcome === 'error') return null
  if (!f.hasTypedDenialError && (isBaseline || f.semanticOutcome === 'ok')) return null
  const view = stripErrorSubtrees(gqlPartialSurvivingData(f.responseJson, 'probe'))
  return hasSubstantiveJson(view) ? view : null
}

/** Stage 2: verify the probe against the admitted claim (and, for a baseline id, principal_a's own collection). */
export function verifyProbeAndBaseline(c: AdmittedClaim): StageRejected | ProbedClaim {
  const { input, mode, graph, pending, anchor, probe, anchorFact, probeFact, bind, ev } = c
  const { victimTenant, attackerTenant, attackerPersona, ctl, anonIn, transcript } = c
  const { probeKey, anchorKey, mintedFactKey } = c
  const isBaseline = c.kind === 'cross_tenant_baseline',
    unauth = c.kind === 'unauth',
    peer = c.kind === 'peer'
  const no = stageExit(c.fail)
  const apGap = orderGap(anchor, probe, ev) // C85-W1-K1: carries the unmet `Before` diff
  if (apGap) return no('probe_precedes_victim_anchor', 'probe precedes victim anchor', apGap)
  const gqlSurviving = mode === 'read' ? gqlDataBesideError(probeFact, isBaseline) : null
  // REST beside-error credit is for a seed canary only: a baseline id may be echoed by the refusal itself.
  const partial =
    mode === 'read' && !isBaseline && gqlSurviving === null
      ? restDataBesideError(probeFact, anchorFact, input.victimCanary)
      : gqlSurviving
  if ((probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError) && partial === null) {
    // A non-ok probe whose data view carries the unreflected seed canary is no enforced-control witness.
    const leaked =
      mode === 'read' &&
      !isBaseline &&
      dataPayloadContainsCanary(probe, probeFact, input.victimCanary) &&
      !hasReflectionInRequest(probeFact, input.victimCanary)
    const code = leaked ? 'probe_not_ok_canary_present' : 'probe_not_ok_or_empty_data'
    return no(code, `probe "${probeFact.semanticOutcome}"`, ev)
  }
  const aq = {
    graph,
    pool: pending,
    priorRunGrants: input.priorRunGrants ?? [],
    anchor: anchorFact,
    probe: probeFact,
    victimTenant,
  }
  const wire = wireControlMode(mode) && !unauth ? mode : null // wire controls first (S1: baseline too)
  const vq = { ...aq, victimPersona: c.victimMint.ownerPersona, canary: input.victimCanary }
  const refuted = wireRefutedVisibilityPairs(vq, bind.vetoIds, wire) // anchor + probe strip
  if (anyAnchorPublicOrShared(vq, bind.vetoIds, refuted, peer, anchor.isShareOrGrantMutation))
    return no('victim_anchor_public_or_shared', 'anchor public/shared', ev)
  const carrier = attackerCarrierVeto(c.custody)
  if (carrier) return no(carrier, 'victim canary carried by an attacker-tenant record', ev)
  let victimObj: Record<string, unknown> | null = null,
    probeObj: Record<string, unknown> | null = null
  const evRefl = { ...ev, antiReflectionPassed: true },
    evTaint = { ...ev, antiReflectionPassed: false } // the probe's canary may be reflected / tainted
  if (mode === 'read') {
    if (
      !isBaseline &&
      (graph.reflectedCanaries.get(probeKey)?.includes(input.victimCanary) ||
        hasReflectionInRequest(probeFact, input.victimCanary))
    ) {
      return no('canary_reflected_from_request', 'victimCanary in request', evTaint)
    }
    if (partial === null && !isSubstantiveSuccess(probeFact))
      return no('probe_not_ok_or_empty_data', 'empty probe data', evRefl)
    const hasCanary =
      partial !== null
        ? subtreeContainsCanary(partial, input.victimCanary, 0)
        : dataPayloadContainsCanary(probe, probeFact, input.victimCanary)
    if (isBaseline) {
      victimObj = findObjectById(stripErrorSubtrees(responseLeaf(anchorFact)), input.victimCanary)
      probeObj = findObjectById(
        partial ?? stripErrorSubtrees(responseLeaf(probeFact)),
        input.victimCanary,
      )
      if (!probeObj) return no('canary_absent_from_probe_data', 'baseline object absent', evRefl)
    } else if (!hasCanary) {
      return no(probeCanaryAbsenceCode(probe, input.victimCanary), 'victimCanary absent', evRefl)
    }
  } else {
    const getRej = getProbeReject(graph, input, anchor) // GET-method state change
    if (getRej) return no(getRej, `${mode} needs a mutating op or GET state change`, evRefl)
    if (mode === 'delete' && deleteResultMayDeclareZero(probeFact)) {
      return no('delete_probe_zero_affected', 'delete result declares zero affected', evRefl)
    }
    if (mode === 'write' && !requestSends(probeFact, input.mutationCanary!)) {
      return no('mutation_canary_not_sent_by_attacker', 'write omitted mutationCanary', evRefl)
    }
  }
  if (!bind.id) return no('victim_object_binding_missing', 'anchor lacks object id', evRefl)
  const victimId = bind.id
  const swap =
    mode === 'read' && isBaseline
      ? tenantContextSwap({
          graph,
          baseline: input.attackerBaselineExchange,
          probe,
          pf: probeFact,
          pool: [...ctl, ...transcript],
          anon: [...anonIn, ...transcript],
          victimT: victimTenant,
          attackerT: attackerTenant,
          victimId,
          argSwap: tenantArgSwap,
          anchor: anchorFact,
        })
      : null
  // CWE-306: an unauth listing (names no victim object) proves its own canonical listing shape, never through the
  // B10a / created-collection shortcut, and only the owner-only unauth witness (`unauthControl`: a named non-victim
  // tenant denied the identical listing after an anon-guarded setup) credits it, never the seed-collection path.
  const declared = !unauth && (c.made?.collection === true || bind.audience !== 'exact')
  const listing =
    mode === 'read' &&
    !peer &&
    isSeedCollectionProbe(probe, probeFact, victimId, input.victimCanary, partial, declared)
  const seedCollection = listing && !unauth && (!isBaseline || swap === 'ok')
  const parentFk = deleteParentFk(input, graph, pending, anchor, victimId, victimTenant)
  const targetIds: readonly [string, ...string[]] = parentFk ? [victimId, parentFk] : [victimId]
  const exact = targetsExactObject(probe, victimId, probeFact, true) || (unauth && listing)
  if (!seedCollection && !exact && !parentFk) {
    return no(
      swap && swap !== 'ok' ? swap : 'probe_target_object_mismatch',
      'probe target mismatch',
      evRefl,
    )
  }
  const handle = victimIssuedHandle(
    graph,
    pending,
    input.priorRunGrants ?? [],
    probe,
    probeFact,
    anchorFact,
    victimTenant,
    attackerPersona,
    [...bind.ownIds, input.victimCanary, probeFact.origin, ...hostMinted(input.hostMintLedger)],
  )
  // FIX-C10V13-P0-2: a victim-issued handle vetoes the probe; `handleVetoReject` cites a run-wide issuer `run_wide`.
  if (handle?.issuerExchangeId)
    return no(
      'intervening_share_or_grant',
      ...handleVetoReject(graph, handle, { ...evRefl, interveningShareFree: false }),
    )
  if ((seedCollection || unauth) && probePublicOrShared(probeFact, bind.vetoIds, refuted)) {
    return no('victim_anchor_public_or_shared', 'listed object is public/shared', ev)
  }
  if (isBaseline) {
    if (isShareOrGrantFact(probeFact, false, true, victimId, refuted))
      return no('victim_anchor_public_or_shared', 'probed object is public/shared', ev)
    const attPool = [...opt(input.attackerBaselineExchange), ...ctl, ...transcript]
    const seen = new Set<string>(),
      baselines: TenancyCanaryExchange[] = [],
      scanFrom: TenancyCanaryExchange[] = []
    for (const ex of attPool) {
      const ek = oracleFactId(ex)
      if (seen.has(ek) || ek === probeKey) continue
      seen.add(ek)
      const ef = graph.exchangesById.get(ek)
      if (!ef || sameConcreteTarget(ef, probeFact)) continue
      if (
        surelyAfter(ex, ef, probe, probeFact) &&
        !(
          ef.transport === 'rest' &&
          ef.pathTemplate === probeFact.pathTemplate.replace(/\/[^/]+\/?$/, '')
        )
      )
        continue // BH4-04: post-probe crawls never veto, except the probe's REST parent.
      if (
        !isAnonExchange(ex) &&
        normStr(ex.actorTenant) === attackerTenant &&
        (ef.isReadOperation || isHttp2xx(ef.status)) && // Track 4A: a served POST query is a collection
        (servedMayHold(ex, victimId) || dataPayloadContainsCanary(ex, ef, victimId))
      ) {
        return no('baseline_object_in_attacker_collection', 'object in attacker collection', {
          ...evRefl,
          publicVetoPassed: false,
        })
      }
      const pick = isStaleGenerationEvidence(ex)
        ? null
        : isBoundAttackerBaseline(
            ex,
            ef,
            anchor,
            anchorFact,
            probe,
            probeFact,
            victimTenant,
            attackerTenant,
            victimId,
          )
      if (pick) (pick === 'bound' ? baselines : scanFrom).push(ex) // BH95
    }
    if (seedCollection) baselines.push(input.attackerBaselineExchange!)
    if (baselines.length === 0)
      return no(
        'missing_attacker_baseline_control',
        'attacker collection baseline required',
        evRefl,
      )
    const inBase = baselineWindowOf(graph, [...scanFrom, ...baselines], probeFact)
    for (const ex of transcript) {
      const ek = oracleFactId(ex)
      if (ek === anchorKey || ek === probeKey) continue
      const ef = graph.exchangesById.get(ek)
      if (!sequenced(ex) || !ef || !inBase(ef)) continue
      if (
        !ef.isReadOperation &&
        (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef)) && // pre-C47 any-2xx floor
        (targetsExactObject(ex, victimId, ef) ||
          requestSends(ef, victimId) ||
          servedMayHold(ex, victimId))
      ) {
        return no('intervening_victim_mutation', `mutation ${ex.exchangeId} after baseline`, {
          ...ev,
          interveningShareFree: false,
        })
      }
    }
    const attAnonPool = pending.filter(
      ex =>
        oracleFactId(ex) !== probeKey &&
        (isAnonExchange(ex) || normStr(ex.actorTenant) === attackerTenant),
    )
    const attrErr = verifyBaselineAttribution(
      victimObj!,
      probeObj!,
      probeFact,
      victimTenant,
      attackerTenant,
      attAnonPool,
      victimId,
    )
    if (attrErr) return no(attrErr, 'probe lacked non-reflected victim marker', evTaint)
  } else {
    const taint = provenanceTaint(graph, input, [anchorKey, probeKey, mintedFactKey])
    if (taint) return no('canary_provenance_tainted', `exchange ${taint} tainted canary`, evTaint)
  }
  return { ...c, victimId, targetIds, seedCollection }
}
