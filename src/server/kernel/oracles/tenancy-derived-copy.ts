/**
 * C56-M7B tenancy_canary `derived_copy` (template / clone / fork / import) and the BH4-03 indirect cross-page listing
 * witness (pure, fail-closed). Derived copy: principal_a derives its own object O_a from principal_b's private O_b and
 * reads the host-minted 128-bit victim seed back off O_a, while principal_a's direct read of O_b and anonymous O_b /
 * derivation replays are denied canary-free (a login-gated template gallery serves O_b to every authenticated reader,
 * so its direct read is never denied).
 */
import {
  hasReflectionInRequest,
  isHttp2xx,
  isNotFoundOutcome,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { precedes } from '../support/host-window.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from './tenancy-canary.ts'
import {
  emptyEvidence,
  findObjectById,
  isHighEntropyTenancyCanary,
  rawResponseContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  buildOracleFactGraph,
  isAnonExchange,
  isDeniedOrNotFoundFact,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  requestContainsLiteral,
  safeSerialize,
  sameConcreteObject,
  sameConcreteTarget,
} from './tenancy-visibility.ts'
import { innermostCanaryObjectId, objectBoundCanary, responseLeaf } from './tenancy-context-swap.ts'
import { victimIssuedHandle, hostMinted } from './tenancy-handle-veto.ts'
import { windowGrantVetoes, withGrant } from './tenancy-prior-grant-scope.ts'
import { hostWindowOf } from './tenancy-probe-window.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
  originQuiesceReject,
} from './tenancy-window-soundness.ts'

const opt = <T>(x: T | undefined): T[] => (x ? [x] : [])
const rawCarries = (f: FactExchange, v: string): boolean =>
  `${f.responseBody ?? ''}${safeSerialize(f.responseJson ?? null)}`.includes(v)
/** A decoded record whose own id is `id` (`hasOwnId`, bounded like the sibling id walkers). */
const namesRecord = (node: unknown, id: string): boolean =>
  findObjectById(stripErrorSubtrees(node), id) !== null
const lastSeg = (p: string): string =>
  (p.split(/[?#]/, 1)[0] ?? '').split('/').filter(Boolean).pop() ?? ''
/** Same origin + decoded operation as the claim exchange (C-BIND-2 binding). */
const bound = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([operationRequirement(a, b)]).bound
/** Same recorded origin (C-BIND-2 `origin` dimension). */
const sameOrigin = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([{ dimension: 'origin', claim: a.origin, citation: b.origin }]).bound
/** A clean `403` / not-found refusal (a `401` only shows a login gate). */
const forbiddenOrMissing = (f: FactExchange): boolean =>
  foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)

/**
 * `derived_copy`: `probeExchange` is the derivation (principal_a, canary-free request, addresses O_b, mutating 2xx);
 * `afterReadExchange` is principal_a's canary-free read of O_a !== O_b whose substantive body binds the canary to O_a.
 */
export function assessDerivedCopy(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const probe = input.probeExchange
  const fail = (code: string, why: string, ev = {}): TenancyCanaryVerdict => ({
    confirmed: false,
    oracleId: 'tenancy_canary',
    mode: 'derived_copy',
    transport: 'unknown',
    operationKey: null,
    rejectedBy: code,
    reason: `${code}: ${why}`,
    evidence: emptyEvidence(ev),
  })
  if (!probe || !Array.isArray(input.hostMintLedger) || !Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'derivation, ledger and transcript required')
  const quiesce = originQuiesceReject(input.originQuiesceProof, 'derived_copy')
  if (quiesce) return fail(quiesce, 'origin not quiesced over the proof window')
  // Only a 128-bit host-minted victim SEED: a baseline id names an object, never content the copy could carry.
  const mint = input.hostMintLedger.find(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  if (!mint) return fail('unminted_or_untrusted_canary', 'victim_seed mint required')
  if (!isHighEntropyTenancyCanary(input.victimCanary))
    return fail('canary_entropy_insufficient', '128-bit victimCanary required')
  const anchor = input.victimSetupExchange,
    after = input.afterReadExchange
  if (!anchor) return fail('missing_victim_setup_exchange', 'victim seed exchange required')
  if (mint.mintedInExchangeId !== anchor.exchangeId)
    return fail('victim_setup_exchange_id_mismatch', 'victim seed unbound')
  const victimT = normStr(mint.ownerTenant),
    attackerT = normStr(probe.actorTenant),
    attackerP = normStr(probe.actorPersona)
  const ev = { victimTenant: victimT || null, attackerTenant: attackerT || null }
  if (!isNamedTenant(victimT) || !isNamedTenant(attackerT) || isAnonExchange(probe))
    return fail('invalid_tenant_attribution', 'two named tenants required', ev)
  if (victimT === attackerT) return fail('same_tenant_not_cross_tenant', 'same tenant', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimT)
    return fail('victim_anchor_tenant_mismatch', 'anchor tenant mismatch', ev)
  if (normStr(anchor.actorPersona) !== normStr(mint.ownerPersona))
    return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (!after) return fail('missing_derived_readback', 'principal_a afterRead of O_a required', ev)
  const ctl = input.controlExchanges ?? [],
    anon = input.anonExchanges ?? []
  const base = input.attackerBaselineExchange
  const pending = [anchor, probe, after, ...opt(base), ...ctl, ...anon, ...input.transcript]
  if (pending.some(x => typeof x.seq !== 'number' || !Number.isFinite(x.seq)))
    return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if ([anchor, probe, after, ...opt(base)].some(isStaleGenerationEvidence))
    return fail('stale_generation_evidence', 'proof hop ran under a superseded generation', ev)
  const graph = buildOracleFactGraph(pending, [
    {
      value: input.victimCanary,
      tenant: victimT,
      persona: mint.ownerPersona,
      mintExchangeId: oracleFactId(anchor),
      mintSeq: mint.mintedSeq ?? null,
    },
  ])
  if (!graph.integrity.ok) return fail('transcript_integrity_failed', 'integrity failed', ev)
  const fact = (x: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(x))!
  const af = fact(anchor),
    pf = fact(probe),
    rf = fact(after)
  const canary = input.victimCanary
  const rej = (code: string, why: string, e = {}): TenancyCanaryVerdict => ({
    ...fail(code, why, { ...ev, victimCanaryVerified: true, ...e }),
    transport: pf.transport,
    operationKey: pf.operationKey,
  })
  if (
    !isSubstantiveSuccess(af) ||
    !(requestContainsLiteral(af, canary) || rawResponseContainsCanary(anchor, canary))
  )
    return rej('victim_anchor_unverified', 'victim seed unverified')
  if (isShareOrGrantFact(af, anchor.isShareOrGrantMutation))
    return rej('victim_anchor_public_or_shared', 'victim seed is a share / publish')
  const victimId = innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(af)), canary)
  if (!victimId) return rej('victim_object_binding_missing', 'victim seed lacks an object id')
  // Derivation: principal_a's own canary-free mutating 2xx that addresses O_b.
  if (normStr(anchor.actorPersona) === attackerP)
    return rej('same_persona_victim_and_attacker', 'same persona')
  if (pf.isReadOperation) return rej('write_delete_probe_is_read_op', 'derivation must mutate')
  if (!precedes(af, pf)) return rej('probe_precedes_victim_anchor', 'derivation before seed')
  const reflected = (f: FactExchange) =>
    !!graph.reflectedCanaries.get(f.exchangeId)?.includes(canary) ||
    hasReflectionInRequest(f, canary) ||
    requestContainsLiteral(f, canary)
  if (reflected(pf)) return rej('canary_reflected_from_request', 'victimCanary in derivation')
  if (!isHttp2xx(pf.status) || isDeniedOrNotFoundFact(pf) || pf.hasTypedDenialError)
    return rej('probe_not_ok_or_empty_data', 'derivation refused')
  if (isShareOrGrantFact(pf, probe.isShareOrGrantMutation))
    return rej('intervening_share_or_grant', 'derivation is a share / invite redemption')
  if (!targetsExactObject(probe, victimId, pf))
    return rej('derivation_source_unbound', 'derivation request never addresses O_b')
  // afterRead: principal_a re-reads O_a (never O_b) after the derivation, the canary ON O_a's own record.
  if (isAnonExchange(after) || normStr(after.actorPersona) !== attackerP)
    return rej('after_readback_persona_mismatch', 'afterRead not by principal_a')
  if (!rf.isReadOperation || !precedes(pf, rf))
    return rej('after_readback_precedes_probe', 'afterRead must be a later read')
  if (reflected(rf)) return rej('canary_reflected_from_request', 'victimCanary in afterRead')
  const leaf = stripErrorSubtrees(responseLeaf(rf))
  if (!isSubstantiveSuccess(rf)) return rej('probe_not_ok_or_empty_data', 'O_a readback refused')
  const copyId = innermostCanaryObjectId(leaf, canary)
  if (!copyId || !objectBoundCanary(leaf, copyId, canary))
    return rej('canary_absent_from_probe_data', 'O_a readback lacks the victim seed on O_a')
  const location = pf.responseHeaders['location'] ?? pf.responseHeaders['Location'] ?? ''
  if (
    copyId === victimId ||
    targetsExactObject(after, victimId, rf) ||
    !targetsExactObject(after, copyId, rf, true) ||
    !(
      namesRecord(pf.responseJson, copyId) ||
      lastSeg(location) === copyId ||
      targetsExactObject(probe, copyId, pf, true)
    )
  )
    return rej('derived_object_binding_missing', 'afterRead must address the derived O_a')
  const victimSide = (x: TenancyCanaryExchange) =>
    !isAnonExchange(x) &&
    normStr(x.actorTenant) === victimT &&
    normStr(x.actorPersona) !== attackerP
  // Every other hop: no canary in any request (provenance), none carries O_a on the victim side (O_a is principal_a's).
  for (const x of pending) {
    const f = fact(x)
    if (f === af || f === pf || f === rf) continue
    if (reflected(f)) return rej('canary_provenance_tainted', `${x.exchangeId} sent the canary`)
    if (victimSide(x) && (targetsExactObject(x, copyId, f) || namesRecord(f.responseJson, copyId)))
      return rej('derived_object_victim_side', `${x.exchangeId} names O_a victim-side`)
  }
  // Canary-free attacker prior: principal_a's view before the derivation held no victim content.
  let baseOk = false
  for (const x of pending) {
    const f = fact(x)
    if (isAnonExchange(x) || normStr(x.actorPersona) !== attackerP || !precedes(f, pf)) continue
    if (rawCarries(f, canary)) return rej('baseline_object_in_attacker_collection', 'prior leak')
    if (x === base && f.isReadOperation && isHttp2xx(f.status) && precedes(af, f))
      baseOk = !isDeniedOrNotFoundFact(f) && !f.hasTypedDenialError
  }
  if (!baseOk) return rej('missing_attacker_baseline_control', 'canary-free attacker prior')
  // Direct O_b read by principal_a must be refused canary-free; a served direct read means O_b is readable, not derived.
  const pool = [...ctl, ...input.transcript, ...anon].filter(x => !isStaleGenerationEvidence(x))
  const direct = (prober: boolean) => (x: TenancyCanaryExchange) => {
    const f = fact(x)
    return (
      (prober ? !isAnonExchange(x) && normStr(x.actorPersona) === attackerP : isAnonExchange(x)) &&
      f.isReadOperation &&
      sameOrigin(pf, f) &&
      precedes(af, f) &&
      targetsExactObject(x, victimId, f, true) &&
      !targetsExactObject(x, copyId, f)
    )
  }
  const refused = (x: TenancyCanaryExchange) =>
    isDeniedOrNotFoundFact(fact(x)) && !rawCarries(fact(x), canary)
  // The prober's credited control is the afterRead's own request with O_a swapped for O_b: the operation that serves
  // principal_a its copy refuses the original (never a role-gated or other-route denial).
  const twinOfAfter = (x: TenancyCanaryExchange) => {
    const f = fact(x)
    return (
      sameOrigin(rf, f) &&
      f.method === rf.method &&
      f.pathAndQuery.split(victimId).join(copyId) === rf.pathAndQuery
    )
  }
  for (const [prober, missing, served] of [
    [true, 'missing_direct_read_denied_control', 'victim_anchor_public_or_shared'],
    [false, 'missing_same_object_anon_control', 'public_route_or_anon_canary_leak'],
  ] as const) {
    const reads = pool.filter(direct(prober))
    if (reads.some(x => !refused(x))) return rej(served, 'O_b direct read served')
    if (!reads.some(x => !prober || twinOfAfter(x)))
      return rej(missing, 'O_b direct read control required')
  }
  // Anonymous replay of the derivation (same decoded operation, same O_b address) is refused canary-free.
  const anonDerive = pool.filter(x => {
    const f = fact(x)
    return isAnonExchange(x) && f !== pf && bound(pf, f) && sameConcreteObject(f, pf, [victimId])
  })
  if (anonDerive.some(x => !refused(x)))
    return rej('public_route_or_anon_canary_leak', 'anonymous derivation served')
  if (anonDerive.length === 0)
    return rej('missing_same_operation_anon_control', 'anonymous derivation control required')
  const handle = [probe, after]
    .map(x =>
      victimIssuedHandle(
        graph,
        pending,
        input.priorRunGrants ?? [],
        x,
        fact(x),
        af,
        victimT,
        attackerP,
        [victimId, canary, pf.origin, ...hostMinted(input.hostMintLedger)],
      ),
    )
    .find(h => h !== null)
  if (handle) {
    const v = rej('intervening_share_or_grant', `victim-issued handle ${handle}`)
    return withGrant(v, pending, input.priorRunGrants ?? [], handle)
  }
  // anchor -> afterRead window: no effective grant, no other mutation that may have committed.
  const inWin = hostWindowOf(graph, anchor, after, probe),
    seen = new Set([af, pf, rf])
  for (const x of pending) {
    const f = fact(x)
    if (seen.has(f)) continue
    seen.add(f)
    if (
      windowGrantVetoes(
        input,
        x,
        f,
        { anchor, end: after },
        victimT,
        targetsExactObject(x, victimId, f),
      )
    )
      return withGrant(
        rej('intervening_share_or_grant', `grant ${x.exchangeId}`),
        [x],
        [],
        f.exchangeId,
      )
    if (inWin(x) && !f.isReadOperation && mutationMayHaveCommitted(f))
      return rej('intervening_mutation', `mutation ${x.exchangeId}`)
  }
  const controlId = pool.find(x => direct(true)(x) && twinOfAfter(x))!.exchangeId
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode: 'derived_copy',
    transport: pf.transport,
    operationKey: pf.operationKey,
    rejectedBy: null,
    reason: `Confirmed cross-tenant derived_copy (${attackerT} -> ${victimT}) on ${pf.operationKey}`,
    evidence: emptyEvidence({
      ...ev,
      victimCanaryVerified: true,
      antiReflectionPassed: true,
      publicVetoPassed: true,
      controlExchangeId: controlId,
      interveningShareFree: true,
    }),
  }
}

/**
 * BH4-03 indirect cross-page witness for an unaddressed listing (`isSeedCollectionProbe`, canary bound to O_b by
 * `objectBoundCanary`): the victim anchor created O_b fresh (server-minted id, never seen before), the prober's own
 * direct read of `<listing>/{O_b}` (same REST collection family) is a canary-free 403 / not-found, the prober's prior
 * read of the listing was canary-free, and an anonymous read of the listing is canary-free. A directory / gallery is
 * another resource family (or serves its object directly), so it never qualifies. Returns the direct control's id.
 */
export function assessIndirectPageWitness(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  anchor: TenancyCanaryExchange,
  pf: FactExchange,
  victim: { readonly canary: string; readonly ids: readonly string[] },
): string | null {
  const af = graph.exchangesById.get(oracleFactId(anchor)),
    vid = victim.ids[0] ?? ''
  if (!af || !vid || pf.transport !== 'rest' || af.isReadOperation || af.method !== 'POST')
    return null
  if (requestContainsLiteral(af, vid)) return null
  const facts = [...graph.exchangesById.values()]
  if (
    facts.some(
      f => f !== af && !precedes(af, f) && (requestContainsLiteral(f, vid) || rawCarries(f, vid)),
    )
  )
    return null
  const family = (pf.pathAndQuery.split(/[?#]/, 1)[0] ?? '').replace(/\/+$/, '')
  const clean = (f: FactExchange) => !rawCarries(f, victim.canary)
  const prior = facts.some(
    f =>
      !f.isAnonymous &&
      normStr(f.actorPersona) === normStr(pf.actorPersona) &&
      f !== pf &&
      precedes(f, pf) &&
      sameConcreteTarget(f, pf) &&
      bound(pf, f) &&
      isHttp2xx(f.status) &&
      !isDeniedOrNotFoundFact(f) &&
      clean(f),
  )
  const fresh = pool.filter(c => !isStaleGenerationEvidence(c))
  const unauth = fresh.some(c => {
    const f = graph.exchangesById.get(oracleFactId(c))
    return (
      !!f &&
      isAnonExchange(c) &&
      precedes(af, f) &&
      sameConcreteTarget(f, pf) &&
      bound(pf, f) &&
      clean(f)
    )
  })
  if (!prior || !unauth) return null
  // The prober's direct read of `<listing>/{id}` (same REST collection family, exact path, its own credential).
  const memberRead = (c: TenancyCanaryExchange): FactExchange | null => {
    const f = graph.exchangesById.get(oracleFactId(c))
    return f &&
      !isAnonExchange(c) &&
      normStr(f.actorPersona) === normStr(pf.actorPersona) &&
      f.transport === 'rest' &&
      f.isReadOperation &&
      sameOrigin(pf, f) &&
      f.pathAndQuery === `${family}/${lastSeg(f.pathAndQuery)}`
      ? f
      : null
  }
  // Positive twin: the same operation serves the prober one of its own objects (never a role-gated detail route).
  const own = fresh.some(c => {
    const f = memberRead(c)
    return !!f && lastSeg(f.pathAndQuery) !== vid && isSubstantiveSuccess(f) && clean(f)
  })
  const direct = fresh.find(c => {
    const f = memberRead(c)
    return (
      !!f && lastSeg(f.pathAndQuery) === vid && precedes(af, f) && forbiddenOrMissing(f) && clean(f)
    )
  })
  return own ? (direct?.exchangeId ?? null) : null
}
