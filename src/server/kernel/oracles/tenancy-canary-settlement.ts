/** V10-P2 canary-taint oracle, C95-S4 Stage 3 (pure, fail-closed): publicness (`anonStateRefusal` + `anyPublicVeto`),
 * conservation, E1 / E2 witness, peer control, write / delete readback, window grant / mutation vetoes,
 * `findDeniedControl`, the strict E1 query / body re-check, and the confirmation verdict. */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { gqlPartialSurvivingData, mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx, servedRecord } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { transcriptDeleteHeld } from '../support/delete-held.ts'
import { transcriptWriteHeld } from '../support/write-held.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import {
  dataPayloadContainsCanary,
  dataPayloadMayContainCanary,
  emptyEvidence,
  hasEmptyReqBody,
  anonStateRefusal,
  anyPublicVeto,
  isValidBaselineObjectId,
  rawResponseContainsCanary,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { sameConcreteObject } from './tenancy-visibility.ts'
import {
  conservationWitness,
  evaluateBoundaryWitness,
  isRefusedControl,
  mayAliasProbeRequest,
  type BoundaryWitnessVerdict,
} from './boundary-witness.ts'
import { windowGrantVetoes } from './tenancy-prior-grant-scope.ts'
import {
  assessPeerIsolation,
  assessPeerTier,
  assessUnauthPrivateWitness,
} from './tenancy-peer-unauth.ts'
import { objectBoundCanary, responseLeaf, victimCanaryDeleted } from './tenancy-context-swap.ts'
import { outsiderServedListing, scopesAudience } from './tenancy-control-audience.ts'
import { hostWindowOf, isReadbackOfAnchor } from './tenancy-probe-window.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { subtreeContainsCanary } from '../support/tenancy-context-helpers.ts'
import { ownerRecordHolds } from '../support/object-binding-id-plane.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import {
  requestContainsLiteral,
  sameBasePath,
  sameBodyReading,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
import { anonArmOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  boundProbeState,
  cited,
  deniedVictim,
  isCanonicalUnfilteredReadSingle,
  opt,
  orderGap,
  placedBefore,
  sealFacts,
  sequenced,
  servedMayHold,
  targetsAnyObject,
  witnessed,
  type DeniedControlScope,
  type TenancyCanaryVerdict,
} from './tenancy-canary-primitives.ts'
import { consAnon } from './tenancy-canary-admission.ts'
import { missingControlUnsat, type MissingControl } from '../primitives/missing-control-unsat.ts'
import type { ProbedClaim } from './tenancy-canary-probe.ts'

function evaluateBoundWitness(
  w: Parameters<typeof evaluateBoundaryWitness>[0] & { readonly extraIds: readonly string[] },
): ReturnType<typeof evaluateBoundaryWitness> {
  const first = evaluateBoundaryWitness(w)
  if (!first.ok || w.isBaseline || w.extraIds.length === 0) return first
  const others = w.exchanges.filter(ex => {
    const f = w.graph.exchangesById.get(oracleFactId(ex))
    return (
      !f ||
      !(
        targetsExactObject(ex, w.victimId, f) ||
        (isValidBaselineObjectId(w.victimId) && requestContainsLiteral(f, w.victimId))
      )
    )
  })
  for (const id of w.extraIds) {
    const sub = evaluateBoundaryWitness({ ...w, victimId: id, exchanges: others })
    if (!sub.ok) return sub
  }
  return first
}
const witnessMsg = (w: BoundaryWitnessVerdict) => `boundary witness ${w.exchangeId ?? 'absent'}`
/** W0C: a rejected E1 / E2 witness's citation plus its E1 anon-window UNSAT diff (lifted, never re-derived). */
const witnessSlots = (ev: Partial<TenancyCanaryEvidence>, w: BoundaryWitnessVerdict) =>
  w.unsat ? { ...witnessed(ev, w), unsat: w.unsat } : witnessed(ev, w)
/** W0C: `ev` carrying the UNSAT of reject `code` whose `control` the transcript never recorded for `probe`. */
const missing = (
  ev: Partial<TenancyCanaryEvidence>,
  code: string,
  control: MissingControl,
  probe: TenancyCanaryExchange,
) => ({ ...ev, unsat: missingControlUnsat(code, [control], [probe.exchangeId]) })
/** R3-05 review (QA d3b9c4fcf): E1's anon control must also bind the probe's single decoded query & body reading
 * (`sameQueryReading` + `sameBodyReading`). `query` re-judges E1 over the strict pool; non-null only when that fails. */
function evaluateE1Witness(
  w: Parameters<typeof evaluateBoundWitness>[0],
): BoundaryWitnessVerdict & { readonly query: BoundaryWitnessVerdict | null } {
  const strict = w.anon.filter(a => {
    const af = w.graph.exchangesById.get(oracleFactId(a))
    return Boolean(
      af &&
      sameQueryReading(af.pathAndQuery, w.probeFact.pathAndQuery) &&
      sameBodyReading(af, w.probeFact),
    )
  })
  const query = strict.length < w.anon.length ? evaluateBoundWitness({ ...w, anon: strict }) : null
  return { ...evaluateBoundWitness(w), query: query?.code ? query : null }
}
/** QA d3b9c4fcf: in unauth mode, veto any non-victim 2xx alias (dup/case JSON or query), and require a single
 * decoded query & body reading for any crediting named-tenant denial on the probe's path. */
function unauthControl(
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorFact: Parameters<typeof assessUnauthPrivateWitness>[2],
  probeFact: FactExchange,
  victimTenant: string,
  victimId: string,
): string | null {
  for (const x of pending) {
    if (isAnonExchange(x) || normStr(x.actorTenant) === victimTenant) continue
    const f = graph.exchangesById.get(oracleFactId(x))
    if (
      f &&
      f.exchangeId !== probeFact.exchangeId &&
      isHttp2xx(f.status) &&
      mayAliasProbeRequest(f, probeFact)
    )
      return null
  }
  const pool = pending.filter(x => {
    if (isAnonExchange(x)) return true
    const f = graph.exchangesById.get(oracleFactId(x))
    return (
      !f ||
      servedRecord(f) ||
      !sameBasePath(f.pathAndQuery, probeFact.pathAndQuery) ||
      (sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) && sameBodyReading(f, probeFact))
    )
  })
  return assessUnauthPrivateWitness(graph, pool, anchorFact, probeFact, victimTenant, victimId)
}
function assessBoundPeer(
  w: Parameters<typeof assessPeerIsolation>[0] & { readonly extraIds: readonly string[] },
): string | null {
  // DET-M2: a holder-custody pair (the only non-peer-tier pair here) may see the object; its value was confined.
  if (!assessPeerTier(w.anchor.actorRole, w.input.probeExchange.actorRole)) return null
  const err = assessPeerIsolation(w)
  if (err || w.extraIds.length === 0) return err
  const victim = normStr(w.anchor.actorPersona)
  for (const ex of w.pending) {
    const f = w.graph.exchangesById.get(oracleFactId(ex))
    if (
      !f ||
      f.exchangeId === w.probeFact.exchangeId ||
      isAnonExchange(ex) ||
      normStr(ex.actorPersona) === victim ||
      !isHttp2xx(f.status) ||
      targetsExactObject(ex, w.victimId, f) ||
      w.extraIds.some(id => targetsExactObject(ex, id, f))
    )
      continue
    if (w.extraIds.some(id => servedMayHold(ex, id))) return 'shared_tenant_resource'
  }
  return null
}
function findDeniedControl(
  graph: EvidenceFactGraph,
  pool: readonly TenancyCanaryExchange[],
  probe: TenancyCanaryExchange,
  anchor: TenancyCanaryExchange,
  pf: FactExchange,
  victimT: string,
  attackerT: string,
  victim: { canary: string; ids: readonly string[]; scope: DeniedControlScope },
  mode: TenancyCanaryMode,
  inert: Parameters<typeof anyPublicVeto>[6],
  isBaseline = false,
): string | null {
  const ak = oracleFactId(anchor),
    af = graph.exchangesById.get(ak),
    isCol = victim.scope !== 'exact'
  if (isCol && outsiderServedListing(graph, pf, victimT, attackerT, victim)) return null
  for (const c of pool) {
    const ck = oracleFactId(c)
    if (ck === pf.exchangeId || ck === ak || isStaleGenerationEvidence(c)) continue
    const cf = graph.exchangesById.get(ck),
      v = cf && af ? sealFacts([af, cf, pf]) : null
    // C60: credit only sealed host order (anchor before control; delete: before probe; B10a listing: strictly post-probe).
    if (!cf || !af || !sequenced(c) || !sequenced(anchor) || !placedBefore(v, af, cf)) continue
    if (mode === 'delete' && (!sequenced(probe) || !placedBefore(v, cf, pf))) continue
    if (victim.scope === 'b10a_listing' && (!sequenced(probe) || !placedBefore(v, pf, cf))) continue
    const ct = normStr(c.actorTenant)
    // B10a: an anon 401 cannot scope an unaddressed listing's audience; only a named third tenant's denial can.
    if (isAnonExchange(c) ? isCol : !(isNamedTenant(ct) && ct !== victimT && ct !== attackerT))
      continue
    // QA d3b9c4fcf: a denial binds one decoded query & body reading on both arms (repeated/case-colliding keys never fold).
    if (!sameQueryReading(cf.pathAndQuery, pf.pathAndQuery) || !sameBodyReading(cf, pf)) continue
    if (!sameConcreteObject(cf, pf, victim.ids)) continue // BH58 body-addressed object
    if (!bindEvidence([operationRequirement(pf, cf)]).bound) continue // C-BIND-2 decoded operation
    if (cf.transport === 'graphql' && gqlPartialSurvivingData(cf.responseJson, 'control') !== null)
      continue
    if (isCol && !scopesAudience(c, cf, pf, probe, anchor, af)) continue
    const leaked = isBaseline
      ? dataPayloadMayContainCanary(c, cf, victim.canary)
      : servedMayHold(c, victim.canary)
    if (isRefusedControl(c, cf, pf, victim) && !(mode === 'read' && leaked)) return c.exchangeId
    const ar = isAnonExchange(c) && !isBaseline && mode === 'read' ? anonArmOf(c, cf, graph) : null
    if (ar && isAnonReplayRefused(ar, { kind: 'denied_or_not_found' }, leaked)) return c.exchangeId // DJ-7 S2g
    if (!leaked && inert(c, cf)) return c.exchangeId // P1: an inert anon write / delete replay
  }
  return null
}

/** `x` is a whole non-JSON page carrying `canary` (a repeated JSON key is two readings of JSON, never a page). */
function pageCarries(view: EvidenceView, x: AttestedExchangeRef, canary: string): boolean {
  const body = view.rawBodyText(x, 'response')
  if ('kind' in body) return false
  const text = view.read(body)
  const page = parseWireJsonText(text)
  return (
    page.kind === 'invalid_or_truncated' &&
    page.reason === 'malformed' &&
    carriesCanaryBytes(text, canary)
  )
}

/** Stage 3: settle the probed claim's controls; the only confirmation exit of the staged canary. */
export function settleTenancyControls(c: ProbedClaim): TenancyCanaryVerdict {
  const { input, mode, fail, graph, pending, anchor, probe, anchorFact, probeFact, bind, ev } = c
  const { victimTenant, attackerTenant, attackerPersona, ctl, anonIn, transcript } = c
  const { probeKey, anchorKey, victimId, targetIds, seedCollection, subId, made, dbCreate } = c
  const isBaseline = c.kind === 'cross_tenant_baseline',
    unauth = c.kind === 'unauth',
    peer = c.kind === 'peer'
  const allAnon = [...anonIn, ...transcript.filter(isAnonExchange)]
  // A CWE-306 anon probe is never its own publicness control: a DISTINCT anon exchange must exist and alone feeds that veto.
  const anonCtl = allAnon.filter(a => oracleFactId(a) !== probeKey)
  const evRefl = { ...ev, antiReflectionPassed: true }
  if (!anonCtl.some(a => !isStaleGenerationEvidence(a))) {
    const code = 'missing_publicness_control'
    return fail(code, 'anonymous control required', missing(evRefl, code, 'anon_replay', probe))
  }
  const stateInert = anonStateRefusal(graph, input, mode, isBaseline, anchor, probeFact, pending)
  // P0 (R3-05): like E1, only a replay of the probe's decoded operation on its concrete object is ever inert; a side
  // action elsewhere on the object (another sub-path / method) may queue a commit the owner repeat cannot see.
  const inert: typeof stateInert = (a, af) =>
    sameConcreteObject(af, probeFact, targetIds) &&
    bindEvidence([operationRequirement(probeFact, af)]).bound &&
    stateInert(a, af)
  const pubVeto = anyPublicVeto(graph, mode, input, anonCtl, probeFact, bind.vetoIds, inert)
  const evNoPub = { ...evRefl, publicVetoPassed: false }
  if (pubVeto) return fail(pubVeto.code, pubVeto.reason, evNoPub)
  const evPub: Partial<TenancyCanaryEvidence> = { ...evRefl, publicVetoPassed: true }
  const evShared = { ...evPub, interveningShareFree: false } // an intervening share / mutation reject
  const cons = conservationWitness({
    graph,
    pool: pending,
    anchor,
    probe,
    mint: c.victimMint,
    targetIds,
    crossTenantExactRead: // R3-05 review: `b10a_listing` (exact FK) keeps refutation & the audience-leak sweep
      mode === 'read' && !peer && !unauth && (!seedCollection || bind.audience !== 'exact'),
    isStale: isStaleGenerationEvidence, // after every veto above; cited control when conserved
  })
  if (cons.kind === 'refuted') {
    const veto = { antiReflectionPassed: cons.leak, publicVetoPassed: !cons.leak }
    return fail(cons.code, `conservation ${cons.exchangeId}`, { ...evPub, ...veto })
  }
  const cred = !seedCollection && cons.kind === 'conserved' ? cons : null // R3-05: B10a listing: no credit
  const sb = boundProbeState(graph, pending, anchorKey, probeFact, bind.vetoIds, victimTenant, mode)
  const wit = evaluateE1Witness({
    graph,
    mode,
    isBaseline,
    attackerTenant, // C62 peer: E2 is persona-scoped (the victim shares this tenant)
    victimCanary: input.victimCanary,
    victimId,
    targetIds,
    anchor,
    probe,
    probeFact,
    exchanges: pending, // CWE-306: no E1
    anon: allAnon.filter(a => !isStaleGenerationEvidence(a) && sb(a) && consAnon(cred, pending, a)),
    extraIds: bind.extraIds, // R3-05: innermost id kept across probe-state (sb) + witness vetoes
  })
  // Conservation never waives E1: E1 must deny the very post-probe anon replay conservation credited (consAnon).
  if (wit.code && !(unauth && wit.code === 'missing_same_object_anon_control'))
    return fail(wit.code, witnessMsg(wit), witnessSlots(evPub, wit))
  const peerCode = peer
    ? assessBoundPeer({
        input,
        graph,
        pending,
        anon: allAnon,
        anchor,
        probeFact,
        attackerPersona,
        victimId,
        isCanonical: isCanonicalUnfilteredReadSingle,
        extraIds: bind.extraIds,
      })
    : null
  if (peerCode) return fail(peerCode, 'peer control', evPub)
  let deletedReadback: FactExchange | null = null // `delete`: the cited owner readback `deleteHeld` judges last
  let writeHolds: (() => boolean) | null = null // `write`: the cited owner readback's hold, judged last too
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    const noAfter = 'missing_or_invalid_after_readback'
    if (!after)
      return fail(noAfter, 'no afterRead', missing(evPub, noAfter, 'persistence_readback', probe))
    if (isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant)
      return fail(noAfter, 'no afterRead', evPub)
    if (normStr(after.actorPersona) !== normStr(anchor.actorPersona))
      return fail('after_readback_persona_mismatch', 'afterRead persona mismatch', evPub)
    if (isStaleGenerationEvidence(after))
      return fail('after_readback_session_unverified', 'afterRead superseded generation', evPub)
    const paGap = orderGap(probe, after, evPub) // C85-W1-K1: carries the unmet `Before` diff
    if (paGap) return fail('after_readback_precedes_probe', 'afterRead precedes probe', paGap)
    const afterFact = graph.exchangesById.get(oracleFactId(after))!
    if (!isReadbackOfAnchor(anchor, after, anchorFact, afterFact))
      return fail('readback_operation_mismatch', 'afterRead target mismatch', evPub)
    if (mode === 'write') {
      if (dataPayloadMayContainCanary(anchor, anchorFact, input.mutationCanary!))
        return fail('mutation_canary_already_present_before', 'pre-existed', evPub)
      const aj = stripErrorSubtrees(responseLeaf(afterFact)),
        mut = input.mutationCanary!,
        fw = peer ? null : made?.formWrite // DJ6-S1 W3 (G1): the form write leg's A holds ONE record of K and M
      const inRecord = (json: unknown): boolean =>
        objectBoundCanary(json, victimId, mut) ||
        (victimId === subId && subtreeContainsCanary(json, mut))
      const boundIn = (f: FactExchange, json: unknown): boolean =>
        inRecord(json) || (!peer && !!made?.holds(f, victimId, mut)) // C62: a peer's team feed is no write
      const direct = boundIn(afterFact, aj)
      const viaForm =
        fw?.afterFact === afterFact &&
        ownerRecordHolds(fw.view, fw.after, fw.key, mut, null) === 'held'
      if (
        afterFact.semanticOutcome !== 'ok' ||
        afterFact.hasTypedDenialError ||
        !(
          direct ||
          viaForm ||
          // DB-BINDING S1: the DB span's post-probe read and the owner's sealed readback hold M in the bound row.
          (dbCreate.kind === 'db_create_attested' &&
            dbCreate.id === victimId &&
            dbCreate.mutatedInBoundRow)
        )
      ) {
        return fail('mutation_canary_not_in_bound_object', 'mutation absent from object', evPub)
      }
      // `c60-b50602e34c`: a later owner read holds the write only on the very leg that credited `after`.
      writeHolds = () =>
        transcriptWriteHeld({
          exchanges: graph.exchanges,
          probe: probeFact,
          before: anchorFact,
          readback: afterFact,
          targetId: victimId,
          controls: allAnon.map(a => graph.exchangesById.get(oracleFactId(a))),
          stillShown: (later, view, ref) => {
            if (direct) {
              if (boundIn(later, stripErrorSubtrees(responseLeaf(later)))) return true
              // The PRG leg credits the ONE cited non-JSON page that carries M, so its `holds` never admits another
              // read: a later page of the same target is judged on that very reading.
              const credited = view.ref(afterFact.exchangeId)
              return (
                !inRecord(aj) &&
                !('kind' in credited) &&
                [credited, ref].every(x => pageCarries(view, x, mut))
              )
            }
            if (viaForm && fw)
              return ownerRecordHolds(view, { ...fw.after, ref }, fw.key, mut, null) === 'held'
            const ex = pending.find(x => graph.exchangesById.get(oracleFactId(x)) === later)
            return ex !== undefined && dataPayloadContainsCanary(ex, later, mut)
          },
        })
    } else if (!victimCanaryDeleted(after, anchorFact, afterFact, input.victimCanary)) {
      return fail('victim_canary_not_deleted', 'deletion unproven', evPub)
    } else deletedReadback = afterFact
  }
  const endWindow = mode === 'read' ? probe : input.afterReadExchange!
  const inWin = hostWindowOf(graph, anchor, endWindow, probe)
  const excluded = new Set([anchorKey, probeKey, ...opt(input.afterReadExchange).map(oracleFactId)])
  for (const ex of [...transcript, ...ctl, ...anonIn]) {
    const ek = oracleFactId(ex) // C47: caller-split control / anon pools stay in the window
    if (excluded.has(ek)) continue
    excluded.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    const w = { anchor, end: endWindow } // W4-01: pre-anchor grants are scoped prior grants
    if (windowGrantVetoes(input, ex, ef, w, victimTenant, targetsAnyObject(ex, bind.vetoIds, ef))) {
      const cite = cited(evShared, 'grant', ex.exchangeId, 'in_window')
      return fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, cite)
    }
    if (!inWin(ex) || ef.isReadOperation || !mutationMayHaveCommitted(ef)) continue // C47: 3xx/202/5xx may have committed
    if (inert(ex, ef)) continue // P1: the owner readback proves this anon replay inert
    if (mode !== 'read' && !collateralOwnDelete(graph, input, peer, targetIds, ex, ef))
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, evShared)
    if (targetsAnyObject(ex, bind.vetoIds, ef))
      return fail('intervening_victim_mutation', `mutation ${ex.exchangeId}`, evShared)
  }
  const controlId =
    cred?.thirdTenantExchangeId ??
    (unauth
      ? unauthControl(graph, pending, anchorFact, probeFact, victimTenant, victimId)
      : findDeniedControl(
          graph,
          [...ctl, ...allAnon].filter(sb),
          probe,
          anchor,
          probeFact,
          victimTenant,
          attackerTenant,
          deniedVictim(input.victimCanary, targetIds, seedCollection, isBaseline, bind),
          mode,
          inert,
          isBaseline,
        ))
  // B10a's strictly post-probe named denial stays the tenancy rejection-armer's (no W0C UNSAT: one host path).
  if (!controlId && seedCollection && !isBaseline)
    return fail('collection_audience_unscoped', 'no named third-tenant denial (B10a)', evPub)
  if (!controlId || !pending.every(x => x.exchangeId !== controlId || sb(x))) {
    const code = 'missing_same_operation_denied_control'
    const ev = { ...evPub, controlExchangeId: null, interveningShareFree: true }
    // W0C: an absent denial is a missing third-tenant control (unauth: its setup / tenant denial split is untyped).
    const typed = !controlId && !unauth ? missing(ev, code, 'third_tenant_control', probe) : ev
    return fail(code, `no denied control`, typed)
  }
  if (!unauth && wit.query?.code)
    return fail(wit.query.code, witnessMsg(wit.query), witnessSlots(evPub, wit.query))
  // R3-05 (`c60-df78002554`): a gone first post-probe owner read credits nothing a later one contradicts (`deleteHeld`;
  // judged last, veto-only, so every earlier settled reject keeps its code).
  // recall-66fc7a5ad3: a later whole `2xx` owner read holds it only as the same owner's readback of the anchor that
  // still reads the victim canary deleted (a reappearing canary fails it). `deleteHeld` hands it over only when the
  // credit is itself a whole `2xx` (recall-de00face97: a `404` / `410` credit stays wire-only).
  // recall-de00face97: nor does a later read that names the victim record a credit without it (a listing that serves
  // the row again with its canary edited), or carries the canary on its response header plane.
  const namesVictim = (x: TenancyCanaryExchange, f: FactExchange): boolean =>
    dataPayloadContainsCanary(x, f, victimId) || rawResponseContainsCanary(x, victimId)
  const headerCanary = (f: FactExchange): boolean =>
    Object.entries(f.responseHeaders).some(([k, v]) => `${k}:${v}`.includes(input.victimCanary))
  const stillGone = (later: FactExchange): boolean => {
    const ex = pending.find(x => graph.exchangesById.get(oracleFactId(x)) === later)
    const after = input.afterReadExchange
    return (
      ex !== undefined &&
      after !== undefined &&
      deletedReadback !== null &&
      !isAnonExchange(ex) &&
      normStr(ex.actorTenant) === victimTenant &&
      normStr(ex.actorPersona) === normStr(anchor.actorPersona) &&
      !isStaleGenerationEvidence(ex) &&
      isReadbackOfAnchor(anchor, ex, anchorFact, later) &&
      victimCanaryDeleted(ex, anchorFact, later, input.victimCanary) &&
      !headerCanary(later) &&
      (namesVictim(after, deletedReadback) || !namesVictim(ex, later))
    )
  }
  const polarity = { kind: 'whole_ok_gone', stillGone } as const
  if (deletedReadback !== null && !transcriptDeleteHeld(graph.exchanges, deletedReadback, polarity))
    return fail('victim_canary_not_deleted', 'deletion did not hold over later owner reads', evPub)
  if (writeHolds !== null && !writeHolds())
    return fail(
      'mutation_canary_not_in_bound_object',
      'write did not hold over later owner reads',
      evPub,
    )
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode,
    transport: probeFact.transport,
    operationKey: probeFact.operationKey,
    rejectedBy: null,
    reason:
      `Confirmed ${unauth ? 'unauthenticated' : peer ? (assessPeerTier(anchor.actorRole, probe.actorRole) ? 'peer' : 'holder-custody') : 'cross-tenant'} ${mode} (${attackerTenant} -> ${victimTenant})` +
      ` on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...evPub, controlExchangeId: controlId, interveningShareFree: true }),
  }
}

/** TENANCY-CANARY-SEEDS-WRITE-PUB: in a non-peer delete round, the attacker's bare same-method REST delete of the probe
 * path with exactly ONE other path segment (another object; no query / body) leaves the window veto only when it never
 * names a victim target / canary and its id is seen in no victim-tenant exchange nor the probe (cascade parent, alias).
 * Non-REST, encoded or dot-segment ids and every victim-referenced id stay vetoed (fail closed). */
function collateralOwnDelete(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  peer: boolean,
  targetIds: readonly string[],
  ex: TenancyCanaryExchange,
  ef: FactExchange,
): boolean {
  const probe = input.probeExchange,
    pf = graph.exchangesById.get(oracleFactId(probe))
  if (input.mode !== 'delete' || peer || !pf) return false
  const vt = normStr(input.beforeReadExchange?.actorTenant)
  const victimViews = [
    probe, // the probe's own response plus every authenticated victim-tenant exchange (mint body, list reads, readbacks)
    ...[
      ...opt(input.beforeReadExchange),
      ...opt(input.victimSetupExchange),
      ...opt(input.afterReadExchange),
      ...(input.controlExchanges ?? []),
      ...(input.transcript ?? []),
    ].filter(v => !isAnonExchange(v) && vt !== '' && normStr(v.actorTenant) === vt),
  ]
  const own = ef.pathAndQuery.split('/'),
    pr = pf.pathAndQuery.split('/'),
    ids = own.filter((seg, i) => seg !== pr[i]),
    seen = (v: TenancyCanaryExchange, t: string) => {
      const vf = graph.exchangesById.get(oracleFactId(v))
      return !vf || servedMayHold(v, t) || requestContainsLiteral(vf, t)
    }
  return (
    vt !== '' &&
    !isAnonExchange(ex) &&
    normStr(ex.actorTenant) === normStr(probe.actorTenant) &&
    normStr(ex.actorPersona) === normStr(probe.actorPersona) &&
    ef.transport === 'rest' &&
    pf.transport === 'rest' &&
    ef.method.toUpperCase() === pf.method.toUpperCase() &&
    !/[?#]/.test(`${ef.pathAndQuery}${pf.pathAndQuery}`) &&
    hasEmptyReqBody(ef) &&
    own.length === pr.length &&
    ids.length === 1 &&
    ids.every(
      id =>
        /^[A-Za-z0-9_.:~-]+$/.test(id) && !/^\.+$/.test(id) && !victimViews.some(v => seen(v, id)),
    ) &&
    ![...targetIds, input.victimCanary].some(
      t => targetsExactObject(ex, t, ef) || requestContainsLiteral(ef, t) || servedMayHold(ex, t),
    )
  )
}
