/** V10-P2 canary-taint oracle, C95-S4 Stage 3 (pure, fail-closed): publicness (`anonStateRefusal` + `anyPublicVeto`),
 * conservation, E1 / E2 witness, peer control, write / delete readback, window grant / mutation vetoes,
 * `findDeniedControl`, the strict E1 query / body re-check, and the confirmation verdict. DJ6-S1: a non-REST form / HTML
 * write lands only through the W1-W5 record leg ({@link formWriteLands}). */
import { gqlPartialSurvivingData, mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import {
  dataPayloadMayContainCanary,
  emptyEvidence,
  hasEmptyReqBody,
  anonStateRefusal,
  anyPublicVeto,
  isValidBaselineObjectId,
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
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import {
  isDeniedOrNotFoundFact,
  requestContainsLiteral,
  sameBasePath,
  sameBodyReading,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isStaleGenerationEvidence } from '../support/tenancy-window-soundness.ts'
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
import { objectBindingKey, victimPrivateObjectHandle } from '../support/entity-handle.ts'
import { sameOwnerReadPlane } from '../support/object-binding-controls.ts'
import { ownerRecordHolds } from '../support/object-binding-id-plane.ts'
import { wireSelectorCustody } from '../support/object-binding-selector-custody.ts'
import { responseCarries, surelyBefore } from '../support/object-binding-types.ts'
import { runPool, sealedRun } from '../support/tenancy-sealed-run.ts'
import { factPrincipalKey, sealFactTranscript, sealedAddressRequest } from './tenancy-location-id.ts'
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
const witnessMsg = (w: { readonly exchangeId: string | null }) =>
  `boundary witness ${w.exchangeId ?? 'absent'}`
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
      !isDeniedOrNotFoundFact(f) ||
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
    if (!leaked && inert(c, cf)) return c.exchangeId // P1: an inert anon write / delete replay
  }
  return null
}

/** The sealed-transcript port of the W1-W5 run (this oracle family's own `tenancy-location-id.ts` primitives). */
const SEAL = { sealFactTranscript, factPrincipalKey, sealedAddressRequest }

/**
 * DJ6-S1 W1-W5: a form / HTML write of mutation canary M lands on bound object K only when ALL hold over ONE sealed run of
 * the graph, read from the owner's before-read B: W1 the probe selects K (`wireSelectorCustody`, owner-record-readback
 * provenance on B: any plane, any spelling, its identity proofs included); W2 B and the after-read A are one owner read
 * plane (`sameOwnerReadPlane`) with B < probe < A in host order; W3 A holds ONE record of K and M (`ownerRecordHolds`);
 * W4 B holds ONE record of K and the victim canary; W5 B never carried M. The window / intruder vetoes still run after.
 */
function formWriteLands(graph: EvidenceFactGraph, input: TenancyCanaryInput, victimId: string): boolean {
  const { beforeReadExchange: b, afterReadExchange: a, mutationCanary: m } = input
  const key = objectBindingKey(victimPrivateObjectHandle(victimId))
  const run = b && a && m && key ? sealedRun(graph, input, oracleFactId(b), runPool(input), SEAL) : null
  const after = run?.row(a) ?? null
  if (run === null || after === null || !m || key === null) return false
  const { view, ledger, mintRow: before, probeRow: probe } = run
  const selected = wireSelectorCustody({
    view,
    ledger,
    probe,
    owner: run.owner,
    node: key,
    provenance: { kind: 'owner_record_readback', readback: before.ref },
    canary: input.victimCanary,
    effect: { kind: 'write', mutationCanary: m, ownerAfter: after.ref },
  })
  return (
    selected.kind === 'bound' &&
    sameOwnerReadPlane(view, ledger, before, after) &&
    surelyBefore(view, before, probe) &&
    surelyBefore(view, probe, after) &&
    ownerRecordHolds(view, after, key, m, null) === 'held' &&
    ownerRecordHolds(view, before, key, input.victimCanary, null) === 'held' &&
    responseCarries(view, before, m) === 'absent'
  )
}

/** Stage 3: settle the probed claim's controls; the only confirmation exit of the staged canary. */
export function settleTenancyControls(c: ProbedClaim): TenancyCanaryVerdict {
  const { input, mode, fail, graph, pending, anchor, probe, anchorFact, probeFact, bind, ev } = c
  const { victimTenant, attackerTenant, attackerPersona, ctl, anonIn, transcript } = c
  const { probeKey, anchorKey, victimId, targetIds, seedCollection, subId, made } = c
  const isBaseline = c.kind === 'cross_tenant_baseline',
    unauth = c.kind === 'unauth',
    peer = c.kind === 'peer'
  const allAnon = [...anonIn, ...transcript.filter(isAnonExchange)]
  // A CWE-306 anon probe is never its own publicness control: a DISTINCT anon exchange must exist and alone feeds that veto.
  const anonCtl = allAnon.filter(a => oracleFactId(a) !== probeKey)
  const evRefl = { ...ev, antiReflectionPassed: true }
  if (!anonCtl.some(a => !isStaleGenerationEvidence(a)))
    return fail('missing_publicness_control', 'anonymous control required', evRefl)
  const stateInert = anonStateRefusal(graph, input, mode, isBaseline, anchor, probeFact, pending)
  // P0 (R3-05): like E1, only a replay of the probe's decoded operation on its concrete object is ever inert; a side
  // action elsewhere on the object (another sub-path / method) may queue a commit the owner repeat cannot see.
  const inert: typeof stateInert = (a, af) =>
    sameConcreteObject(af, probeFact, targetIds) &&
    bindEvidence([operationRequirement(probeFact, af)]).bound &&
    stateInert(a, af)
  const pubReason = anyPublicVeto(graph, mode, input, anonCtl, probeFact, bind.vetoIds, inert)
  if (pubReason)
    return fail('public_route_or_anon_canary_leak', pubReason, {
      ...evRefl,
      publicVetoPassed: false,
    })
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
    return fail(wit.code, witnessMsg(wit), witnessed(evPub, wit))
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
  if (mode === 'write' || mode === 'delete') {
    const after = input.afterReadExchange
    if (!after || isAnonExchange(after) || normStr(after.actorTenant) !== victimTenant)
      return fail('missing_or_invalid_after_readback', 'no afterRead', evPub)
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
        mut = input.mutationCanary!
      if (
        afterFact.semanticOutcome !== 'ok' ||
        afterFact.hasTypedDenialError ||
        !(
          objectBoundCanary(aj, victimId, mut) ||
          (victimId === subId && subtreeContainsCanary(aj, mut)) ||
          (!peer && !!made?.holds(afterFact, victimId, mut)) || // C62: a peer's team feed is no write
          (!peer && formWriteLands(graph, input, victimId)) // DJ6-S1 W1-W5
        )
      ) {
        return fail('mutation_canary_not_in_bound_object', 'mutation absent from object', evPub)
      }
    } else if (!victimCanaryDeleted(after, anchorFact, afterFact, input.victimCanary)) {
      return fail('victim_canary_not_deleted', 'deletion unproven', evPub)
    }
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
  if (!controlId && seedCollection && !isBaseline)
    return fail('collection_audience_unscoped', 'no named third-tenant denial (B10a)', evPub)
  if (!controlId || !pending.every(x => x.exchangeId !== controlId || sb(x)))
    return fail('missing_same_operation_denied_control', `no denied control`, {
      ...evPub,
      controlExchangeId: null,
      interveningShareFree: true,
    })
  if (!unauth && wit.query?.code)
    return fail(wit.query.code, witnessMsg(wit.query), witnessed(evPub, wit.query))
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

/**
 * TENANCY-CANARY-SEEDS-WRITE-PUB: in a non-peer delete round, the attacker's bare same-method REST delete of the probe
 * path with exactly ONE other path segment (another object; no query / body) leaves the window veto only when it never
 * names a victim target / canary and its id is seen in no victim-tenant exchange nor the probe (cascade parent, alias).
 * Non-REST, encoded or dot-segment ids and every victim-referenced id stay vetoed (fail closed).
 */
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
  // Every authenticated victim-tenant exchange (mint body, list reads, readbacks) plus the probe's own response.
  const vt = normStr(input.beforeReadExchange?.actorTenant)
  const victimViews = [
    probe,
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
