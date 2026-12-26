import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import { stepReadsState } from '../../oracle-invariants.ts'
import {
  canonicalTenantOf,
  extractEntryTenantMarkers,
  normalizeCompositeTerminalEndpoint as normRouteFam,
  serializeBodyText,
} from '../../composite-terminal.ts'
import { isCrossTenantClass } from '../support/conversion-guards.ts'
import type { CustodyOf } from '../support/session-custody.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import {
  verifyDerivedCryptoBindingWitness,
  derivedCryptoEdgeTargets,
  receiptTerminalExchange,
  verifyHostRecordSignature,
  verifyStateTransitionWitness,
} from '../invariants/index.ts'
import type { CompositeAuthzTerminal } from '../authz/composite-authz-adapter.ts'
import type {
  VictimSetupActorHelpers,
  VictimSetupCandidate,
} from '../invariants/victim-setup-idor.ts'
import {
  normalizeTerminalVulnClass,
  resolveCompositeTerminalContract,
} from '../../v8-oracle-families.ts'
import {
  collectElevatedTenants,
  collectHostKnownTenants,
  collectServerMintedEntityIds,
  entryMatchesCorrelation,
  extractHostTargetMarkers,
  hasAuthorityInTenant,
  readableHostMarkers,
  resolveHostTargetTenant,
  resolveV8OracleFamilyOrDiagnostic,
  type CapOriginIndex,
  type HostTargetMarkers,
  type HydratableEntry,
} from '../../v8-oracle-hydrate.ts'
import {
  type CausalEdgeBinding,
  type HopReceipt,
  type VerifiedEdgeResult,
  isFiniteTs,
  type StrArr,
  validPivotOob,
  validPivotTrace,
  isExecArm,
  isStubResp,
  type StrSet,
  type CompositeProofReceipt,
  type AliasResolver,
  actorOf,
  probeTenantOf,
  isLoginCap,
  sameCredIdentity,
  type HostSignedTranscript,
  type CompositeVerifyOptions,
  type StrMap,
  probeTenantsOf,
  type Ex,
  PRIV_ESC_RE,
  hasAsyncTermEdge,
  probeActorOf,
  type StrOpt,
  type StrMaybe,
  NON_TENANT_RE,
  GLOBAL_PRIV_RE,
  isNamedActor,
  lc,
} from './composite-receipt-1.ts'
import {
  type EdgeBase,
  type IndexedTranscript,
  edgeFail,
  edgeOk,
  hasBoundToHopPollRecord,
  verifyValueBinding,
  collectHopOutputs,
  type DagTopology,
} from './composite-receipt-2.ts'
import * as HO from '../support/host-order.ts'
import { canonicalRole } from '../../core/auth/declared-role-rank.ts'

function verifyAsyncPivotBinding(
  base: EdgeBase,
  edge: Extract<CausalEdgeBinding, { kind: 'async_pivot_binding' }>,
  fromHop: HopReceipt,
  toHop: HopReceipt,
  idx: IndexedTranscript,
  signingKey?: string,
  isTermTo = false,
): VerifiedEdgeResult {
  const cid = edge.correlationId,
    triggers: number[] = [],
    triggerArms: HO.ClockArm[] = []
  for (const id of fromHop.exchangeIds) {
    const e = idx.entriesById.get(id)!
    if (is2xx(e.step.status) && isFiniteTs(e.timestampMs) && entryMatchesCorrelation(e, cid)) {
      triggers.push(e.timestampMs)
      triggerArms.push(HO.clockArmOf(e))
    }
  }
  for (const id of fromHop.browserTraceIds) {
    const tr = idx.tracesById.get(id)!
    if (isFiniteTs(tr.timestampMs) && tr.correlationIds?.includes(cid)) {
      triggers.push(tr.timestampMs)
      triggerArms.push({ span: HO.hostInstantOf(tr.timestampMs), timestampMs: tr.timestampMs })
    }
  }
  if (triggers.length === 0)
    return edgeFail(base, `fromHop "${fromHop.hopId}" has no trigger matching "${cid}".`)
  const minTrigger = Math.min(...triggers)
  const checkPivotIds = (
    optId: string | undefined,
    hopIds: StrArr,
    label: string,
    miss: string,
    idKey: string,
    tsOf: (id: string) => number | null,
  ) => {
    for (const id of optId ? [optId] : hopIds)
      if (hopIds.includes(id)) {
        const ts = tsOf(id)
        if (ts === null) continue
        return ts < minTrigger
          ? edgeFail(base, `${label} "${id}" preceded trigger (t_trigger > t_observed).`)
          : edgeOk(base, `async_pivot_binding (${edge.channel}) verified.`, {
              correlationId: cid,
              [idKey]: id,
              tTrigger: minTrigger,
              tObserved: ts,
            })
      }
    return edgeFail(base, `No ${miss} in "${toHop.hopId}" matches "${cid}".`)
  }
  if (edge.channel === 'oob_relay') {
    return checkPivotIds(
      edge.oobEventId,
      toHop.oobEventIds,
      'OOB event',
      'delivered OOB event',
      'oobEventId',
      id => {
        const o = idx.oobById.get(id)
        return validPivotOob(o, cid) ? o.receivedAtMs : null
      },
    )
  }
  if (edge.channel === 'browser_trace') {
    return checkPivotIds(
      edge.browserTraceId,
      toHop.browserTraceIds,
      'Browser trace',
      'browser trace',
      'browserTraceId',
      id => {
        const tr = idx.tracesById.get(id)
        return validPivotTrace(tr, cid) ? tr.timestampMs : null
      },
    )
  }
  if (edge.channel === 'poll_convergence' && !edge.pollRecordId)
    return edgeFail(base, 'poll_convergence requires explicit pollRecordId.')
  const poll = edge.pollRecordId ? idx.pollsById.get(edge.pollRecordId) : undefined
  if (
    poll &&
    poll.converged &&
    (!signingKey || verifyHostRecordSignature(poll, signingKey)) &&
    (poll.entityId === cid || Boolean(poll.correlationIds?.includes(cid))) &&
    isFiniteTs(poll.tTriggerMs) &&
    isFiniteTs(poll.tObservedMs)
  ) {
    if (poll.triggerExchangeId && !fromHop.exchangeIds.includes(poll.triggerExchangeId)) {
      return edgeFail(
        base,
        `Async poll "${poll.id}" triggerExchangeId "${poll.triggerExchangeId}" is not in fromHop "${fromHop.hopId}".`,
      )
    }
    if (poll.tObservedMs < poll.tTriggerMs || poll.tObservedMs < minTrigger)
      return edgeFail(base, `Async poll "${poll.id}" violated monotonic ordering.`)
    if (
      !hasBoundToHopPollRecord(
        poll,
        toHop,
        cid,
        idx,
        isTermTo,
        Math.max(poll.tTriggerMs, minTrigger),
      )
    ) {
      return edgeFail(
        base,
        `Async poll "${poll.id}" has no correlated host record in "${toHop.hopId}".`,
      )
    }
    return edgeOk(base, `async_pivot_binding (${edge.channel}) verified via poll convergence.`, {
      correlationId: cid,
      pollRecordId: poll.id,
      tTrigger: minTrigger,
      tObserved: poll.tObservedMs,
    })
  }
  if (edge.channel === 'async_job')
    for (const id of toHop.exchangeIds) {
      const e = idx.entriesById.get(id)!,
        body = serializeBodyText(e)
      if (
        !isExecArm(e, isTermTo) ||
        !is2xx(e.step.status) ||
        !isFiniteTs(e.timestampMs) ||
        !entryMatchesCorrelation(e, cid)
      )
        continue
      if (
        !(
          /^(?:POST|PUT|PATCH)$/i.test(e.step.method) &&
          (e.step.status === 202 || isStubResp(e))
        ) &&
        !(stepReadsState(e.step) && body.trim())
      )
        continue
      // FIX-QA-03AAD72E4-ORDER-PINS-BATCH1: the readback follows a trigger only in host order (that trigger's span
      // completed strictly before the readback was sent); a readback straddling every trigger fails closed.
      const rbArm = HO.clockArmOf(e)
      return !triggerArms.some(t =>
        HO.strictlyBeforeByHostOrder(t, rbArm, HO.legacyClockStrictlyBefore),
      )
        ? edgeFail(base, `Async job readback "${id}" did not follow trigger.`)
        : edgeOk(base, 'async_pivot_binding (async_job) verified.', {
            correlationId: cid,
            targetExchangeId: id,
            tTrigger: minTrigger,
            tObserved: e.timestampMs,
          })
    }
  return edgeFail(base, `No converged async record in "${toHop.hopId}" matches "${cid}".`)
}
export function verifyCausalEdge(
  base: EdgeBase,
  edge: CausalEdgeBinding,
  fromHop: HopReceipt,
  toHop: HopReceipt,
  idx: IndexedTranscript,
  knownCaps: StrSet,
  dagMintedDigests: StrSet,
  capIdx: CapOriginIndex,
  receipt: CompositeProofReceipt,
  alias: AliasResolver,
  custodyOf: CustodyOf,
  signingKey?: string,
): VerifiedEdgeResult {
  const isTermTo = toHop.hopId === receipt.terminalImpact.terminalHopId
  if (edge.kind === 'value_binding')
    return verifyValueBinding(base, edge, fromHop, toHop, idx, capIdx, dagMintedDigests, isTermTo)
  if (edge.kind === 'derived_crypto_binding') {
    const w = verifyDerivedCryptoBindingWitness(
      edge,
      fromHop.hopId,
      toHop.hopId,
      collectHopOutputs(fromHop, idx).filter(o => o.capabilities.has(edge.sourceCapabilityId)),
      derivedCryptoEdgeTargets(receipt, toHop, idx.entriesById, isTermTo),
    )
    return w.ok ? edgeOk(base, w.reason, w.evidence) : edgeFail(base, w.reason)
  }
  if (edge.kind === 'state_transition_binding') {
    const w = verifyStateTransitionWitness({
      edge,
      fromHop,
      toHop,
      termHopId: receipt.terminalImpact.terminalHopId,
      entriesById: idx.entriesById,
      dagDerivedCaps: knownCaps,
      actorOf,
      probeTenantOf: e => probeTenantOf(e, capIdx),
      resolveCapActor: c => capIdx.actorOf(c),
      isLoginCap: c => isLoginCap(c, capIdx),
      sameCredIdentity: (a, b) => sameCredIdentity(a, b, capIdx),
      sameAccount: (a, b) => alias.sameAccount(a, b, capIdx),
      normRouteFam,
      custodyOf,
    })
    return w.ok ? edgeOk(base, w.reason, w.evidence) : edgeFail(base, w.reason)
  }
  return verifyAsyncPivotBinding(base, edge, fromHop, toHop, idx, signingKey, isTermTo)
}

export function buildReceiptCtx(
  r: CompositeProofReceipt,
  dag: DagTopology,
  idx: IndexedTranscript,
  fl: HostFactLog,
  tx: HostSignedTranscript,
  opt: CompositeVerifyOptions,
  capIdx: CapOriginIndex,
  alias: AliasResolver,
  ves: VerifiedEdgeResult[],
  custodyOf: CustodyOf,
) {
  const ti = r.terminalImpact,
    cls = normalizeTerminalVulnClass(r.terminalVulnClass),
    exMap = idx.entriesById
  const termHop = dag.hopsById.get(ti.terminalHopId)!,
    exOf = (id: string) => exMap.get(id)
  const termEx = receiptTerminalExchange(ti, termHop, exMap)
  const chainIds = r.hops.flatMap(h => h.exchangeIds),
    chainExs = chainIds.map(id => exOf(id)!).filter(Boolean)
  const termHopSet = new Set(termHop.exchangeIds)
  const nonTermExs = r.hops
    .filter(h => h.hopId !== termHop.hopId)
    .flatMap(h => h.exchangeIds)
    .map(id => exOf(id)!)
    .filter(Boolean)
  const execItems = r.hops
    .flatMap(h =>
      h.exchangeIds.map(id => ({ id, e: exOf(id)!, isTerm: h.hopId === ti.terminalHopId })),
    )
    .filter(x => Boolean(x.e && isExecArm(x.e, x.isTerm)))
  const rawIn = ti.oracleInput ?? opt.v8OracleInput,
    mintedIds = collectServerMintedEntityIds(chainExs)
  const knownTenants = (labels?: StrMap) =>
    collectHostKnownTenants(labels, exMap.values(), e =>
      probeTenantsOf(e, capIdx, alias.tenantAliases),
    )
  const markersOf = (e: Ex, kt: StrSet, mi?: StrSet): HostTargetMarkers =>
    extractHostTargetMarkers(e, kt, x => extractEntryTenantMarkers(x, kt), mi, alias.tenantAliases)
  // QA-B5CBADA71: an unreadable request stays `null` (Unreadable), never an empty marker set, so it can never drop out of
  // a multi-arm union (`resolveReadableTarget`) and leave another arm's tenant as the target.
  const readableMarkersOf = (e: Ex, kt: StrSet, mi?: StrSet): StrSet | null =>
    readableHostMarkers(markersOf(e, kt, mi))
  // QA-7D9F4030B single-arm fold (R3-05 contract): one unreadable request names no tenant, so ALONE it resolves to null.
  // Single-arm callers only (`resolveHostTargetTenant([[e]], ...)`); every union goes through `resolveReadableTarget`.
  const resolvableMarkersOf = (e: Ex, kt: StrSet, mi?: StrSet): StrSet =>
    readableMarkersOf(e, kt, mi) ?? new Set<string>()
  const asyncEdges = ves.filter(e => e.verified && e.kind === 'async_pivot_binding')
  return {
    r,
    ti,
    preIds: ti.preChainControlExchangeIds,
    rbIds: ti.postChainReadbackExchangeIds,
    dag,
    idx,
    exMap,
    fl,
    tx,
    opt,
    capIdx,
    alias,
    ves,
    custodyOf,
    asyncEdges,
    asyncHopIds: new Set(asyncEdges.map(e => e.toHopId)),
    cls,
    termHop,
    termHopSet,
    termEx,
    chainIds,
    chainExs,
    execItems,
    nonTermExs,
    nonTermSet: new Set(nonTermExs.map(e => e.exchangeId).filter(id => !termHopSet.has(id))),
    upExs: nonTermExs.filter(e => isExecArm(e) && is2xx(e.step.status)),
    corrobExs: (ti.textExportCorroborationExchangeIds ?? []).map(id => exOf(id)!).filter(Boolean),
    rawIn,
    mintedIds,
    exOf,
    famRes: resolveV8OracleFamilyOrDiagnostic(ti.oracleFamily, cls, rawIn),
    isCross: isCrossTenantClass(cls),
    isPrivEsc: PRIV_ESC_RE.test(cls),
    contract: resolveCompositeTerminalContract(
      cls,
      termHop.oobEventIds.length > 0 || hasAsyncTermEdge(r, ves, termHop.hopId, 'oob_relay'),
    ),
    sameCred: (a: HydratableEntry, b: HydratableEntry) =>
      sameCredIdentity(a as Ex, b as Ex, capIdx),
    sameCredAl: (a: Ex, b: Ex) => sameCredIdentity(a, b, capIdx, alias.tenantAliases),
    sameAcct: (a: HydratableEntry, b: HydratableEntry) =>
      alias.sameAccount(a as Ex, b as Ex, capIdx),
    actorOfCap: (e: Ex) => probeActorOf(e, capIdx),
    tenantOf: (e: Ex) => probeTenantOf(e, capIdx, alias.tenantAliases),
    isLogin: (k: string) => isLoginCap(k, capIdx),
    authIn: (a: StrOpt, role: StrOpt, eff: StrMaybe, t: StrOpt) =>
      hasAuthorityInTenant({ actor: a, role, roleLabel: eff }, t).authorized ||
      Boolean(
        a &&
        alias
          .handlesOf(a)
          .some(
            h => h !== a && hasAuthorityInTenant({ actor: h, role, roleLabel: eff }, t).authorized,
          ),
      ),
    markersOf,
    resolvableMarkersOf,
    targetFor: (labels?: StrMap) => {
      const kt = knownTenants(labels)
      return {
        kt,
        target: resolveReadableTarget([termEx, ...ti.postChainReadbackExchangeIds.map(exOf)], e =>
          readableMarkersOf(e, kt, mintedIds),
        ),
      }
    },
  }
}
export type ReceiptCtx = ReturnType<typeof buildReceiptCtx>

/**
 * QA-B5CBADA71: the one tenant every present arm names, `null` when any present arm's request is Unreadable (`null`
 * markers: its tenant is unknown, so the union is ambiguous) or the union is not a single tenant.
 */
function resolveReadableTarget(
  arms: readonly (Ex | undefined)[],
  markersOf: (e: Ex) => StrSet | null,
): string | null {
  const sets = arms.flatMap(e => (e ? [markersOf(e)] : []))
  return sets.some(m => m === null)
    ? null
    : resolveHostTargetTenant([arms], e => markersOf(e) ?? new Set())
}

export function collectCausalAdminPrimes(
  c: ReceiptCtx,
  targetK: string,
  adminTenants: StrSet,
  markersOf: (e: Ex) => StrSet | null,
): Set<string> {
  const anc = new Set([c.ti.terminalHopId]),
    srcIds = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const ve of c.ves)
      if (ve.verified && anc.has(ve.toHopId)) {
        const ev = ve.evidence,
          hp = ev?.handlePair as { from?: string } | undefined,
          isSt = ve.kind === 'state_transition_binding'
        const srcs =
          ve.kind === 'value_binding'
            ? hp?.from
              ? [hp.from]
              : []
            : ve.kind === 'derived_crypto_binding'
              ? typeof ev?.sourceId === 'string'
                ? [ev.sourceId]
                : []
              : isSt
                ? ev?.bindingMode !== 'state_precondition' && typeof ev?.fromExchangeId === 'string'
                  ? [ev.fromExchangeId]
                  : []
                : ve.kind === 'async_pivot_binding' && typeof ev?.correlationId === 'string'
                  ? (c.dag.hopsById.get(ve.fromHopId)?.exchangeIds ?? []).filter(id => {
                      const ex = c.exOf(id)
                      return Boolean(
                        ex &&
                        is2xx(ex.step.status) &&
                        isFiniteTs(ex.timestampMs) &&
                        (!isFiniteTs(ev.tObserved) || ex.timestampMs <= ev.tObserved) &&
                        entryMatchesCorrelation(ex, ev.correlationId as string),
                      )
                    })
                  : []
        if (!srcs.length) continue
        for (const s of srcs) srcIds.add(s)
        if (!anc.has(ve.fromHopId)) {
          anc.add(ve.fromHopId)
          grew = true
        }
      }
  }
  return new Set(
    [...srcIds].filter(id => {
      const ex = c.exOf(id)
      if (
        !ex ||
        c.termHopSet.has(id) ||
        !isExecArm(ex) ||
        !is2xx(ex.step.status) ||
        c.alias.canonKey(c.actorOfCap(ex)) !== targetK ||
        !isFiniteTs(ex.timestampMs) ||
        (isFiniteTs(c.termEx?.timestampMs) && ex.timestampMs > c.termEx!.timestampMs!)
      )
        return false
      const t = resolveReadableTarget([ex], markersOf)
      return t !== null && adminTenants.has(t)
    }),
  )
}
const isOwnerOrAdmin = (r: string | null): boolean => r === 'owner' || r === 'admin'
export const isBadTenant = (t: string): boolean =>
  !t || NON_TENANT_RE.test(t) || /^(?:all|any|every(?:one|tenant)?|global)$/i.test(t)
export function isGlobalRoleOrLabel(
  raw: string | null | undefined,
  tg: StrOpt = null,
  scoped = false,
): boolean {
  if (
    !raw ||
    raw.includes('*') ||
    GLOBAL_PRIV_RE.test(raw) ||
    collectElevatedTenants(raw).some(isBadTenant)
  )
    return Boolean(raw)
  const parts = raw
    .replace(/\[[^\]]*\]/g, ' ')
    .replace(/\bmemberships\s*=\s*[^\];)]+/gi, ' ')
    .split(/[,;]+/)
    .map(p => p.trim())
    .filter(Boolean)
  const isAuth = (s: string) =>
    Boolean(
      s &&
      (hasAuthorityInTenant({ role: s }, tg).authorized ||
        hasAuthorityInTenant({ roleLabel: s }, tg).authorized),
    )
  if (
    parts.some(
      p =>
        isAuth(p) &&
        collectElevatedTenants(p).length === 0 &&
        !(parts.length === 1 && scoped && isOwnerOrAdmin(canonicalRole(p))),
    )
  )
    return true
  if (
    [...raw.matchAll(/\bmemberships\s*=\s*([^\];)]+)/gi)].some(m =>
      (m[1] ?? '').split(',').some(tok => {
        const t = tok.trim(),
          r = t.split(/[:@]/, 1)[0]?.trim() ?? '',
          ts = collectElevatedTenants(`memberships=${t}`)
        return ts.some(isBadTenant) || (Boolean(t) && ts.length === 0 && isAuth(r))
      }),
    )
  )
    return true
  const la = hasAuthorityInTenant({ roleLabel: raw }, tg)
  return la.authorized && la.scope === 'global' && la.role !== 'owner' && la.role !== 'admin'
}
export function collectHostActorFacts(c: ReceiptCtx) {
  const { canonKey, tenantAliases } = c.alias,
    sm = new Map<string, Array<{ role: string; tenant: string }>>()
  const hostActorTenants = new Map<string, Set<string>>(),
    hostActorRoles = new Map<string, Set<string>>(),
    hostGlobalActors = new Set<string>()
  const addS = (m: Map<string, Set<string>>, k: string, v: string) => {
    const s = m.get(k) ?? new Set<string>()
    s.add(v)
    m.set(k, s)
  }
  for (const e of c.exMap.values())
    if (isNamedActor(actorOf(e))) {
      const er = lc(e.actorPrivilege ?? e.step.actor.role),
        k = canonKey(actorOf(e))
      if (!k) continue
      const et = canonicalTenantOf(lc(e.actorTenant ?? e.step.actor.tenant), tenantAliases)
      if (et) addS(hostActorTenants, k, et)
      if (er) {
        addS(hostActorRoles, k, er)
        if (!et && hasAuthorityInTenant({ role: er }, null).authorized) hostGlobalActors.add(k)
      }
      if (e.actorRoleLabel && isGlobalRoleOrLabel(e.actorRoleLabel, null, Boolean(et)))
        hostGlobalActors.add(k)
      if (er && et) {
        const l = sm.get(k) ?? []
        if (!l.some(x => x.role === er && x.tenant === et)) l.push({ role: er, tenant: et })
        sm.set(k, l)
      }
    }
  return { structMemb: sm, hostActorTenants, hostActorRoles, hostGlobalActors }
}
export interface ProvenanceOk {
  ok: true
  derivedCapabilities: string[]
  attackerTenants: StrSet
  /** The prober's effect on an owner-planted object (`authz/composite-authz-adapter.ts`). */
  owned: CompositeAuthzTerminal<Ex>
  victimSetup: VictimSetupCandidate | null
  victimSetupHelpers: VictimSetupActorHelpers
}
