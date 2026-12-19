import { isHttp2xx as is2xx, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import { sha256Hex } from '../invariants/crypto-forgery.ts'
import { hostBefore, sealHost, type HostPoint } from './transcript-host-view.ts'
import {
  isPreCreationNonexistenceControl,
  originsAgree,
  resolveEntryIdentity,
} from '../../v8-oracle-families.ts'
import {
  byId,
  mapIds,
  isFiniteTs,
  type OptStr,
  type StrRec,
  emittedAndDerivedCaps,
  actorOfEntry,
  normLow,
  type CapOriginIndex,
  entryRoute,
  entryUrl,
  hasAuthorityInTenant,
  up,
} from './hydrate-1.ts'
import { headerLookupCIStrict, ANON_HANDLE_RE } from './hydrate-2.ts'
import { hostAuthzDim } from './hydrate-3.ts'
import {
  DAG_MAX_EDGES,
  entryMatchesCorrelation,
  isValidCid,
  isValidCap,
  DAG_SHA256_RE,
  collectUrlParamTokens,
  cleanExactPath,
  matchesNormalizedDotSegmentPath,
  DAG_AB_DENY,
  canonicalNonAuthQuery,
} from './hydrate-5.ts'
import {
  type DagHop,
  type DagEdge,
  type DagRcpt,
  type DagEntry,
  type DagTx,
  type DagHelpers,
  dagReachesTerminal,
  buildOwnerMap,
  ownedIds,
  dagCanReach,
  isDagExecArm,
  isHighEntropyUrlTok,
  tokenAppearedBeforeSrc,
  inferFixedPointStateTransitions,
} from './hydrate-6.ts'

export function inferSupplementalHostCausalEdges<
  H extends DagHop,
  E extends DagEdge,
  R extends DagRcpt<H, E>,
  T extends DagEntry,
>(
  receipt: R,
  hostTx: DagTx<T>,
  helpers: DagHelpers<T> & { collectDigests: (e: T, side: 'request' | 'response') => Set<string> },
): { receipt: R; extraInferredEdges: E[] } {
  const termHopId = receipt.terminalImpact.terminalHopId
  if (receipt.hops.length < 2 || !receipt.hops.some(h => h.hopId === termHopId))
    return { receipt, extraInferredEdges: [] }
  const outAdj = new Map<string, string[]>(receipt.hops.map(h => [h.hopId, []])),
    existing = new Set<string>(),
    hasIn = new Set<string>()
  for (const e of receipt.causalEdges) {
    existing.add(`${e.fromHopId}->${e.toHopId}:${e.kind}`)
    if (outAdj.has(e.fromHopId) && outAdj.has(e.toHopId) && e.fromHopId !== e.toHopId) {
      outAdj.get(e.fromHopId)!.push(e.toHopId)
      hasIn.add(e.toHopId)
    }
  }
  const needAuxRoot = receipt.hops.some(
    h =>
      h.exchangeIds.length === 0 &&
      (h.oobEventIds.length > 0 || h.browserTraceIds.length > 0) &&
      !hasIn.has(h.hopId),
  )
  if (
    dagReachesTerminal(receipt.hops, termHopId, outAdj).size === receipt.hops.length &&
    !needAuxRoot
  )
    return { receipt, extraInferredEdges: [] }
  const entriesById = byId(hostTx.entries, e => e.exchangeId),
    before = hostBefore(sealHost(hostTx.entries ?? [])),
    oobById = byId(hostTx.oobEvents, o => o.id),
    trById = byId(hostTx.browserTraces, t => t.id)
  const ownEx = buildOwnerMap(receipt.hops, h => h.exchangeIds),
    ownOob = buildOwnerMap(receipt.hops, h => h.oobEventIds)
  const ownTr = buildOwnerMap(receipt.hops, h => h.browserTraceIds),
    extra: E[] = []
  const exsOf = (h: H) => mapIds(ownedIds(h.hopId, h.exchangeIds, ownEx), entriesById)
  const oobsOf = (h: H) => mapIds(ownedIds(h.hopId, h.oobEventIds, ownOob), oobById)
  const trsOf = (h: H) => mapIds(ownedIds(h.hopId, h.browserTraceIds, ownTr), trById)
  const tryAppend = (edge: DagEdge): boolean => {
    if (receipt.causalEdges.length + extra.length >= DAG_MAX_EDGES) return false
    const key = `${edge.fromHopId}->${edge.toHopId}:${edge.kind}`
    if (
      edge.fromHopId === edge.toHopId ||
      existing.has(key) ||
      !outAdj.has(edge.fromHopId) ||
      !outAdj.has(edge.toHopId) ||
      dagCanReach(outAdj, edge.toHopId, edge.fromHopId)
    )
      return false
    existing.add(key)
    outAdj.get(edge.fromHopId)!.push(edge.toHopId)
    hasIn.add(edge.toHopId)
    extra.push(edge as E)
    return true
  }
  /** A correlated 2xx exchange or trace of `hop` triggered by `maxTs` (the earliest one is no later than it). */
  const trigBy = (hop: H, cid: string, maxTs: number): boolean =>
    exsOf(hop).some(
      e =>
        is2xx(e.step.status) &&
        isFiniteTs(e.timestampMs) &&
        e.timestampMs <= maxTs &&
        entryMatchesCorrelation(e, cid),
    ) ||
    trsOf(hop).some(
      t => isFiniteTs(t.timestampMs) && t.timestampMs <= maxTs && !!t.correlationIds?.includes(cid),
    )
  const appendPivot = (
    toHopId: string,
    cids: readonly OptStr[],
    maxTs: number,
    payload: StrRec,
  ): void => {
    for (const cid of [...new Set(cids.filter(isValidCid))]) {
      const from = receipt.hops.find(
        h => h.hopId !== toHopId && !dagCanReach(outAdj, h.hopId, toHopId) && trigBy(h, cid, maxTs),
      )
      if (
        from &&
        tryAppend({
          kind: 'async_pivot_binding',
          fromHopId: from.hopId,
          toHopId,
          correlationId: cid,
          ...payload,
        })
      )
        break
    }
  }
  for (const toHop of receipt.hops) {
    for (const oob of oobsOf(toHop)) {
      if (oob.delivered && isFiniteTs(oob.receivedAtMs)) {
        appendPivot(
          toHop.hopId,
          [oob.token, oob.canaryId, oob.callbackId, ...(oob.correlationIds ?? [])],
          oob.receivedAtMs,
          { channel: 'oob_relay', oobEventId: oob.id },
        )
      }
    }
    for (const tr of trsOf(toHop)) {
      if (
        isFiniteTs(tr.timestampMs) &&
        ((tr.sinks?.length ?? 0) > 0 || (tr.emittedCapabilities?.length ?? 0) > 0)
      ) {
        appendPivot(toHop.hopId, tr.correlationIds ?? [], tr.timestampMs, {
          channel: 'browser_trace',
          browserTraceId: tr.id,
        })
      }
    }
  }
  const finish = () =>
    extra.length === 0
      ? { receipt, extraInferredEdges: [] }
      : {
          receipt: { ...receipt, causalEdges: [...receipt.causalEdges, ...extra] },
          extraInferredEdges: extra,
        }
  if (dagReachesTerminal(receipt.hops, termHopId, outAdj).size === receipt.hops.length)
    return finish()
  /** A capability emitter: an exchange is ordered by its own host entry (its host clock span), never a bare instant. */
  type CapEmit = {
    hopId: string
    sourceId: string
    isEx: boolean
    point: HostPoint
  }
  const capEmitters = new Map<string, CapEmit[]>()
  const pushCaps = (caps: readonly string[] | undefined, em: CapEmit): void => {
    for (const cap of caps ?? [])
      if (isValidCap(cap)) {
        const l = capEmitters.get(cap) ?? []
        if (l.length === 0) capEmitters.set(cap, l)
        l.push(em)
      }
  }
  for (const h of receipt.hops) {
    for (const e of exsOf(h))
      if (isDagExecArm(e, h.hopId === termHopId) && isFiniteTs(e.timestampMs)) {
        pushCaps(emittedAndDerivedCaps(e), {
          hopId: h.hopId,
          sourceId: e.exchangeId,
          isEx: true,
          point: e,
        })
      }
    for (const o of oobsOf(h))
      if (o.delivered && isFiniteTs(o.receivedAtMs)) {
        pushCaps(o.emittedCapabilities, {
          hopId: h.hopId,
          sourceId: o.id,
          isEx: false,
          point: { exchangeId: null, timestampMs: o.receivedAtMs },
        })
      }
    for (const t of trsOf(h))
      if (isFiniteTs(t.timestampMs)) {
        pushCaps(t.emittedCapabilities, {
          hopId: h.hopId,
          sourceId: t.id,
          isEx: false,
          point: { exchangeId: null, timestampMs: t.timestampMs },
        })
      }
  }
  for (const toHop of receipt.hops)
    for (const e of exsOf(toHop)) {
      if (!isDagExecArm(e, toHop.hopId === termHopId) || !isFiniteTs(e.timestampMs)) continue
      const act = actorOfEntry(e)
      const findEm = (cap: string) =>
        (capEmitters.get(cap) ?? []).find(
          x =>
            x.hopId !== toHop.hopId &&
            before(x.point, e) &&
            !dagCanReach(outAdj, x.hopId, toHop.hopId),
        )
      for (const att of e.cryptoAttestations ?? []) {
        if (
          isValidCap(att.derivedFromCapabilityId) &&
          att.artifactDigest &&
          DAG_SHA256_RE.test(att.artifactDigest.toLowerCase())
        ) {
          const em = findEm(att.derivedFromCapabilityId)
          if (em)
            tryAppend({
              kind: 'derived_crypto_binding',
              fromHopId: em.hopId,
              toHopId: toHop.hopId,
              sourceCapabilityId: att.derivedFromCapabilityId,
              ...(isValidCap(att.derivedCapabilityId)
                ? { derivedCapabilityId: att.derivedCapabilityId }
                : {}),
            })
        }
      }
      const consumed = new Set<string>([
        ...(e.consumedCapabilities ?? []),
        ...(isValidCap(act) ? [act] : []),
        ...(e.cryptoAttestations ?? []).flatMap(a =>
          isValidCap(a.derivedCapabilityId) ? [a.derivedCapabilityId] : [],
        ),
      ])
      for (const cap of consumed) {
        const em = findEm(cap)
        if (em)
          tryAppend({
            kind: 'value_binding',
            fromHopId: em.hopId,
            toHopId: toHop.hopId,
            capabilityHandle: cap,
            ...(em.isEx ? { sourceExchangeId: em.sourceId } : {}),
            targetExchangeId: e.exchangeId,
          })
      }
    }
  const reachAfterCap = dagReachesTerminal(receipt.hops, termHopId, outAdj),
    allExs = hostTx.entries ?? []
  for (const fromHop of receipt.hops) {
    if (reachAfterCap.has(fromHop.hopId)) continue
    for (const src of exsOf(fromHop)) {
      if (
        !isDagExecArm(src, false) ||
        !isFiniteTs(src.timestampMs) ||
        src.step.status == null ||
        src.step.status < 200 ||
        src.step.status >= 400
      )
        continue
      const loc = headerLookupCIStrict(src.step.responseHeaders, 'location')
      if (!loc || (!loc.includes('?') && !loc.includes('#'))) continue
      const toks = new Set<string>()
      collectUrlParamTokens(loc, toks)
      const excl = new Set(
        [actorOfEntry(src), src.step.actor.tenant, src.origin].map(normLow).filter(Boolean),
      )
      const digs = [...toks]
        .filter(t => !excl.has(t.toLowerCase()) && isHighEntropyUrlTok(t))
        .map(t => ({ t, d: sha256Hex(t) }))
        .filter(
          ({ t, d }) =>
            !tokenAppearedBeforeSrc(t, d, src, allExs, hostTx, helpers.collectDigests, before),
        )
        .map(({ d }) => d)
      if (digs.length === 0) continue
      for (const toHop of receipt.hops) {
        if (toHop.hopId === fromHop.hopId || dagCanReach(outAdj, fromHop.hopId, toHop.hopId))
          continue
        for (const dst of exsOf(toHop)) {
          if (
            !isDagExecArm(dst, toHop.hopId === termHopId) ||
            !isFiniteTs(dst.timestampMs) ||
            !before(src, dst)
          )
            continue
          const hit = digs.find(d => helpers.collectDigests(dst, 'request').has(d))
          if (
            hit &&
            tryAppend({
              kind: 'value_binding',
              fromHopId: fromHop.hopId,
              toHopId: toHop.hopId,
              valueDigest: hit,
              sourceExchangeId: src.exchangeId,
              targetExchangeId: dst.exchangeId,
            })
          )
            break
        }
      }
    }
  }
  inferFixedPointStateTransitions(receipt, entriesById, exsOf, outAdj, tryAppend, helpers)
  return finish()
}

export function diagnoseRejectedTerminalControls<T extends DagEntry>(
  cands: readonly string[],
  entriesById: ReadonlyMap<string, T>,
  termEx: T | undefined,
  postMutRb: T | undefined,
  termFam: string,
  termAct: string | null,
  termAuthd: boolean,
  nonTerm: ReadonlySet<string>,
  termAbIds: ReadonlySet<string>,
  hasTermEdge: boolean,
  hasForData: boolean,
  hopCount: number,
  capIdx: CapOriginIndex,
  h: Omit<DagHelpers<T>, 'probeActorOf'> & {
    matchesNormalizedCtrlPath: (a: OptStr, b: OptStr) => boolean
    matchesBoundTerminalControl: (c: T, ref: T) => boolean
    probeTenantOf: (e: T, capIdx?: CapOriginIndex) => string | null
  },
): string[] {
  const seen = new Set<string>(),
    out: string[] = [],
    rbFam = postMutRb ? h.normRouteFam(entryRoute(postMutRb), postMutRb.entityId) : ''
  const tTenants = termEx
    ? hostAuthzDim(termEx, capIdx, undefined, true).responseTenants
    : new Set<string>()
  const tTarget = tTenants.size === 1 ? [...tTenants][0]! : null,
    tExact = termEx ? cleanExactPath(entryUrl(termEx)) : ''
  const onRoute = (cp: string, cx: string, cf: string, ref: T | undefined, rf: string): boolean => {
    if (!ref) return false
    const rp = entryUrl(ref)
    return Boolean(
      (rf && cf === rf) ||
      (cx && cx === cleanExactPath(rp)) ||
      h.matchesNormalizedCtrlPath(cp, rp) ||
      matchesNormalizedDotSegmentPath(cp, rp),
    )
  }
  for (const id of cands) {
    if (out.length >= 3 || seen.has(id) || (termEx && id === termEx.exchangeId)) continue
    seen.add(id)
    const c = entriesById.get(id)
    if (!c) continue
    const cp = entryUrl(c),
      cx = cleanExactPath(cp),
      cf = h.normRouteFam(entryRoute(c), c.entityId)
    const onTerm = onRoute(cp, cx, cf, termEx, termFam),
      onRb = onRoute(cp, cx, cf, postMutRb, rbFam)
    if (!onTerm && !onRb) continue
    const rs: string[] = [],
      st = c.step.status,
      cRaw = actorOfEntry(c)
    const isCap = Boolean(cRaw?.startsWith('cap:')),
      anon401 = !cRaw || ANON_HANDLE_RE.test(cRaw) || (isCap && cRaw !== termAct)
    if (nonTerm.has(c.exchangeId)) rs.push('in_non_terminal_hop')
    if (c.step.arm !== 'control' && c.replayAttempt !== 'ablation_control')
      rs.push(`arm=${c.step.arm} (pass arm:'control')`)
    if (
      !(
        isHttpDeniedOrNotFound(st) ||
        (typeof st === 'number' && termAbIds.has(c.exchangeId) && DAG_AB_DENY.has(st))
      )
    ) {
      rs.push(`status=${st ?? 'null'} (need 401/403/404)`)
    }
    const cTenant = h.probeTenantOf(c, capIdx)
    const peer = Boolean(
      hopCount >= 2 &&
      hasTermEdge &&
      st === 403 &&
      termEx &&
      hasForData &&
      !hasAuthorityInTenant(
        { actor: cRaw, role: resolveEntryIdentity(c).role, roleLabel: c.actorRoleLabel },
        tTarget,
      ).authorized &&
      cTenant &&
      cTenant === h.probeTenantOf(termEx, capIdx) &&
      cx === tExact,
    )
    if (
      (isCap && cRaw !== termAct && !h.isLoginCap(cRaw!, capIdx)) ||
      (termAuthd &&
        !(st === 401 && anon401) &&
        (!termEx || (!h.sameCredIdentity(c, termEx, capIdx) && !peer)))
    )
      rs.push('cred_identity_mismatch')
    else if (st === 401 && termAuthd && anon401) rs.push('anon_401_for_authd_terminal')
    const ref = onTerm ? termEx : postMutRb,
      rp = ref ? entryUrl(ref) : '',
      originOk = Boolean(ref && originsAgree(c, ref))
    const dot = Boolean(
      ref &&
      originOk &&
      up(c.step.method) === up(ref.step.method) &&
      canonicalNonAuthQuery(cp) === canonicalNonAuthQuery(rp) &&
      matchesNormalizedDotSegmentPath(cp, rp),
    )
    if (
      ref &&
      !(
        h.matchesBoundTerminalControl(c, ref) ||
        dot ||
        Boolean(postMutRb && ref !== postMutRb && h.matchesBoundTerminalControl(c, postMutRb))
      )
    ) {
      const cu = up(c.step.method),
        ru = up(ref.step.method)
      rs.push(
        !originOk
          ? 'origin_mismatch'
          : cu !== ru
            ? `method_mismatch (${cu}!=${ru})`
            : canonicalNonAuthQuery(cp) !== canonicalNonAuthQuery(rp)
              ? 'query_mismatch'
              : isPreCreationNonexistenceControl(
                    c,
                    ref.entityId ?? c.entityId,
                    entriesById.values(),
                  )
                ? 'pre_creation_nonexistence_404'
                : cx === cleanExactPath(rp)
                  ? 'entity_id_mismatch'
                  : st === 404
                    ? 'status_404_dynamic_path'
                    : 'sibling_object_unbound',
      )
    }
    if (rs.length > 0) out.push(`${c.exchangeId}: ${rs.join(', ')}`)
  }
  return out
}
