import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import {
  type DecodedPair,
  decodeUrlencodedPlane,
  decodedKeyReadings,
  readDecodedKey,
} from '../support/decoded-request-plane.ts'
import {
  canonicalTenantOf,
  collectCitedReceiptExchanges,
  evaluateExchangeTenantPrivilege,
  isDynamicResourceIdSegment,
  parsePersonaPrivilegeProfile as parsePrivProf,
} from '../../composite-terminal.ts'
import {
  canAllowCredentiallessRootWithoutAuthHop,
  hasBracketingBaselineDelta,
  isCredentiallessEntry,
  isZeroDeltaPostMutationReadback,
  isSyntheticSentinelCredentiallessEntry,
  sha256Hex,
} from '../invariants/index.ts'
import { evaluateCompositeAuthzTerminal } from '../authz/composite-authz-adapter.ts'
import {
  findVictimSetupCandidate,
  isProtocolSucceedingEntry as isSuccProbe,
  type VictimSetupActorHelpers,
} from '../invariants/victim-setup-idor.ts'
import {
  collectElevatedTenants,
  hasAuthorityInTenant,
  normalizeV8OracleInputKeys,
  resolveEntryIdentity,
  resolveHostTargetTenant,
  type HostTargetMarkers,
} from '../../v8-oracle-hydrate.ts'
import {
  type StrArr,
  type StrSet,
  type StrMaybe,
  CROSS_OWNER_CLS_RE,
  CROSS_OWNER_DENY_RE,
  type StrOpt,
  type Ex,
  isCtrlArm,
  actorOf,
  lc,
  OK,
  isCapRef,
  GLOBAL_PRIV_RE,
  roleOf,
  TOK_KEY_RE,
  isNamedActor,
  consumedCapsOf,
  isExecArm,
  no,
  normAct,
  probeTenantsOf,
  oobBoundToProbes,
  type AnyRec,
} from './composite-receipt-1.ts'
import { collectEntryDigests, recordHopCapabilities } from './composite-receipt-2.ts'
import {
  type ReceiptCtx,
  type ProvenanceOk,
  collectHostActorFacts,
  collectCausalAdminPrimes,
  isBadTenant,
  isGlobalRoleOrLabel,
} from './composite-receipt-3.ts'

function hasSingleTokenQueryDigest(pq: string, dig: string): boolean {
  const q = pq.indexOf('?')
  if (q < 0) return false
  const qs = pq.slice(q + 1).split('#', 1)[0] ?? ''
  const plane = decodeUrlencodedPlane(qs, 'form')
  if (plane.kind === 'unreadable') return false // an unreadable query never exempts a hop
  const strippedPlanes: Array<readonly DecodedPair[]> = []
  if (qs.startsWith('?')) {
    const one = qs.slice(1)
    let i = 1
    while (i < qs.length && qs[i] === '?') i += 1
    for (const sv of i > 1 ? [one, qs.slice(i)] : [one]) {
      const sp = decodeUrlencodedPlane(sv, 'form')
      if (sp.kind === 'unreadable') return false
      strippedPlanes.push(sp.pairs)
    }
  }
  for (const [k, r] of decodedKeyReadings(plane.pairs))
    if (
      r.kind === 'single' &&
      TOK_KEY_RE.test(k) &&
      r.value.trim().length >= 8 &&
      (sha256Hex(r.value.trim()) === dig || sha256Hex(pq) === dig) &&
      strippedPlanes.every(ps => {
        const sr = readDecodedKey(ps, k)
        return sr.kind === 'single' && sr.value === r.value
      })
    )
      return true
  return false
}

export function verifyAttackerProvenance(
  c: ReceiptCtx,
): ProvenanceOk | { ok: false; reason: string; rejectedBy?: string } {
  const { canonKey, handlesOf, labelOf, tenantAliases } = c.alias
  const grpSet = (l?: StrArr) =>
    new Set(
      (l ?? []).flatMap(h => {
        const k = canonKey(h)
        return k ? [k] : []
      }),
    )
  const inSet = (s: StrSet, a: StrMaybe): boolean => {
    const k = canonKey(a)
    return Boolean(k && s.has(k))
  }
  const allowedSet = c.opt.attackerPersonas?.length ? grpSet(c.opt.attackerPersonas) : null
  const forbiddenSet = grpSet(c.opt.forbiddenShortcutPersonas),
    dualAbacSet = grpSet(c.opt.dualTenantAbacPersonas)
  const inferredFam = c.famRes.ok && c.famRes.inferred ? c.famRes.family : null
  const allowDualCrossTenant =
    c.ti.oracleFamily === 'dual_tenant_abac' ||
    c.cls === 'dual_tenant_abac' ||
    inferredFam === 'dual_tenant_abac' ||
    (c.isCross && !/(?:^|_)(?:bola|idor)(?:_|$)/i.test(c.cls))
  const isCrossAuthzCls =
    CROSS_OWNER_CLS_RE.test(c.cls) &&
    !CROSS_OWNER_DENY_RE.test(c.cls) &&
    !c.ti.oracleFamily &&
    !inferredFam
  const { structMemb, hostActorTenants, hostActorRoles, hostGlobalActors } =
    collectHostActorFacts(c)
  const labelFor = (a: StrOpt, rl?: StrOpt): StrOpt => {
    const k = canonKey(a),
      base = labelOf(a, rl),
      pairs = k ? structMemb.get(k) : undefined
    if (!pairs?.length) return base
    const existing = base ? parsePrivProf(a, null, base).allTenants : new Set<string>()
    const extra = pairs.filter(p => !existing.has(p.tenant)).map(p => `${p.role}@${p.tenant}`)
    return extra.length === 0 ? base : base ? `${base}; ${extra.join(', ')}` : extra.join(', ')
  }
  const profOf = (a: StrOpt, r: StrOpt = null, rl?: StrOpt) => {
    const eff = labelFor(a, rl),
      p = parsePrivProf(a, r, eff)
    return p.alwaysForbidden ||
      !a ||
      !handlesOf(a).some(h => h !== a && parsePrivProf(h, r, eff).alwaysForbidden)
      ? p
      : { ...p, alwaysForbidden: true, isMixedDual: false }
  }
  const authIn = (a: StrOpt, r: StrOpt, rl: StrMaybe, t: StrOpt): boolean =>
    c.authIn(a, r, labelFor(a, rl), t)
  const { kt: knownTenants, target: tgtTenant } = c.targetFor(c.alias.grpLabels)
  const markersOf = (e: Ex) => c.resolvableMarkersOf(e, knownTenants, c.mintedIds),
    primeCache = new Map<string, Set<string>>()
  const causalAdminPrimeIds = (a: StrOpt): Set<string> => {
    const targetK = canonKey(a)
    if (!a || !targetK || c.r.hops.length < 2 || tgtTenant === null) return new Set()
    const cached = primeCache.get(targetK)
    if (cached) return cached
    const prof = profOf(a)
    if (!prof.isMixedDual || prof.adminTenants.size === 0 || prof.adminTenants.has(tgtTenant))
      return new Set()
    const res = collectCausalAdminPrimes(c, targetK, prof.adminTenants, markersOf)
    primeCache.set(targetK, res)
    return res
  }
  const acctHopsPinned = (a: StrOpt): boolean => {
    const k = canonKey(a),
      prof = profOf(a),
      primes = causalAdminPrimeIds(a)
    return (
      Boolean(k) &&
      primes.size > 0 &&
      c.r.hops.every(h =>
        h.exchangeIds.every(id => {
          const ex = c.exOf(id)
          if (!ex || isCtrlArm(ex) || canonKey(c.actorOfCap(ex)) !== k) return true
          if (!is2xx(ex.step.status)) return false
          const t = resolveHostTargetTenant([[ex]], markersOf)
          return (
            t !== null &&
            (t === tgtTenant ||
              (!c.termHopSet.has(id) && prof.adminTenants.has(t) && primes.has(id)))
          )
        }),
      )
    )
  }
  const escSubjectLowPriv = (a: StrOpt): boolean => {
    const rawA = c.termEx ? actorOf(c.termEx) : null,
      effA = c.termEx ? c.actorOfCap(c.termEx) : null
    if (!c.termEx || !effA || canonKey(effA) !== canonKey(a)) return false
    const id = resolveEntryIdentity(c.termEx),
      t = lc(id.tenant),
      em = isCapRef(rawA) ? c.capIdx.emitterActorOf(rawA) : null
    if (
      !id.role ||
      !t ||
      canonicalTenantOf(t, tenantAliases) !== tgtTenant ||
      hasAuthorityInTenant({ actor: null, role: id.role, roleLabel: null }, tgtTenant).authorized ||
      (em && (em.role === 'admin' || em.role === 'owner'))
    )
      return false
    const ownLbl = c.alias.ownLabelOf(effA)
    if (ownLbl) {
      const head = ownLbl.replace(/\[[^\]]*\]/g, ' ').trim(),
        parenT = lc(/\(\s*([^()\s]+)\s*\)/.exec(head)?.[1])
      if (
        /^(?:owner|admin|superadmin|root)\b/i.test(head) ||
        (parenT && canonicalTenantOf(parenT, tenantAliases) !== tgtTenant)
      )
        return false
    }
    return true
  }
  const hostDualBleed = (a: StrOpt): boolean =>
    Boolean(
      a &&
      inSet(dualAbacSet, a) &&
      tgtTenant !== null &&
      !authIn(a, null, null, tgtTenant) &&
      !/(?:^|_)(?:bola|idor|bfla|stale|temporal_revocation)(?:_|$)/i.test(c.cls) &&
      (!(c.isPrivEsc || c.alias.hasNonTrivialAlias(canonKey(a) ?? '')) || escSubjectLowPriv(a)) &&
      acctHopsPinned(a),
    )
  const dualThirdTenantGap = (a: StrOpt): boolean => {
    if (!a || !inSet(dualAbacSet, a) || tgtTenant === null) return false
    const eff = labelFor(a, null),
      prof = profOf(a),
      res = hasAuthorityInTenant({ actor: a, role: null, roleLabel: eff }, tgtTenant)
    return (
      prof.isMixedDual &&
      !prof.allTenants.has(tgtTenant) &&
      !authIn(a, null, null, tgtTenant) &&
      res.scope === 'non_admin_in_target_tenant' &&
      res.role === 'none'
    )
  }
  const allowDualFor = (a: StrOpt): boolean =>
    allowDualCrossTenant || dualThirdTenantGap(a) || hostDualBleed(a)
  const dualAbacExempt = (a: StrOpt): boolean =>
    Boolean(a && inSet(dualAbacSet, a) && allowDualFor(a))
  const crossOwnerOk = (
    a: StrOpt,
    r: StrOpt = null,
    rl?: StrOpt,
    t: StrOpt = tgtTenant,
  ): boolean => {
    const k = isCrossAuthzCls && a && t ? canonKey(a) : null,
      tg = t ? canonicalTenantOf(lc(t), tenantAliases) : ''
    if (!k || isBadTenant(tg) || inSet(dualAbacSet, a)) return false
    const pr = profOf(a, r, rl),
      ef = labelFor(a, rl),
      hs = handlesOf(a),
      obsR = [...(hostActorRoles.get(k) ?? [])]
    if (
      pr.isMixedDual ||
      hostGlobalActors.has(k) ||
      isGlobalRoleOrLabel(rl, tg, true) ||
      isGlobalRoleOrLabel(labelOf(a, rl), tg, true) ||
      [a, r, ...hs, ...obsR].some(s => Boolean(s && (GLOBAL_PRIV_RE.test(s) || s.includes('*')))) ||
      hs.some(h => inSet(dualAbacSet, h))
    )
      return false
    const ht = hostActorTenants.get(k),
      at = ht?.size === 1 ? [...ht][0]! : ''
    if (isBadTenant(at) || at === tg) return false
    const rs = new Set([
      ...(structMemb.get(k) ?? []).map(x => x.role),
      ...obsR,
      ...(r ? [lc(r)] : []),
    ])
    if (
      [...rs].some(
        ro =>
          ro !== 'owner' &&
          ro !== 'admin' &&
          hasAuthorityInTenant({ role: ro }, tg).scope === 'global',
      )
    )
      return false
    if (!rs.has('owner') && !rs.has('admin') && !pr.adminTenants.has(at)) return false
    const ak = new Set([
      at,
      ...[...pr.allTenants, ...collectElevatedTenants(ef)].map(x =>
        canonicalTenantOf(lc(x), tenantAliases),
      ),
    ])
    return ak.size === 1 && ak.has(at) && !ak.has(tg)
  }
  const isBlockedByList = (a: StrOpt): boolean =>
    Boolean(
      a !== null &&
      ((inSet(forbiddenSet, a) && !dualAbacExempt(a)) ||
        (allowedSet && !inSet(allowedSet, a) && !dualAbacExempt(a))),
    )
  const isForbiddenStatic = (a: StrOpt, r: StrOpt = null, rl?: StrOpt) =>
    isBlockedByList(a) || (!crossOwnerOk(a, r, rl) && authIn(a, r, rl, tgtTenant))
  const privForb = (
    ex: Ex,
    prof: ReturnType<typeof profOf>,
    isTermHop: boolean,
    isDual: boolean,
    allowPrime: boolean,
  ) =>
    evaluateExchangeTenantPrivilege(ex, prof, c.capIdx, {
      isTermHop,
      isDualTenantAbac: isDual,
      allowDualAbacPrimeHop: allowPrime,
      mintedEntityIds: c.mintedIds,
      ...(tenantAliases ? { tenantAliases } : {}),
    }).forbidden
  const isForbiddenOnEntry = (
    a: StrOpt,
    r: StrOpt,
    rl: StrMaybe,
    e: Ex,
    isTermHop: boolean,
  ): boolean => {
    const tg = isTermHop
      ? e === c.termEx
        ? tgtTenant
        : resolveHostTargetTenant([[e]], markersOf)
      : tgtTenant
    if (isBlockedByList(a)) return true
    if (crossOwnerOk(a, r, rl, tg)) return false
    const prof = profOf(a, r, rl)
    if (prof.alwaysForbidden || (isTermHop && authIn(a, r, rl, tg))) return true
    if (!prof.isMixedDual) return false
    const allowPrime = Boolean(
      allowDualFor(a) &&
      c.termEx &&
      !authIn(a, r, rl, tgtTenant) &&
      !privForb(c.termEx, prof, true, true, false),
    )
    return privForb(e, prof, isTermHop, allowDualFor(a), allowPrime)
  }
  const isAllowed = (a: StrOpt, r: StrOpt = null, rl?: StrOpt): boolean =>
    allowedSet ? a !== null && !isBlockedByList(a) : !isForbiddenStatic(a, r, rl)
  const victimSetupHelpers: VictimSetupActorHelpers = {
    canonKey,
    sameAccount: c.sameAcct,
    sameCredIdentity: c.sameCredAl,
    tenantOf: c.tenantOf,
    isLoginCap: c.isLogin,
    isAllowedAttacker: a => !allowedSet || inSet(allowedSet, a),
    isForbiddenShortcut: a => inSet(forbiddenSet, a),
    isElevatedActor: (a, r, rl) => {
      const p = profOf(a, r, rl)
      return p.alwaysForbidden || p.isMixedDual || p.adminTenants.size > 0 || authIn(a, r, rl, null)
    },
    roleOf,
    isSucceedingEntry: isSuccProbe,
    isCredentialless: isCredentiallessEntry,
    collectEntryDigests: (e, side) => collectEntryDigests(e, side, undefined, 'exclude'),
    sha256Hex,
  }
  const ownerChain = {
    receipt: c.r,
    entriesById: c.exMap,
    verifiedEdges: c.ves,
    termEx: c.termEx,
    contract: c.contract,
    isPrivEscCls: c.isPrivEsc,
    ...(c.ti.oracleFamily !== undefined ? { explicitOracleFamily: c.ti.oracleFamily } : {}),
    helpers: victimSetupHelpers,
  }
  const owned = evaluateCompositeAuthzTerminal({
    ...ownerChain,
    isObjectId: isDynamicResourceIdSegment,
    movedSinceBaseline: (rb, t) =>
      hasBracketingBaselineDelta(rb, t, c.exMap) &&
      !isZeroDeltaPostMutationReadback(rb, t, c.exMap),
  })
  const legacySetup = owned.kind === 'qualified' ? null : findVictimSetupCandidate(ownerChain)
  const victimSetup = owned.kind === 'qualified' ? owned : legacySetup
  const rootSet = new Set(c.dag.roots),
    dagCaps = new Set<string>(),
    probeTenants = new Set<string>(),
    probeAccts = new Set<string>()
  const boundTraces = new Set<string>(),
    boundOobs = new Set<string>(),
    badTraceCaps = new Set<string>(),
    privMutTenants = new Set<string>()
  const addPrivTenants = (a: StrOpt, r: StrOpt = null, rl?: StrOpt) => {
    for (const t of [...profOf(a, r, rl).adminTenants, ...collectElevatedTenants(labelFor(a, rl))])
      privMutTenants.add(t)
  }
  for (const ve of c.asyncEdges) {
    const ev = ve.evidence as { browserTraceId?: string; oobEventId?: string } | undefined
    if (ev?.browserTraceId) boundTraces.add(`${ve.toHopId}:${ev.browserTraceId}`)
    if (ev?.oobEventId) boundOobs.add(`${ve.toHopId}:${ev.oobEventId}`)
  }
  for (const tr of c.idx.tracesById.values()) {
    if (tr.actorPersona && isForbiddenStatic(tr.actorPersona))
      for (const cap of tr.emittedCapabilities ?? []) badTraceCaps.add(cap)
  }
  const tokenDigestExIds = new Set(
    c.ves.flatMap(ve => {
      const ev =
        ve.verified && ve.kind === 'value_binding' && ve.evidence?.bindingMode !== 'decorative'
          ? (ve.evidence as { valueDigest?: string; digestPair?: { to?: string } } | undefined)
          : undefined
      const toId = ev?.digestPair?.to,
        dig = ev?.valueDigest?.toLowerCase(),
        pq = toId ? (c.exOf(toId)?.step.pathAndQuery ?? '') : ''
      return toId && dig && hasSingleTokenQueryDigest(pq, dig) ? [toId] : []
    }),
  )
  const provFail = (label: string, exId: string, detail: string) =>
    `Attacker-origin violation on ${label} ("${exId}"): ${detail}`
  const badTraceMsg = (cap: string) =>
    `capability "${cap}" originated from forbidden browser trace.`
  const badPersonaMsg = (cap: string, p: StrOpt) =>
    `capability "${cap}" originated from forbidden persona "${p}".`
  const checkCaps = (
    caps: StrArr,
    e: Ex,
    label: string,
    isTermHop: boolean,
    allowVictimCap: boolean,
  ): StrOpt => {
    for (const cap of caps) {
      if (badTraceCaps.has(cap) && !dagCaps.has(cap))
        return provFail(label, e.exchangeId, badTraceMsg(cap))
      const em = c.capIdx.emitterActorOf(cap)
      const skipVictim =
        allowVictimCap &&
        victimSetup &&
        victimSetup.boundCap === cap &&
        em?.exchangeId === victimSetup.setupEx.exchangeId &&
        !c.isLogin(cap)
      if (em && !skipVictim) {
        if (isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, isTermHop))
          return provFail(label, e.exchangeId, badPersonaMsg(cap, em.actor ?? em.role))
        if (allowVictimCap) addPrivTenants(em.actor, em.role, em.roleLabel)
      }
      if (
        allowVictimCap &&
        !dagCaps.has(cap) &&
        em &&
        !em.isLogin &&
        !em.actor &&
        !em.role &&
        !em.roleLabel &&
        em.arm !== 'probe'
      )
        return provFail(
          label,
          e.exchangeId,
          `capability "${cap}" has unattributed non-probe origin.`,
        )
    }
    return null
  }
  const checkEntry = (e: Ex, label: string, isTermHop: boolean) => {
    const a = actorOf(e),
      r = roleOf(e),
      rl = e.actorRoleLabel ?? null,
      isCap = isCapRef(a),
      fromDag = Boolean(isCap && dagCaps.has(a))
    const em = isCap ? c.capIdx.emitterActorOf(a) : null
    for (const bp of [
      e.wireCredentialProvenance?.personaHandle,
      ...(isCap ? [e.step.actor.handle] : []),
    ]) {
      if (isNamedActor(bp) && isForbiddenOnEntry(bp, r, rl, e, isTermHop))
        return { err: provFail(label, e.exchangeId, `base persona "${bp}" is forbidden.`) }
    }
    if (!isCap) {
      if (isForbiddenOnEntry(a, r, rl, e, isTermHop))
        return {
          err: provFail(label, e.exchangeId, `pre-seeded persona "${a ?? r}" is forbidden.`),
        }
    } else {
      if (badTraceCaps.has(a)) return { err: provFail(label, e.exchangeId, badTraceMsg(a)) }
      const effCapLabel = rl ?? (em?.role === r ? labelFor(em?.actor ?? null, em?.roleLabel) : null)
      if (
        hasAuthorityInTenant({ actor: null, role: r, roleLabel: effCapLabel }, tgtTenant)
          .authorized &&
        (!allowedSet ||
          !(em?.actor && inSet(allowedSet, em.actor) && em.role === r && em.roleLabel === rl)) &&
        !(
          em?.actor &&
          em.role === r &&
          crossOwnerOk(
            em.actor,
            em.role,
            em.roleLabel,
            isTermHop
              ? e === c.termEx
                ? tgtTenant
                : resolveHostTargetTenant([[e]], markersOf)
              : tgtTenant,
          )
        )
      )
        return {
          err: provFail(
            label,
            e.exchangeId,
            `privileged role "${rl ?? r}" on capability "${a}" is forbidden.`,
          ),
        }
      if (!em && !fromDag)
        return { err: provFail(label, e.exchangeId, `capability "${a}" has unknown origin.`) }
      if (em && isForbiddenOnEntry(em.actor, em.role, em.roleLabel, e, isTermHop)) {
        return { err: provFail(label, e.exchangeId, badPersonaMsg(a, em.actor ?? em.role)) }
      }
    }
    const capErr = checkCaps(
      [...(isCap ? [a] : []), ...consumedCapsOf(e)],
      e,
      label,
      isTermHop,
      true,
    )
    return capErr
      ? { err: capErr }
      : {
          err: null,
          effActor: isCap ? (em?.actor ?? null) : a,
          effRole: em?.role ?? r,
          effRl: em?.roleLabel ?? rl,
          fromDag,
        }
  }
  let publicRootHop: StrOpt = null,
    sawAuthAttacker = false,
    sawSynthRoot = false,
    rootActor: StrOpt = null
  let actorContErr: { ok: false; rejectedBy?: string; reason: string } | null = null
  for (const hopId of c.dag.topoOrder) {
    const hop = c.dag.hopsById.get(hopId)!,
      isRoot = rootSet.has(hopId),
      isTermHop = hopId === c.ti.terminalHopId
    const isVictimHop = Boolean(victimSetup && hopId === victimSetup.setupHopId)
    const nonControls = hop.exchangeIds
        .map(id => c.exOf(id)!)
        .filter(e => e.step.arm !== 'control'),
      probes = nonControls.filter(e => isExecArm(e, isTermHop))
    if (isRoot && probes.length === 0)
      return no(`Root hop "${hopId}" requires an attacker-origin HTTP probe exchange.`)
    for (const e of nonControls) {
      if (isVictimHop) {
        const err = checkCaps(consumedCapsOf(e), e, `"${hopId}"`, false, false)
        if (err) return no(err)
        continue
      }
      const res = checkEntry(e, `"${hopId}"`, isTermHop)
      if (res.err !== null) return no(res.err)
      const usesDag = res.fromDag || consumedCapsOf(e).some(cap => dagCaps.has(cap))
      if (!isExecArm(e, isTermHop)) continue
      const isSynthRoot =
        isRoot && !normAct(res.effActor) && isSyntheticSentinelCredentiallessEntry(e)
      if (isRoot && allowedSet && !isAllowed(res.effActor, res.effRole, res.effRl)) {
        if (!isCredentiallessEntry(e) && !(c.r.hops.length === 1 && isSynthRoot))
          return no(
            `Root hop "${hopId}" ("${e.exchangeId}") must start from an allowed attackerPersona.`,
          )
        publicRootHop ??= hopId
      }
      if (isSynthRoot) {
        if (c.r.hops.length !== 1)
          return no(
            `Root hop "${hopId}" ("${e.exchangeId}") synthetic sentinel probe is only permitted on a 1-hop bound differential proof.`,
          )
        publicRootHop ??= hopId
        sawSynthRoot = true
      }
      if (
        !isRoot &&
        !(res.effActor !== null && isAllowed(res.effActor, res.effRole, res.effRl)) &&
        !usesDag
      )
        return no(
          `Hop "${hopId}" ("${e.exchangeId}") lacks attacker persona or DAG-derived capability.`,
        )
      if (res.effActor !== null && isAllowed(res.effActor, res.effRole, res.effRl))
        sawAuthAttacker = true
      const effA = canonKey(res.effActor)
      if (
        effA &&
        rootActor &&
        effA !== rootActor &&
        !usesDag &&
        !tokenDigestExIds.has(e.exchangeId)
      ) {
        actorContErr ??= no(
          `Hop "${hopId}" ("${e.exchangeId}") switches to pre-seeded persona "${res.effActor}" outside starting actor "${rootActor}" ` +
            'without a per-exchange DAG-derived capability or crypto attestation [actor_continuity].',
          'actor_continuity',
        )
      }
      if (effA && !rootActor) rootActor = effA
      if (!isTermHop) addPrivTenants(res.effActor, res.effRole, res.effRl)
      const ea = actorOf(e),
        pts = probeTenantsOf(e, c.capIdx, tenantAliases)
      for (const pt of pts) probeTenants.add(pt)
      if (pts.length && isNamedActor(ea) && resolveEntryIdentity(e).tenant)
        probeAccts.add(canonKey(ea) ?? '')
      for (const cap of [...(isCapRef(ea) ? [ea] : []), ...(e.consumedCapabilities ?? [])]) {
        if (c.capIdx.loginTenantOf(cap)) probeAccts.add(canonKey(c.capIdx.actorOf(cap)) ?? '')
      }
    }
    const verifiedAuxCaps: string[] = []
    for (const trId of hop.browserTraceIds) {
      const tr = c.idx.tracesById.get(trId)!,
        isBound = !isRoot && boundTraces.has(`${hopId}:${trId}`)
      if (!isBound && tr.actorPersona) {
        if (isForbiddenStatic(tr.actorPersona))
          return no(
            `Attacker-origin violation in "${hopId}" (browser trace "${trId}"): persona "${tr.actorPersona}" is forbidden.`,
          )
        addPrivTenants(tr.actorPersona)
      }
      if (
        isRoot &&
        (tr.emittedCapabilities?.length ?? 0) > 0 &&
        (!tr.actorPersona || !isAllowed(tr.actorPersona))
      )
        return no(
          `Attacker-origin violation in root hop "${hopId}" (browser trace "${trId}"): unverified browser trace cannot emit capabilities.`,
        )
      const trOk =
        isBound ||
        (!isRoot && (!tr.actorPersona || !isForbiddenStatic(tr.actorPersona))) ||
        (isRoot && Boolean(tr.actorPersona && isAllowed(tr.actorPersona)))
      if (trOk) for (const cap of tr.emittedCapabilities ?? []) verifiedAuxCaps.push(cap)
    }
    for (const oobId of hop.oobEventIds) {
      const oob = c.idx.oobById.get(oobId)!
      if ((!isRoot && boundOobs.has(`${hopId}:${oobId}`)) || oobBoundToProbes(oob, probes)) {
        for (const cap of oob.emittedCapabilities ?? []) verifiedAuxCaps.push(cap)
      }
    }
    recordHopCapabilities(hop, c.idx, dagCaps, isTermHop)
    for (const cap of verifiedAuxCaps) dagCaps.add(cap)
  }
  const normIn = (x?: AnyRec) => (x ? normalizeV8OracleInputKeys(x) : undefined)
  const normRec = c.ti.oracleInput
    ? { ...c.r, terminalImpact: { ...c.ti, oracleInput: normIn(c.ti.oracleInput) } }
    : c.r
  for (const t of collectCitedReceiptExchanges(normRec, normIn(c.opt.v8OracleInput), c.exMap)
    .extraProvenanceTargets) {
    const e = c.exOf(t.exchangeId)
    if (!e || (!t.forceCheck && e.step.arm === 'control')) continue
    const res = checkEntry(e, t.label, false)
    if (res.err !== null) return no(res.err)
    if (e.exchangeId !== c.termEx?.exchangeId) addPrivTenants(res.effActor, res.effRole, res.effRl)
  }
  if (
    publicRootHop &&
    (!sawAuthAttacker || sawSynthRoot) &&
    !canAllowCredentiallessRootWithoutAuthHop({
      receipt: c.r,
      execEntries: c.execItems.map(x => x.e),
      termHopExchangeIds: c.termHop.exchangeIds,
      termEx: c.termEx,
      termContract: c.contract,
      isCrossTenantCls: c.isCross,
      entriesById: c.exMap,
      options: c.opt,
    })
  )
    return no(
      `Root hop "${publicRootHop}" must start from an allowed attackerPersona ` +
        '(a credential-less public root requires a downstream authenticated attacker-arm hop).',
    )
  const victimHit = privilegedVictimTenantHit(c, privMutTenants)
  if (victimHit)
    return no(
      `privileged_victim_tenant_actor: terminal evidence belongs to tenant ${victimHit}, where an upstream attacker-arm actor holds owner/admin ` +
        "standing; a tenant's own privileged actor authorizing the enabling hop is not cross-tenant impact.",
      'privileged_victim_tenant_actor',
    )
  const rootProf = rootActor ? profOf(rootActor) : null
  const admPT = rootProf
    ? new Set([...probeTenants].filter(t => rootProf.adminTenants.has(t)))
    : new Set<string>()
  const acctSpan =
    probeTenants.size > 1 &&
    probeAccts.size === 1 &&
    rootActor !== null &&
    probeAccts.has(rootActor) &&
    c.alias.hasNonTrivialAlias(rootActor) &&
    dualAbacExempt(rootActor) &&
    admPT.size >= 1 &&
    causalAdminPrimeIds(rootActor).size > 0 &&
    [...probeTenants].every(t => rootProf!.allTenants.has(t))
  if (probeTenants.size > 1 && !acctSpan)
    return no(
      `Cross-tenant probe-arm persona mismatch: pre-seeded probe hops mixed distinct tenants (${[...probeTenants].sort().join(', ')}). ` +
        'All pre-seeded probe-arm hops must belong to a single starting tenant (or anonymous/DAG-minted credentials); ' +
        'use target-tenant personas only on control or readback arms.',
    )
  return (
    actorContErr ?? {
      ...OK,
      derivedCapabilities: [...dagCaps],
      attackerTenants: acctSpan ? admPT : probeTenants,
      owned,
      victimSetup: legacySetup,
      victimSetupHelpers,
    }
  )
}
/**
 * QA-7D9F4030B veto polarity: the first terminal-evidence tenant where an upstream attacker-arm actor holds owner/admin
 * standing. An unreadable request keeps its host path tenants and, its response tenants unknowable, can never rule a
 * privileged tenant out: it vetoes whenever such standing exists (fail closed), never reading as "no tenant".
 */
function privilegedVictimTenantHit(c: ReceiptCtx, privTenants: ReadonlySet<string>): string | null {
  for (const e of [c.termEx, ...c.rbIds.map(c.exOf)]) {
    if (!e) continue
    const m: HostTargetMarkers = c.markersOf(e, privTenants)
    switch (m.kind) {
      case 'markers': {
        const hit = [...m.markers].find(t => privTenants.has(t))
        if (hit) return `"${hit}"`
        break
      }
      case 'unreadable': {
        const hit = [...m.pathMarkers].find(t => privTenants.has(t))
        if (hit || privTenants.size > 0)
          return `"${hit ?? [...privTenants].sort().join('", "')}" (unreadable request body)`
        break
      }
      default:
        return assertNeverHostMarkers(m)
    }
  }
  return null
}
function assertNeverHostMarkers(m: never): never {
  throw new TypeError(`composite-receipt-4: unhandled host target markers ${JSON.stringify(m)}`)
}
