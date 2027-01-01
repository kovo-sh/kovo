import {
  isHttp2xx as is2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
} from '../fact-graph/predicates.ts'
import { TENANT_SCOPE_PATH_NOUN_RE } from '../invariants/state-witness.ts'
import { decodeEntryRequest } from '../support/protocol-entry-codec.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import {
  bindsSignedDownloadEphemeralControl,
  isCredentialIssuanceSegments,
} from '../support/conversion-guards.ts'
import { type CustodyOf, creditsClean } from '../support/session-custody.ts'
import { readStepJson } from '../support/json-leaves.ts'
import { isVolatileStateKey } from '../support/volatile-state-keys.ts'
import { isVolatileTransportHeader } from '../support/request-credentials.ts'
import { entryPairPlanes, sameTargetExceptValue } from '../support/evidence-binding.ts'
import { parseRoleMemberships, stepReadsState } from '../../oracle-invariants.ts'
import {
  isPreCreationNonexistenceControl,
  originsAgree,
  readbackStateFingerprint,
} from '../../v8-oracle-families.ts'
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  collectServerMintedEntityIds,
  entryMatchesEntity,
  extractHostTargetMarkers,
  readableHostMarkers,
} from '../../v8-oracle-hydrate.ts'
import {
  type Entry,
  type ControlTargetBindingContext,
  rawPath,
  compareNormalizedCtrlPaths,
  tl,
  jsonTenants,
  splitCleanSegs,
  isDyn,
  type StrSet,
  scanEntryTenantMarkers,
  lookupEx,
  isReadEx,
  isCtrlArm,
  rawActor,
  isNum,
} from './composite-terminal-1.ts'
import {
  sameEnvelopeObject,
  addressesClaimObject,
  hasPositiveSameOwnerReadback,
  canonicalTenantOf,
  extractScopedForeignPathInfo,
  nonAuthQueryPairs,
  EPHEMERAL_HANDLE_KEY_RE,
  type MixedDualReadbackAuditContext,
  type HostOrdered,
  concreteResourceIdsOf,
  hasFreshReadbackDelta,
  collectJsonLeavesForId,
  MIXED_DUAL_EXEMPT_RE,
  resolveCanonicalMixedDualProfile,
  transcriptHostAfter,
  MIXED_DUAL_MUTATION_READBACK_HINT,
  ANON_ACT_RE,
  stripExt,
  ROUTE_PREFIX_RE,
  SELF_PRONOUN_RE,
  SELF_NOUN_RE,
  HEALTH_ANY_SEGS,
  stripUs,
  HEALTH_LAST_SEGS,
  ROLE_COLL_LAST_RE,
  ID_COLL_RE,
  ACCT_SEG_RE,
  MISSING_PARAM_A_RE,
  MISSING_PARAM_B_RE,
  ID_SUFFIX_RE,
  ID_NON_ID_RE,
  type ViewOrdered,
  type ReadbackAuditBase,
  segsOf,
  parsedJsonOf,
  bodyTriviality,
  type HostAfter,
  hostSpanAfter,
  sameReplayTarget,
  type TranscriptView,
  requestBodyText,
} from './composite-terminal-2.ts'
import { partReadings } from '../support/decoded-request-plane.ts'

/** Authoritative terminal control-target binding primitive (R4-H-5). */
export function matchesBoundTerminalControl(
  control: Entry,
  ref: Entry,
  ctx: ControlTargetBindingContext,
): boolean {
  const cRaw = rawPath(control),
    rRaw = rawPath(ref)
  if (
    !originsAgree(control, ref) ||
    control.step.method.toUpperCase() !== ref.step.method.toUpperCase()
  )
    return false
  // BH37 / C60-S9: on a shared endpoint (GraphQL/RPC) the control is the same decoded operation on the same envelope object.
  if (!protocolOperationsAgree(decodeEntryRequest(control), decodeEntryRequest(ref), control, ref))
    return false
  if (!sameEnvelopeObject(control, ref)) return false
  if (
    canonicalNonAuthQuery(cRaw) !== canonicalNonAuthQuery(rRaw) &&
    !bindsAcrossEphemeralQuery(control, ref, cRaw, rRaw, ctx)
  )
    return false
  const hostEid = ref.entityId?.trim() ?? '',
    ctrlEid = control.entityId?.trim() ?? ''
  if (Boolean(cleanExactPath(cRaw) && cleanExactPath(cRaw) === cleanExactPath(rRaw))) {
    if (hostEid && ctrlEid && ctrlEid.toLowerCase() !== hostEid.toLowerCase()) return false
    if (!addressesClaimObject(control, ref, hostEid || ctrlEid)) return false // any status, request plane only
    return !isPreCreationNonexistenceControl(control, hostEid || ctrlEid, ctx.entriesById.values())
  }
  if (control.step.status === 404) return false
  const cmp = compareNormalizedCtrlPaths(cRaw, rRaw)
  if (!cmp.matched) return false
  // QA-7D9F4030B n7: `entityId` is a worker claim, never a binding: an id-differing control binds only through a
  // host-verified same-owner readback (equal claimed ids skip neither that nor the explicit verified terminal edge).
  return (
    ctx.hasExplicitVerifiedTermEdge &&
    hasPositiveSameOwnerReadback(control, ref, cmp.differingIds, ctx)
  )
}

/** Ephemeral query-param control binding for path-scoped handles and signed downloads (R4-H-5, R3-05 #31). */
export function bindsAcrossEphemeralQuery(
  control: Entry,
  ref: Entry,
  cRaw: string,
  rRaw: string,
  ctx: ControlTargetBindingContext,
): boolean {
  if (!isHttpAuthDenied(control.step.status) || isMissingParamDenial(control)) return false
  const cp = cleanExactPath(cRaw)
  if (!cp || cp !== cleanExactPath(rRaw) || ctx.attackerTenants.size === 0) return false
  const canon = (t: string) => canonicalTenantOf(t, ctx.tenantAliases)
  const attacker = new Set([...ctx.attackerTenants].map(t => canon(tl(t))).filter(Boolean))
  const scoped = extractScopedForeignPathInfo(cRaw, attacker, ctx.tenantAliases),
    cPairs = nonAuthQueryPairs(cRaw),
    rPairs = nonAuthQueryPairs(rRaw)
  if (!cPairs || !rPairs) return false
  const entries = [...ctx.entriesById.values()]
  const minted = collectServerMintedEntityIds(
    entries.filter(e => e.exchangeId !== ref.exchangeId && e.exchangeId !== control.exchangeId),
  )
  const known = new Set<string>([
    ...attacker,
    ...(scoped?.slugs ?? []),
    ...Object.keys(ctx.tenantAliases ?? {}),
    ...Object.values(ctx.tenantAliases ?? {}),
  ])
  for (const e of entries) {
    for (const t of [e.actorTenant, e.step.actor.tenant]) if (t?.trim()) known.add(tl(t))
    if (e.actorRoleLabel)
      for (const m of parseRoleMemberships(e.actorRoleLabel))
        if (m.tenant) known.add(m.tenant.toLowerCase())
    for (const t of jsonTenants(e)) known.add(tl(t))
    const segs = splitCleanSegs(rawPath(e))
    for (let i = 0; i < segs.length - 1; i++)
      if (TENANT_SCOPE_PATH_NOUN_RE.test(segs[i]!) && segs[i + 1]) known.add(segs[i + 1]!)
  }
  const bindsHandles = (): boolean => {
    const valsOf = (ps: Array<[string, string, string]>, lk: string) =>
      ps
        .filter(([pk]) => pk === lk)
        .map(([, tk, v]) => [tk, v] as const)
        .sort((a, b) => a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]))
    const cKeys = new Set(cPairs.map(([pk]) => pk))
    for (const lk of cKeys) {
      const cv = valsOf(cPairs, lk),
        rv = valsOf(rPairs, lk)
      if (cv.length !== rv.length || cv.some(([ck, v], i) => ck !== rv[i]![0] || v !== rv[i]![1]))
        return false
    }
    const extra = rPairs.filter(([lk]) => !cKeys.has(lk))
    if (extra.length === 0 || new Set(extra.map(([lk]) => lk)).size !== extra.length) return false
    return extra.every(([lk, , v]) => {
      const nk = lk.replace(/[^a-z0-9]/g, ''),
        nv = v.toLowerCase()
      return (
        Boolean(nv) &&
        !known.has(nv) &&
        !known.has(canon(nv)) &&
        EPHEMERAL_HANDLE_KEY_RE.test(nk) &&
        (minted.has(nv) || (nv.length >= 6 && isDyn(nv)))
      )
    })
  }
  return (
    (Boolean(scoped?.hasConcreteResourceId) && bindsHandles()) ||
    bindsSignedDownloadEphemeralControl({
      cRaw,
      rRaw,
      attackerTenants: attacker,
      canonTenant: canon,
      knownTenants: known,
      mintedIds: minted,
      pathScopesForeignTenant: Boolean(scoped),
      isOpaqueId: isDyn,
    })
  )
}

function hasHostVerifiedMixedDualReadback(
  termEx: Entry,
  adminTs: StrSet,
  allActorTs: StrSet,
  isCrossTenantCls: boolean,
  ctx: MixedDualReadbackAuditContext & HostOrdered,
): boolean {
  const known = new Set([...ctx.knownTenants, ...ctx.attackerTenants, ...allActorTs])
  const idTenants = new Set([...known, ...Object.keys(ctx.tenantAliases ?? {})])
  // QA-7D9F4030B credit polarity: an unreadable request (`null`) resolves no tenant, so it never passes `sameTenant`.
  const markersOf = (e: Entry) =>
    readableHostMarkers(
      extractHostTargetMarkers(
        e,
        known,
        x => scanEntryTenantMarkers(x, known),
        ctx.mintedIds,
        ctx.tenantAliases,
      ),
    )
  const termMs = markersOf(termEx),
    termForeign = termMs && new Set([...termMs].filter(t => !adminTs.has(t)))
  const follows = hostSpanAfter(ctx.after)
  const termIds = concreteResourceIdsOf(termEx, idTenants),
    termPath = cleanExactPath(rawPath(termEx)),
    preSet = new Set(ctx.preChainControlIds)
  const ctrlPool = lookupEx(
    [...ctx.preChainControlIds, ...(ctx.terminalCtrl ? [ctx.terminalCtrl.exchangeId] : [])],
    ctx.entriesById,
  )
  for (const id of ctx.postRbCandidateIds) {
    if (preSet.has(id) || id === termEx.exchangeId) continue
    const rb = ctx.entriesById.get(id)
    if (!rb || !is2xx(rb.step.status) || !isReadEx(rb) || !hasFreshReadbackDelta(rb, termEx, ctx))
      continue
    const rbMs = markersOf(rb),
      rbNonAdmin = [...(rbMs ?? [])].filter(t => !adminTs.has(t))
    if (
      !rbMs ||
      rbNonAdmin.length === 0 ||
      (isCrossTenantCls &&
        ctx.attackerTenants.size > 0 &&
        [...rbMs].every(t => ctx.attackerTenants.has(t)))
    )
      continue
    const sameTenant =
        termForeign !== null &&
        (termForeign.size === 0 || rbNonAdmin.some(t => termForeign.has(t))),
      rbPath = cleanExactPath(rawPath(rb))
    const sharesTree = Boolean(
      termPath &&
      rbPath &&
      (termPath === rbPath ||
        termPath.startsWith(`${rbPath}/`) ||
        rbPath.startsWith(`${termPath}/`)) &&
      rbPath.split('/').filter(Boolean).length >= 2,
    )
    const rbIds = concreteResourceIdsOf(rb, known),
      claimed = tl(termEx.entityId)
    // QA-55351BC6B n6: binding rests on host-visible ids (path segments, response leaves). A worker-claimed entityId only
    // narrows the shared-tree fallback (the readback must also carry it); it never binds a readback on its own.
    const sharesRes =
      termIds.size > 0
        ? [...termIds].some(tid => rbIds.has(tid) || collectJsonLeavesForId(rb.step.json, tid))
        : sharesTree &&
          (!claimed || rbIds.has(claimed) || collectJsonLeavesForId(rb.step.json, claimed))
    // QA-7D9F4030B: both legs read back as the terminal's own credential/account (a third actor's state is not its delta).
    const sameActor = ctx.sameCred(rb, termEx) || ctx.alias.sameAccount(rb, termEx)
    if (sameActor && sameTenant && sharesRes) return true
    if (
      sameActor &&
      ctrlPool.some(
        c =>
          c.exchangeId !== rb.exchangeId &&
          c.exchangeId !== termEx.exchangeId &&
          isCtrlArm(c) &&
          isHttpDeniedOrNotFound(c.step.status) &&
          follows(rb, c) &&
          (c.exchangeId === ctx.terminalCtrl?.exchangeId ||
            ctx.sameCred(c, rb) ||
            ctx.sameCred(c, termEx)) &&
          matchesBoundTerminalControl(c, rb, ctx.ctrlCtx),
      )
    )
      return true
  }
  return false
}
/** Universal persisted-readback invariant for mixed dual-tenant state-mutating terminals (R4-H-5/R4-H-6). */
export function evaluateMixedDualMutationReadbackGuard(p: {
  termEx: Entry | undefined
  isMixedDualActor: boolean
  isCrossTenantCls: boolean
  contract: string | null
  hasPostMutation: boolean
  readbackCheck?: MixedDualReadbackAuditContext
}): string | null {
  if (!p.termEx || isReadEx(p.termEx)) return null
  if (!p.isCrossTenantCls && (p.contract === null || MIXED_DUAL_EXEMPT_RE.test(p.contract)))
    return null
  if (p.readbackCheck) {
    const prof = resolveCanonicalMixedDualProfile(p.termEx, p.readbackCheck)
    if (!p.isMixedDualActor && !prof.isMixedDual) return null
    return hasHostVerifiedMixedDualReadback(
      p.termEx,
      prof.adminTenants,
      prof.allTenants,
      p.isCrossTenantCls,
      { ...p.readbackCheck, after: transcriptHostAfter(p.readbackCheck.entriesById.values()) },
    )
      ? null
      : MIXED_DUAL_MUTATION_READBACK_HINT
  }
  return p.isMixedDualActor && !p.hasPostMutation ? MIXED_DUAL_MUTATION_READBACK_HINT : null
}

export const isAuthEx = (e: Entry, p: RoleMutationProtectedEffectContext): boolean => {
  if (p.isAuthenticated) return p.isAuthenticated(e)
  const raw = rawActor(e)?.trim() ?? ''
  return (
    Boolean(raw) &&
    !ANON_ACT_RE.test(raw) &&
    ((e.step.actor.auth as string | undefined) !== 'none' || raw.startsWith('cap:'))
  )
}

export const isSelfIdentityPath = (segs: readonly string[]): boolean => {
  const ns = segs.map(stripExt),
    core = ns.filter(s => !ROUTE_PREFIX_RE.test(s))
  return (
    core.length === 0 ||
    ns.some(s => SELF_PRONOUN_RE.test(s)) ||
    core.every(s => SELF_NOUN_RE.test(s))
  )
}
export const isSelfOrHealthPath = (segs: readonly string[]): boolean => {
  const ns = segs.map(stripExt)
  return (
    isSelfIdentityPath(segs) ||
    ns.some(s => HEALTH_ANY_SEGS.has(stripUs(s))) ||
    HEALTH_LAST_SEGS.has(stripUs(ns[ns.length - 1] ?? ''))
  )
}
export const targetsSameIdentityRecord = (
  segs: readonly string[],
  rec: { base: string; id: string },
): boolean => {
  const joined = segs.join('/')
  if (joined === rec.base || joined.startsWith(`${rec.base}/`)) return true
  if (!rec.id)
    return (
      identityRecordOf(segs) !== null ||
      ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1] ?? ''))
    )
  return (
    identityRecordOf(segs)?.id === rec.id ||
    segs.some(
      (s, i) =>
        i + 1 < segs.length &&
        (ID_COLL_RE.test(s) || ACCT_SEG_RE.test(s)) &&
        stripExt(segs[i + 1]!) === rec.id,
    )
  )
}
const respTextOf = (e: Entry): string =>
  e.step.json !== undefined
    ? JSON.stringify(e.step.json)
    : typeof e.step.body === 'string'
      ? e.step.body
      : ''
const isMissingParamDenial = (e: Entry): boolean => {
  const t = respTextOf(e)
  return MISSING_PARAM_A_RE.test(t) || MISSING_PARAM_B_RE.test(t)
}
const epKeyOf = (e: Entry, segs: readonly string[]): string =>
  `${e.step.method.trim().toUpperCase()} /${segs.join('/')}?${canonicalNonAuthQuery(rawPath(e))}`
/** Identity record (`base` path through record ID, plus the ID) addressed by canonical segments, or null. */
export function identityRecordOf(segs: readonly string[]): { base: string; id: string } | null {
  for (let i = 0; i + 1 < segs.length; i++) {
    const noun = segs[i]!,
      id = stripExt(segs[i + 1]!),
      rest = segs.slice(i + 2)
    const isColl = ID_COLL_RE.test(noun),
      isGrp = /^(?:groups?|teams?)$/.test(noun)
    if (
      (!isColl && !ACCT_SEG_RE.test(noun)) ||
      !id ||
      ID_COLL_RE.test(id) ||
      ID_SUFFIX_RE.test(id) ||
      ID_NON_ID_RE.test(id)
    )
      continue
    if (
      (isColl && (!isGrp || rest.length > 0) && rest.length === 0) ||
      (rest.length <= 2 && ID_SUFFIX_RE.test(stripExt(rest[0] ?? '')))
    ) {
      return { base: segs.slice(0, i + 2).join('/'), id }
    }
  }
  return null
}
export type RoleMutationAudit = RoleMutationProtectedEffectContext & ViewOrdered
export interface RoleMutationProtectedEffectContext extends ReadbackAuditBase {
  termEx: Entry | undefined
  normCls: string
  contract: string | null
  postRbIds: readonly string[]
  preChainControlIds: readonly string[]
  chainExchangeIds: readonly string[]
  sameActor: (a: Entry, b: Entry) => boolean
  isAuthenticated?: (e: Entry) => boolean
}
/**
 * The record's link to the actor's own identity. c60-e869c5d418 (P0 5a45e6ae0b): a self-identity control whose JSON
 * has no single host reading (`readStepJson` `unread`, e.g. a repeated key) is `unread`, never `unlinked`: each caller
 * picks its fail-closed polarity (an acceptance needs `linked`; a third-party excuse needs `unlinked`).
 */
type SelfLink = 'linked' | 'unlinked' | 'unread'
const selfLinkOfRecord = (
  actorEx: Entry,
  recId: string,
  all: readonly Entry[],
  p: RoleMutationProtectedEffectContext,
): SelfLink => {
  if (!recId) return 'unlinked'
  if (
    SELF_PRONOUN_RE.test(recId) ||
    [actorEx.actorPersona, actorEx.step.actor.handle].some(h => tl(h) === recId)
  )
    return 'linked'
  let unread = false
  for (const e of all) {
    const segs = segsOf(e)
    if (
      !segs ||
      !is2xx(e.step.status) ||
      !isSelfIdentityPath(segs) ||
      !isAuthEx(e, p) ||
      !p.sameActor(e, actorEx)
    )
      continue
    const reading = readStepJson(e.step)
    if (reading.kind === 'unread') unread = true
    else if (reading.kind === 'parsed' && collectJsonLeavesForId(reading.value, recId))
      return 'linked'
  }
  return unread ? 'unread' : 'unlinked'
}
/** QA-7D9F4030B: a pre-mutation control completed before the mutation was sent (`host-order.ts` spans, no straddle). */
export const isPreMutAuthCtrl = (c: Entry, m: Entry, p: RoleMutationAudit): boolean =>
  c.exchangeId !== m.exchangeId &&
  hostSpanAfter(p.after)(m, c) &&
  originsAgree(c, m) &&
  !isMissingParamDenial(c) &&
  isAuthEx(c, p)
const isSubstRoleRb = (rb: Entry, t: Entry, p: RoleMutationAudit): boolean =>
  hasFreshReadbackDelta(rb, t, p) && isAuthEx(rb, p) && bodyTriviality(rb) === 'substantive'
export function isProtectedEffectExercise(
  rb: Entry | undefined,
  t: Entry,
  rec: { base: string; id: string },
  ctrlPool: readonly Entry[],
  all: readonly Entry[],
  preSet: StrSet,
  p: RoleMutationAudit,
): boolean {
  const segs = rb ? segsOf(rb) : null
  if (
    !rb ||
    !segs ||
    rb.exchangeId === t.exchangeId ||
    preSet.has(rb.exchangeId) ||
    isCtrlArm(rb) ||
    /^(?:HEAD|OPTIONS)$/i.test(rb.step.method.trim()) ||
    !is2xx(rb.step.status) ||
    !isSubstRoleRb(rb, t, p) ||
    !(isAuthEx(t, p) ? p.sameActor(rb, t) : selfLinkOfRecord(rb, rec.id, all, p) === 'linked') ||
    isSelfOrHealthPath(segs) ||
    isCredentialIssuanceSegments(segs) ||
    targetsSameIdentityRecord(segs, rec)
  )
    return false
  const key = epKeyOf(rb, segs)
  return ctrlPool.some(c => {
    const cs = segsOf(c)
    return (
      Boolean(cs) &&
      c.exchangeId !== rb.exchangeId &&
      isPreMutAuthCtrl(c, t, p) &&
      isHttpAuthDenied(c.step.status) &&
      isCtrlArm(c) &&
      c.cleanSession !== false &&
      originsAgree(c, rb) &&
      epKeyOf(c, cs!) === key &&
      protocolOperationsAgree(decodeEntryRequest(c), decodeEntryRequest(rb), c, rb) &&
      // QA-5F6F7F95E n12: the control is the readback's own object (envelope args + sealed body), not just its route.
      sameReplayTarget(c, rb) &&
      p.sameActor(c, rb)
    )
  })
}
/** A Mode-A replay: the probe's own operation by its own credential plane; the body binds through `sameReplayTarget`. */
const MODE_A_REPLAY = Object.freeze({
  kind: 'any_operation',
  principal: 'same',
  body: 'free',
} as const)
const capSetKey = (e: Entry): string => [...new Set(e.consumedCapabilities ?? [])].sort().join('\n')
/**
 * BH54: a Mode-B Mode-A failure is a later clean-session Mode-A replay of every terminal probe's own operation, target
 * and principal (same actor, or for a persona-less capability-derived probe the same host-tracked consumed capabilities).
 * C60-S9: "later" is `hostAfterIn` host order, and the replay must address the probe's own object (a replay of the same
 * operation on another GraphQL / RPC id or REST body object is another target: `sameReplayTarget`).
 * c60-81a80963da: the replay also repeats the probe's every sealed request plane (`sameTargetExceptValue`: query,
 * selector headers such as `X-Org-Id`, every cookie and credential by value), so a replay with a swapped, dropped or
 * added selector header or org cookie, or an unrecorded header plane, addresses another scope and never binds.
 */
export const isBoundModeAReplay = (
  f: Entry,
  anchors: readonly (Entry | undefined)[],
  sameActor: (a: Entry, b: Entry) => boolean,
  after: HostAfter,
  custodyOf: CustodyOf,
): boolean => {
  const as = anchors.filter((a): a is Entry => Boolean(a) && a!.exchangeId !== f.exchangeId)
  return (
    f.replayAttempt === 'mode_a' &&
    creditsClean(f, custodyOf) &&
    as.length > 0 &&
    as.every(
      a =>
        after(f, a) &&
        originsAgree(f, a) &&
        f.step.method.trim().toUpperCase() === a.step.method.trim().toUpperCase() &&
        protocolOperationsAgree(decodeEntryRequest(f), decodeEntryRequest(a), f, a) &&
        sameReplayTarget(f, a) &&
        sameTargetExceptValue(...entryPairPlanes(a, f), MODE_A_REPLAY) &&
        cleanExactPath(rawPath(f)) === cleanExactPath(rawPath(a)) &&
        canonicalNonAuthQuery(rawPath(f)) === canonicalNonAuthQuery(rawPath(a)) &&
        (!a.entityId?.trim() || entryMatchesEntity(f, a.entityId.trim())) &&
        (sameActor(f, a) ||
          (!f.actorPersona &&
            !a.actorPersona &&
            capSetKey(a) !== '' &&
            capSetKey(f) === capSetKey(a))),
    )
  )
}
/** Stable by name only: a repeated key keeps its wire order (first-value servers read a different view). */
const sortedPairs = (
  es: Iterable<[string, string]>,
  isVolatile: (k: string) => boolean,
): string[][] =>
  [...es]
    .map(([k, v]) => [tl(k), isVolatile(tl(k)) ? '' : v.trim()])
    .sort(([a = ''], [b = '']) => (a < b ? -1 : a > b ? 1 : 0))
/** Cache-buster query key: volatile state AND dropped from the non-auth query (never a view selector like `version`). */
const isCacheBusterKey = (k: string): boolean =>
  isVolatileStateKey(k) && canonicalNonAuthQuery(`?${encodeURIComponent(k)}=1`) === ''
/**
 * BH84: a body-less read of the bare record (never a sub-resource), keyed on its exact view: origin, method, raw path
 * (case and `;` parameters kept), every query and request-header value (credentials included) in wire order per name,
 * except cache-buster query keys and volatile transport headers, so only same-view reads pair.
 */
const observedReadKey = (view: TranscriptView, e: Entry, recId: string): string | null => {
  const segs = segsOf(e),
    rec = segs && identityRecordOf(segs),
    raw = rawPath(e).split('#', 1)[0]!,
    qi = raw.includes('?') ? raw.indexOf('?') : raw.length,
    path = raw.slice(0, qi),
    q = raw.slice(qi + 1)
  return segs &&
    is2xx(e.step.status) &&
    stepReadsState(e.step) &&
    requestBodyText(view, e) === '' &&
    rec?.id === recId &&
    rec.base === segs.join('/')
    ? JSON.stringify([
        e.origin ?? '',
        e.step.method.trim().toUpperCase(),
        path,
        sortedPairs(new URLSearchParams(q).entries(), isCacheBusterKey),
        sortedPairs(Object.entries(e.step.requestHeaders ?? {}), isVolatileTransportHeader),
      ])
    : null
}
const stateFpOf = (e: Entry): string | null => readbackStateFingerprint(e.step)
/**
 * BH74: substantive (volatile-key-stripped) state differs; an unfingerprintable read never witnesses a delta.
 * R3-05: also require raw-text inequality so a json-vs-text fingerprint kind split over identical bytes never mints one.
 */
const hasStateDelta = (a: Entry, b: Entry): boolean => {
  const fa = stateFpOf(a),
    fb = stateFpOf(b)
  return fa !== null && fb !== null && fa !== fb && respTextOf(a) !== respTextOf(b)
}
type Fields = ReadonlyArray<readonly [string, string]>
/**
 * BH84: the scalar members `t`'s decoded request body wrote; null (fail closed) when none, any is non-scalar, or any
 * argument sits outside the body (query) or past the codec's slot ceiling.
 */
const writtenFieldsOf = (t: Entry): Fields | null => {
  const d = decodeEntryRequest(t),
    es = Object.entries(d.args),
    slots = d.argSlots.filter(s => s.location !== 'path')
  return es.length > 0 &&
    slots.length === es.length &&
    slots.every(s => s.location === 'body') &&
    es.every(([, v]) => v !== null && typeof v !== 'object')
    ? es.map(([k, v]) => [k, String(v)] as const)
    : null
}
const objOf = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null
const fieldOf = (e: Entry, k: string): string | null => {
  const r = objOf(parsedJsonOf(e)),
    v = r && Object.hasOwn(r, k) ? r[k] : null
  return v !== null && typeof v !== 'object' && v !== undefined ? String(v) : null
}
const reflectsAll = (e: Entry, f: Fields): boolean => f.every(([k, v]) => fieldOf(e, k) === v)
/** BH84: `bl` showed every written field with another value (case/space-insensitive), `rb` each at its requested one. */
const hasWrittenFieldDelta = (bl: Entry, rb: Entry, f: Fields): boolean =>
  reflectsAll(rb, f) &&
  f.every(([k, v]) => {
    const b = fieldOf(bl, k)
    return b !== null && tl(b) !== tl(v)
  })
/**
 * BH84: the request carries any written value (case-insensitive): as text in the decoded args or raw body, or as an
 * exact token of a header value (credentials included) or, when `withPath`, of the path in every decoded reading.
 */
const requestCarries = (
  view: TranscriptView,
  w: Entry,
  xs: readonly string[],
  withPath = false,
): boolean => {
  const txt = tl(JSON.stringify(decodeEntryRequest(w).args) + (requestBodyText(view, w) ?? '')),
    toks = [
      ...Object.values(w.step.requestHeaders ?? {}),
      ...(withPath ? partReadings(rawPath(w).split('?', 1)[0]!, 'literal') : []),
    ].flatMap(v => tl(v).split(/[\s/;=,&]/))
  return xs.some(x => txt.includes(tl(x)) || toks.includes(tl(x)))
}
/** BH84: `w` started at or after `rb`'s host-recorded end (no end recorded: ordering alone decides). */
const startsAfterEnd = (w: Entry, rb: Entry): boolean => {
  const { startedAt: s0, endedAt: e1, durationMs: d } = rb.step,
    end = isNum(e1) ? e1 : isNum(s0) && isNum(d) ? s0 + d : null,
    ws = w.step.startedAt
  return end === null || (isNum(ws) && ws >= end)
}
/** BH84: a trivial-bodied denial whose response text names neither the record nor any written value. */
const isBareDenial = (w: Entry, recId: string, f: Fields): boolean => {
  const txt = tl(respTextOf(w))
  return (
    isHttpDeniedOrNotFound(w.step.status) &&
    bodyTriviality(w) === 'trivial' && // c60-e869c5d418: an unread denial never excuses the exchange
    [recId, ...f.map(([, v]) => v)].every(x => !txt.includes(tl(x)))
  )
}
/**
 * BH84: any exchange other than `t` in (or unordered against) the bl..rb window may own the delta (a read method can
 * still write), unless it is a cited (or `t`'s actor's) bare denial or an observer re-read (`bl` and `rb` included)
 * carrying no written value and consistent with `t` causing the change (pre-`t`: still the old values; post-`t`:
 * already the requested ones). Before `bl`, any write (it may be queued and land late, in any value form) or a read
 * carrying a written value owns it too.
 */
const hasInterveningExchange = (
  t: Entry,
  bl: Entry,
  rb: Entry,
  key: string,
  recId: string,
  f: Fields,
  cited: StrSet,
  all: readonly Entry[],
  p: RoleMutationAudit,
): boolean => {
  const vals = f.map(([, v]) => v)
  return all.some(w => {
    if (w.exchangeId === t.exchangeId || (p.after(w, rb) && startsAfterEnd(w, rb))) return false
    if (isBareDenial(w, recId, f) && (cited.has(w.exchangeId) || p.sameActor(w, t))) return false
    if (p.after(bl, w)) return !stepReadsState(w.step) || requestCarries(p.view, w, vals, true)
    return !(
      observedReadKey(p.view, w, recId) === key &&
      p.sameActor(w, rb) &&
      !requestCarries(p.view, w, vals) &&
      (p.after(w, t) ? reflectsAll(w, f) : p.after(t, w) && hasWrittenFieldDelta(w, rb, f))
    )
  })
}
export const isThirdPartyMutation = (
  t: Entry,
  recId: string,
  pool: readonly Entry[],
  all: readonly Entry[],
  p: RoleMutationAudit,
): boolean => {
  const f = writtenFieldsOf(t),
    cited = new Set(pool.map(e => e.exchangeId))
  return (
    Boolean(recId && f) &&
    is2xx(t.step.status) &&
    // c60-9115017b76: an unread terminal response hides any contradiction (its `null` field is unseen, never absent).
    readStepJson(t.step).kind !== 'unread' &&
    f!.every(([k, v]) => [null, v].includes(fieldOf(t, k))) &&
    selfLinkOfRecord(t, recId, all, p) === 'unlinked' && // an unread self-identity control may self-link
    pool.some(rb => {
      const key = observedReadKey(p.view, rb, recId)
      return (
        Boolean(key) &&
        !p.sameActor(rb, t) &&
        isSubstRoleRb(rb, t, p) &&
        pool.some(
          bl =>
            bl.exchangeId !== rb.exchangeId &&
            isCtrlArm(bl) &&
            p.after(t, bl) &&
            originsAgree(bl, rb) &&
            isAuthEx(bl, p) &&
            p.sameActor(bl, rb) &&
            observedReadKey(p.view, bl, recId) === key &&
            hasStateDelta(bl, rb) &&
            hasWrittenFieldDelta(bl, rb, f!) &&
            !hasInterveningExchange(t, bl, rb, key!, recId, f!, cited, all, p),
        )
      )
    })
  )
}
