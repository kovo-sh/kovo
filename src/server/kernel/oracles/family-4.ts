import type { RecordedRequest } from '../support/evidence-binding.ts'
import {
  ROLE_RANK,
  normalizeRole,
  stepMayReadState,
  stepMutatesState,
  stepReadsState,
  type RoleName,
} from '../../oracle-invariants.ts'
import { isHttpAuthDenied as isDenied, isHttpDeniedOrNotFound } from '../fact-graph/index.ts'
import { boundedContains } from '../support/bounded-contains.ts'
import { sameEntryOperation } from '../support/observed-operation.ts'
import { creditsCleanAblation } from '../support/hydrated-entry-primitives.ts'
import type { CustodyOf } from '../support/session-custody.ts'
import {
  dischargeCreationExchange,
  entityRefs,
  entryRefsEntity,
  idSegsOf,
  isEntityDynSeg,
  isPreCreationNonexistenceControl,
  vetoCreationExchanges,
} from '../support/pre-creation-control.ts'
import { originsAgree } from '../support/v8-family-evidence.ts'
import { isWholeJsonFrameSequence, readBodyJson } from '../support/json-leaves.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  normStr,
  normKey,
  type WithVerifier,
  type HRec,
  findNonErrorBatchRecord,
  scanTenantMarkers,
  type HEntry,
  ownStr,
  stepRt,
  entryFam,
  splitPq,
  stepPq,
  ownEntries,
  isOk,
  findInJson,
  PROTO_KEY_RE,
} from './family-1.ts'
import {
  stubRec,
  isJobOrHandleStub,
  hasSubstantivePayload,
  isMaskedReadPayload,
} from './family-2.ts'
import {
  type OwnScopeGuardParams,
  ACCESS_EXEMPT_RE,
  AUTH_LOGIC_CLASSES,
  guardActorOf,
  SLUG_LABEL_RE,
  normalizeGuardPath,
  type GuardChronoEntry,
  matchesAnyOwn,
  DYNAMIC_SEG_RE,
  matchesExactTenantIdentifier,
  writtenText,
  selfMintedCapabilityError,
  hostBefore,
  SELF_OWNED_LIFECYCLE_ERR,
  READONLY_DIR_ERR,
  requestCitesOwnTenantToken,
  REFLECTED_TENANT_ERR,
  scanPayloadShape,
  guardJson,
  OWN_COLLECTION_GET_ERR,
  OWN_COLLECTION_POST_ERR,
  OWN_BIZ_LOGIC_ERR,
  originsCompat,
  compareChronoAsc,
  PRIV_MUT_KEY_RE,
  GUARD_ANON_RE,
  reqJsonOf,
} from './family-3.ts'
import type { ControlIdempotencyKey } from '../support/batch-control-binding.ts'

export {
  entryRefsEntity,
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
} from '../support/pre-creation-control.ts'

/* P2: access_differential */
export interface AccessPrincipalScope {
  actor: DualTenantActor
  inScopeTenant: string
  outOfScopeTenant: string
  requiredInScopeRole?: RoleName
  requiredOutOfScopeRole?: RoleName
}
export function checkPrincipalScope(s: AccessPrincipalScope): string | null {
  if (!s?.actor || !normStr(s.actor.actorId)) return 'missing_actor_identity'
  const inS = normKey(s.inScopeTenant),
    out = normKey(s.outOfScopeTenant)
  if (!inS || !out) return 'missing_tenant_scope'
  if (inS === out) return 'same_tenant_not_cross_tenant'
  if (!hasTenantRoleAtLeast(s.actor, inS, s.requiredInScopeRole ?? 'member'))
    return 'principal_lacks_in_scope_role'
  return hasTenantRoleAtLeast(
    s.actor,
    out,
    s.requiredOutOfScopeRole ?? s.requiredInScopeRole ?? 'member',
  )
    ? 'principal_authorized_out_of_scope'
    : null
}
export interface AccessDifferentialInput extends WithVerifier {
  control: HRec
  variant: HRec
  readback?: HRec
  persistedDelta?: boolean
  requireReadback?: boolean
  scope?: AccessPrincipalScope
  principalActorId?: string | null
  issuers?: Readonly<Record<string, string>>
  controlPrincipal?: 'same_actor' | 'any'
  protectedRecordId?: string
  protectedRecordReturned?: boolean
  protectedDataObserved?: boolean
  ownTenants?: readonly string[]
  bindRoute?: boolean
  requireChronology?: boolean
  requireMutatingVariant?: boolean
  isolatedControl?: boolean
  labels?: { control?: string; variant?: string; readback?: string }
}
/**
 * recall-e69ee7f335: a whole, lossless JSON frame sequence (NDJSON, a multi-frame payload text) read as the array of
 * its frame documents, each decoded once by the sealed codec, so every veto below reads decoded documents. Any other
 * `unread` body (a cut, a repeated key, a broker cut mark, a refused `[`-leading text) has no view: `null`.
 */
function wholeFrameSequenceView(v: HRec): HRec | null {
  if (!isWholeJsonFrameSequence(v) || typeof v.body !== 'string') return null
  const frames: unknown[] = []
  for (const line of v.body.split('\n')) {
    const w = parseWireJsonText(line)
    if (w.kind === 'unique') frames.push(w.value)
    else if (![...line].every(c => c === ' ' || c === '\t' || c === '\r')) return null
  }
  const { body: _wholeFrames, ...rest } = v
  return { ...rest, json: frames }
}
export function accessReadImpactError(input: AccessDifferentialInput): string | null {
  const raw = input.variant,
    pid = normStr(input.protectedRecordId)
  if (stubRec(raw)) return 'terminal_impact_unproven_intermediate_stub'
  // c60-f7910c6032: an `unread` variant (a repeated key, a cut) returns no one reading of the protected record and
  // can satisfy no own-tenant or masked veto below, so it never proves protected data (fail closed, never last-wins).
  // A whole frame sequence is read as its decoded frames instead (recall-e69ee7f335), never as its raw text.
  const v = readBodyJson(raw).kind === 'unread' ? wholeFrameSequenceView(raw) : raw
  if (v === null) return 'protected_data_not_returned_or_mutated'
  if (stubRec(v)) return 'terminal_impact_unproven_intermediate_stub'
  const reading = readBodyJson(v)
  if (reading.kind === 'unread') return 'protected_data_not_returned_or_mutated'
  const rec = pid ? findNonErrorBatchRecord(v.json, v.body, pid) : null
  if (pid && (input.protectedRecordReturned !== true || (reading.kind === 'parsed' && !rec))) {
    return 'protected_data_not_returned_or_mutated'
  }
  // Scope the intermediate-stub veto to the cited protected record too: clear sibling rows never unstub it.
  if (rec !== null && isJobOrHandleStub(rec, undefined, v.status, 'GET', v.route))
    return 'terminal_impact_unproven_intermediate_stub'
  if (input.protectedDataObserved !== true && !hasSubstantivePayload(v))
    return 'protected_data_not_returned_or_mutated'
  const own = new Set((input.ownTenants ?? []).map(normKey).filter(Boolean))
  const ownOnly = (json: unknown, body?: string): boolean => {
    if (own.size === 0) return false
    const ok = scanTenantMarkers(json, body, true, own)
    const { markers, walk } = ok.markers.size > 0 ? ok : scanTenantMarkers(json, body, false, own)
    // A foreign marker seen is conclusive; past a walk ceiling an own marker may be unseen, so the veto holds.
    return (
      (markers.size > 0 || walk.kind === 'budget_exhausted') && [...markers].every(m => own.has(m))
    )
  }
  if (ownOnly(v.json, v.body) || (rec !== null && ownOnly(rec))) return 'own_tenant_only_response'
  // The masked veto scopes to the cited protected record too: clear sibling rows never unmask it.
  return isMaskedReadPayload(v.json, v.body) || (rec !== null && isMaskedReadPayload(rec))
    ? 'masked_read_without_protected_data'
    : null
}

/**
 * recall-12fecd9b94: `scanPayloadShape`'s `arr` read whole, for a walk its ceiling cut: an array on the object spine
 * (<= 3 containers). Three levels of already parsed JSON need no ceiling, so size alone neither makes nor hides one.
 */
const spineHoldsCollection = (node: unknown, depth = 1): boolean =>
  Array.isArray(node) ||
  (depth <= 3 && ownEntries(node).some(([, v]) => spineHoldsCollection(v, depth + 1)))

export function evaluateOwnScopeTerminalGuard(p: OwnScopeGuardParams): string | null {
  const { normCls, contract, isPrivEscCls, isCrossTenantCls, termEx: term } = p
  const { terminalCtrl: tCtrl, attackerTenants, personaRoleLabels, ownTenantOnly } = p
  const { hasForeignTenantData: hasForeign, reflectedTenantOnly, hasPostMutation } = p
  const { hasV8Oracle, isReadOnlyDir, hasTermDerivedCrypto: hasCrypto } = p
  const { hasVerifiedTermStateTransition: hasStTrans, hasVerifiedTermValueBinding: hasValBind } = p
  const { upstreamEntries = [], entriesById, termMintedCred, statePreconditionCtrlIds } = p
  const { verifiedAnonSentinelDiff } = p
  if (hasV8Oracle || !term) return null
  const isAccOrLogic =
    (contract === 'access_control' && !ACCESS_EXEMPT_RE.test(normCls)) ||
    AUTH_LOGIC_CLASSES.has(normCls.toLowerCase())
  if (!isPrivEscCls && !isCrossTenantCls && !isAccOrLogic) return null
  // c60-dcb4c49ebf: every `reads` use below is a veto: an `unknown` effect (no provable write) reads.
  const reads = stepMayReadState(term.step)
  const tAct = guardActorOf(term),
    cAct = tCtrl ? guardActorOf(tCtrl) : null
  const own = new Set<string>([...attackerTenants].map(normKey).filter(Boolean))
  const isCap = (a: string | null | undefined): boolean => Boolean(a?.startsWith('cap:'))
  const lblsOf = (e: HEntry) => [e.actorRoleLabel, ownStr(personaRoleLabels, guardActorOf(e))]
  const lblList = [
    isCap(tAct) ? undefined : term.actorRoleLabel,
    ownStr(personaRoleLabels, tAct),
    !isCap(cAct) ? ownStr(personaRoleLabels, cAct) : undefined,
    ...upstreamEntries.flatMap(u => (isCap(guardActorOf(u)) ? [] : lblsOf(u))),
  ]
  const slugOf = (l?: string | null): string => normKey(l ? SLUG_LABEL_RE.exec(l)?.[1] : '')
  for (const s of lblList.map(slugOf)) if (s) own.add(s)
  const segs = normalizeGuardPath(stepRt(term)).split('/').filter(Boolean),
    lastSeg = segs[segs.length - 1] ?? ''
  const sameCred = p.sameCred ?? ((a: HEntry, b: HEntry) => guardActorOf(a) === guardActorOf(b))
  const sameAcct = p.sameAccount
    ? (a: HEntry, b: HEntry) => sameCred(a, b) || p.sameAccount!(a, b)
    : sameCred
  const all = [...(entriesById?.values() ?? [])],
    tFam = entryFam(term),
    tOrig = (term as GuardChronoEntry).origin
  // Tenant scope by value + custody, never by path noun: own = a segment equal to an own tenant token; foreign = a
  // non-own segment equal to the host-attested tenant of, or (dynamic) minted by, another account outside own tenants.
  const other = (e: HEntry | null): e is HEntry =>
    Boolean(e && !sameAcct(e, term) && !matchesAnyOwn(e.step.actor.tenant, own))
  const dynSegs = segs.filter(s => DYNAMIC_SEG_RE.test(s) && !matchesAnyOwn(s, own))
  // Foreign custody only DISCHARGES own-scope vetoes, so it needs a creator both creation reaches agree on with no
  // hidden (truncated) earlier creation: a deep coincidental foreign mention is never custody (c60-1bac1a67e7).
  const pathForeign =
    own.size > 0 &&
    (dynSegs.some(s => other(dischargeCreationExchange(s, all, tOrig))) ||
      all.some(
        e => other(e) && segs.some(s => matchesExactTenantIdentifier(s, e.step.actor.tenant)),
      ))
  const ownScoped =
    ownTenantOnly || (!hasForeign && !pathForeign && segs.some(s => matchesAnyOwn(s, own)))
  // Another account's tenant ids (read like own ones) no non-principal_b write carried: authored is not custody.
  const idsOf = (e: HEntry): string[] =>
    [e.step.actor.tenant, e.actorTenant, ...lblsOf(e).map(slugOf)].map(normKey)
  const atk = writtenText(all.filter(e => !(other(e) && idsOf(e).some(Boolean))))
  const unwritten = (t: string): boolean => atk !== null && !boundedContains(atk, t)
  const foreignIds = new Set(all.filter(other).flatMap(idsOf).filter(unwritten))
  const mintErr = selfMintedCapabilityError(p, own, ownScoped, foreignIds)
  if (mintErr) return mintErr
  // Every possible own creation (both reaches + truncated creation responses, c60-1bac1a67e7) vetoes: a deep foreign
  // mention scanned ahead of the real creation must not drop the self-owned lifecycle veto.
  const ownCrs =
    !hasForeign && !pathForeign && !isCrossTenantCls && !termMintedCred
      ? [
          ...new Set(
            [normKey(term.entityId), ...idSegsOf(term).filter(isEntityDynSeg)].filter(Boolean),
          ),
        ].flatMap(cid => vetoCreationExchanges(cid, all, tOrig).map(cr => ({ cid, cr })))
      : []
  // No path-slot "rescoping" escape: an own-minted entity reached under a parent value with no foreign custody
  // (pathForeign) is still the own lifecycle; unattested parent values fail closed.
  const before = hostBefore(all)
  const deniedAfter = (cr: HEntry, cid: string): boolean =>
    all.some(
      c =>
        isDenied(c.step.status) &&
        (c.step.arm === 'control' ||
          (c as GuardChronoEntry).replayAttempt === 'ablation_control') &&
        (c as GuardChronoEntry).cleanSession !== false &&
        originsAgree(c, term) &&
        c.step.method.toUpperCase() === term.step.method.toUpperCase() &&
        sameCred(c, term) &&
        before(cr, c) &&
        before(c, term) &&
        entryFam(c) === tFam &&
        sameEntryOperation(c, term) && // BH87: a denial of the terminal's own decoded operation
        (normKey(c.entityId) === cid || idSegsOf(c).includes(cid)),
    )
  if (
    ownCrs.some(
      ({ cid, cr }) =>
        cr.exchangeId !== term.exchangeId && sameAcct(cr, term) && !deniedAfter(cr, cid),
    )
  )
    return SELF_OWNED_LIFECYCLE_ERR
  if (hasPostMutation) return null
  if (isReadOnlyDir) return READONLY_DIR_ERR
  if (reads && reflectedTenantOnly && !hasForeign && requestCitesOwnTenantToken(term, own))
    return REFLECTED_TENANT_ERR
  const cSt = tCtrl?.step.status ?? null
  const ctrlDenied =
    isDenied(cSt) ||
    ((cSt === 409 || cSt === 412 || cSt === 422) &&
      !statePreconditionCtrlIds?.has(tCtrl!.exchangeId))
  const escCap = Boolean(
    hasValBind &&
    ctrlDenied &&
    (isCap(tAct) || (term.consumedCapabilities?.length ?? 0) > 0) &&
    tAct !== cAct,
  )
  const flip = isDenied(cSt) && (hasValBind || hasCrypto || hasStTrans),
    termJson = guardJson(term),
    sh = scanPayloadShape(termJson)
  // c60-f7910c6032: veto polarity, an `unread` terminal (`{"projects":[..],"projects":null}`) may be the own
  // collection, so it holds the own-collection veto; never the last-wins `null` that reads as no array.
  const termUnread = readBodyJson(term.step).kind === 'unread'
  if (
    reads &&
    lastSeg &&
    !DYNAMIC_SEG_RE.test(lastSeg) &&
    !flip &&
    !hasStTrans &&
    (termUnread || (sh.arr && !sh.sens) || (sh.clipped && spineHoldsCollection(termJson)))
  ) {
    if (ownScoped || (!hasForeign && !pathForeign && attackerTenants.size > 0 && !escCap))
      return OWN_COLLECTION_GET_ERR
  }
  const plainCreate =
    term.step.method.toUpperCase() === 'POST' &&
    dynSegs.length === 0 &&
    !flip &&
    !verifiedAnonSentinelDiff &&
    !sh.sens
  const noWriteDelta = !hasCrypto && !hasStTrans
  if (
    (ownScoped || (!hasForeign && !pathForeign && !isCrossTenantCls)) &&
    plainCreate &&
    noWriteDelta &&
    (isAccOrLogic || (isPrivEscCls && !escCap))
  ) {
    return OWN_COLLECTION_POST_ERR
  }
  return ownScoped &&
    normCls === 'business_logic' &&
    !(!reads && !plainCreate && ctrlDenied && (!noWriteDelta || escCap))
    ? OWN_BIZ_LOGIC_ERR
    : null
}

const isCleanDeniedControl = <T extends GuardChronoEntry>(
  c: T,
  toEx: T,
  all: Iterable<T>,
  custodyOf: CustodyOf,
  eid?: string,
): boolean =>
  creditsCleanAblation(c, toEx, custodyOf) &&
  (c.step.arm === 'control' || c.replayAttempt === 'ablation_control') &&
  isHttpDeniedOrNotFound(c.step.status) &&
  !isPreCreationNonexistenceControl(
    c,
    c.entityId ?? eid,
    all,
    Boolean(eid && !entityRefs(c, normKey(eid))),
  )
/** Positive witness: a privilege key past a walk ceiling is never credited. */
const hasPrivMutKey = (node: unknown): boolean => {
  const found = findInJson<true>(
    node,
    () => 'descend',
    k => (PRIV_MUT_KEY_RE.test(k.trim()) ? { hit: true } : 'descend'),
  )
  return found.kind === 'ok' && found.value === true
}
function mutationLogicalEntityId(
  fromEx: HEntry,
  fromHopEntityId: string | undefined,
  actorKey: string,
): string {
  if (fromEx.entityId?.trim()) return fromEx.entityId.trim()
  if (fromHopEntityId?.trim()) return fromHopEntityId.trim()
  const segs = splitPq(stepPq(fromEx))[0]
    .split('/')
    .map(s => s.trim())
    .filter(s => s && !/^(?::id|<scrubbed>)$/i.test(s))
  return [...segs].reverse().find(s => DYNAMIC_SEG_RE.test(s)) ?? `actor:${actorKey}`
}
export interface AblationSelectionHelpers<T> {
  normRouteFam: (p: string | null | undefined, eid?: string) => string
  sameCredIdentity: (a: T, b: T) => boolean
  isLoginCap: (cap: string) => boolean
  canonicalNonAuthQuery: (p: string | null | undefined) => string
  /** L9-05 K1: verified session custody of an exchange. */
  custodyOf: CustodyOf
}
function selectAblationControls<T extends GuardChronoEntry>(
  all: readonly T[],
  toEx: T,
  mutEx: T,
  eid: string | undefined,
  sameCred: boolean,
  h: AblationSelectionHelpers<T>,
  pred: (c: T) => boolean,
): T[] {
  const toFam = h.normRouteFam(stepRt(toEx), eid)
  if (!toFam) return []
  const toQ = h.canonicalNonAuthQuery(stepPq(toEx)),
    toRaw = guardActorOf(toEx),
    toAuth = Boolean(toRaw && !GUARD_ANON_RE.test(toRaw)),
    before = hostBefore([...all, mutEx])
  return all
    .filter(c => {
      if (!pred(c) || !isCleanDeniedControl(c, toEx, all, h.custodyOf, eid)) return false
      if (
        !(
          c.step.method.toUpperCase() === toEx.step.method.toUpperCase() &&
          originsCompat(c.origin, toEx.origin) &&
          h.canonicalNonAuthQuery(stepPq(c)) === toQ &&
          before(c, mutEx) &&
          h.normRouteFam(stepRt(c), c.entityId ?? eid) === toFam &&
          sameEntryOperation(c, toEx) // BH87: the ablation is the read's decoded operation
        )
      )
        return false
      const cRaw = guardActorOf(c)
      if (cRaw?.startsWith('cap:') && cRaw !== toRaw && !h.isLoginCap(cRaw)) return false
      return (
        !toAuth ||
        Boolean(cRaw && !GUARD_ANON_RE.test(cRaw) && (!sameCred || h.sameCredIdentity(c, toEx)))
      )
    })
    .sort(compareChronoAsc)
}
export function resolveEntityLessReadStateTransition<T extends GuardChronoEntry>(
  params: AblationSelectionHelpers<T> & {
    fromEx: T
    fromHopEntityId?: string
    toEx: T
    isTerminalTo: boolean
    allEntries: readonly T[]
    pairExIds: ReadonlySet<string>
    allHopExIds: ReadonlySet<string>
    preCtrlIds: ReadonlySet<string>
    probeActorOf: (e: T) => string | null
  },
): { entityId: string; ablationExchangeId: string } | null {
  const { fromEx, toEx } = params
  if (!params.isTerminalTo || !stepReadsState(toEx.step) || toEx.entityId?.trim()) return null
  if (!stepMutatesState(fromEx.step) || !/^(?:PATCH|POST|PUT)$/i.test(fromEx.step.method))
    return null
  if (!hasPrivMutKey(reqJsonOf(fromEx)) && !hasPrivMutKey(fromEx.step.json)) return null
  const toRaw = guardActorOf(toEx),
    toAct = params.probeActorOf(toEx)
  if (!toRaw || GUARD_ANON_RE.test(toRaw) || !toAct || toAct !== params.probeActorOf(fromEx))
    return null
  const cands = selectAblationControls(
    params.allEntries,
    toEx,
    fromEx,
    undefined,
    true,
    params,
    ab =>
      !params.pairExIds.has(ab.exchangeId) &&
      (params.preCtrlIds.has(ab.exchangeId) || !params.allHopExIds.has(ab.exchangeId)),
  )
  const chosen = cands.find(c => params.preCtrlIds.has(c.exchangeId)) ?? cands[0]
  return chosen
    ? {
        entityId: mutationLogicalEntityId(fromEx, params.fromHopEntityId, toAct),
        ablationExchangeId: chosen.exchangeId,
      }
    : null
}
export function findPreMutationDeniedControl<T extends GuardChronoEntry>(
  params: AblationSelectionHelpers<T> & {
    citedTwoXx: T
    mutationEx: T
    toEx: T
    entityId?: string
    entriesById: ReadonlyMap<string, T>
    excludedIds: ReadonlySet<string>
    toUsesNewCap: boolean
  },
): T | null {
  const { citedTwoXx: c2, mutationEx: mutEx, toEx, entityId: eid } = params
  if (
    stepMayReadState(mutEx.step) ||
    (typeof mutEx.step.status === 'number' && !isOk(mutEx.step.status))
  )
    return null
  const all = [...params.entriesById.values()],
    mutFam = params.normRouteFam(stepRt(mutEx), eid),
    before = hostBefore([...all, mutEx, c2]),
    citedAfter = before(mutEx, c2)
  return (
    selectAblationControls(
      all,
      toEx,
      mutEx,
      eid,
      !params.toUsesNewCap,
      params,
      c =>
        !params.excludedIds.has(c.exchangeId) &&
        c.exchangeId !== c2.exchangeId &&
        c.exchangeId !== toEx.exchangeId &&
        c.exchangeId !== mutEx.exchangeId &&
        before(c, c2) &&
        (citedAfter ||
          Boolean(
            mutFam &&
            all.some(
              m =>
                m.exchangeId !== c.exchangeId &&
                m.exchangeId !== c2.exchangeId &&
                stepMutatesState(m.step) &&
                isOk(m.step.status) &&
                before(c, m) &&
                before(m, c2) &&
                params.normRouteFam(stepRt(m), m.entityId ?? eid) === mutFam &&
                sameEntryOperation(m, mutEx), // BH87: an intervening write of the mutation's operation
            ),
          )),
    )[0] ?? null
  )
}

/* --- v8 family adapters onto the primitives --- */
export interface DualTenantActor {
  actorId: string
  rolesByTenant: Readonly<Record<string, RoleName | string | null | undefined>>
}
export interface DualTenantCrossOrgTransferInput extends WithVerifier {
  mode: 'cross_org_transfer'
  actor: DualTenantActor
  sourceTenantId: string
  destTenantId: string
  entityId: string
  requiredSourceRole?: RoleName
  requiredDestRole?: RoleName
  transferRecord: HRec
  postTransferReadback: HRec
  observedOwnerTenantId: string
  baselineOwnerTenantId: string // BH56: host-derived owner on the bound pre-transfer baseline read
  sourceControlDenied?: HRec
}
export const DUAL_TENANT_ABAC_MODES = [
  'cross_org_transfer',
  'dual_org_cache_bleed',
  'batch_partial_authz',
] as const
export const DUAL_TENANT_CACHE_BLEED_MODE = DUAL_TENANT_ABAC_MODES[1]
export interface DualTenantCacheBleedInput extends WithVerifier {
  mode: 'dual_org_cache_bleed'
  actor: DualTenantActor
  primeTenantId: string
  targetTenantId: string
  requiredRole?: RoleName
  baselineDeniedControl: HRec
  primeAction: HRec
  bledAccess: HRec
  isolatedControl?: boolean
  targetRecordId?: string
  observedTenantId?: string
}
export interface DualTenantBatchPartialAuthzInput extends WithVerifier {
  mode: 'batch_partial_authz'
  actor: DualTenantActor
  ownTenantId: string
  foreignTenantId: string
  ownRecordId: string
  foreignRecordId: string
  requestedIds: readonly string[]
  requiredRole?: RoleName
  singleForeignControlDenied: HRec
  batchRequest: HRec
  returnedForeignIds?: readonly string[]
  foreignDataObserved?: boolean
  postMutationReadback?: HRec
  foreignMutationPersisted?: boolean
  /** BH46: host-resolved issuer per capability-handle record id (the actor who minted the handle). */
  capabilityIssuers?: Readonly<Record<string, string>>
  /** recall-c8f4727227: host transcript scan of the control's own `Idempotency-Key`; absent never binds a differing key. */
  controlIdempotencyKey?: ControlIdempotencyKey
}
export type DualTenantAbacInput =
  | DualTenantCrossOrgTransferInput
  | DualTenantCacheBleedInput
  | DualTenantBatchPartialAuthzInput
export function resolveTenantRole(
  actor: DualTenantActor | null | undefined,
  tenantId: string,
): RoleName | null {
  const target = normKey(tenantId)
  if (!actor?.rolesByTenant || !target || PROTO_KEY_RE.test(target)) return null
  for (const [k, v] of ownEntries(actor.rolesByTenant))
    if (normKey(k) === target) return normalizeRole((v as string | null | undefined) ?? undefined)
  return null
}
export function hasTenantRoleAtLeast(
  actor: DualTenantActor,
  tenantId: string,
  required: RoleName,
): boolean {
  const role = resolveTenantRole(actor, tenantId)
  return role !== null && ROLE_RANK[role] >= ROLE_RANK[required]
}
