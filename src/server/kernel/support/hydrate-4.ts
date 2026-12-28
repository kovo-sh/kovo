import { extractWireLeafSet, type WireLeafInput } from '../wire-leaves.ts'
import { asJson, repeatsJsonKey } from './json-leaves.ts'
import { decodeRequestFields as reqFields } from '../../host-fact-log.ts'
import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import {
  batchRecordSliceFp,
  hasSignatureCarrier,
  isBoundReadbackDelta,
  preProbeBaselineFingerprints,
} from '../invariants/crypto-forgery.ts'
import { ctlBound, ctlRead, sumBalance } from './econ-binding.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  leafVisitor,
  walkJsonBounded,
  walkJsonLeavesBounded,
} from './bounded-json-walk.ts'
import { hostBefore, refIn, reqJsonOf, reqPlane, sealHost } from './transcript-host-view.ts'
import { controlIdempotencyKeyOf, formBodyNamesId } from './batch-control-binding.ts'
import { clockArmOf, legacyClockBefore, strictlyBeforeByHostOrder } from './host-order.ts'
import { queryValues } from './resource-identity.ts'
import { foldStatus, outcomeIsClientRejection, type TypedOutcome } from './typed-outcome.ts'
import {
  isInternalTransferRequest,
  ledgerRowsRetained,
  transferAccountsRead,
  recordedJsonPayload,
} from './v8-family-evidence.ts'
import {
  ROLE_RANK,
  normalizeRole,
  routeFamily,
  stepMutatesState,
  stepReadsState,
} from '../../oracle-invariants.ts'
import {
  compareChronoAsc,
  concreteTarget,
  containsExactTenantToken,
  deniedControlBindsAction,
  scanTenantMarkers,
  findNonErrorBatchRecord,
  hostKnownTenants,
} from '../../v8-oracle-families.ts'
import {
  type HEntry,
  normLow,
  buildCapOriginIndex,
  actorOfEntry,
  MIN_TOKEN_LEN,
  isFiniteTs,
  type EconomicAutoHydrateContext,
  type EntryMap,
  type HRec,
  isPosTs,
  mapIds,
  byId,
  entryRoute,
  keyVars,
  keyVarSet,
  type StrRec,
  sumNums,
  type OptStr,
  hasOwn,
  entryUrl,
  tryDec,
} from './hydrate-1.ts'
import {
  deriveDualActorFromTranscript,
  pickMinToken,
  ownerNode,
  recordContainsToken,
  entryReferencesToken,
  ANON_HANDLE_RE,
  resolveEntryActor,
  isHydratedStub,
  pickStr,
  isPlainRec,
  parseRecJson,
  ownerTenantFp,
  soleOwnerTenant,
  headerLookupCIStrict,
} from './hydrate-2.ts'
import {
  type HCtx,
  rolesOf,
  DUAL_ROLE_FIELDS,
  resolveDualAbacMode,
  entryOf,
  hostAuthzDim,
  recOf,
  actorRouteKey,
  isMayMut,
  isRealMut,
  isRaceOpEntry,
  isHostPseudoOpEntry,
  filterEconomicActionRecords,
  isOkMutation,
  methodRouteFam,
  extractBalanceMap,
  LEDGER_ARRAY_KEYS,
} from './hydrate-3.ts'

export function hydrateDualTenant(h: HCtx): void {
  const { out, raw, idx } = h
  rolesOf(h, DUAL_ROLE_FIELDS)
  const mode = resolveDualAbacMode(raw)
  if (mode) out.mode = mode
  const cited = DUAL_ROLE_FIELDS.map(([f]) => entryOf(h, f)),
    actor = deriveDualActorFromTranscript(idx, cited, raw, h.econCtx)
  if (actor) out.actor = actor
  for (const k of ['entityId', 'ownRecordId', 'foreignRecordId'] as const) {
    const v = pickMinToken(raw, k)
    if (v) out[k] = v
  }
  const tenantOf = (e: HEntry | undefined): string | null => hostAuthzDim(e).personaTenant || null
  const dimOf = (e: HEntry | undefined) => hostAuthzDim(e, undefined, undefined, true)
  const markersOf = (e: HEntry | undefined): Set<string> => dimOf(e).responseTenants
  const known = hostKnownTenants(idx.entriesById.values())
  if (mode === 'cross_org_transfer') {
    const rb = recOf(h, 'postTransferReadback'),
      xfer = entryOf(h, 'transferRecord'),
      ctrl = entryOf(h, 'sourceControlDenied'),
      src = tenantOf(ctrl)
    // BH56: owner delta vs the bound (BH38) pre-transfer read; BH107: owners read EVERY same-read baseline (a veto).
    // BH92: one owner reader for both reads; the baseline's owner fields must name the readback owner.
    const rbE = entryOf(h, 'postTransferReadback'),
      eid = typeof out.entityId === 'string' ? out.entityId : '',
      ownerFp = (e: HEntry) => ownerTenantFp(ownerNode(recordedJsonPayload(e.step))),
      { keys: rbKeys, owner } = soleOwnerTenant(rbE && ownerFp(rbE), null)
    if (src) out.sourceTenantId = src
    if (owner) {
      out.destTenantId = owner
      out.observedOwnerTenantId = owner
    }
    const pre =
      rbE && isBoundReadbackDelta(rbE, xfer, idx.entriesById, ownerFp)
        ? preProbeBaselineFingerprints(rbE, xfer, idx.entriesById, ownerFp)
        : null
    const bOwners = new Set(pre?.baselines),
      base = bOwners.size === 1 ? soleOwnerTenant([...bOwners][0], rbKeys).owner : ''
    if (owner && base) out.baselineOwnerTenantId = base
    const okEid = Boolean(
      eid &&
      rb &&
      recordContainsToken(rb, eid) &&
      (entryReferencesToken(xfer, eid) ||
        entryReferencesToken(ctrl, eid) ||
        recordContainsToken(recOf(h, 'transferRecord'), eid)),
    )
    if (!okEid) delete out.entityId
  } else if (mode === 'dual_org_cache_bleed') {
    const bled = recOf(h, 'bledAccess'),
      prime = tenantOf(entryOf(h, 'primeAction')) ?? tenantOf(entryOf(h, 'baselineDeniedControl'))
    const { responseTenants: markers, tenantsClipped } = dimOf(entryOf(h, 'bledAccess')),
      upDims = cited.filter(e => e && e.exchangeId !== bled?.id).map(dimOf)
    if (prime) out.primeTenantId = prime
    const foreign = [...markers].filter(m => m !== prime)
    // A clipped bled body is unread, never opaque; a clipped upstream may name a second tenant unseen.
    const target =
      foreign.length === 1
        ? foreign[0]
        : tenantsClipped
          ? undefined
          : resolveOpaqueDualCacheBleedTarget({
              bled,
              primeTenant: prime,
              bledMarkers: markers,
              actor,
              citedUpstreamMarkers: upDims.some(d => d.tenantsClipped)
                ? null
                : upDims.map(d => d.responseTenants),
              hostKnownTenants: known,
            })
    if (target) out.targetTenantId = target
    if (bled) {
      if (target && markers.has(normLow(target))) out.observedTenantId = target
      else if (markers.size > 0) out.observedTenantId = [...markers][0]
      const rawTarget = pickMinToken(raw, 'targetRecordId')
      if (rawTarget && recordContainsToken(bled, rawTarget)) out.targetRecordId = rawTarget
    }
  } else if (mode === 'batch_partial_authz') {
    const bRec = recOf(h, 'batchRequest'),
      bE = entryOf(h, 'batchRequest'),
      ctrl = entryOf(h, 'singleForeignControlDenied'),
      mutRb = recOf(h, 'postMutationReadback'),
      own = tenantOf(bE) ?? tenantOf(ctrl)
    if (own) out.ownTenantId = own
    // recall-c8f4727227: a control key any other recorded exchange carried may replay that exchange's cached refusal.
    const others = [...idx.entriesById.values()].filter(e => e.exchangeId !== ctrl?.exchangeId),
      controlKey = controlIdempotencyKeyOf(
        ctrl?.step.requestHeaders,
        bE?.step.requestHeaders,
        others.map(e => e.step.requestHeaders),
      )
    if (controlKey) out.controlIdempotencyKey = controlKey
    // BH46: a capability-handle arm is issued by the host-resolved actor who minted the handle.
    const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_HANDLE_RE),
      issuers = [ctrl, bE].flatMap(e =>
        e && actorOfEntry(e)?.trim().startsWith('cap:') && resolveEntryActor(capIdx, e)
          ? [[e.exchangeId, resolveEntryActor(capIdx, e)] as const]
          : [],
      )
    if (issuers.length > 0) out.capabilityIssuers = Object.fromEntries(issuers)
    // recall-8e8794fb00: the shared token search reads the target and a JSON body; a declared form body names ids too.
    const sendsId = (e: HEntry, id: string): boolean =>
      entryReferencesToken(e, id) || formBodyNamesId(e.step, id)
    if (Array.isArray(raw.requestedIds) && bE)
      out.requestedIds = raw.requestedIds.flatMap(x => {
        const s = typeof x === 'string' && x.length <= 128 ? x.trim() : ''
        return s.length >= MIN_TOKEN_LEN && sendsId(bE, s) ? [s] : []
      })
    let fid = typeof out.foreignRecordId === 'string' ? out.foreignRecordId : ''
    const cHasReq = ctrl && (ctrl.step.pathAndQuery || reqPlane(ctrl).recorded)
    if (cHasReq && fid && !sendsId(ctrl, fid)) {
      delete out.foreignRecordId
      fid = ''
    }
    const findRec = (j: unknown, b?: string) => findNonErrorBatchRecord(j, b, fid),
      matched = bRec && fid && !isHydratedStub(bRec) ? findRec(bRec.json, bRec.body) : null
    out.returnedForeignIds = matched ? [fid] : []
    out.foreignDataObserved = Boolean(matched)
    const rbE = entryOf(h, 'postMutationReadback'),
      sliceFp = batchRecordSliceFp(fid, out.ownRecordId, bE)
    // BH38: delta on the foreign record slice itself, bound to a mutating batch; presence alone never persists.
    const mutOk = mutRb && rbE && bE && fid && stepMutatesState(bE.step) && !isHydratedStub(mutRb),
      isDelta = mutOk && isBoundReadbackDelta(rbE, bE, idx.entriesById, sliceFp)
    if (mutRb) out.foreignMutationPersisted = Boolean(isDelta)
    // R3-05 (QA-14E6205D7): top-level markers outrank nested refs; own/entitled veto across views;
    // fail-closed request anti-reflection; pre-batch baseline corroboration on mutating deltas.
    const rMap = actor?.rolesByTenant,
      hasEnt = (t: string) => !!rMap && hasOwn(rMap, t) && ROLE_RANK[rMap[t]!] >= ROLE_RANK.member
    type RecView = { markers: string[]; all: ReadonlySet<string>; vetoed: boolean }
    const emptyView: RecView = { markers: [], all: new Set(), vetoed: false }
    const recView = (e: HEntry | undefined, r: StrRec | null): RecView => {
      if (!e || !r) return emptyView
      const top = Object.fromEntries(Object.entries(r).filter(([, v]) => typeof v === 'string')),
        topScan = scanTenantMarkers(top, '', true),
        tM = topScan.markers,
        { markers: m, walk } = tM.size ? topScan : scanTenantMarkers(r, '', true)
      // An own marker past a walk ceiling is unseen, never absent: a clipped record holds the veto.
      if (
        walk.kind === 'budget_exhausted' ||
        (own && m.has(own)) ||
        (m.size > 1 && [...m].some(hasEnt))
      )
        return { markers: [], all: m, vetoed: true }
      const refl = reflectedRequestTokensOf(e)
      switch (refl.kind) {
        case 'unreadable':
          return { markers: [], all: m, vetoed: false }
        case 'complete': {
          const v = { ...e, step: { ...e.step, json: tM.size ? top : r, body: '' } }
          const ms = [...markersOf(v)].filter(t => !refl.tokens.has(t))
          return { markers: ms, all: m, vetoed: false }
        }
        default:
          return assertNeverReflection(refl)
      }
    }
    const rbViews = new Map<string, RecView>(),
      rbFp = (e: HEntry) =>
        sliceFp(e) === null
          ? null
          : (rbViews.set(e.exchangeId, recView(e, findRec(e.step.json, e.step.body))), e.exchangeId)
    const preT = isDelta ? preProbeBaselineFingerprints(rbE, bE, idx.entriesById, rbFp) : null,
      bViews = (preT?.targetBaselines ?? []).flatMap(id =>
        id ? [rbViews.get(id) ?? emptyView] : [],
      ),
      rbV = preT && bViews.length ? (rbViews.get(preT.rbFp) ?? emptyView) : emptyView,
      mV = recView(bE, matched),
      views = preT && bViews.length ? [mV, rbV, ...bViews] : [mV]
    const bSets = bViews.map(v => new Set(v.markers)),
      corrob = (ms: readonly string[]) =>
        bSets.length ? ms.filter(t => bSets.every(s => s.has(t))) : ms,
      entSeen = new Set(views.flatMap(v => [...v.all].filter(hasEnt)))
    const rFor = views.some(v => v.vetoed)
      ? new Set<string>()
      : new Set([...corrob(mV.markers), ...(bSets.length ? corrob(rbV.markers) : [])])
    const rawFor = normLow(pickStr(raw, 'foreignTenantId', 128))
    if (entSeen.size === 0 || [...rFor].every(t => entSeen.has(t))) {
      if (rFor.size === 1) out.foreignTenantId = [...rFor][0]
      else if (rawFor && rFor.has(rawFor)) out.foreignTenantId = rawFor
    }
  }
}

function isRaceActionCausallyBound(
  entry: HEntry,
  cited: readonly HEntry[],
  baseTs: number | null,
  finTs: number | null,
): boolean {
  const batch = entry.raceBatchId?.trim() ?? ''
  if (cited.length === 0) return false
  if (batch && cited.some(c => c.raceBatchId?.trim() === batch)) return true
  const caps = new Set(cited.flatMap(c => [...(c.emittedCapabilities ?? [])]))
  const ents = new Set(cited.map(c => normLow(c.entityId)).filter(Boolean)),
    keys = new Set(cited.map(actorRouteKey).filter(Boolean))
  if (
    (entry.consumedCapabilities ?? []).some(c => caps.has(c)) ||
    (entry.entityId?.trim() && ents.has(normLow(entry.entityId)))
  )
    return true
  const k = actorRouteKey(entry),
    ts = isFiniteTs(entry.timestampMs) ? entry.timestampMs : null
  return Boolean(
    k &&
    keys.has(k) &&
    baseTs !== null &&
    finTs !== null &&
    ts !== null &&
    ts >= baseTs &&
    ts <= finTs,
  )
}
export function selectAutoEconomicActions(params: {
  econCtx: EconomicAutoHydrateContext
  entriesById: EntryMap
  toRecord: (e: HEntry) => HRec
}): HRec[] {
  const { econCtx, entriesById, toRecord } = params
  const isMutProbe = (e: HEntry): boolean =>
    e.step.arm === 'probe' && isRealMut(e) && isPosTs(e.timestampMs)
  const isOkMutProbe = (e: HEntry): boolean => isMutProbe(e) && is2xx(e.step.status)
  const cited = mapIds(econCtx.citedExchangeIds ?? [], entriesById)
  let acts = mapIds(econCtx.termHopExchangeIds, entriesById).filter(isOkMutProbe)
  if (acts.length === 0 && cited.length > 0) {
    const allMut = cited.filter(isOkMutProbe),
      raced = allMut.filter(isRaceOpEntry)
    acts = raced.length > 0 ? raced : allMut
  }
  const batchIds = new Set(
    acts.map(e => e.raceBatchId?.trim()).filter((b): b is string => Boolean(b)),
  )
  if (batchIds.size > 0) {
    const expanded = byId(acts, e => e.exchangeId)
    for (const e of entriesById.values())
      if (batchIds.has(e.raceBatchId?.trim() ?? '') && isMutProbe(e)) expanded.set(e.exchangeId, e)
    acts = [...expanded.values()].sort(compareChronoAsc)
  } else if (acts.length === 0 && cited.length > 0) {
    const bound = [...entriesById.values()]
      .filter(
        e => isRaceOpEntry(e) && isMutProbe(e) && isRaceActionCausallyBound(e, cited, null, null),
      )
      .sort(compareChronoAsc)
    if (bound.some(isOkMutProbe)) acts = bound
  }
  return acts.map(toRecord)
}
export function resolveEconomicActionRecords(params: {
  rawActRecs: readonly HRec[]
  entriesById: EntryMap
  citedExchangeIds?: readonly string[]
  baseRec?: HRec
  finRec?: HRec
}): HRec[] {
  const { entriesById } = params,
    citedSet = params.citedExchangeIds?.length ? new Set(params.citedExchangeIds) : null
  const cited = citedSet ? mapIds([...citedSet], entriesById) : []
  const baseTs = isFiniteTs(params.baseRec?.timestampMs) ? params.baseRec!.timestampMs : null
  const finTs = isFiniteTs(params.finRec?.timestampMs) ? params.finRec!.timestampMs : null
  const seen = new Set<string>(),
    out: HRec[] = []
  for (const a of params.rawActRecs) {
    if (seen.has(a.id)) continue
    seen.add(a.id)
    const e = entriesById.get(a.id)
    if (e && (e.step.arm !== 'probe' || isHostPseudoOpEntry(e))) continue
    if (
      citedSet &&
      !citedSet.has(a.id) &&
      !(
        e &&
        isRaceOpEntry(e) &&
        stepMutatesState(e.step) &&
        isRaceActionCausallyBound(e, cited, baseTs, finTs)
      )
    )
      continue
    out.push(a)
  }
  return filterEconomicActionRecords(out, entriesById)
}
export function isControlDeniedAction(
  entry: HEntry,
  preChainControlIds: readonly string[] | undefined,
  entriesById: EntryMap,
): boolean {
  if (entry.step.arm !== 'probe' || !stepMutatesState(entry.step) || !preChainControlIds?.length)
    return false
  const fam = routeFamily(entryRoute(entry)),
    sig = hasSignatureCarrier(entry, true),
    tenants = hostKnownTenants(entriesById.values())
  if (!fam) return false
  return preChainControlIds.some(cid => {
    const c = entriesById.get(cid)
    return Boolean(
      c &&
      isChronoBeforeEntry(c, entry) &&
      (sig || c.step.status === 403) &&
      routeFamily(entryRoute(c)) === fam &&
      // BH56/BH62: the same request (principal, object, operation, body, tenant selectors), never a family sibling
      deniedControlBindsAction(c, entry, tenants),
    )
  })
}
const CREDIT_KEYS = keyVars(
  'credited deposited deposit_amount deposit credit amount amount_cents delta',
)
const CREDIT_KEY_SET: ReadonlySet<string> = new Set(CREDIT_KEYS)
function requestCredit(req: unknown, seen = new Set<number>()): number | undefined {
  if (req != null && typeof req !== 'object') return NaN
  // QA-4C9322568-FLUSH2: a credit past the walk ceiling is unread, never "no credit" (an under-count confirms)
  const walk = walkJsonBounded(
    req,
    leafVisitor(() => undefined, {
      onEntry: (k, v) => {
        if (!CREDIT_KEY_SET.has(k.toLowerCase())) return 'descend'
        seen.add(typeof v === 'number' && Number.isFinite(v) ? v : NaN)
        return 'skip'
      },
    }),
  )
  if (walk.kind === 'budget_exhausted') return NaN
  return seen.size === 1 ? [...seen][0] : seen.size > 0 ? NaN : undefined // BH35: unread / ambiguous: NaN
}
/**
 * QA-B5CBADA71 n13: the credit a response echoes at the shallowest depth naming a credit key. A credit-keyed number
 * binds; a credit-keyed container binds its own unique credit-keyed value (`requestCredit`), so `{deposit: {amount}}`
 * is read in its own scope and a sibling's (or a nested sub-object's) `fee.amount` never stands in. A flag
 * (`deposited: true`, a word) names no amount. Several distinct values at that depth, a numeric string, a list or an
 * unread container is NaN. c60-81b2cc5c18: a walk stopped by the node or depth ceiling is NaN too (a partial level may
 * hide a conflicting credit); `undefined` only when the whole tree was walked and names no credit key.
 * `deep` marks a credit first named below depth 4, where an unrelated amount is likelier: see `authorizedCreditTotal`.
 */
type EchoedCredit = { readonly amt: number | undefined; readonly deep: boolean }
function echoedCredit(json: unknown): EchoedCredit {
  if (json == null || typeof json !== 'object') return { amt: undefined, deep: false }
  let level: unknown[] = [json],
    nodes = 1
  for (let depth = 0; depth < KERNEL_JSON_WALK_MAX_DEPTH && level.length > 0; depth++) {
    const hits = new Set<number>(),
      next: unknown[] = []
    for (const node of level) {
      if (!node || typeof node !== 'object') continue
      for (const [k, v] of Array.isArray(node)
        ? node.map(x => ['', x] as const)
        : Object.entries(node)) {
        if (nodes >= KERNEL_JSON_WALK_MAX_NODES) return { amt: NaN, deep: false }
        nodes += 1
        if (!CREDIT_KEY_SET.has(k.toLowerCase())) {
          if (v !== null && typeof v === 'object') next.push(v)
        } else if (typeof v === 'number') hits.add(Number.isFinite(v) ? v : NaN)
        else if (v && typeof v === 'object') {
          // R3-05 review: the container's OWN credit-keyed leaf binds, never a nested scope's (`deposit: {fee: {amount}}`)
          const r = Array.isArray(v) ? NaN : (requestCredit(v) ?? NaN)
          hits.add(
            Object.entries(v).some(([ck, cv]) => CREDIT_KEY_SET.has(ck.toLowerCase()) && cv === r)
              ? r
              : NaN,
          )
        } else if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)))
          hits.add(NaN)
      }
    }
    if (hits.size > 0) return { amt: hits.size === 1 ? [...hits][0] : NaN, deep: depth > 4 }
    level = next
  }
  return { amt: level.length > 0 ? NaN : undefined, deep: false }
}
const NEG_AMOUNT_KEYS: ReadonlySet<string> = keyVarSet(
  'amount amount_cents delta credit credited debit deposit deposited deposit_amount withdraw withdrawal ' +
    'withdraw_amount transfer_amount quantity qty price total',
)
const ENTITY_SCOPE_KEY_RE =
  /^(?:tenant|org|organization|workspace|owner|user|actor|merchant|account|wallet|customer|member|session|request|trace|correlation|idempotency)[_-]?id$/i
/** Positive witness (QA-4C9322568-FLUSH2): tampering licenses operands, so an unseen (exhausted) request is no witness. */
function hasNegativeRequestAmount(node: unknown): boolean {
  if (!node || typeof node !== 'object') return false
  const walk = walkJsonLeavesBounded(
    node,
    l => NEG_AMOUNT_KEYS.has(l.key.toLowerCase()) && typeof l.value === 'number' && l.value < 0,
  )
  return walk.kind === 'ok' && walk.value
}
/** QA-55351BC6B prosecutor 9: the one id-keyed leaf (depth <= 2) the response echoes; `undefined` when it echoes none or
 * two distinct ones (a credit's own id beside a shared parent / currency id is no proof which one names the credit). */
function serverEchoedEntityId(e: HEntry): string | undefined {
  if (repeatsJsonKey(e.step.body)) return undefined // qa-05ed: a repeated key echoes no single id
  const ids = new Set<string>()
  const walk = (node: unknown, depth: number): void => {
    if (depth > 2 || !isPlainRec(node)) return
    for (const [k, v] of Object.entries(node)) {
      if (
        (k === 'id' || /(?:Id|_id)$/.test(k)) &&
        !ENTITY_SCOPE_KEY_RE.test(k) &&
        (typeof v === 'string' || typeof v === 'number')
      ) {
        const s = String(v).trim().toLowerCase()
        if (s.length >= 2) ids.add(s)
      }
    }
    for (const v of Object.values(node)) walk(v, depth + 1)
  }
  walk(e.step.json, 0)
  return ids.size === 1 ? [...ids][0] : undefined
}
/**
 * QA-B5CBADA71 n12: the request names an amount the credit vocabulary may not read: a numeric (or numeric-string) leaf in
 * its decoded body or query, an opaque body, or a plane the bounded walk / query decoder cannot read (fail closed).
 */
function namesAnAmount(step: HEntry['step'], req: unknown): boolean {
  const numeric = (v: unknown): boolean =>
    typeof v === 'number' ||
    (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v)))
  if (typeof req === 'string' && req.trim() !== '') return true
  const body = walkJsonLeavesBounded(req, l => numeric(l.value))
  const query = queryValues(step.pathAndQuery ?? '')
  return (
    body.kind !== 'ok' || body.value || query === null || [...query.values()].flat().some(numeric)
  )
}
/**
 * QA-55351BC6B n5: a mutation's credit stays authorized unless the server's own wire outcome refused it. A 2xx, a
 * redirect (PRG), a 5xx, a 1xx or a missing status may have committed the credit, so it is counted (an over-count only
 * withholds a confirmation; dropping a committed credit mints value from a legitimate one). Auth denials, not-found,
 * refusals, throttles, unclassified 4xx and login bounces refused the write.
 */
function creditMayCommit(e: HEntry): boolean {
  if (!isMayMut(e)) return false // veto polarity: an `unknown` write may have committed a credit
  const o: TypedOutcome = foldStatus(e.step.status)
  switch (o.kind) {
    case 'ok':
    case 'error':
      return true
    case 'redirect':
      return o.redirect !== 'auth_sink'
    case 'ambiguous':
      return o.band !== 'client'
    case 'unauthenticated':
    case 'forbidden':
    case 'not_found':
    case 'refused':
    case 'throttled':
      return false
    default:
      return assertNeverOutcome(o)
  }
}
function assertNeverOutcome(o: never): never {
  throw new Error(`unhandled outcome: ${JSON.stringify(o)}`)
}
type CreditItem = { entry: HEntry; amt: number; echoed: boolean }
/**
 * `bound` is what the total is used for. `at_least_authorized`: the balance may rise this far, so a deep echo raises it
 * (an over-count only withholds a confirmation). `proven`: the cap a conserving control must stay within to license a
 * confirmation, so a deep echo, which may be an unrelated amount, never adds to it (fe69ed3fc4).
 */
function authorizedCreditTotal(
  entries: readonly HEntry[],
  all: EntryMap,
  bound: 'at_least_authorized' | 'proven',
  preCtrl?: readonly string[],
): { total: number; keyOf: (e: HEntry) => string | null; unread: readonly HEntry[] } {
  const authCaps = new Set(
    [...all.values()].map(e => actorOfEntry(e)?.trim() ?? '').filter(a => a.startsWith('cap:')),
  )
  const parent = new Map<string, string>()
  const find = (x: string): string => {
    let r = x
    while (parent.get(r) !== undefined && parent.get(r) !== r) r = parent.get(r)!
    return r
  }
  for (const e of entries)
    if (isOkMutation(e))
      for (const c of e.emittedCapabilities ?? []) if (c && !authCaps.has(c)) parent.set(c, c)
  // R3-05 review (QA-55351BC6B): only a committed (2xx) mutation links lineage; a refused / 5xx / redirect request carrying
  // two handles never bridges two credits into one lifecycle maximum (it would shrink the authorized total).
  for (const e of entries)
    if (isOkMutation(e)) {
      const caps = [...(e.consumedCapabilities ?? []), ...(e.emittedCapabilities ?? [])].filter(c =>
        parent.has(c),
      )
      for (const c of caps.slice(1)) parent.set(find(c), find(caps[0]!))
    }
  const keyOf = (e: HEntry): string | null => {
    const cap = [...(e.emittedCapabilities ?? []), ...(e.consumedCapabilities ?? [])].find(c =>
      parent.has(c),
    )
    if (cap) return `cap:${find(cap)}`
    const id = serverEchoedEntityId(e)
    return id ? `ent:${id}` : null
  }
  const buckets = new Map<string, CreditItem[]>(),
    unread: HEntry[] = []
  for (const e of entries) {
    if (!creditMayCommit(e) || isControlDeniedAction(e, preCtrl, all)) continue
    if (isInternalTransferRequest(reqJsonOf(e))) continue
    // QA-B5CBADA71 n12/n13: the echo binds through `echoedCredit` (a credit-keyed container is read, never skipped for a
    // sibling's amount). A request naming an amount under no credit key is `unread`, never "no credit" (the caller decides
    // which licenses may stand beside it); a request naming no amount at all authorizes no credit.
    const req = reqFields(e.step), // pair only in decoded form: internal transfer or external top-up, unattested
      echo = echoedCredit(e.step.json),
      echoedAmt = repeatsJsonKey(e.step.body) ? NaN : echo.deep ? undefined : echo.amt, // qa-05ed: two echoes = unread
      asked = echoedAmt ?? requestCredit(req),
      named = asked === undefined && namesAnAmount(e.step, req),
      // c60-81b2cc5c18: a deep echo (`edges[0].node.fee.amount`) never lowers or explains away what the request names
      ceiling = echo.deep && !named ? Math.max(echo.amt ?? NaN, asked ?? 0) : asked,
      // R3-05 review: an unreadable (NaN) deep echo is unread under either bound, so it never licenses as `proven`
      deepAmt = bound === 'at_least_authorized' || Number.isNaN(ceiling) ? ceiling : asked,
      amt = isInternalTransferRequest(req) ? NaN : deepAmt
    if (amt === undefined && named) unread.push(e)
    if (amt === undefined || amt <= 0) continue
    const key = keyOf(e) ?? `ex:${e.exchangeId}`,
      items = buckets.get(key) ?? []
    buckets.set(key, [...items, { entry: e, amt, echoed: echoedAmt !== undefined }])
  }
  let total = 0
  for (const [key, items] of buckets) {
    // QA-55351BC6B (promoted id collision, item 9): only host capability lineage (`cap:`) proves one lifecycle. A
    // response-echoed id (`ent:`) never does, even minted-then-addressed: a later credit addressing the minted id (a
    // top-up / re-credit of the same object) is wire-identical to a capture of it, so echoed-id buckets always sum.
    const lifecycle =
      key.startsWith('cap:') && new Set(items.map(it => methodRouteFam(it.entry))).size >= 2
    total +=
      lifecycle && items.every(it => it.echoed)
        ? Math.max(...items.map(it => it.amt))
        : sumNums(items.map(it => it.amt))
  }
  return { total, keyOf, unread }
}
/**
 * `a` completed strictly before `b` was sent (`host-order.ts`): recorded host spans order a spanned pair (a straddle,
 * overlap or tie never orders); a wholly untimed pair orders only on distinct host clock stamps (an equal millisecond
 * is no order); a mixed or malformed pair never orders.
 */
const spanBefore = (a: HEntry, b: HEntry): boolean => {
  const [x, y] = [clockArmOf(a), clockArmOf(b)]
  return (
    strictlyBeforeByHostOrder(x, y, legacyClockBefore) &&
    !strictlyBeforeByHostOrder(y, x, legacyClockBefore)
  )
}
export function deriveBalanceConservationOperands(params: {
  baseRec?: HRec
  finRec?: HRec
  actRecs: readonly HRec[]
  entriesById: EntryMap
  preChainControlExchangeIds?: readonly string[]
  tolerance: number
  toRecord: (e: HEntry) => HRec
}): { ok: boolean; authorizedDeposits: number; reason: string } {
  const {
    baseRec,
    finRec,
    entriesById: all,
    preChainControlExchangeIds: preCtrl,
    tolerance: tol,
  } = params
  const bE = baseRec ? all.get(baseRec.id) : undefined,
    fE = finRec ? all.get(finRec.id) : undefined
  // C60 / QA-B5CBADA71 n5: a credit leaves the window only when the sealed host order and the host spans both place it
  // on one side: it completed before the baseline read was sent, or was sent after the final read completed. A
  // straddling, overlapping or millisecond-tied credit stays in (completion stamps alone never place it outside).
  const hv = sealHost([...all.values()]),
    hw = { open: refIn(hv, bE?.exchangeId ?? null), close: refIn(hv, fE?.exchangeId ?? null) }
  const inWin = (e: HEntry): boolean => {
    const x = refIn(hv, e.exchangeId),
      p = x && (hw.open || !bE) && (hw.close || !fE) ? hv!.placeIn(x, hw) : 'unplaced'
    const clk = bE && spanBefore(e, bE) ? 'before' : fE && spanBefore(fE, e) ? 'after' : 'inside'
    return p === 'unplaced' ? clk === 'inside' : p !== clk || p === 'inside'
  }
  const actions = mapIds(
      params.actRecs.map(a => a.id),
      all,
    ),
    win = byId(actions, e => e.exchangeId)
  for (const e of all.values())
    if (
      e.exchangeId !== baseRec?.id &&
      e.exchangeId !== finRec?.id &&
      creditMayCommit(e) &&
      inWin(e)
    )
      win.set(e.exchangeId, e)
  const {
    total: authDep,
    keyOf,
    unread,
  } = authorizedCreditTotal([...win.values()], all, 'at_least_authorized', preCtrl)
  const probeMut = actions.filter(e => e.step.arm === 'probe' && isRealMut(e)),
    probeOk = probeMut.filter(e => is2xx(e.step.status)).sort(compareChronoAsc)
  const bound = bE !== undefined && ctlRead(bE, fE) // BH61: every license reads one account
  const done = (reason: string, ok = bound) => ({ ok, authorizedDeposits: authDep, reason })
  if (Number.isNaN(authDep)) return done('unexplained_credit_amount', false) // BH35: unreadable credit (NaN)
  // QA-55351BC6B n5: an in-window mutation the wire never settled (no status, 1xx / 3xx / 5xx: neither a 2xx credit nor a
  // 4xx refusal) may have committed a credit the total cannot count: fail closed, never read its credit as 0.
  if (
    [...all.values()].some(
      e =>
        e.exchangeId !== baseRec?.id &&
        e.exchangeId !== finRec?.id &&
        isMayMut(e) &&
        !is2xx(e.step.status) &&
        !outcomeIsClientRejection(foldStatus(e.step.status)) &&
        inWin(e),
    )
  )
    return done('uncertain_mutation_outcome', false)
  // QA-B5CBADA71 n12: an unread credit is never "no credit". Outside the cited actions and the control arm it is
  // unexplained. A license stands beside unread credits only when each is the credit it proves illegitimate: the forged
  // probe of a forged-credit license (`licensed(reason, e)`), the probe credits a verified conserving control proves
  // zero. A multiplicity license (it counts the accepted credits) never stands on one.
  const actIds = new Set(actions.map(e => e.exchangeId))
  const licensed = (reason: string, forged?: HEntry) =>
    unread.every(u => u === forged) ? done(reason) : done('unexplained_credit_amount', false)
  if (unread.some(e => !actIds.has(e.exchangeId) && e.step.arm !== 'control'))
    return done('unexplained_credit_amount', false)
  if (probeOk.length === 0) return done('no_mutating_probe_actions', false)
  // qa-05ed: a repeated-key baseline / final read is parser-ambiguous (a last-wins fold picks one balance): no account set
  if ([baseRec, finRec].some(r => repeatsJsonKey(r?.body)))
    return done('balance_account_set_unbound', false)
  const lr: unknown[] = [],
    snaps = [extractBalanceMap(baseRec, lr) ?? {}, extractBalanceMap(finRec, lr) ?? {}] as const
  const legs = [...win.values(), ...[...all.values()].filter(e => inWin(e) && isMayMut(e))]
  if (
    !legs.every(e => transferAccountsRead(e, reqFields(e.step), ...snaps)) ||
    !ledgerRowsRetained(parseRecJson(baseRec), parseRecJson(finRec), LEDGER_ARRAY_KEYS, !!lr.length)
  )
    return done('balance_account_set_unbound', false) // BH87: every transfer leg read (any status); every read keeps its rows
  // BH56: multiplicity is two or more ACCEPTED requests of one batch on one concrete request (one 2xx is serialized).
  const rg = new Map<string, number>()
  for (const e of probeOk) {
    const k = `${e.raceBatchId?.trim()}|${actorRouteKey(e)}|${concreteTarget(e.step)}`
    if (e.raceBatchId?.trim()) rg.set(k, (rg.get(k) ?? 0) + 1)
  }
  if ([...rg.values()].some(n => n >= 2)) return licensed('race_batch_multiplicity')
  const term = probeOk[probeOk.length - 1]!,
    termKey = keyOf(term),
    termRoute = methodRouteFam(term)
  if (
    termKey &&
    probeOk.filter(e => methodRouteFam(e) === termRoute && keyOf(e) === termKey).length >= 2
  )
    return licensed('duplicate_entity_credit_multiplicity')
  for (const e of probeOk) {
    if (isInternalTransferRequest(reqJsonOf(e))) return licensed('internal_transfer_minting', e)
    if (hasNegativeRequestAmount(reqFields(e.step))) return licensed('negative_amount_tampering', e)
    if (isControlDeniedAction(e, preCtrl, all)) return licensed('control_denied_forged_credit', e)
    if ((e.cryptoAttestations?.length ?? 0) > 0) return licensed('derived_crypto_forged_credit', e)
  }
  const rbFam = routeFamily(
    baseRec?.route ?? baseRec?.pathAndQuery ?? finRec?.route ?? finRec?.pathAndQuery,
  )
  if (rbFam && bE && ctlRead(bE, fE)) {
    const rbActor = normLow(baseRec?.actorId)
    const pKeys = new Set(probeOk.map(actorRouteKey).filter(Boolean)),
      entries = [...all.values()]
    const rbs = entries
      .filter(
        e =>
          is2xx(e.step.status) &&
          stepReadsState(e.step) &&
          isPosTs(e.timestampMs) &&
          routeFamily(entryRoute(e)) === rbFam &&
          ctlRead(e, fE) && // the final read's exact request, actor and scope
          (!rbActor || !normLow(actorOfEntry(e)) || normLow(actorOfEntry(e)) === rbActor),
      )
      .sort(compareChronoAsc)
    const bal = (e: HEntry, r = params.toRecord(e)): number | null =>
      repeatsJsonKey(r.body) ? null : sumBalance(extractBalanceMap(r)) // qa-05ed: a repeated key reads no balance
    const credit = (es: readonly HEntry[]): number => authorizedCreditTotal(es, all, 'proven').total
    for (const ctrl of entries) {
      if (
        actIds.has(ctrl.exchangeId) ||
        ctrl.step.arm !== 'control' ||
        !isOkMutation(ctrl) ||
        !isPosTs(ctrl.timestampMs)
      )
        continue
      if (
        !pKeys.has(actorRouteKey(ctrl)) ||
        unread.some(e => e !== ctrl && !actIds.has(e.exchangeId))
      )
        continue
      const before = [...rbs].reverse().find(r => isChronoBeforeEntry(r, ctrl) && bal(r) !== null)
      const after = rbs.find(r => r !== before && isChronoBeforeEntry(ctrl, r) && bal(r) !== null)
      if (!before || !after) continue
      if (ctlBound([before, after], ctrl, entries, bal, tol, credit, actIds))
        return done('conserving_benign_control_verified')
    }
  }
  const bSum = sumBalance(extractBalanceMap(baseRec)),
    aSum = sumBalance(extractBalanceMap(finRec))
  if (bSum !== null && aSum !== null && aSum <= bSum + authDep + tol)
    return done('ledger_conserved_passthrough')
  return done('unproven_single_capture_without_multiplicity_or_conserving_control', false)
}
const isChronoBeforeEntry = (a: HEntry, b: HEntry): boolean =>
  isPosTs(a.timestampMs) && isPosTs(b.timestampMs) && hostBefore(sealHost([a, b]))(a, b)
export function resolveOpaqueDualCacheBleedTarget(params: {
  bled: HRec | undefined
  primeTenant: string | null
  bledMarkers: ReadonlySet<string>
  actor: { actorId: string; rolesByTenant: Readonly<Record<string, OptStr>> } | undefined
  /** `null`: a cited upstream scan clipped, so no upstream tenant is provably the only one. */
  citedUpstreamMarkers: readonly ReadonlySet<string>[] | null
  hostKnownTenants: ReadonlySet<string>
}): string | undefined {
  const { bled, actor } = params,
    body = typeof bled?.body === 'string' ? bled.body.trim() : ''
  if (
    !bled ||
    params.bledMarkers.size > 0 ||
    !actor ||
    bled.json !== undefined ||
    !body ||
    /^[\[{]/.test(body)
  )
    return undefined
  const roles = Object.entries(actor.rolesByTenant ?? {})
    .map(([t, r]) => [normLow(t), normalizeRole(r ?? undefined)] as const)
    .filter(([t, r]) => Boolean(t && r))
  if (
    new Set(roles.map(([t]) => t)).size < 2 ||
    !roles.some(([, r]) => r !== null && ROLE_RANK[r] >= ROLE_RANK.admin) ||
    !roles.some(([, r]) => r !== null && ROLE_RANK[r] < ROLE_RANK.admin)
  )
    return undefined
  const prime = normLow(params.primeTenant),
    upstream = new Set(
      (params.citedUpstreamMarkers ?? []).flatMap(ms => [...ms]).filter(m => m && m !== prime),
    )
  if (upstream.size === 1) return [...upstream][0]
  const inBody = [...params.hostKnownTenants].filter(
    t => t && t !== prime && containsExactTenantToken(body, t),
  )
  return inBody.length === 1 ? inBody[0] : undefined
}
export function extractCanonicalEntityTokens(entityId: string): string[] {
  const trimmed = entityId.trim()
  if (!trimmed) return []
  const tokens: string[] = [],
    seen = new Set<string>()
  const push = (t: string): void => {
    const n = normLow(t)
    if (n.length >= 2 && !seen.has(n)) {
      seen.add(n)
      tokens.push(n)
    }
  }
  if (trimmed.includes(':')) {
    const parts = trimmed.split(':')
    for (let i = 1; i < parts.length; i++) push(parts[i]!)
  } else push(trimmed)
  return tokens
}
export type StatePairOutcome<T> =
  | { ok: true; from: T; to: T; logicalFallback: boolean }
  | {
      ok: false
      reason: 'missing_from' | 'missing_to' | 'non_monotonic' | 'actor_discontinuity'
      missingSide?: 'from' | 'to'
    }
/**
 * The request anti-reflection set of one exchange (pmr-8150c50c03f7): the one input every caller shares. It reads every
 * parser reading of the request body, the raw wire text, and the decoded wire leaves (form / multipart / JSON copies a
 * reading folds away, e.g. the middle copy of a thrice-repeated JSON key or percent-encoded JSON in a form field).
 * `unreadable`: custody holds a body with no exact text, or the wire decoder cut it off (registered `WIRE_LEAVES` /
 * body ceilings), so no complete set exists and callers fail closed.
 */
export type ReflectedRequestTokens =
  | { readonly kind: 'complete'; readonly tokens: ReadonlySet<string> }
  | { readonly kind: 'unreadable' }
export function assertNeverReflection(r: never): never {
  throw new TypeError(`hydrate-4: unhandled reflected-token result ${JSON.stringify(r)}`)
}
const isReflWordChar = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) ||
  (c >= 0x41 && c <= 0x5a) ||
  (c >= 0x61 && c <= 0x7a) ||
  c === 0x5f ||
  c === 0x2e ||
  c === 0x3a ||
  c === 0x40 ||
  c === 0x2d
function pushWordTokens(raw: string, out: unknown[]): void {
  let start = -1
  for (let i = 0; i <= raw.length; i++) {
    const ok = i < raw.length && isReflWordChar(raw.charCodeAt(i))
    if (ok && start < 0) start = i
    else if (!ok && start >= 0) {
      if (i - start >= 2) out.push(raw.slice(start, i))
      start = -1
    }
  }
}
const hexDigit = (c: number): number =>
  c >= 0x30 && c <= 0x39
    ? c - 0x30
    : (c | 0x20) >= 0x61 && (c | 0x20) <= 0x66
      ? (c | 0x20) - 0x61 + 10
      : -1
function pushJsonStringLiterals(raw: string, out: unknown[]): void {
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) !== 0x22) continue
    let j = i + 1,
      run = j,
      buf = ''
    while (j < raw.length) {
      const c = raw.charCodeAt(j)
      if (c === 0x22) {
        out.push(buf + raw.slice(run, j))
        break
      }
      if (c !== 0x5c) {
        j++
        continue
      }
      buf += raw.slice(run, j)
      if (j + 1 >= raw.length) break
      const e = raw.charCodeAt(j + 1)
      if (e === 0x75 && j + 5 < raw.length) {
        const h0 = hexDigit(raw.charCodeAt(j + 2)),
          h1 = hexDigit(raw.charCodeAt(j + 3)),
          h2 = hexDigit(raw.charCodeAt(j + 4)),
          h3 = hexDigit(raw.charCodeAt(j + 5))
        if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
          buf += String.fromCharCode((h0 << 12) | (h1 << 8) | (h2 << 4) | h3)
          j += 6
          run = j
          continue
        }
      }
      buf +=
        e === 0x6e
          ? '\n'
          : e === 0x72
            ? '\r'
            : e === 0x74
              ? '\t'
              : e === 0x62
                ? '\b'
                : e === 0x66
                  ? '\f'
                  : raw[j + 1]!
      j += 2
      run = j
    }
    if (j >= raw.length) break
    i = j
  }
}
function pushLooseKvPairs(raw: string, sep: string, out: unknown[]): void {
  for (const seg of raw.split(sep)) {
    if (!seg) continue
    const eq = seg.indexOf('=')
    if (eq < 0) {
      const dec = tryDec(seg.replaceAll('+', ' ')).trim()
      if (dec) out.push(dec)
      continue
    }
    const k = tryDec(seg.slice(0, eq).replaceAll('+', ' ')).trim()
    const v = tryDec(seg.slice(eq + 1).replaceAll('+', ' ')).trim()
    if (k) out.push(k)
    if (v) out.push(v)
  }
}
/**
 * c60-24685bae2a: the wire decoder marks a JSON body that repeats a key `truncated` (a last-wins fold drops the shadowed
 * copy). Here every parser reading plus the raw text's literals and words are read (`readings.length > 1`), so that fold
 * alone is lossless: true only when re-walking the parsed document with the same headers hits no ceiling.
 */
function foldOnlyCut(
  bodyFormat: string,
  rp: { readonly text: string | null; readonly readings: readonly unknown[] },
  headers: NonNullable<WireLeafInput['headers']> | null,
): boolean {
  if (bodyFormat !== 'json' || !rp.text || rp.readings.length < 2 || !repeatsJsonKey(rp.text))
    return false
  const parsed = asJson(rp.text)
  return parsed !== undefined && !extractWireLeafSet({ json: parsed, headers }).truncated
}
export function reflectedRequestTokensOf(e: HEntry): ReflectedRequestTokens {
  const rp = reqPlane(e)
  if (rp.recorded && rp.text === null) return { kind: 'unreadable' }
  const ct = headerLookupCIStrict(e.step.requestHeaders, 'content-type')
  const wire =
    rp.text || e.step.requestHeaders
      ? extractWireLeafSet({
          body: rp.text,
          contentType: ct,
          headers: e.step.requestHeaders ?? null,
        })
      : null
  if (wire?.truncated && !foldOnlyCut(wire.bodyFormat, rp, e.step.requestHeaders ?? null))
    return { kind: 'unreadable' }
  const inputs: unknown[] = [...rp.readings]
  if (rp.text && rp.readings.length > 1) {
    inputs.push(rp.text)
    pushJsonStringLiterals(rp.text, inputs)
    pushWordTokens(rp.text, inputs)
  }
  if (wire) {
    for (const l of wire.leaves) {
      inputs.push(l.key, l.value)
      if (l.format === 'hdr') {
        for (const chunk of l.value.split(';')) {
          for (const part of chunk.split(',')) {
            const trimmed = part.trim()
            if (trimmed) inputs.push(trimmed)
          }
        }
      }
    }
    if (wire.bodyFormat === 'opaque' && rp.text) {
      if (rp.text.includes('=') || rp.text.includes('%')) pushLooseKvPairs(rp.text, '&', inputs)
      if (rp.text.includes('"')) pushJsonStringLiterals(rp.text, inputs)
      pushWordTokens(rp.text, inputs)
    }
  }
  return { kind: 'complete', tokens: collectReflectedRequestTokens(entryUrl(e).trim(), inputs) }
}
/**
 * Every token the request carries (URL param keys/values, hash, body keys/values/numbers, `[k]` bracket segments,
 * `k=v` / `k: v` fragments with quoted or unquoted keys, and JSON objects/arrays/strings nested in strings).
 * Anti-reflection filter, so it is uncapped (pmr-bdb79e9e654a): a clipped set would let a dropped request token pass as
 * a host-observed marker. Work is linear in the custody-bounded body; an explicit stack keeps deep nesting off the call
 * stack, and JSON-in-string nesting strictly shrinks string length (and doubles escaped quotes), so re-parse depth is
 * bounded and logarithmic.
 */
export function collectReflectedRequestTokens(
  rawUrl: string,
  reqs: readonly unknown[],
): Set<string> {
  const out = new Set<string>(),
    seen = new Set<object>(),
    stack: unknown[] = [...reqs]
  const addStr = (raw: string): void => {
    const s = normLow(raw)
    if (!s) return
    out.add(s)
    if (
      (s.startsWith('{') && s.endsWith('}')) ||
      (s.startsWith('[') && s.endsWith(']')) ||
      (s.length >= 2 && s.startsWith('"') && s.endsWith('"'))
    ) {
      if ((s.startsWith('{') && s.endsWith('}')) || (s.startsWith('[') && s.endsWith(']')))
        pushJsonStringLiterals(raw, stack)
      try {
        stack.push(JSON.parse(raw))
      } catch {
        // Not one JSON value: its raw text and `k=v` fragments below are still collected.
      }
    }
    if (raw.includes('%')) {
      const dec = tryDec(raw)
      if (dec !== raw && dec.length < raw.length) stack.push(dec)
    }
    for (let i = 0; (i = s.indexOf('[', i)) >= 0;) {
      const j = s.indexOf(']', i + 1)
      if (j < 0) break
      const next = s.indexOf('[', i + 1)
      if (next >= 0 && next < j) {
        i = next
        continue
      }
      let inner = s.slice(i + 1, j).trim()
      if (
        inner.length >= 2 &&
        ((inner.startsWith('"') && inner.endsWith('"')) ||
          (inner.startsWith("'") && inner.endsWith("'")))
      )
        inner = inner.slice(1, -1).trim()
      if (inner) out.add(inner)
      i = j + 1
    }
    for (const m of s.matchAll(
      /(?:^|[\s,;&|({\["'])([a-z0-9._-]+)\]?["']?\s*[:=]\s*["']?([a-z0-9._:@-]+)["']?(?=$|[\s,;&|)}\]"'])/gi,
    )) {
      if (m[1] && m[1].length >= 2) out.add(m[1].toLowerCase())
      if (m[2] && m[2].length >= 2) out.add(m[2].toLowerCase())
    }
  }
  if (rawUrl) {
    const qIdx = rawUrl.indexOf('?'),
      hIdx = rawUrl.indexOf('#')
    const pathEnd = qIdx >= 0 ? qIdx : hIdx >= 0 ? hIdx : rawUrl.length
    const pathPart = rawUrl.slice(0, pathEnd)
    if (pathPart.includes(';')) {
      for (const seg of pathPart.split('/')) {
        const sc = seg.indexOf(';')
        if (sc >= 0) pushLooseKvPairs(seg.slice(sc + 1), ';', stack)
      }
    }
    const query =
      qIdx >= 0 ? rawUrl.slice(qIdx + 1, hIdx >= 0 && hIdx > qIdx ? hIdx : undefined) : ''
    const hash = hIdx >= 0 ? rawUrl.slice(hIdx + 1) : ''
    for (const s of [query, hash.includes('=') ? hash : ''])
      if (s)
        for (const [k, v] of new URLSearchParams(s).entries()) {
          if (k.trim()) addStr(k)
          if (v.trim()) addStr(v)
        }
    if (hash && !hash.includes('=')) addStr(tryDec(hash))
  }
  while (stack.length) {
    const node = stack.pop()
    if (typeof node === 'string') addStr(node)
    else if (typeof node === 'number' && Number.isFinite(node)) out.add(String(node))
    else if (node && typeof node === 'object' && !seen.has(node)) {
      seen.add(node)
      if (Array.isArray(node)) for (const x of node) stack.push(x)
      else
        for (const [k, v] of Object.entries(node as StrRec)) {
          addStr(k)
          stack.push(v)
        }
    }
  }
  return out
}
export function collectUrlParamTokens(rawUrl: string, out: Set<string>): void {
  const qIdx = rawUrl.indexOf('?'),
    hIdx = rawUrl.indexOf('#')
  const query = qIdx >= 0 ? rawUrl.slice(qIdx + 1, hIdx >= 0 && hIdx > qIdx ? hIdx : undefined) : ''
  const hash = hIdx >= 0 ? rawUrl.slice(hIdx + 1) : ''
  for (const s of [query, hash.includes('=') ? hash : ''])
    if (s) for (const v of new URLSearchParams(s).values()) if (v.trim()) out.add(v.trim())
}
