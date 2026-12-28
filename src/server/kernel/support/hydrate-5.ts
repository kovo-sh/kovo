import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { boundedCanonicalJson, leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { rbPair, refundOn } from './econ-binding.ts'
import { reqJsonOf, reqPlane } from './transcript-host-view.ts'
import { baselineDiscountOf, baselineSettlement } from './observed-baseline.ts'
import { windowRefunds } from './refund-mint.ts'
import { canonicalNonAuthQuery, cleanExactPath } from './request-target-canon.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { observedFiniteNonNeg } from './typed-baseline.ts'
import { isReadMethod, stepReadsState } from '../../oracle-invariants.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'
import {
  buildTerminalClassContractMap,
  resolveTerminalContractKind,
  type OracleTerminalContractKind,
} from '../../oracle-spec.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import {
  concreteTarget,
  evaluateJsonPathNumber,
  scanTenantMarkers,
  normalizeGuardPath,
  normalizeTerminalVulnClass,
  type TenantMarkerScan,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import {
  type HEntry,
  TENANT_SCOPE_KEY_RE,
  normLow,
  ENTITY_ID_KEY_RE,
  entryUrl,
  stripQHash,
  TENANT_COLL_RE,
  cleanPathSeg,
  type StrRec,
  hasOwn,
  BARE_HANDLE_RE,
  STRUCT_EID_SEG_RE,
  tenantRouteOwnerSegRe,
  STORAGE_PATH_OWNER_RE,
  isGenericStorageSeg,
  type HRec,
  isPosTs,
  mapIds,
  isEntryStub,
  type HIndex,
  type EconomicAutoHydrateContext,
  sumNums,
  up,
  type OptStr,
  entryRoute,
  actorOfEntry,
  isFiniteTs,
  isNamedAct,
  parentCapsOf,
  wordSet,
  tryDec,
} from './hydrate-1.ts'
import {
  pickFiniteNonNeg,
  hydrateRecordArrayField,
  toOracleRecord,
  isPlainRec,
  isRecObj,
  hasEntryBody,
  lookupOracleRecord,
  findConflictingOracleInputKeys,
  normalizeV8OracleInputKeys,
  parseRecJson,
  discountScopedThreshold,
  findNumericField,
  eitherNum,
  pickStr,
  hydrateRecordValue,
  splitPathAndParams,
  SECRET_LEAF_KEY_RE,
  leavesOf,
  headerLookupCIStrict,
} from './hydrate-2.ts'
import {
  type HCtx,
  rolesOf,
  ECON_ROLES,
  recOf,
  resolveEconomicEquation,
  SCOPED_CTL,
  hydrateTemporal,
  hydrateCryptoScope,
  hydrateParserCache,
  type EconOpCtx,
  ECON_KEYS,
  holdsPaid,
  paidCeilingInCents,
  refundTotalReader,
  refundAmountsInCents,
  requestedRefund,
  responseRefundTotal,
  extractBalanceMap,
  chargedAndSettled,
  isMayMut,
  isRealMut,
  isRaceOpEntry,
  SERIAL_STATUS,
} from './hydrate-3.ts'
import {
  selectAutoEconomicActions,
  resolveEconomicActionRecords,
  hydrateDualTenant,
  deriveBalanceConservationOperands,
  type StatePairOutcome,
  extractCanonicalEntityTokens,
  assertNeverReflection,
  collectReflectedRequestTokens,
  collectUrlParamTokens,
  reflectedRequestTokensOf,
} from './hydrate-4.ts'
import {
  clockArmOf,
  legacyClockBefore,
  strictlyBeforeByHostOrder,
  withinExclusiveHostWindow,
  type ClockArm,
} from './host-order.ts'
export { collectUrlParamTokens }
export {
  canonicalNonAuthQuery,
  cleanExactPath,
  matchesNormalizedDotSegmentPath,
} from './request-target-canon.ts'

/** Strict host clock order of an untimed pair (an equal millisecond is no order). */
const clockStrictlyBefore = (a: ClockArm, b: ClockArm): boolean =>
  legacyClockBefore(a, b) && !legacyClockBefore(b, a)

/**
 * R3-05 polarity split for an unreadable request (no complete anti-reflection set):
 * - `credit` (a minted id supports a verdict): a response id may be a client echo, so it mints nothing.
 * - `reject` (a minted id rejects, e.g. same-principal create flows): only its URL path is reflected, so every
 *   unechoed response id may be server-minted. Both folds move an unreadable request toward REJECT.
 */
type MintFold = 'credit' | 'reject'
const collectMintedEntityIds = (entries: Iterable<HEntry>, fold: MintFold): ReadonlySet<string> => {
  const out = new Set<string>()
  const walk = (n: unknown, d: number, refl: ReadonlySet<string>): void => {
    if (d > 4 || !n || typeof n !== 'object' || out.size > 512) return
    for (const [k, v] of Array.isArray(n)
      ? n.slice(0, 32).map(x => ['', x] as const)
      : Object.entries(n)) {
      if (TENANT_SCOPE_KEY_RE.test(k)) continue
      if (typeof v === 'string') {
        const nv = normLow(v)
        if (ENTITY_ID_KEY_RE.test(k) && nv.length >= 4 && !refl.has(nv)) out.add(nv)
      } else walk(v, d + 1, refl)
    }
  }
  for (const e of entries) {
    if (e.step.arm === 'control' || !is2xx(e.step.status) || stepReadsState(e.step)) continue
    const rawUrl = entryUrl(e).trim(),
      rawPath = stripQHash(rawUrl)
    if (TENANT_COLL_RE.test(rawPath)) continue
    const rr = reflectedRequestTokensOf(e),
      refl = new Set<string>(rawPath.split('/').flatMap(s => (s ? [cleanPathSeg(s)] : [])))
    switch (rr.kind) {
      case 'unreadable':
        if (fold === 'credit') continue
        if (fold !== 'reject') return assertNeverReflection(fold)
        for (const t of collectReflectedRequestTokens(rawUrl, [])) refl.add(t)
        break
      case 'complete':
        for (const t of rr.tokens) refl.add(t)
        break
      default:
        assertNeverReflection(rr)
    }
    walk(e.step.json, 0, refl)
  }
  return out
}
/** Server-minted ids as verdict credit: an unreadable request mints nothing. */
export const collectServerMintedEntityIds = (entries: Iterable<HEntry>): ReadonlySet<string> =>
  collectMintedEntityIds(entries, 'credit')
/** Possibly server-minted ids as a rejection reason: an unreadable request reflects only its URL path. */
export const collectPossiblyMintedEntityIds = (entries: Iterable<HEntry>): ReadonlySet<string> =>
  collectMintedEntityIds(entries, 'reject')
/**
 * QA-7D9F4030B `Unreadable | Clipped | Markers`: an unreadable request, or a response scan past a walk ceiling, is never
 * an empty or a whole tenant set (fold per polarity). `clipped` keeps the markers it saw as veto evidence only.
 */
export type HostTargetMarkers =
  | { readonly kind: 'unreadable'; readonly pathMarkers: ReadonlySet<string> }
  | { readonly kind: 'clipped'; readonly seenMarkers: ReadonlySet<string> }
  | { readonly kind: 'markers'; readonly markers: ReadonlySet<string> }
/** Credit / resolution fold: every marker, or `null` when the request is unreadable or the response scan clipped. */
export function readableHostMarkers(m: HostTargetMarkers): ReadonlySet<string> | null {
  switch (m.kind) {
    case 'markers':
      return m.markers
    case 'unreadable':
    case 'clipped':
      return null
    default:
      return assertNeverReflection(m)
  }
}
export function extractHostTargetMarkers<T extends HEntry>(
  entry: T,
  knownTenants: ReadonlySet<string>,
  entryScanOf?: (e: T) => TenantMarkerScan,
  mintedEntityIds?: ReadonlySet<string>,
  tenantAliases?: Readonly<Record<string, string>>,
): HostTargetMarkers {
  const rawUrl = entryUrl(entry).trim(),
    rawPath = stripQHash(rawUrl),
    normPath = normalizeGuardPath(rawUrl),
    pathMarkers = new Set<string>()
  const canon = (t: string): string =>
    tenantAliases && hasOwn(tenantAliases, t) ? tenantAliases[t]! : t
  const addPath = (raw: string, allowUnknown: boolean, storageOwner = false): void => {
    const n = cleanPathSeg(raw)
    if (!n) return
    const isKnown = knownTenants.has(n) || Boolean(tenantAliases && hasOwn(tenantAliases, n))
    const okUnk =
      allowUnknown &&
      !BARE_HANDLE_RE.test(n) &&
      !STRUCT_EID_SEG_RE.test(n) &&
      !(storageOwner && mintedEntityIds?.has(n))
    if (isKnown || okUnk) pathMarkers.add(canon(n))
  }
  for (const m of normPath.matchAll(tenantRouteOwnerSegRe())) addPath(m[1]!, true)
  for (const m of normPath.matchAll(STORAGE_PATH_OWNER_RE))
    if (!isGenericStorageSeg(m[1]!)) addPath(m[1]!, true, true)
  if (knownTenants.size > 0 || tenantAliases) {
    for (const s of normPath.split('/')) if (s) addPath(s, false)
    for (const s of rawPath.split('/')) if (s) addPath(s, false)
  }
  // R3-05: an unreadable request's response markers are unknowable; only its path markers survive, as a typed branch.
  const rr = reflectedRequestTokensOf(entry)
  if (rr.kind === 'unreadable') return { kind: 'unreadable', pathMarkers }
  if (rr.kind !== 'complete') return assertNeverReflection(rr)
  const rawRefl = rr.tokens
  const reflected = tenantAliases ? new Set([...rawRefl, ...[...rawRefl].map(canon)]) : rawRefl
  const own = scanTenantMarkers(entry.step.json, entry.step.body)
  let clipped = own.walk.kind === 'budget_exhausted'
  const resp = new Set<string>([...own.markers].map(canon))
  if (
    resp.size === 0 &&
    entry.step.json === undefined &&
    typeof entry.step.body === 'string' &&
    entry.step.body.trim() &&
    entryScanOf
  ) {
    const text = entryScanOf(entry)
    clipped ||= text.walk.kind === 'budget_exhausted'
    for (const rawT of text.markers) {
      const t = canon(rawT)
      if (!reflected.has(t) || pathMarkers.has(t)) resp.add(t)
    }
  }
  const out = new Set<string>(pathMarkers)
  for (const t of resp) if (!reflected.has(t) || pathMarkers.has(t)) out.add(t)
  return clipped ? { kind: 'clipped', seenMarkers: out } : { kind: 'markers', markers: out }
}

function hydrateEconomic(h: HCtx): void {
  const { out, raw, idx, fallbackSig, econCtx } = h
  rolesOf(h, ECON_ROLES)
  const tol = pickFiniteNonNeg(hasOwn(raw, 'tolerance') ? raw.tolerance : undefined)
  if (tol !== undefined && tol <= 1) out.tolerance = tol
  const explicitActions = hydrateRecordArrayField(
    out,
    raw,
    'actions',
    ['actionExchangeIds', 'actionsExchangeIds', 'actionExchangeId'],
    idx,
    fallbackSig,
  )
  if (econCtx) {
    if (!explicitActions) {
      const auto = selectAutoEconomicActions({
        econCtx,
        entriesById: idx.entriesById,
        toRecord: e => toOracleRecord(e, fallbackSig),
      })
      if (auto.length > 0) out.actions = auto
    }
    const acts = Array.isArray(out.actions)
      ? (out.actions as unknown[]).filter((a): a is HRec => isRecObj(a) && isPosTs(a.timestampMs))
      : []
    const actIds = new Set(acts.map(a => a.id)),
      minTs = acts.length > 0 ? Math.min(...acts.map(a => a.timestampMs)) : null
    const maxTs = acts.length > 0 ? Math.max(...acts.map(a => a.timestampMs)) : null
    const readOk = (e: HEntry): boolean =>
      !actIds.has(e.exchangeId) &&
      is2xx(e.step.status) &&
      isPosTs(e.timestampMs) &&
      stepReadsState(e.step)
    if (!h.explicit.has('baselineReadback')) {
      const base = mapIds(
        [...econCtx.preChainControlExchangeIds, ...(econCtx.citedExchangeIds ?? [])],
        idx.entriesById,
      ).find(e => readOk(e) && (minTs === null || e.timestampMs! <= minTs))
      if (base) out.baselineReadback = toOracleRecord(base, fallbackSig)
    }
    if (!h.explicit.has('finalReadback')) {
      const baseId = recOf(h, 'baselineReadback')?.id
      const fin = mapIds(
        [...econCtx.postChainReadbackExchangeIds, ...[...econCtx.termHopExchangeIds].reverse()],
        idx.entriesById,
      ).find(
        e =>
          readOk(e) &&
          e.exchangeId !== baseId &&
          (maxTs === null || e.timestampMs! >= maxTs) &&
          hasEntryBody(e) &&
          !isEntryStub(e),
      )
      if (fin) out.finalReadback = toOracleRecord(fin, fallbackSig)
    }
  }
  const baseRec = recOf(h, 'baselineReadback'),
    finRec = recOf(h, 'finalReadback'),
    rawActs = Array.isArray(out.actions) ? (out.actions as unknown[]) : null
  const badAct = Boolean(
    rawActs?.some(a => !isRecObj(a) || !lookupOracleRecord(a.id, idx, fallbackSig)),
  )
  const actRecs = resolveEconomicActionRecords({
    rawActRecs: rawActs ? rawActs.filter(isRecObj) : [],
    entriesById: idx.entriesById,
    ...(econCtx?.citedExchangeIds === undefined
      ? {}
      : { citedExchangeIds: econCtx.citedExchangeIds }),
    ...(baseRec === undefined ? {} : { baseRec }),
    ...(finRec === undefined ? {} : { finRec }),
  })
  if (rawActs && !badAct) out.actions = actRecs
  const eq = resolveEconomicEquation(raw, baseRec, finRec)
  if (eq) out.equation = eq
  hydrateEconomicOperands(out, raw, eq, { baseRec, finRec, actRecs, idx, fallbackSig, econCtx })
}

export function hydrateV8OracleInput(
  family: V8OracleFamily,
  rawInput: StrRec,
  idx: HIndex,
  fallbackSig: string,
  econCtx?: EconomicAutoHydrateContext,
): StrRec {
  const out: StrRec = {}
  if (findConflictingOracleInputKeys(rawInput).length > 0) return out
  const raw = normalizeV8OracleInputKeys(rawInput),
    explicit = new Set<string>()
  const h: HCtx = { out, raw, idx, fallbackSig, econCtx, explicit }
  // SE-53-09: host-declared control scope read by `extractV8KernelStageContext` (pre-chain + cited
  // control arms); only these families route scoped controls through `assertLegitimateControl`.
  if (SCOPED_CTL.has(family)) out.controlScope = { econCtx, exchangeIds: rawInput.exchangeIds }
  if (family === 'dual_tenant_abac') hydrateDualTenant(h)
  else if (family === 'temporal_revocation') hydrateTemporal(h)
  else if (family === 'cryptographic_scope_replay') hydrateCryptoScope(h)
  else if (family === 'parser_cache_differential') hydrateParserCache(h)
  else if (family === 'economic_conservation') hydrateEconomic(h)
  return out
}

/** Every token a request sent, its path segments included; `null` when it has no complete reading. */
const sentTokensOf = (e: HEntry | undefined): ReadonlySet<string> | null => {
  const rr = e && reflectedRequestTokensOf(e)
  return e && rr?.kind === 'complete'
    ? new Set([...rr.tokens, ...stripQHash(entryUrl(e).trim()).split('/').map(cleanPathSeg)])
    : null
}

/**
 * R3-05 review of pmr-9801cf717d1d: both reads show the same values under every paid key, in any order. the ceiling folds
 * them to one amount, so a steady `latest_payment: { paid_cents }` would hide an order's own paid amount that moved,
 * also one it cannot read (`'100.00 USD'`, `{ amount_cents }`). A boolean `paid` flag is no amount.
 */
const samePaidShown = (a: unknown, b: unknown): boolean => {
  const shownIn = (root: unknown): readonly string[] | null => {
    const shown: string[] = []
    let whole = true
    const onEntry = (k: string, v: unknown): 'descend' => {
      if (typeof v !== 'boolean' && ECON_KEYS.paid.includes(k.toLowerCase())) {
        const value = boundedCanonicalJson(v)
        if (value.kind === 'ok') shown.push(value.value)
        else whole = false
      }
      return 'descend'
    }
    const walk = walkJsonBounded(
      root,
      leafVisitor(() => undefined, { onEntry }),
    )
    return whole && walk.kind === 'complete' ? shown.sort() : null
  }
  const [x, y] = [shownIn(a), shownIn(b)]
  return x !== null && y !== null && x.length === y.length && x.every((v, i) => v === y[i])
}

/**
 * R3-05 review of pmr-9801cf717d1d: the record showing the cumulative refund `total` holds a paid amount itself, or in its
 * tender rows, and shows all of the paid ceiling. The paid amount of one nested payment need not be all the order was paid,
 * so it never bounds that total.
 */
const ownsPaidCeiling = (root: unknown, total: number | undefined, paid: number): boolean => {
  let owned = false
  const onObjectEnd = (o: StrRec): void => {
    const entries = Object.entries(o)
    if (!entries.some(([k, v]) => v === total && ECON_KEYS.refundedCents.includes(k.toLowerCase())))
      return
    const ownPaid =
      holdsPaid(o) ||
      entries.some(([, v]) => Array.isArray(v) && v.some(row => isPlainRec(row) && holdsPaid(row)))
    if (ownPaid && paidCeilingInCents(o)?.amount === paid) owned = true
  }
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onObjectEnd }),
  )
  return owned && walk.kind === 'complete'
}

function hydrateEconomicOperands(
  out: StrRec,
  rawInput: StrRec,
  eq: string | undefined,
  c: EconOpCtx,
): void {
  const baseJson = parseRecJson(c.baseRec),
    finJson = parseRecJson(c.finRec),
    K = ECON_KEYS
  const rawProp = (k: string): unknown => (hasOwn(rawInput, k) ? rawInput[k] : undefined)
  const harder = (k: string, h: number, lower: boolean, r = pickFiniteNonNeg(rawProp(k))): number =>
    r !== undefined && (lower ? r < h : r > h) ? r : h
  // BH61: over_refund operands come only from a baseline and final read of one object and scope
  if (eq === 'over_refund' && rbPair(c)) {
    // R3-05 / n14, c60-c2a9b0e7b3: every tender sums, twins only raise, and a read that cannot be read binds nothing
    const basePaid = paidCeilingInCents(baseJson),
      finPaid = paidCeilingInCents(finJson),
      hostPaid =
        basePaid && finPaid && (basePaid.holdsPaid || finPaid.holdsPaid)
          ? Math.max(basePaid.amount, finPaid.amount)
          : undefined,
      refActs = c.actRecs.filter(a => is2xx(a.status) && !isReadMethod(a.method)),
      totals = refundTotalReader(baseJson, finJson)
    // QA-55351BC6B n2: an unread baseline refund is unknown (never 0), so a cumulative final total is no window delta;
    // R3-05: a negative baseline refund or a repeated-key baseline/final read (parser-ambiguous) fails closed
    const repeated = [c.baseRec, c.finRec].some(r => repeatsJsonKey(r?.body))
    if (!totals || repeated || (totals.baseline ?? 0) < 0) return
    // pmr-9801cf717d1d: a cumulative total meets the paid ceiling only when both reads show the same paid amount. One
    // that moved may be net of refunds, so the ceiling already lacks what was refunded before the window.
    const paidSteady =
        hostPaid !== undefined &&
        ownsPaidCeiling(baseJson, totals.baseline, hostPaid) &&
        ownsPaidCeiling(finJson, totals.final, hostPaid) &&
        basePaid?.amount === hostPaid &&
        finPaid?.amount === hostPaid &&
        samePaidShown(baseJson, finJson),
      hostFinRef = totals.final,
      baseRef = observedFiniteNonNeg(totals.baseline, 'baseline_refund_unobserved'),
      // A total within the ceiling is conserved whether or not an amount moved (a wallet `balance`); it never confirms.
      withinPaid = hostPaid !== undefined && hostFinRef !== undefined && hostFinRef <= hostPaid,
      finTotal = baseRef.kind === 'observed' && (paidSteady || withinPaid) ? hostFinRef : undefined
    // qa-05ed: a refund response repeating a JSON key folds last-wins (`"amount":100,"amount":1000`), so it binds none
    const actsSealed = !refActs.some(a => repeatsJsonKey(a.body))
    const answers = refActs.map(parseRecJson),
      requested = refActs.map(a => requestedRefund(c.idx.entriesById.get(a.id))),
      amounts = refundAmountsInCents(answers, requested, totals, finTotal, finJson)
    const responses = refActs.map((a, i) => ({
      amount: refundOn(c, a, amounts[i]),
      runningTotal: responseRefundTotal(answers[i]),
      response: answers[i],
      sent: sentTokensOf(c.idx.entriesById.get(a.id)),
    }))
    // c60-6d2c7e45e1: without an observed refund total, several responses sum only as distinct server-minted refunds
    const derived = windowRefunds(responses, { hostFinRef, finTotal }, baseJson, K)
    if (hostPaid !== undefined) out.paidAmount = harder('paidAmount', hostPaid, false)
    if (baseRef.kind === 'observed')
      out.baselineRefunded = harder('baselineRefunded', baseRef.value, false)
    const rr = rawProp('refundedAmounts')
    const rawRefs =
      Array.isArray(rr) && rr.length > 0 && rr.every(n => pickFiniteNonNeg(n) !== undefined)
        ? (rr as number[])
        : undefined
    // c60-23d9a73d48: when the window's refunds are exactly the growth of the order's own total in cents, that total also
    // counts what was refunded before the window.
    const explained =
      derived !== undefined &&
      baseRef.kind === 'observed' &&
      finTotal !== undefined &&
      sumNums(derived) === finTotal - baseRef.value
    if (derived?.length && actsSealed)
      out.refundedAmounts =
        rawRefs && sumNums(rawRefs) < sumNums(derived) ? rawRefs : explained ? [finTotal] : derived
  } else if (eq === 'balance_minting') {
    // c60-7b2d4de90b: a repeated-key baseline / final read is parser-ambiguous (a last-wins fold picks one balance)
    if ([c.baseRec, c.finRec].some(r => repeatsJsonKey(r?.body))) return
    const hostBefore = extractBalanceMap(c.baseRec),
      hostAfter = extractBalanceMap(c.finRec)
    if (!hostBefore || !hostAfter) return
    out.balancesBefore = hostBefore
    out.balancesAfter = hostAfter
    const preCtrl = c.econCtx?.preChainControlExchangeIds
    const res = deriveBalanceConservationOperands({
      ...(c.baseRec === undefined ? {} : { baseRec: c.baseRec }),
      ...(c.finRec === undefined ? {} : { finRec: c.finRec }),
      actRecs: c.actRecs,
      entriesById: c.idx.entriesById,
      ...(preCtrl === undefined ? {} : { preChainControlExchangeIds: preCtrl }),
      tolerance: typeof out.tolerance === 'number' ? out.tolerance : 1e-6,
      toRecord: e => toOracleRecord(e, c.fallbackSig),
    })
    if (res.ok) {
      out.authorizedDeposits = res.authorizedDeposits
      out.authorizedWithdrawals = 0
    } else out.conservationBreakRejectedReason = res.reason
  } else if (eq === 'underpaid_fulfillment') {
    // c60-7b2d4de90b: a repeated-key final order read has two charged / settled readings, so it binds no operand
    if (repeatsJsonKey(c.finRec?.body)) return
    out.baselineSettlement = baselineSettlement(baseJson, K, c.baseRec?.body) // QA-6BADE8AAD
    const rec = chargedAndSettled(finJson) // BH46: operands and state come from the one final order record
    if (rec) out.paidAmount = harder('paidAmount', rec.paid, false)
    if (rec) out.fulfilledValue = harder('fulfilledValue', rec.total, true)
    if (rec?.state) out.fulfillmentState = rec.state
  } else if (eq === 'ineligible_discount') {
    // qa-caab-d: a repeated-key baseline / final read is parser-ambiguous (last-wins total / subtotal), binds no operand
    if ([c.baseRec, c.finRec].some(r => repeatsJsonKey(r?.body))) return
    for (const [field, v] of [
      ['subtotalAmount', eitherNum(K.subtotal, finJson, baseJson)],
      ['requiredThreshold', discountScopedThreshold(finJson, K.discount, K.threshold)],
      ['discountApplied', findNumericField(finJson, K.discount)],
      ['finalTotalPaid', findNumericField(finJson, K.total)],
      ['baselineDiscount', baselineDiscountOf(baseJson, K.discount)],
    ] as const)
      if (v !== undefined) out[field] = v
  } else if (eq === 'quantity_conservation') {
    const sel = pickStr(rawInput, 'quantitySelector', 256)
    if (!sel || !c.baseRec || !c.finRec) return
    out.quantitySelector = sel
    const cb = hydrateRecordValue(
      rawProp('controlBaselineReadbackExchangeId') ?? rawProp('controlBaselineReadback'),
      c.idx,
      c.fallbackSig,
    )
    const cf = hydrateRecordValue(
      rawProp('controlFinalReadbackExchangeId') ?? rawProp('controlFinalReadback'),
      c.idx,
      c.fallbackSig,
    )
    // qa-caab-d: a repeated-key control read folds last-wins, so its quantity names no single control delta
    if (!isRecObj(cb) || !isRecObj(cf) || [cb, cf].some(r => repeatsJsonKey(r.body))) return
    if (cb.id === cf.id || cb.id === c.baseRec.id || cf.id === c.finRec.id) return
    const cbE = c.idx.entriesById.get(cb.id),
      cfE = c.idx.entriesById.get(cf.id),
      baseE = c.idx.entriesById.get(c.baseRec.id),
      finE = c.idx.entriesById.get(c.finRec.id)
    if (!cbE || !cfE || !baseE || !finE) return
    // FIX-QA-03AAD72E4-ORDER-PINS-BATCH1: the control and probe windows are ordered on host spans (`host-order.ts`),
    // never by one raw clock stamp: the control baseline completed before the control final read was sent, which
    // completed no later than the variant-probe baseline was sent, which completed before the variant-probe final read was sent.
    const [cbArm, cfArm, baseArm, finArm] = [
      clockArmOf(cbE),
      clockArmOf(cfE),
      clockArmOf(baseE),
      clockArmOf(finE),
    ]
    if (
      !strictlyBeforeByHostOrder(cbArm, cfArm, clockStrictlyBefore) ||
      !strictlyBeforeByHostOrder(cfArm, baseArm, legacyClockBefore) ||
      !strictlyBeforeByHostOrder(baseArm, finArm, clockStrictlyBefore)
    )
      return
    const recPath = (r: HRec, p = cleanExactPath(r.route ?? r.pathAndQuery)): string =>
        p && `${p} ${concreteTarget(r)}`, // raw path AND normalized target (no alias sibling)
      basePath = recPath(c.baseRec),
      baseAct = normLow(c.baseRec.actorId)
    if (
      cbE.step.arm !== 'control' ||
      cfE.step.arm !== 'control' ||
      !is2xx(cb.status) ||
      !is2xx(cf.status) ||
      !stepReadsState(cbE.step) ||
      !stepReadsState(cfE.step)
    )
      return
    if (
      !basePath ||
      recPath(cb) !== basePath ||
      recPath(cf) !== basePath ||
      (baseAct && (normLow(cb.actorId) !== baseAct || normLow(cf.actorId) !== baseAct))
    )
      return
    // QA-36471066E n3: a serial control calibrates the probe only when it is the same operation, keyed from the sealed
    // entry: method, route, concrete path, canonical non-auth query, actor and every request-body parser reading. A
    // recorded body with no readable text binds no key (`null`), so the control fails closed.
    const keyOf = (e: HEntry | undefined): string | null => {
      if (!e) return null
      const rp = reqPlane(e)
      if (rp.recorded && rp.text === null) return null
      return JSON.stringify([
        up(e.step.method),
        cleanExactPath(entryRoute(e)),
        cleanExactPath(entryUrl(e)),
        canonicalNonAuthQuery(entryUrl(e)),
        normLow(actorOfEntry(e)),
        rp.readings,
      ])
    }
    const actKeysOrNull = c.actRecs.map(a => keyOf(c.idx.entriesById.get(a.id)))
    if (actKeysOrNull.some(k => k === null)) return
    const actKeys = actKeysOrNull as string[],
      actKeySet = new Set(actKeys)
    // Conservative window inclusion: every real mutation not provably outside the control window counts. Only a
    // mutation whose span completed before the control baseline was sent, or sent after the control final read
    // completed, is excluded; an untimed, malformed or straddling mutation stays in and fails `okSerial` unless
    // it lies strictly inside `(cb, cf)` and is pairwise serial with every other admitted control mutation.
    const outsideWindow = (e: HEntry): boolean => {
      const arm = clockArmOf(e)
      return (
        strictlyBeforeByHostOrder(arm, cbArm, clockStrictlyBefore) ||
        strictlyBeforeByHostOrder(cfArm, arm, clockStrictlyBefore)
      )
    }
    const inWinMut = [...c.idx.entriesById.values()].filter(e => isMayMut(e) && !outsideWindow(e))
    const okSerial = (e: HEntry): boolean =>
      isRealMut(e) && // credit: an in-window `unknown` effect is no calibrated serial write
      e.step.arm === 'control' &&
      !isRaceOpEntry(e) &&
      SERIAL_STATUS.has(e.step.status ?? 0) &&
      withinExclusiveHostWindow(cbArm, clockArmOf(e), cfArm, clockStrictlyBefore) &&
      actKeySet.has(keyOf(e) ?? '')
    if (actKeys.length === 0 || inWinMut.length === 0 || !inWinMut.every(okSerial)) return
    const inWinArms = inWinMut.map(clockArmOf)
    if (
      inWinArms.some((a, i) =>
        inWinArms.some(
          (b, j) =>
            j > i &&
            !strictlyBeforeByHostOrder(a, b, clockStrictlyBefore) &&
            !strictlyBeforeByHostOrder(b, a, clockStrictlyBefore),
        ),
      )
    )
      return
    const serial = inWinMut.map(e => keyOf(e)),
      serialOk = inWinMut.filter(e => is2xx(e.step.status)).length // 2xx = settled; 0 settled or 0 effect => no ceiling
    if (
      serial.length !== actKeys.length ||
      actKeys.some(k => serial.filter(x => x === k).length !== actKeys.filter(x => x === k).length)
    )
      return
    // R3-05 review: apply the same conservative host-order window check to the probe window [base, fin] so an uncited
    // or straddling mutation cannot inflate/deflate the probe delta, and cited actions cannot straddle base or fin.
    const actIds = new Set(c.actRecs.map(a => a.id))
    for (const a of c.actRecs) {
      const aE = c.idx.entriesById.get(a.id)
      if (!aE || !withinExclusiveHostWindow(baseArm, clockArmOf(aE), finArm, clockStrictlyBefore))
        return
    }
    const outsideProbeWindow = (e: HEntry): boolean => {
      const arm = clockArmOf(e)
      return (
        strictlyBeforeByHostOrder(arm, baseArm, clockStrictlyBefore) ||
        strictlyBeforeByHostOrder(finArm, arm, clockStrictlyBefore)
      )
    }
    if (
      [...c.idx.entriesById.values()].some(
        e => isMayMut(e) && !outsideProbeWindow(e) && !actIds.has(e.exchangeId),
      )
    )
      return
    const qb = evaluateJsonPathNumber(parseRecJson(cb), sel),
      qf = evaluateJsonPathNumber(parseRecJson(cf), sel)
    // c60-208b7a823d: a refused serial write bounds the quantity only as a state limit: a `409` (a `403`, `412` or `429`
    // refuses the caller, its precondition or its pace) that followed every accepted write, so it was hit at `qf`. It
    // bounds only a probe starting between `qb` and `qf`, where exceeding the control delta passes the refused quantity.
    // c60-b26309e105: a refusal carrying `Retry-After` is a passing lock or throttle, as in `conservation.ts` `settlement`.
    const refused = inWinMut.filter(e => !is2xx(e.step.status))
    if (refused.length > 0) {
      const qp = evaluateJsonPathNumber(baseJson, sel)
      const hitAtFinal = (r: HEntry): boolean => {
        const o = foldStatus(r.step.status)
        if (wireHeaderValues(r.step.responseHeaders).values.has('retry-after')) return false
        const notBefore = (e: HEntry): boolean =>
          is2xx(e.step.status) &&
          !strictlyBeforeByHostOrder(clockArmOf(e), clockArmOf(r), clockStrictlyBefore)
        return o.kind === 'refused' && o.refusal === 'conflict' && !inWinMut.some(notBefore)
      }
      if (qb === undefined || qf === undefined || qp === undefined) return
      if (qp < Math.min(qb, qf) || qp > Math.max(qb, qf) || !refused.every(hitAtFinal)) return
    }
    if (qb !== undefined && qf !== undefined && serialOk > 0 && qf !== qb) {
      out.controlDelta = qf - qb
      out.controlSuccessCount = serialOk
    }
  }
}

export function selectStateTransitionPair<T extends HEntry>(
  entityId: string,
  fromEntries: readonly T[],
  toEntries: readonly T[],
  dagDerivedCaps: ReadonlySet<string>,
  h: {
    actorOf: (e: T) => string | null
    probeTenantOf: (e: T) => string | null
    entryMatchesEntity: (e: T, eid: string) => boolean
    anonActorRe: RegExp
    resolveCapActor?: (cap: string) => string | null
  },
): StatePairOutcome<T> {
  const okTs = (e: T) => is2xx(e.step.status) && isFiniteTs(e.timestampMs)
  const litOf = (es: readonly T[]) => es.filter(e => okTs(e) && h.entryMatchesEntity(e, entityId))
  // QA-5F6F7F95E-N8: pairs order by host causal order (`host-order.ts`): the from-exchange completed before the
  // to-exchange was sent. A raw send-time order admits a straddle (`to` sent while `from` was still in flight, so it
  // could not have consumed `from`'s state); only a wholly untimed pair keeps the legacy clock-stamp rule.
  const monoOf = (fs: readonly T[], ts: readonly T[]) =>
    fs.flatMap(f =>
      ts
        .filter(t => strictlyBeforeByHostOrder(clockArmOf(f), clockArmOf(t), legacyClockBefore))
        .map(t => ({ from: f, to: t })),
    )
  const fromLit = litOf(fromEntries),
    toLit = litOf(toEntries)
  if (fromLit.length > 0 && toLit.length > 0) {
    const lit = monoOf(fromLit, toLit)[0]
    return lit
      ? { ok: true, from: lit.from, to: lit.to, logicalFallback: false }
      : { ok: false, reason: 'non_monotonic' }
  }
  const fromProbes = fromEntries.filter(e => e.step.arm === 'probe' && okTs(e)),
    toProbes = toEntries.filter(e => e.step.arm === 'probe' && okTs(e))
  if (fromLit.length === 0 && fromProbes.length === 0) return { ok: false, reason: 'missing_from' }
  if (toLit.length === 0 && toProbes.length === 0) return { ok: false, reason: 'missing_to' }
  const tokens = extractCanonicalEntityTokens(entityId)
  const tokMatch = (e: T): boolean => {
    const a = normLow(h.actorOf(e)),
      t1 = normLow(e.step.actor.tenant),
      t2 = h.probeTenantOf(e) ?? ''
    return tokens.some(tok => a === tok || t1 === tok || t2 === tok || h.entryMatchesEntity(e, tok))
  }
  const rank = (lit: readonly T[], probes: readonly T[]): readonly T[] =>
    lit.length > 0 ? lit : [...probes.filter(tokMatch), ...probes.filter(e => !tokMatch(e))]
  const monoPairs = monoOf(rank(fromLit, fromProbes), rank(toLit, toProbes))
  if (monoPairs.length === 0) return { ok: false, reason: 'non_monotonic' }
  const normAct = (e: T): string | null => {
    const a = normLow(h.actorOf(e))
    return isNamedAct(a, h.anonActorRe) ? a : null
  }
  const capsOf = (e: T): string[] => [
    ...parentCapsOf(e, h.actorOf(e)?.trim() ?? null),
    ...(e.cryptoAttestations ?? []).flatMap(x =>
      x.derivedCapabilityId ? [x.derivedCapabilityId] : [],
    ),
  ]
  const lineageActors = (e: T): Set<string> => {
    const out = new Set<string>(),
      direct = normAct(e)
    if (direct) out.add(direct)
    if (h.resolveCapActor) {
      for (const c of capsOf(e)) {
        const oa = normLow(h.resolveCapActor(c))
        if (isNamedAct(oa, h.anonActorRe)) out.add(oa)
      }
    }
    return out
  }
  const matched = monoPairs.find(({ from: f, to: t }) => {
    const fa = normAct(f),
      ta = normAct(t),
      fActors = lineageActors(f),
      tActors = lineageActors(t),
      fCapSet = new Set(capsOf(f)),
      tCaps = capsOf(t)
    const sameActor =
      fActors.size > 0 && tActors.size > 0
        ? [...fActors].some(a => tActors.has(a))
        : fa === null &&
          ta === null &&
          fActors.size === 0 &&
          tActors.size === 0 &&
          f.step.actor.auth === t.step.actor.auth
    return (
      sameActor ||
      tCaps.some(c => dagDerivedCaps.has(c)) ||
      (tCaps.some(c => fCapSet.has(c)) && (fActors.size === 0 || tActors.size === 0 || sameActor))
    )
  })
  return matched
    ? { ok: true, from: matched.from, to: matched.to, logicalFallback: true }
    : {
        ok: false,
        reason: 'actor_discontinuity',
        missingSide: fromLit.length === 0 ? 'from' : 'to',
      }
}

export type TerminalContractKind = OracleTerminalContractKind
export const TERMINAL_CLASS_CONTRACT: Readonly<Record<string, TerminalContractKind>> =
  buildTerminalClassContractMap()
const lookupTerminalContract = (k: string): TerminalContractKind | null =>
  (hasOwn(TERMINAL_CLASS_CONTRACT, k) ? TERMINAL_CLASS_CONTRACT[k]! : null) ??
  resolveTerminalContractKind(k)
export const resolveTerminalContract = (cls: string): TerminalContractKind | null => {
  const raw = normLow(cls),
    n = normalizeTerminalVulnClass(cls)
  return lookupTerminalContract(n) ?? (n !== raw ? lookupTerminalContract(raw) : null)
}
const CORR_HEADER_KEYS: ReadonlySet<string> = wordSet(
  'x-kovo-correlation x-correlation-id x-request-id',
)
export const isValidCid = (s: OptStr): s is string => {
  const t = s?.trim() ?? ''
  return t.length >= 6 && new Set(t).size >= 4 && !t.includes('[redacted')
}
export function entryMatchesEntity(entry: HEntry, entityId: string): boolean {
  const lid = normLow(entityId)
  if (!lid) return false
  if (normLow(entry.entityId) === lid || entry.correlationIds?.some(c => normLow(c) === lid))
    return true
  const { segs, params } = splitPathAndParams(entryUrl(entry))
  if (segs.some(s => s.toLowerCase() === lid || tryDec(s).toLowerCase() === lid)) return true
  if (params.some(([k, v]) => !SECRET_LEAF_KEY_RE.test(k) && normLow(v) === lid)) return true
  for (const leaf of leavesOf([reqJsonOf(entry), entry.step.json], true))
    if (leaf.toLowerCase() === lid) return true
  return false
}
export function entryMatchesCorrelation(entry: HEntry, correlationId: string): boolean {
  const cid = correlationId.trim()
  if (!isValidCid(cid)) return false
  if (entry.correlationIds?.includes(cid) || entry.entityId === cid) return true
  const { segs, params } = splitPathAndParams(entryUrl(entry))
  if (
    segs.includes(cid) ||
    params.some(([k, v]) => !SECRET_LEAF_KEY_RE.test(k) && v.trim() === cid)
  )
    return true
  for (const hdrs of [entry.step.requestHeaders, entry.step.responseHeaders]) {
    for (const hk of CORR_HEADER_KEYS) if (headerLookupCIStrict(hdrs, hk) === cid) return true
  }
  return leavesOf([reqJsonOf(entry), entry.step.json], true).has(cid)
}
export function entryCarriesRequestToken(entry: HEntry, token: string): boolean {
  const tok = token.trim()
  if (tok.length < 6) return false
  if (
    entry.correlationIds?.includes(tok) ||
    entry.entityId === tok ||
    entryUrl(entry).includes(tok)
  )
    return true
  for (const v of Object.values(entry.step.requestHeaders ?? {}))
    if (typeof v === 'string' && v.includes(tok)) return true
  return [...leavesOf(reqPlane(entry).readings)].some(l => l === tok || l.includes(tok))
}
export function sanitizeEmbeddedProofReceipt(pr: ProofReceipt): ProofReceipt {
  const { resourceTenant: _t, oracleEvents: _e, conservedBalance, ...rest } = pr
  const cb = conservedBalance
    ? {
        ...(conservedBalance.balanceField ? { balanceField: conservedBalance.balanceField } : {}),
        ...(conservedBalance.capField ? { capField: conservedBalance.capField } : {}),
      }
    : undefined
  return { ...rest, ...(cb && Object.keys(cb).length > 0 ? { conservedBalance: cb } : {}) }
}
export const V8_VALID_FAMILIES: readonly V8OracleFamily[] = [
  'dual_tenant_abac',
  'temporal_revocation',
  'economic_conservation',
  'cryptographic_scope_replay',
  'parser_cache_differential',
  'cross_surface_pivot',
]
export const V8_VALID_FAMILY_SET: ReadonlySet<string> = new Set(V8_VALID_FAMILIES),
  DAG_AB_DENY: ReadonlySet<number> = new Set([401, 403, 404, 409, 412, 422])
export const DAG_CAP_RE = /^cap:[A-Za-z0-9._:-]{1,180}$/,
  DAG_SHA256_RE = /^[0-9a-f]{64}$/
export const DAG_ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}|$)/,
  DAG_MAX_EDGES = 28
export const isValidCap = (c: OptStr): c is string => Boolean(c && DAG_CAP_RE.test(c))
