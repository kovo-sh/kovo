import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import { declaredBodyBytes, parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { observedCustodyText } from '../../core/http/body-observation.ts'
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { recordedBodyField } from '../../core/receipts/recorded-request-body.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'
import { exchangeAuthHeaderPredicate } from './request-credentials.ts'
import { sameEntryOperation } from './observed-operation.ts'
import { exchangeIsPostRedirectGet, foldStatus } from './typed-outcome.ts'
import { reqJsonOf, reqPlane, responseDigestText } from './transcript-host-view.ts'
import {
  orderedJsonReading,
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import {
  isCents,
  isIdSpelling,
  parseStrictAmount,
  readMoneyObject,
  settledOrderCeiling,
  type SettledCeilingKeys,
  type SettledOrderCeiling,
} from './settled-order-ceiling.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { restReadbackOnTarget } from './evidence-binding.ts'
import {
  sha256Hex,
  isBoundReadbackDelta,
  isReadbackOfNewlyCreatedEntity,
  readbackRefsTargetEntity,
  selectHostBoundCryptoTargetTenant,
} from '../invariants/crypto-forgery.ts'
import {
  canonicalDiffHeaders,
  custodyHeadersAgree,
  differentialBodiesBound,
  differentialSelectorsBound,
  exactTenants,
  hasDuplicateJsonKeyInRaw,
  completeBalanceMap,
  isClippedSnapshot,
  isLedgerPage,
  ledgerRows,
  mixedUnitRows,
  ownStringField,
  settledOrderOperands,
  uniqueBalance,
  type SettledOrderOperands,
} from './v8-family-evidence.ts'
import {
  isReadMethod,
  parseRoleMemberships,
  ROLE_RANK,
  routeFamily,
  stepMayMutate,
  stepMutatesState,
  stepReadsState,
} from '../../oracle-invariants.ts'
import {
  canonicalSignedResource,
  deriveRecordAuthzDimension,
  hasSubstantivePayload,
  hostKnownTenants,
  isMaskedReadPayload,
  resolveEntryIdentity,
  type HostAuthzDimension,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import {
  type HRec,
  type StrRec,
  hasOwn,
  FORBIDDEN_KEYS,
  words,
  roleKeys,
  normLow,
  DUAL_MODE_SET,
  PARSER_MODE_SET,
  DIFF_KIND_SET,
  CACHE_MODE_ALIASES,
  PIVOT_CTRL_SET,
  keyVars,
  ECON_EQ_SET,
  type HIndex,
  type EconomicAutoHydrateContext,
  type HEntry,
  type CapOriginIndex,
  CRED_KIND_SET,
  buildCapOriginIndex,
  collectHostKnownTenants,
  isEntryStub,
  SIG_HEADER_NAMES,
  mapIds,
  isPosTs,
  attDigest,
  IMPACT_KIND_SET,
  entryUrl,
  wordSet,
  keyVarSet,
  up,
  entryRoute,
  type EntryMap,
  actorOfEntry,
  hasAuthorityInTenant,
} from './hydrate-1.ts'
import {
  parseRecJson,
  isPlainRec,
  ACCT_ID_KEYS,
  SINGLE_ACCT_ID_KEYS,
  ITEM_BAL_KEYS,
  SINGLE_BAL_KEYS,
  findBfsField,
  DUAL_TRANSFER_ROLES,
  DUAL_BLEED_ROLES,
  DUAL_BATCH_ROLES,
  type V8OracleInferenceResult,
  findConflictingOracleInputKeys,
  normalizeV8OracleInputKeys,
  pickEnum,
  pickStr,
  eitherNum,
  findNumericField,
  hydrateRoleField,
  isRecObj,
  deriveHostSurface,
  extractRequestSigDigest,
  ANON_HANDLE_RE,
  resolveEntryActor,
  hasEntryBody,
  extractIssuedSigDigest,
  rawRequestBodyText,
  reqBodyOf,
  headerLookupCIStrict,
} from './hydrate-2.ts'

/**
 * R3-05 review of 25409e24bc28: a paid amount may be net of refunds (`{ amount_paid: 40, amount_refunded: 60 }`). For
 * `underpaid_fulfillment` money that went back was collected first, so every refund is added to the paid side. It is
 * added on top of the ceiling, never folded into it: a paid key inside a refund says nothing about the record around it,
 * whose total still counts (`gift_card: { total: 80, refunded: { paid_amount: 0 } }`).
 * Stated limit (recall): beside a gross paid amount the refund counts twice, which only ever refuses a claim.
 */
export const chargedAndSettled = (root: unknown): SettledOrderOperands | undefined => {
  const order = settledOrderOperands(root, ECON_KEYS, SETTLED_CEILING_KEYS)
  if (order === undefined) return undefined
  let refunded = 0,
    readable = true
  const onEntry = (k: string, v: unknown): 'descend' => {
    if (SETTLED_CEILING_KEYS.refunds.includes(k.toLowerCase())) {
      const back = settledOrderCeiling(v, UNDERPAID_CEILING)
      if (back === undefined) readable = false
      else refunded += back.amount
    }
    return 'descend'
  }
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onEntry }),
  )
  return readable && walk.kind === 'complete'
    ? { ...order, paid: order.paid + refunded }
    : undefined
}
/** `over_refund`: all that one read shows as paid, in cents; `undefined` when it cannot be read. */
export const paidCeilingInCents = (root: unknown): SettledOrderCeiling | undefined =>
  settledOrderCeiling(root, { equation: 'over_refund', keys: SETTLED_CEILING_KEYS })

export function extractBalanceMap(rec: HRec | undefined, ledgers: unknown[] = []) {
  // qa-05ed: a repeated-key read folds last-wins (one of two balances), so it reads no balance map (fail closed)
  const json = repeatsJsonKey(rec?.body) ? undefined : parseRecJson(rec)
  if (!json || typeof json !== 'object' || mixedUnitRows([json], LEDGER_CURRENCY_KEYS)) return // BH87
  const obj = json as StrRec
  for (const mapKey of ['balances', 'accounts', 'wallets']) {
    const sub = hasOwn(obj, mapKey) ? obj[mapKey] : undefined
    if (isPlainRec(sub)) return completeBalanceMap(sub) // BH87: a skipped account makes it no read
    if (Array.isArray(sub)) {
      if (sub.length === 0 || isClippedSnapshot(sub)) return undefined // never sum a row prefix
      const pairs = new Map<string, number>()
      for (const item of sub) {
        const acct = isPlainRec(item) ? ownStringField(item, ACCT_ID_KEYS) : undefined,
          bal = isPlainRec(item) ? uniqueBalance(item, ITEM_BAL_KEYS) : undefined
        if (!acct || FORBIDDEN_KEYS.has(acct) || bal === undefined || pairs.has(acct))
          return undefined
        pairs.set(acct, bal)
      }
      return Object.fromEntries(pairs)
    }
  }
  const single = uniqueBalance(json, SINGLE_BAL_KEYS)
  if (single === undefined) return (ledgers.push(json), extractLedgerBalanceMap(json)) // BH87: a ledger read
  const rawAcct = findBfsField(json, SINGLE_ACCT_ID_KEYS, acctKeyOf, false)
  if (rawAcct === null) return undefined // n6: an id no key can name never reads as the placeholder account
  return { [rawAcct && !FORBIDDEN_KEYS.has(rawAcct) ? rawAcct : 'default']: single }
}
/**
 * n6 (BH87): an account id as its balance-map key: a trimmed string, or a safe integer as `String(v)` (the key a transfer
 * leg binds); `undefined` for a blank string (no id); `null` for a present id no key can name (null, NaN, fraction,
 * unsafe integer the JSON parse may have merged, object), so distinct accounts never collapse into one placeholder key.
 */
const acctKeyOf = (v: unknown): string | null | undefined =>
  typeof v === 'string' ? v.trim() || undefined : Number.isSafeInteger(v) ? String(v) : null
/** A ledger row naming its own account (an account / wallet group key holding a nameable id). */
const rowNamesAcct = (row: StrRec): boolean =>
  Object.entries(row).some(
    ([k, v]) =>
      LEDGER_GROUP_KEYS.has(k.toLowerCase()) &&
      ACCT_ID_KEYS.includes(k.toLowerCase()) &&
      typeof acctKeyOf(v) === 'string',
  )

export const DUAL_ROLE_FIELDS = [
  ...DUAL_TRANSFER_ROLES,
  ...DUAL_BLEED_ROLES,
  ...DUAL_BATCH_ROLES,
  ['postMutationReadback'],
] as const
const TEMPORAL_ROLES = [
  ['preRevocationBaseline'],
  ['revocationEvent'],
  ['primaryDeniedCheck'],
  ['secondarySuccess'],
] as const
const CRYPTO_ROLES = [
  ['tamperedSignatureControl', 'tamperedControlExchangeId'],
  ['sourceValidIssuance', 'sourceIssuanceExchangeId'],
  ['replayedAcceptance', 'replayedExchangeId'],
] as const
const PARSER_DIFF_ROLES = [['differentialProbe']] as const
const CACHE_PRIMED_ROLES = [
  ['victimOrPrimeRequest', 'victimPrimeExchangeId'],
  ['attackerProbe'],
] as const
const PARSER_ROLES = [
  ['cleanControl'],
  ['postMutationReadback'],
  ...PARSER_DIFF_ROLES,
  ...CACHE_PRIMED_ROLES,
] as const
export const ECON_ROLES = [
  ['baselineReadback', 'baselineExchangeId'],
  ['finalReadback', 'finalExchangeId'],
] as const
const ECON_BAL_RAW_KEYS = words(
  'balancesBefore balancesAfter authorizedDeposits authorizedWithdrawals beforeBalance afterBalance initialBalance finalBalance',
)
const DUAL_TRANSFER_KEYS = roleKeys(DUAL_TRANSFER_ROLES),
  DUAL_BLEED_KEYS = roleKeys(DUAL_BLEED_ROLES),
  DUAL_BATCH_KEYS = roleKeys(DUAL_BATCH_ROLES)
const DUAL_INF_KEYS = [
  ...DUAL_TRANSFER_KEYS,
  ...DUAL_BLEED_KEYS,
  ...DUAL_BATCH_KEYS,
  ...words(
    'sourceTenantId destTenantId observedOwnerTenantId primeTenantId ownTenantId foreignTenantId ownRecordId foreignRecordId ' +
      'returnedForeignIds foreignDataObserved foreignMutationPersisted',
  ),
]
const TEMPORAL_INF_KEYS = [
  ...roleKeys(TEMPORAL_ROLES),
  ...words('credentialKind credentialHandle primarySurface secondarySurface elevatedRoleGranted'),
]
const ECON_INF_KEYS = [
  'equation',
  ...roleKeys(ECON_ROLES),
  ...ECON_BAL_RAW_KEYS,
  ...words(
    'actionExchangeIds actionsExchangeIds actionExchangeId paidAmount refundedAmounts baselineRefunded fulfilledValue fulfillmentState ' +
      'subtotalAmount requiredThreshold discountApplied finalTotalPaid raceRequests authorizedCap deltaObserved',
  ),
]
const CRYPTO_INF_KEYS = [
  ...roleKeys(CRYPTO_ROLES),
  ...words(
    'sourceScope targetScope sourceSignedResource targetSignedResource tamperedSignatureDigest signatureDigest replayedSignatureDigest',
  ),
]
const PDIFF_KEYS = [
  ...roleKeys(PARSER_DIFF_ROLES),
  ...words(
    'differentialKind differentialFeature impactKind canonicalValue variantValue canonicalRequest variantRequest smuggledRequest parserDiff',
  ),
]
const CPRIME_KEYS = [
  ...roleKeys(CACHE_PRIMED_ROLES),
  ...words(
    'cacheKey cachePrimeRequest victimReadback cacheBleed victimArtifactDigest cacheHitObserved cleanControlContainsVictimData',
  ),
]
const PCACHE_INF_KEYS = [...roleKeys([['cleanControl']]), ...PDIFF_KEYS, ...CPRIME_KEYS]
const PIVOT_INF_KEYS = [
  ...roleKeys([['preChainControlDenied', 'preChainControlExchangeId']]),
  'attackerOriginPersona',
]
const hasPresentKey = (obj: StrRec, keys: readonly string[]): boolean =>
  keys.some(k => hasOwn(obj, k) && obj[k] !== undefined && obj[k] !== null)
export function inferV8OracleFamilyDetailed(rawInput: StrRec): V8OracleInferenceResult {
  const conflicts = findConflictingOracleInputKeys(rawInput)
  if (conflicts.length > 0) return { kind: 'conflicting', keys: conflicts }
  const norm = normalizeV8OracleInputKeys(rawInput),
    mode = typeof norm.mode === 'string' ? normLow(norm.mode).replace(/[\s-]+/g, '_') : ''
  const matches: V8OracleFamily[] = []
  if (DUAL_MODE_SET.has(mode) || hasPresentKey(norm, DUAL_INF_KEYS))
    matches.push('dual_tenant_abac')
  if (hasPresentKey(norm, TEMPORAL_INF_KEYS)) matches.push('temporal_revocation')
  if (
    hasPresentKey(norm, ECON_INF_KEYS) ||
    (Array.isArray(norm.actions) && norm.actions.length > 0)
  )
    matches.push('economic_conservation')
  if (
    hasPresentKey(norm, CRYPTO_INF_KEYS) ||
    (hasPresentKey(norm, ['sourceTenant']) && hasPresentKey(norm, ['targetTenant']))
  ) {
    matches.push('cryptographic_scope_replay')
  }
  if (
    PARSER_MODE_SET.has(mode) ||
    DIFF_KIND_SET.has(mode) ||
    CACHE_MODE_ALIASES.has(mode) ||
    hasPresentKey(norm, PCACHE_INF_KEYS)
  ) {
    matches.push('parser_cache_differential')
  }
  const hasPivotHop =
    Array.isArray(norm.hops) &&
    norm.hops.length > 0 &&
    (hasPresentKey(norm, ['terminalImpact']) ||
      norm.hops.some(h => isPlainRec(h) && (hasOwn(h, 'surface') || hasOwn(h, 'role'))))
  if (
    hasPresentKey(norm, PIVOT_INF_KEYS) ||
    (typeof norm.controlKind === 'string' && PIVOT_CTRL_SET.has(normLow(norm.controlKind))) ||
    hasPivotHop
  ) {
    matches.push('cross_surface_pivot')
  }
  return matches.length === 1
    ? { kind: 'matched', family: matches[0]! }
    : matches.length > 1
      ? { kind: 'ambiguous', families: matches }
      : { kind: 'unmapped' }
}
export function resolveDualAbacMode(raw: StrRec): string | undefined {
  if (hasOwn(raw, 'mode') && raw.mode !== undefined) return pickEnum(raw, 'mode', DUAL_MODE_SET)
  const hits = (
    [
      [DUAL_TRANSFER_KEYS, 'cross_org_transfer'],
      [DUAL_BLEED_KEYS, 'dual_org_cache_bleed'],
      [DUAL_BATCH_KEYS, 'batch_partial_authz'],
    ] as const
  ).flatMap(([ks, m]) => (hasPresentKey(raw, ks) ? [m] : []))
  return hits.length === 1 ? hits[0] : undefined
}
function resolveParserCacheMode(raw: StrRec): {
  mode?: 'parser_differential' | 'cache_primed'
  inferredDifferentialKind?: string
} {
  const hasDiff = hasPresentKey(raw, PDIFF_KEYS),
    hasCache = hasPresentKey(raw, CPRIME_KEYS)
  if (hasDiff && hasCache) return {}
  if (hasOwn(raw, 'mode') && raw.mode !== undefined) {
    const rawMode = pickStr(raw, 'mode', 64),
      norm = rawMode ? rawMode.toLowerCase().replace(/[\s-]+/g, '_') : ''
    if (norm === 'parser_differential' || norm === 'cache_primed') return { mode: norm }
    if (DIFF_KIND_SET.has(norm)) {
      return hasOwn(raw, 'differentialKind') &&
        raw.differentialKind !== undefined &&
        pickEnum(raw, 'differentialKind', DIFF_KIND_SET) !== norm
        ? {}
        : { mode: 'parser_differential', inferredDifferentialKind: norm }
    }
    return CACHE_MODE_ALIASES.has(norm) ? { mode: 'cache_primed' } : {}
  }
  return hasDiff ? { mode: 'parser_differential' } : hasCache ? { mode: 'cache_primed' } : {}
}
const PAID_CENTS = 'paid_cents paid_amount_cents amount_paid_cents total_paid_cents',
  PAID = 'paid_amount amount_paid total_paid paid',
  REFUNDED =
    'refunded_total baseline_refunded refunded_amount refunded total_refunded amount_refunded',
  ACT_REFUND = 'refund_amount credited amount',
  inCents = (s: string): string => `${s.split(' ').join('_cents ')}_cents`
export const ECON_KEYS = {
  paid: keyVars(`${PAID} ${PAID_CENTS}`), // settled charge only, never gross order_amount
  paidUnlabelled: keyVars(PAID), // `paid` without its minor-unit keys
  paidCents: keyVars(PAID_CENTS),
  refTotal: keyVars(`${REFUNDED} ${inCents(REFUNDED)}`),
  refunded: keyVars(REFUNDED), // `refTotal` without its minor-unit keys
  refundedCents: keyVars(inCents(REFUNDED)),
  // c60-808531afcc, c60-286dc4e112: a refund's own amount, never a running `refTotal`
  actRefund: keyVars(`${ACT_REFUND} ${inCents(ACT_REFUND)}`),
  actRefundUnlabelled: keyVars(ACT_REFUND),
  actRefundCents: keyVars(inCents(ACT_REFUND)),
  // c60-6d2c7e45e1: the refund's own id; a `request_id` or `event_id` is fresh on every replay, so it never names one.
  refundId: keyVars('id refund_id'),
  refundRecords: keyVars('refund refunds'), // the members that hold refund records
  // BH46: bare `paid` / `charged` are status flags as often as amounts, so they never read as the charge (fail closed).
  charged: keyVars('paid_amount amount_paid charged_amount'),
  // BH46: settled / charged total only; pre-discount subtotal / price / value never stand in (fail closed).
  fulfilled: keyVars('fulfilled_value order_total total_amount final_total total'),
  state: keyVars('fulfillment_state order_status status state'),
  subtotal: keyVars('subtotal_amount subtotal cartsubtotal prediscounttotal'),
  threshold: keyVars('required_threshold min_order_amount minimumsubtotal threshold minspend'),
  discount: keyVars('discount_applied discount_amount discount'),
  total: keyVars('final_total_paid total_paid finaltotal total'),
} as const
const withCents = (keys: readonly string[]): readonly string[] =>
  keys.flatMap(k => [k, `${k}cents`, `${k}_cents`])
const SETTLED_CEILING_KEYS: SettledCeilingKeys = {
  paid: withCents([...ECON_KEYS.paid, ...ECON_KEYS.charged, 'charged']),
  paidFlags: ['paid', 'charged'],
  orderTotals: withCents([...ECON_KEYS.fulfilled, ...ECON_KEYS.subtotal]),
  refunds: [...ECON_KEYS.refTotal, ...ECON_KEYS.refundRecords],
}
const UNDERPAID_CEILING = { equation: 'underpaid_fulfillment', keys: SETTLED_CEILING_KEYS } as const
/** The amount a scalar shows as a number, strict decimal text or money text (`$100.00`); `undefined` for any other. */
const shownAmount = (v: unknown): number | undefined =>
  typeof v === 'string'
    ? (parseStrictAmount(v) ?? (settledOrderCeiling(v, UNDERPAID_CEILING)?.amount || undefined))
    : typeof v === 'number' && Number.isFinite(v)
      ? v
      : undefined
/**
 * R3-05 review: the paid ceiling folds every paid number of both reads, so it is in cents only when each object holding
 * one shows cents, and an unlabelled amount beside it is that same amount (in cents, or in major units). A tender row or
 * an invoice without cents, or a cents column that disagrees with its twin, leaves the ceiling's unit unknown.
 */
function paidShownInCents(roots: readonly unknown[]): boolean {
  let shown = false,
    agrees = true
  const largest = (o: object, keys: readonly string[]): number =>
    Math.max(
      ...Object.entries(o).flatMap(([k, v]) =>
        typeof v === 'number' && Number.isFinite(v) && keys.includes(k.toLowerCase()) ? [v] : [],
      ),
    )
  const visitor = leafVisitor(() => undefined, {
    onObjectEnd: o => {
      const cents = largest(o, ECON_KEYS.paidCents),
        plain = largest(o, ECON_KEYS.paidUnlabelled)
      if (cents === -Infinity && plain === -Infinity) return
      shown = true
      if (plain !== -Infinity && plain !== cents && Math.round(plain * 100) !== cents)
        agrees = false
    },
  })
  const complete = roots.every(root => walkJsonBounded(root, visitor).kind === 'complete')
  return complete && shown && agrees
}
export const holdsPaid = (o: object): boolean =>
  Object.entries(o).some(([k, v]) => Number.isFinite(v) && ECON_KEYS.paid.includes(k.toLowerCase()))
/** How many objects of `root` hold a paid amount. */
const paidIn = (root: unknown): number => {
  let n = 0
  const onObjectEnd = (o: object): void => void (n += holdsPaid(o) ? 1 : 0)
  walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onObjectEnd }),
  )
  return n
}
/**
 * 4b09d2eeeccb: whether a refund total held in `node` belongs to the record whose paid amount is the ceiling: `node`
 * holds a paid amount itself, or encloses every paid amount of `root` (tender rows). Where `root` shows no paid amount,
 * only `root` itself owns a total. An embedded customer's lifetime total is none of these.
 *
 * R3-05 review: a record with its own `id` that encloses the paid amounts inside another record with an `id`
 * (`{ id: '1001', customer: { id: 'c_7', refunded, orders: [{ total_paid }] } }`) is an embedded record, so it owns none.
 */
function ownsRefundTotal(root: unknown, node: object): boolean {
  if (node === root || holdsPaid(node)) return true
  const enclosed = paidIn(node)
  if (enclosed === 0 || enclosed !== paidIn(root)) return false
  const named = (o: object): boolean => Object.keys(o).some(k => k.toLowerCase() === 'id')
  let ended = false,
    embedded = false
  // Post-order: an object ending after `node` that encloses the same paid amounts is an ancestor of `node`.
  const onObjectEnd = (o: object): void => {
    if (ended && named(o) && paidIn(o) === enclosed) embedded = true
    if (o === node) ended = true
  }
  walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onObjectEnd }),
  )
  return !(named(node) && embedded)
}
/** The finite numbers `o` itself holds under `keys`, in key order. */
const heldUnder = (o: object, keys: readonly string[]): readonly number[] =>
  keys.flatMap(key =>
    Object.entries(o).flatMap(([k, v]) =>
      k.toLowerCase() === key && typeof v === 'number' && Number.isFinite(v) ? [v] : [],
    ),
  )
/** The one amount `o` labels in cents; `undefined` without a label, or when another label or an unlabelled twin disagrees. */
function labelledCents(
  o: object,
  centsKeys: readonly string[],
  plainKeys: readonly string[],
): number | undefined {
  return agreedCents(heldUnder(o, centsKeys), heldUnder(o, plainKeys))
}
function agreedCents(
  [cents, ...others]: readonly number[],
  plain: readonly number[],
): number | undefined {
  const agrees =
    others.every(n => n === cents) && plain.every(n => n === cents || Math.round(n * 100) === cents)
  return agrees ? cents : undefined
}
/** Whether `n` is one of the amounts `cents`, written in major units. */
const isMajorTwin = (n: number, cents: readonly number[]): boolean =>
  cents.includes(Math.round(n * 100))
/** A money object under a refund total key. */
interface RefundMoney {
  /** The amounts it states as its own in cents (`cents`, `amount_cents`, or `amount` under a cents key). */
  readonly total: readonly number[]
  /** Every amount labelled in cents, `total` included. Another one (`requested_cents`) need not be the total. */
  readonly cents: readonly number[]
  readonly plain: readonly number[]
}
const MONEY_CENTS = ['cents', ...ECON_KEYS.actRefundCents]
/**
 * c60-3b17094b16: the money objects `o` itself holds under its refund total keys. `undefined` when one of them states a
 * total nobody can read. One without an amount of its own may show the total under any key and at any depth
 * (`{ settled: { value: 10000 }, requested_cents: 14000 }`), so all its amounts count.
 */
function refundMoneyObjects(o: object): readonly RefundMoney[] | undefined {
  const found: RefundMoney[] = []
  for (const [k, v] of Object.entries(o)) {
    if (!isPlainRec(v) || !ECON_KEYS.refTotal.includes(k.toLowerCase())) continue
    const money = readMoneyObject(v, ECON_KEYS.actRefund)
    if (money.kind === 'unreadable') return undefined
    if (money.kind === 'none') continue
    const inside: number[] = []
    walkJsonBounded(
      v,
      leafVisitor((x, key) => {
        const n = isIdSpelling(key) || isCents(key) ? undefined : shownAmount(x)
        if (n !== undefined) inside.push(n)
      }),
    )
    const own = Object.entries(v).flatMap(([key, x]) => {
        const n = isIdSpelling(key) ? undefined : shownAmount(x)
        return n === undefined ? [] : [{ key: key.toLowerCase(), n }]
      }),
      under = (keys: readonly string[]) => own.filter(a => keys.includes(a.key)).map(a => a.n),
      amounts = under([...MONEY_CENTS, ...ECON_KEYS.actRefundUnlabelled]),
      others = amounts.length > 0 ? [] : inside,
      plain = [...money.plain, ...others]
    found.push(
      isCents(k)
        ? { total: amounts, cents: [...money.cents, ...plain], plain: [] }
        : { total: under(MONEY_CENTS), cents: money.cents, plain },
    )
  }
  return found
}
/**
 * Whether a scalar refund total that `o` itself holds, as a number or as text, is another amount than `cents`. Only one
 * without a cents label may be written in major units.
 */
const contradictsTotal = (o: object, cents: number): boolean =>
  Object.entries(o).some(([k, v]) => {
    const n = ECON_KEYS.refTotal.includes(k.toLowerCase()) ? shownAmount(v) : undefined
    return n !== undefined && n !== cents && (isCents(k) || !isMajorTwin(n, [cents]))
  })
/** The order's cumulative refund totals in cents; `undefined` = that read shows no refund total at all. */
export interface RefundReadTotals {
  readonly baseline: number | undefined
  readonly final: number | undefined
}
/**
 * c60-23d9a73d48: the refund totals of an `over_refund` window. On the wire `{ paid: 100, refunded: 400 }` is an
 * over-refund in a one-unit shop and a 4.00 refund in a shop that writes refunds in cents, so no unlabelled number is
 * ever compared. `undefined` (fail closed) unless every paid amount shows cents (`paidShownInCents`) and each read shows
 * either no refund total, or one the order owns (`ownsRefundTotal`) that is labelled in cents. An unlabelled total, or
 * one of another record only, may contradict the echoed refund amounts, so it refuses the window.
 * c60-3b17094b16: a total written as a money object is read the same way, and one nobody can read refuses the window.
 * R3-05 review of 25409e24bc28: a money object never stands in for a total written as a number, at any depth. It must
 * agree with that total and with every other money object the order owns, or the window is refused. So must every total
 * written as a number or as text in a record around all that was paid; a tender row may show its own share.
 */
export function refundTotalReader(
  baseJson: unknown,
  finJson: unknown,
): RefundReadTotals | undefined {
  if (!paidShownInCents([baseJson, finJson])) return undefined
  const isTotal = (v: unknown): boolean =>
    Number.isFinite(typeof v === 'string' && v.trim() !== '' ? Number(v) : v)
  type Total = number | 'ambiguous' | undefined
  const numberOf = (root: unknown): Total => {
    const nodeWhere = (accept: (n: object) => boolean) =>
      findBfsField(
        root,
        ECON_KEYS.refTotal,
        (v, n) => (isTotal(v) && accept(n) ? n : undefined),
        true,
      )
    const own = nodeWhere(n => ownsRefundTotal(root, n))
    if (own !== undefined)
      return labelledCents(own, ECON_KEYS.refundedCents, ECON_KEYS.refunded) ?? 'ambiguous'
    return nodeWhere(() => true) === undefined ? undefined : 'ambiguous'
  }
  const totalOf = (root: unknown): Total => {
    const written = numberOf(root),
      anchor = typeof written === 'number' ? [written] : []
    let total = written
    const onObjectEnd = (o: object): void => {
      if (
        typeof written === 'number' &&
        contradictsTotal(o, written) &&
        ownsRefundTotal(root, o) &&
        paidIn(o) === paidIn(root)
      )
        total = 'ambiguous'
      const money = refundMoneyObjects(o)
      if (money?.length === 0) return
      if (!ownsRefundTotal(root, o)) {
        if (written === undefined) total = 'ambiguous'
        return
      }
      if (money === undefined) total = 'ambiguous'
      for (const m of money ?? []) {
        const stated = [...anchor, ...m.total],
          cents = stated.length > 0 ? agreedCents([...stated, ...m.cents], m.plain) : undefined
        total = cents !== undefined && (total ?? cents) === cents ? cents : 'ambiguous'
      }
    }
    const walk = walkJsonBounded(
      root,
      leafVisitor(() => undefined, { onObjectEnd }),
    )
    return walk.kind === 'complete' ? total : 'ambiguous'
  }
  const baseline = totalOf(baseJson),
    final = totalOf(finJson)
  return baseline === 'ambiguous' || final === 'ambiguous' ? undefined : { baseline, final }
}
/**
 * The ids `node` itself holds: its explicit refund ids, and its bare `id`. A `refund_id` that is null, blank or no id
 * names no refund, so it is left out; a bare `id` that cannot be read stays, as `null` or `undefined`, and matches none.
 */
const idsOf = (
  node: object,
): {
  readonly refund: readonly string[]
  readonly bare: readonly (string | null | undefined)[]
} => {
  const under = (bare: boolean) =>
    Object.entries(node).flatMap(([k, v]) => {
      const key = k.toLowerCase()
      return ECON_KEYS.refundId.includes(key) && (key === 'id') === bare ? [acctKeyOf(v)] : []
    })
  return { refund: under(false).filter(id => typeof id === 'string'), bare: under(true) }
}
/**
 * Whether `node` is the refund a response reports: the holder of an explicit refund id, a `refund` record, or a root
 * that holds nothing but the amount.
 *
 * 8a0aaa733e3c: any other root is no proof. A refund route often answers with the updated order or payment, whose
 * `amount_cents` is its gross amount. Such a record may also point at its latest refund (`{ id: '1001', refund_id: 're_1' }`),
 * so a refund id beside a different bare `id` proves nothing, and neither do two different refund ids.
 */
const isRefundRecord = (response: unknown, node: object): boolean => {
  const { refund, bare } = idsOf(node)
  return (
    (new Set(refund).size === 1 &&
      bare.every(id => typeof id === 'string' && refund.includes(id))) ||
    (node === response &&
      Object.keys(node).every(k => ECON_KEYS.actRefund.includes(k.toLowerCase()))) ||
    findBfsField(response, ['refund'], v => (v === node ? true : undefined), false) === true
  )
}
/**
 * R3-05 review of 8a0aaa733e3c: whether `node`, a refund record (`isRefundRecord`), shows its amount to be the refund's
 * without any request or total: a `refund` record, or a root that holds nothing but the amount and its refund id. Any other
 * holder of a refund id may be an order or payment that names itself by another key and points at its latest refund
 * (`{ payment_id: 'pay_9', amount_cents: 15000, refund_id: 're_1' }`), so its amount must be the one its request asked for.
 * So must one beside an equal bare `id`: with counted ids, order 1 points at refund 1 (`{ id: 1, refund_id: 1 }`).
 */
const showsRefundAlone = (response: unknown, node: object): boolean =>
  (node === response &&
    idsOf(node).bare.length === 0 &&
    Object.keys(node).every(k =>
      [...ECON_KEYS.actRefund, ...ECON_KEYS.refundId].includes(k.toLowerCase()),
    )) ||
  findBfsField(response, ['refund'], v => (v === node ? true : undefined), false) === true
/**
 * R3-05 review of 0eeb0578ae: whether `root` (the response, or the final read) shows the refund that `node` names with
 * another amount than `amount` cents, so `amount` is the gross one of an order or payment. Only records at or below a
 * `refund` / `refunds` member count: those that share an id with `node`, else those without an id (all of them where
 * `node` has none). One of them must show `amount`, in cents or in major units. A partial walk proves nothing.
 */
function showsOtherRefundAmount(root: unknown, node: object, amount: number): boolean {
  const namesOf = (o: object): readonly string[] => {
      const { refund, bare } = idsOf(o)
      return [...refund, ...bare].filter(id => typeof id === 'string')
    },
    own = namesOf(node),
    records: { readonly ids: readonly string[]; readonly agrees: boolean }[] = []
  let whole = true
  const onObjectEnd = (o: object): void => {
    const shown = Object.entries(o).flatMap(([k, v]) =>
      ECON_KEYS.actRefund.includes(k.toLowerCase()) &&
      (typeof v === 'number' || (typeof v === 'string' && v.trim() !== ''))
        ? [Math.abs(Number(v))]
        : [],
    )
    if (shown.length > 0)
      records.push({
        ids: namesOf(o),
        agrees: shown.every(n => n === amount || Math.round(n * 100) === amount),
      })
  }
  const onEntry = (k: string, v: unknown): 'descend' => {
    if (ECON_KEYS.refundRecords.includes(k.toLowerCase()) && v !== null && typeof v === 'object')
      whole &&=
        walkJsonBounded(
          v,
          leafVisitor(() => undefined, { onObjectEnd }),
        ).kind === 'complete'
    return 'descend'
  }
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onEntry }),
  )
  const same = records.filter(r => r.ids.some(id => own.includes(id))),
    named = same.length > 0 ? same : records.filter(r => own.length === 0 || r.ids.length === 0)
  return !whole || walk.kind !== 'complete' || (named.length > 0 && !named.some(r => r.agrees))
}
/**
 * Whether several responses are each a record of their own: the same members, and a different id in each (the explicit
 * refund id, else the bare `id`). The one order or payment that every refund updates shows the same `id` each time. The
 * tenders of a split payment differ too, so this alone proves no refund.
 */
function areDistinctRecords(responses: readonly unknown[]): boolean {
  const roots = responses.map(r =>
      r !== null && typeof r === 'object' && !Array.isArray(r) ? r : {},
    ),
    ids = roots.flatMap(r => {
      const { refund, bare } = idsOf(r),
        [id, ...others] = refund.length > 0 ? refund : bare
      return typeof id === 'string' && others.length === 0 ? [id] : []
    }),
    shapes = roots.map(r => JSON.stringify(Object.keys(r).sort()))
  return (
    roots.length > 1 &&
    ids.length === roots.length &&
    new Set(ids).size === ids.length &&
    new Set(shapes).size === 1
  )
}
/**
 * c60-23d9a73d48: each refund response's own amount in cents. One labelled in cents counts only in the refund's own
 * record (`isRefundRecord`), so the `amount_cents` of a payment or a fee is no refund. When any response shows an amount
 * without a label, the amounts count only if together they are exactly the growth of the order's total in cents. Where the
 * baseline shows no refund total, the final one may count earlier refunds, so it can equal the gross amount of the order;
 * each unlabelled amount must then be proven the refund's own (`proven`), as a labelled one must without `finTotal`.
 *
 * 8a0aaa733e3c: one at the root of a response that is not shown to be the refund counts only when the order's final
 * refund total caps it (`finTotal`, `windowRefunds`), or when the responses are distinct records (`areDistinctRecords`)
 * and it is the amount its own request asked for (`requested`): refunds of a split payment may answer with each tender's
 * gross amount. `finTotal` is `undefined` when the baseline shows no refund total or the paid amount moved: a total beside
 * a paid amount net of refunds caps nothing.
 * R3-05 review of 0eeb0578ae: an amount without such a total never counts when the response or the final read (`finJson`)
 * shows that refund with another amount (`showsOtherRefundAmount`).
 * Stated limit: a request for more than was paid that is silently clamped, and answered with the requested amount beside a
 * refund id, still counts where no read shows the refund's own amount; on the wire it is the same as the refund itself.
 * Stated limit (fail closed): a single `{ id: 're_1', amount_cents: 14000 }` without a final total is refused, since on
 * the wire it is the same as the payment of a partly paid order.
 */
export function refundAmountsInCents(
  responses: readonly unknown[],
  requested: readonly (number | undefined)[],
  totals: RefundReadTotals,
  finTotal: number | undefined,
  finJson: unknown,
): readonly (number | undefined)[] {
  const K = ECON_KEYS,
    distinct = areDistinctRecords(responses)
  const amounts = responses.map((r, i) => {
    const nodeWhere = (accept: (n: object) => boolean) =>
      findBfsField(
        r,
        K.actRefund,
        (v, n) => (Number.isFinite(v) && accept(n) ? n : undefined),
        true,
      )
    const node =
      nodeWhere(n => isRefundRecord(r, n)) ??
      nodeWhere(n => n === r) ??
      nodeWhere(n => heldUnder(n, K.actRefundCents).length === 0)
    if (node === undefined) return { labelled: true, value: undefined }
    const proven = (amount: number | undefined): boolean =>
      amount !== undefined &&
      (isRefundRecord(r, node)
        ? showsRefundAlone(r, node) || requested[i] === amount
        : distinct && requested[i] === amount) &&
      ![r, finJson].some(root => showsOtherRefundAmount(root, node, amount))
    if (heldUnder(node, K.actRefundCents).length === 0) {
      const plain = heldUnder(node, K.actRefundUnlabelled)[0]
      return {
        labelled: false,
        value: totals.baseline !== undefined || proven(plain) ? plain : undefined,
      }
    }
    const cents = labelledCents(node, K.actRefundCents, K.actRefundUnlabelled)
    return { labelled: true, value: finTotal !== undefined || proven(cents) ? cents : undefined }
  })
  const values = amounts.map(a => a.value)
  if (amounts.every(a => a.labelled)) return values
  const sum = values.reduce<number>((n, v) => n + (v ?? 0), 0),
    growth = totals.final === undefined ? undefined : totals.final - (totals.baseline ?? 0)
  const known = amounts.every(a => a.labelled || a.value !== undefined)
  return known && growth === sum ? values : responses.map(() => undefined)
}
/** Whether every refund amount in the query of `target` is `amount`; an ambiguous or unrecorded target never agrees. */
function queryAgreesOnRefund(target: string | undefined, amount: number): boolean {
  if (target === undefined) return false
  const beforeHash = target.split('#', 1)[0]!,
    at = beforeHash.indexOf('?')
  if (at === -1) return true
  const query = beforeHash.slice(at + 1)
  if (query.includes('?')) return false
  const plane = parseDecodedQueryPlane(query, { caseFoldKeys: true })
  return (
    plane.kind !== 'malformed_percent_encoding' &&
    plane.entries.every(
      ([k, v]) => !ECON_KEYS.actRefund.includes(k) || parseStrictAmount(v) === amount,
    )
  )
}
/**
 * 7ed4e1c1fcc0: whether `body` is the text the wire carried. A recorded body is read trimmed, and a body that is one JSON
 * string is recorded without its quotes; to a form parser both change the first key or the last value.
 */
function isSentText(e: HEntry, body: string): boolean {
  return (
    recordedBodyField(e) === body &&
    (e.carrierText === undefined || e.carrierText.endsWith(`\n${body}`))
  )
}
/**
 * recall-5f2ce38f78: the one refund amount a form-encoded request asks for. Every parser must read the same amount from
 * it, so a body that is cut, coded, not UTF-8 or not declared as a form has none, nor has one with a repeated key, a
 * second amount key, a `;` (a separator to some parsers), or a query that names another amount.
 */
function requestedFormRefund(e: HEntry, body: string): number | undefined {
  const headers = e.step.requestHeaders,
    ct = headerLookupCIStrict(headers, 'content-type'),
    enc = headerLookupCIStrict(headers, 'content-encoding')
  if (ct === null || enc === null || (enc !== '' && enc.toLowerCase() !== 'identity'))
    return undefined
  const [media, ...params] = ct
    .split(';')
    .map(p => p.trim().toLowerCase())
    .filter(p => p !== '')
  if (media !== 'application/x-www-form-urlencoded' || params.some(p => p !== 'charset=utf-8'))
    return undefined
  if (carriesBrokerCutMark(headers) || !isSentText(e, body)) return undefined
  if (observedCustodyText(body) === null || body.length > MAX_WIRE_BODY_CHARS) return undefined
  const declared = declaredBodyBytes(Object.entries(headers ?? {}))
  if (declared !== null && declared !== Buffer.byteLength(body, 'utf8')) return undefined
  if (body.includes(';')) return undefined
  const plane = parseDecodedFormUrlEncodedPlane(body, { caseFoldKeys: true })
  if (plane.kind !== 'unique') return undefined
  // Counted before any value is read: `amount_cents=14000&amount=full` names two amounts.
  const matches = plane.entries.filter(([k]) => ECON_KEYS.actRefund.includes(k))
  if (matches.length !== 1) return undefined
  const amount = parseStrictAmount(matches[0]![1])
  return amount !== undefined && queryAgreesOnRefund(e.step.pathAndQuery, amount)
    ? amount
    : undefined
}
/**
 * R3-05 review of 7ed4e1c1fcc0: whether the request declares its body as something other than JSON (a form, plain text), or
 * declares it twice. An app that reads the body by that type finds no JSON members in it.
 * Stated limit: a request recorded without a content type still reads as JSON.
 */
function declaresOtherThanJson(e: HEntry): boolean {
  const ct = headerLookupCIStrict(e.step.requestHeaders, 'content-type')
  if (ct === '') return false
  const media = ct?.split(';', 1)[0]!.trim().toLowerCase()
  return media !== 'application/json' && media?.endsWith('+json') !== true
}
/** The one refund amount a JSON or form request asks for; `undefined` without one, or without a single reading. */
export function requestedRefund(e: HEntry | undefined): number | undefined {
  if (e === undefined) return undefined
  const body = reqJsonOf(e)
  if (typeof body === 'string') return requestedFormRefund(e, body)
  if (body === null || typeof body !== 'object' || declaresOtherThanJson(e)) return undefined
  const asked = heldUnder(body, ECON_KEYS.actRefund)
  return asked.length === 1 ? asked[0] : undefined
}
/**
 * The smallest cumulative refund total a refund response shows: it only caps the refund amounts, whatever its unit.
 * c60-4c7a535f2d: decimal text counts as its number; any other text is a total nobody can read, so it caps them at 0.
 * c60-3b17094b16: a money object counts as the amounts it shows, and one that nobody can read caps them at 0 too.
 * R3-05 review of 25409e24bc28: an amount without a cents label is left out only as the major-unit twin of the cents
 * total beside it, so no other amount (`requested_cents`) ever raises the cap.
 */
export function responseRefundTotal(response: unknown): number | undefined {
  const shown: number[] = []
  const totalsUnder = (o: object, keys: readonly string[]): readonly (number | undefined)[] =>
    Object.entries(o).flatMap(([k, v]) => {
      if (!keys.includes(k.toLowerCase())) return []
      if (typeof v === 'string') return [parseStrictAmount(v)]
      return typeof v === 'number' && Number.isFinite(v) ? [v] : []
    })
  const onObjectEnd = (o: object): void => {
    const cents = totalsUnder(o, ECON_KEYS.refundedCents).map(n => n ?? 0),
      // Text nobody can read is a total only where no cents total stands beside it.
      plain = totalsUnder(o, ECON_KEYS.refunded).flatMap(n => n ?? (cents.length > 0 ? [] : [0]))
    shown.push(...cents, ...plain.filter(n => !isMajorTwin(n, cents)))
    for (const m of refundMoneyObjects(o) ?? [{ total: [], cents: [0], plain: [] }])
      shown.push(...m.cents, ...m.plain.filter(n => !isMajorTwin(n, [...cents, ...m.total])))
  }
  walkJsonBounded(
    response,
    leafVisitor(() => undefined, { onObjectEnd }),
  )
  return shown.length > 0 ? Math.min(...shown) : undefined
}
export function resolveEconomicEquation(
  raw: StrRec,
  baseRec: HRec | undefined,
  finRec: HRec | undefined,
): string | undefined {
  if (hasOwn(raw, 'equation') && raw.equation !== undefined)
    return pickEnum(raw, 'equation', ECON_EQ_SET)
  const rawHits = (
    [
      [['refundedAmounts', 'baselineRefunded'], 'over_refund'],
      [ECON_BAL_RAW_KEYS, 'balance_minting'],
      [['fulfilledValue', 'fulfillmentState'], 'underpaid_fulfillment'],
      [
        ['subtotalAmount', 'requiredThreshold', 'discountApplied', 'finalTotalPaid'],
        'ineligible_discount',
      ],
    ] as const
  ).flatMap(([ks, eq]) => (hasPresentKey(raw, ks) ? [eq] : []))
  if (rawHits.length === 1) return rawHits[0]
  // qa-05ed: a repeated-key baseline / final read is parser-ambiguous, so the host infers no equation (fail closed)
  if (rawHits.length > 1 || [baseRec, finRec].some(r => repeatsJsonKey(r?.body))) return undefined
  const baseJson = parseRecJson(baseRec),
    finJson = parseRecJson(finRec),
    K = ECON_KEYS,
    hostHits: string[] = []
  if (
    eitherNum(K.paid, baseJson, finJson) !== undefined &&
    eitherNum(K.refTotal, finJson, baseJson) !== undefined
  )
    hostHits.push('over_refund')
  if (extractBalanceMap(baseRec) !== undefined && extractBalanceMap(finRec) !== undefined)
    hostHits.push('balance_minting')
  if (chargedAndSettled(finJson)?.state !== undefined) hostHits.push('underpaid_fulfillment')
  if (
    eitherNum(K.subtotal, finJson, baseJson) !== undefined &&
    eitherNum(K.threshold, finJson, baseJson) !== undefined &&
    findNumericField(finJson, K.discount) !== undefined
  )
    hostHits.push('ineligible_discount')
  return hostHits.length === 1 ? hostHits[0] : undefined
}
export interface HCtx {
  out: StrRec
  raw: StrRec
  idx: HIndex
  fallbackSig: string
  econCtx?: EconomicAutoHydrateContext | undefined
  explicit: Set<string>
}
const roleOf = (h: HCtx, field: string, alias?: string): void => {
  if (hydrateRoleField(h.out, h.raw, field, h.idx, h.fallbackSig, alias)) h.explicit.add(field)
}
export const rolesOf = (h: HCtx, defs: readonly (readonly [string, string?])[]): void => {
  for (const [f, a] of defs) roleOf(h, f, a)
}
export const recOf = (h: HCtx, field: string): HRec | undefined =>
  isRecObj(h.out[field]) ? (h.out[field] as HRec) : undefined
export const entryOf = (h: HCtx, field: string): HEntry | undefined => {
  const r = recOf(h, field)
  return r ? h.idx.entriesById.get(r.id) : undefined
}
export function hostAuthzDim(
  e: HEntry | undefined,
  capIdx?: CapOriginIndex,
  preferredTenant?: string,
  stripUrlTokens = false,
): HostAuthzDimension {
  const caps =
    e && capIdx
      ? [
          ...(e.actorPersona?.startsWith('cap:') ? [e.actorPersona] : []),
          ...(e.consumedCapabilities ?? []),
          ...(e.emittedCapabilities ?? []),
        ]
      : []
  const personaTenant = normLow(
    (e ? resolveEntryIdentity(e).tenant : null) ??
      caps.map(c => capIdx!.emitterActorOf(c)?.tenant).find(Boolean),
  )
  const view = e
    ? {
        ...(e.step.route === undefined ? {} : { route: e.step.route }),
        ...(e.step.pathAndQuery === undefined ? {} : { pathAndQuery: e.step.pathAndQuery }),
        json: e.step.json,
        ...(e.step.body === undefined ? {} : { body: e.step.body }),
        tenantId: personaTenant || null,
      }
    : undefined
  return deriveRecordAuthzDimension(view, {
    personaTenant,
    ...(preferredTenant === undefined ? {} : { preferredTenant }),
    stripUrlTokens,
  })
}

export function hydrateTemporal(h: HCtx): void {
  const { out, raw, idx } = h
  rolesOf(h, TEMPORAL_ROLES)
  const credKind = pickEnum(raw, 'credentialKind', CRED_KIND_SET)
  if (credKind) out.credentialKind = credKind
  const p = recOf(h, 'primaryDeniedCheck'),
    sRec = recOf(h, 'secondarySuccess')
  const s1 = p ? deriveHostSurface(idx.entriesById.get(p.id), p) : undefined,
    s2 = sRec ? deriveHostSurface(idx.entriesById.get(sRec.id), sRec) : undefined
  if (s1 === null || s2 === null) return
  if (s1) out.primarySurface = s1
  if (s2) out.secondarySurface = s2
  for (const [field, a, b, max] of [
    ['credentialHandle', p?.capabilityHandle, sRec?.capabilityHandle, 200],
    ['actorId', p?.actorId, sRec?.actorId, 128],
  ] as const) {
    const pa = a?.trim() || '',
      sa = b?.trim() || '',
      rawVal = pickStr(raw, field, max)
    if (pa && sa && pa === sa) out[field] = pa
    else if (rawVal && (rawVal === pa || rawVal === sa)) out[field] = rawVal
  }
}
/**
 * ORACLE-SHAPE-9: one exchange's credential-bearing carrier set. `artifact`: the signature artifact digest (signature
 * headers / query keys); `ambient`: sorted `name=sha256(value)` lines for the RFC 9421 `Signature` / `Signature-Input`
 * and every credential header (`Authorization` bearer/JWT, cookies, API keys). A scrubbed value binds only through the
 * broker-attested PRE-redaction `credentialFingerprint` (`fp=` line); duplicates, carrier conflicts, a malformed
 * fingerprint, or a scrubbed value without one are `ambiguous` and never bind.
 */
type CarrierPlane =
  | { readonly kind: 'carried'; readonly artifact: string | undefined; readonly ambient: string[] }
  | { readonly kind: 'ambiguous' }
const AMBIGUOUS_PLANE: CarrierPlane = { kind: 'ambiguous' }
const isAmbientCarrierHeader = (e: HEntry | undefined): ((name: string) => boolean) => {
  const isAuth = exchangeAuthHeaderPredicate({
    attestedAuthHeaders: e?.wireCredentialProvenance?.vaultHeaderNames ?? [],
  })
  return name => {
    const n = normLow(name)
    return n === 'signature' || n === 'signature-input' || isAuth(n)
  }
}
const isSigQueryKey = (k: string): boolean =>
  k === 'sig' ||
  k === 'signature' ||
  k === 'hmac' ||
  k === 'mac' ||
  k === 'token' ||
  k === 'x-amz-signature'
const isSha256Hex = (v: string): boolean =>
  v.length === 64 && [...v].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
const isScrubbedCarrier = (v: string): boolean =>
  ['[redacted', '[persona:', '[pii:'].some(m => v.toLowerCase().includes(m))
/** Fail closed on any scrubbed signature carrier (header or query) so it can never pose as an absent artifact. */
function hasScrubbedArtifact(
  hdrs: Readonly<Record<string, unknown>> | null | undefined,
  rawPq: string | null | undefined,
): boolean {
  for (const [k, v] of Object.entries(hdrs ?? {})) {
    const lk = normLow(k)
    if (isScrubbedCarrier(lk)) return true
    if (SIG_HEADER_NAMES.has(lk) && typeof v === 'string' && isScrubbedCarrier(v)) return true
  }
  const pq = (rawPq ?? '').split('#', 1)[0]!,
    qIdx = pq.indexOf('?')
  if (qIdx < 0) return false
  const parsed = parseQueryPairs(pq)
  if (parsed.kind === 'undecodable') return isScrubbedCarrier(pq.slice(qIdx + 1))
  for (const [k, v] of parsed.pairs) {
    const lk = normLow(k)
    if (isScrubbedCarrier(lk) || (isSigQueryKey(lk) && isScrubbedCarrier(v))) return true
  }
  return false
}
function carrierPlane(rec: HRec | undefined, e: HEntry | undefined): CarrierPlane {
  const hdrs = rec?.requestHeaders ?? e?.step.requestHeaders ?? null
  const rawPq = e?.step.pathAndQuery ?? rec?.pathAndQuery ?? rec?.route ?? ''
  if (hasScrubbedArtifact(hdrs, rawPq)) return AMBIGUOUS_PLANE
  const artifact = extractRequestSigDigest(rec, e)
  if (artifact === null) return AMBIGUOUS_PLANE
  const fpRaw: unknown =
    (rec as { credentialFingerprint?: unknown } | undefined)?.credentialFingerprint ??
    (e as { credentialFingerprint?: unknown } | undefined)?.credentialFingerprint
  const fp = fpRaw == null || fpRaw === '' ? '' : typeof fpRaw === 'string' ? fpRaw.trim() : null
  if (fp === null || (fp && !isSha256Hex(fp))) return AMBIGUOUS_PLANE
  const isAmbient = isAmbientCarrierHeader(e),
    ambient: string[] = []
  let scrubbed = false
  for (const name of new Set(Object.keys(hdrs ?? {}).map(normLow))) {
    if (!isAmbient(name)) continue
    const v = headerLookupCIStrict(hdrs, name)
    if (v === null) return AMBIGUOUS_PLANE
    if (!v) continue
    if (isScrubbedCarrier(v)) {
      // RFC 9421 message signatures are per-request and never covered by persona credentialFingerprint.
      if (name === 'signature' || name === 'signature-input') return AMBIGUOUS_PLANE
      scrubbed = true
    }
    ambient.push(`${name}=${isScrubbedCarrier(v) ? 'scrubbed' : sha256Hex(v)}`)
  }
  if (scrubbed && !fp) return AMBIGUOUS_PLANE
  if (fp) ambient.push(`fp=${fp}`)
  return { kind: 'carried', artifact, ambient: ambient.sort() }
}
/** Carrier-set digest: the bare artifact digest when no ambient carrier rode along (legacy signed-URL binding). */
const carrierDigest = (artifact: string | undefined, ambient: readonly string[]): string =>
  ambient.length === 0
    ? (artifact ?? '')
    : sha256Hex([`artifact=${artifact ?? ''}`, ...ambient].join('\n'))
const sameLines = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i])
const lineNames = (a: readonly string[]): string[] => a.map(l => l.slice(0, l.indexOf('=')))
/** PRG issuance (`302`/`303` same-origin, not a login sink): the signature artifact its `Location` carries. */
function prgIssuedArtifact(
  e: HEntry | undefined,
): { digest: string | null; resource: string } | undefined {
  const st = e?.step
  if (!e || !st) return
  const { status, method, pathAndQuery, responseHeaders } = st
  if (
    !exchangeIsPostRedirectGet({
      status,
      method,
      pathAndQuery: pathAndQuery ?? null,
      responseHeaders,
      origin: e.origin,
    })
  )
    return
  const loc = headerLookupCIStrict(st.responseHeaders, 'location')
  if (!loc) return loc === null ? { digest: null, resource: '' } : undefined
  let resolvedPq = loc
  if (typeof e.origin === 'string' && e.origin.trim()) {
    try {
      const origin = new URL(e.origin.trim())
      const reqUrl = new URL(pathAndQuery ?? st.route ?? '/', origin)
      const target = new URL(loc, reqUrl)
      if (target.origin !== origin.origin) return { digest: null, resource: '' }
      resolvedPq = `${target.pathname}${target.search}`
    } catch {
      return { digest: null, resource: '' }
    }
  }
  if (hasScrubbedArtifact({}, resolvedPq)) return { digest: null, resource: '' }
  const at = {
    id: e.exchangeId,
    hostSignature: '',
    timestampMs: 0,
    pathAndQuery: resolvedPq,
    requestHeaders: {},
  }
  const digest = extractRequestSigDigest(at)
  return digest === undefined
    ? undefined
    : { digest, resource: canonicalSignedResource(resolvedPq) }
}
/** Lossless target path + wire-ordered query pairs (dropping only signature query keys on the artifact path). */
function nonCarrierTarget(
  rawPathOrUrl: string | null | undefined,
  dropSigKeys: boolean,
): { readonly path: string; readonly pairs: readonly (readonly [string, string])[] } | null {
  const raw = rawPathOrUrl?.trim() ?? ''
  if (!raw) return null
  let target = raw.split('#', 1)[0]!
  if (target.toLowerCase().startsWith('http://') || target.toLowerCase().startsWith('https://')) {
    try {
      const u = new URL(raw)
      target = `${u.pathname}${u.search}`
    } catch {
      return null
    }
  }
  const qIdx = target.indexOf('?'),
    path = qIdx >= 0 ? target.slice(0, qIdx) : target
  let end = path.length
  while (end > 0 && path[end - 1] === '/') end -= 1
  const clean = path.slice(0, end) || (path.startsWith('/') ? '/' : '')
  if (!clean) return null
  if (qIdx < 0) return { path: clean, pairs: [] }
  const parsed = parseQueryPairs(target)
  if (parsed.kind === 'undecodable' || parsed.secondQuestionMark) return null
  const pairs = dropSigKeys
    ? parsed.pairs.filter(([k]) => !isSigQueryKey(normLow(k)))
    : parsed.pairs
  return { path: clean, pairs }
}
const sameTarget = (
  a: ReturnType<typeof nonCarrierTarget>,
  b: ReturnType<typeof nonCarrierTarget>,
): boolean =>
  Boolean(
    a &&
    b &&
    a.path === b.path &&
    a.pairs.length === b.pairs.length &&
    a.pairs.every(([ak, av], i) => ak === b.pairs[i]![0] && av === b.pairs[i]![1]),
  )
/**
 * A tampered arm that differs from the replay ONLY in its carrier set: one observed operation, the same recorded
 * request body, the same path/query (dropping signature query keys only on the artifact path), and identical
 * non-carrier headers.
 */
function carrierOnlyDelta(
  [t, tE]: readonly [HRec | undefined, HEntry | undefined],
  [r, rE]: readonly [HRec | undefined, HEntry | undefined],
  bearer: boolean,
): boolean {
  if (!t || !r || !tE || !rE) return false
  const tb = rawRequestBodyText(tE),
    rb = rawRequestBodyText(rE)
  if (tb === null || rb === null || tb !== rb) return false
  // One observed operation (method + operation key + origin), and one concrete target once carrier keys are dropped.
  const tq = nonCarrierTarget(t.pathAndQuery ?? t.route, !bearer),
    rq = nonCarrierTarget(r.pathAndQuery ?? r.route, !bearer)
  if (!(sameEntryOperation(tE, rE) && sameTarget(tq, rq))) return false
  const tIsAmb = isAmbientCarrierHeader(tE),
    rIsAmb = isAmbientCarrierHeader(rE)
  const tNames = new Set(Object.keys(t.requestHeaders ?? {}).map(normLow)),
    rNames = new Set(Object.keys(r.requestHeaders ?? {}).map(normLow))
  for (const n of new Set([...tNames, ...rNames])) {
    if (tIsAmb(n) || rIsAmb(n) || (!bearer && SIG_HEADER_NAMES.has(n))) continue
    if (tNames.has(n) !== rNames.has(n)) return false
    const a = headerLookupCIStrict(t.requestHeaders, n),
      b = headerLookupCIStrict(r.requestHeaders, n)
    if (a === null || b === null || a !== b) return false
  }
  return true
}
interface CarrierBinding {
  readonly tampered: string
  /** `isolated`: a present tampered carrier on a {@link carrierOnlyDelta} request (may stand on a 400/422 refusal). */
  readonly carrier: 'absent' | 'isolated' | 'present'
  readonly valid: string
  readonly replayed: string
  /** No signature artifact anywhere on the source: the credential carrier set itself is the replayed token. */
  readonly bearer: boolean
}
const UNBOUND: CarrierBinding = {
  tampered: '',
  carrier: 'present',
  valid: '',
  replayed: '',
  bearer: false,
}
/**
 * ORACLE-SHAPE-9 binding: the replay presents the source's artifact and NO credential the source did not present in
 * scope A (subset), so its acceptance is attributable only to scope-A material. The tampered arm must isolate the
 * credited carrier: on the artifact path it must hold the replay's ambient credentials identical (`sameLines`), varying
 * or omitting only the signature artifact; on the bearer path it presents the replay's credential carrier NAMES with
 * distinct material (never a missing/extra slot), except an unauthenticated wire that omits every carrier. An omitted
 * carrier is `absent` (the kernel then demands an auth denial); a tampered arm presenting the credited material itself
 * matches the valid digest (rejects).
 */
function bindCryptoCarriers(
  [t, s, r]: readonly [CarrierPlane, CarrierPlane, CarrierPlane],
  tE: HEntry | undefined,
  capIdx: CapOriginIndex,
  art: Readonly<
    Record<'t' | 's' | 'r', string | undefined> & { issued: string | null | undefined }
  >,
  isIsolated: (bearer: boolean) => boolean,
  peerArtifactControl: boolean,
): CarrierBinding {
  if (s.kind === 'ambiguous' || r.kind === 'ambiguous' || art.issued === null) return UNBOUND
  const vArt = art.s ?? s.artifact ?? art.issued,
    rArt = art.r ?? r.artifact,
    valid = carrierDigest(vArt, s.ambient),
    bearer = vArt === undefined && valid !== ''
  const bound =
    valid !== '' &&
    rArt === vArt &&
    (rArt !== undefined || r.ambient.length > 0) &&
    r.ambient.every(l => s.ambient.includes(l))
  const replayed = bound ? valid : carrierDigest(rArt, r.ambient)
  const base = { valid, replayed, bearer }
  if (t.kind === 'ambiguous') return { ...base, tampered: '', carrier: 'present' }
  const tArt = art.t ?? t.artifact
  // The tampered arm presents the credited material itself (the valid artifact / a replayed credential value): the
  // denial no longer isolates it, so it matches the valid digest and rejects.
  const sharesCred = t.ambient.some(l => !l.endsWith('=scrubbed') && r.ambient.includes(l))
  if (
    (tArt === rArt && sameLines(t.ambient, r.ambient)) ||
    (bearer ? sharesCred : tArt !== undefined && tArt === vArt)
  )
    return { ...base, tampered: valid, carrier: 'present' }
  const absent = { ...base, tampered: '', carrier: 'absent' } as const,
    none = { ...base, tampered: '', carrier: 'present' } as const,
    present = (tampered: string, allowIsolated = true): CarrierBinding => ({
      ...base,
      tampered,
      carrier: allowIsolated && isIsolated(bearer) ? 'isolated' : 'present',
    })
  if (bearer) {
    if (tArt !== undefined) return none
    if (t.ambient.length === 0) {
      const prov = tE?.wireCredentialProvenance
      const unauthenticated = Boolean(tE && !prov?.authenticated && !resolveEntryActor(capIdx, tE))
      return unauthenticated ? absent : none
    }
    return sameLines(lineNames(t.ambient), lineNames(r.ambient))
      ? present(carrierDigest(undefined, t.ambient))
      : none
  }
  const exactAmbient = sameLines(t.ambient, r.ambient)
  if (
    !exactAmbient &&
    !(
      peerArtifactControl &&
      tArt !== undefined &&
      sameLines(lineNames(t.ambient), lineNames(r.ambient))
    )
  )
    return none
  // When an ambient credential rides alongside a signature artifact, only an auth denial (never a 400/422 syntax
  // validation refusal) proves the artifact itself is an authorization boundary.
  return tArt === undefined
    ? absent
    : present(carrierDigest(tArt, t.ambient), exactAmbient && r.ambient.length === 0)
}
/**
 * Artifact-path peer control: when `tE` swaps the ambient credential relative to `rE`, accept ONLY a 403 forbidden
 * denial from a same-tenant peer of at least equal role on a cross-tenant target (never cross-tenant, lower-role,
 * unauthenticated 401, or own-tenant resource ownership denials).
 */
function isPeerArtifactControl(
  tE: HEntry | undefined,
  rE: HEntry | undefined,
  dstT: string,
  idx: HIndex,
  labels: Readonly<Record<string, string>> | undefined,
  capIdx: CapOriginIndex,
  crossTenantTarget: boolean,
): boolean {
  if (!crossTenantTarget || !tE || !rE || foldStatus(tE.step.status).kind !== 'forbidden')
    return false
  const tId = resolveEntryIdentity(tE),
    rId = resolveEntryIdentity(rE)
  if (
    !(
      tId.tenant &&
      rId.tenant &&
      normLow(tId.tenant) === normLow(rId.tenant) &&
      tId.role &&
      rId.role &&
      ROLE_RANK[tId.role] >= ROLE_RANK[rId.role]
    )
  )
    return false
  const rAuth = bearerActorOwnTenantsAndAuth([rE], idx, labels, capIdx, dstT)
  return !rAuth.authorizedInTarget && !rAuth.ownTenants.has(dstT)
}
/** Host-known memberships and authority of a bearer-path actor so entitled/own-tenant reads never confirm as replays. */
function bearerActorOwnTenantsAndAuth(
  entries: readonly (HEntry | undefined)[],
  idx: HIndex,
  labels: Readonly<Record<string, string>> | undefined,
  capIdx: CapOriginIndex,
  targetTenant: string,
): { ownTenants: Set<string>; authorizedInTarget: boolean } {
  const ownTenants = new Set<string>(),
    namedActors = new Set<string>()
  let authorizedInTarget = false
  const mergeLabelCI = (a: string | null, rl?: string | null): string | null => {
    let reg: string | undefined
    if (a && labels) {
      if (hasOwn(labels, a) && typeof labels[a] === 'string') reg = labels[a]
      else {
        const low = normLow(a)
        for (const [k, v] of Object.entries(labels))
          if (normLow(k) === low && typeof v === 'string') {
            reg = v
            break
          }
      }
    }
    return reg && rl && reg !== rl ? `${reg}; ${rl}` : (reg ?? rl ?? null)
  }
  const addLabel = (label: string | null | undefined): void => {
    for (const m of parseRoleMemberships(label)) if (m.tenant) ownTenants.add(normLow(m.tenant))
  }
  const inspect = (e: HEntry): void => {
    const act = actorOfEntry(e)?.trim() || null,
      idn = resolveEntryIdentity(e),
      merged = mergeLabelCI(act, e.actorRoleLabel)
    if (idn.tenant) ownTenants.add(normLow(idn.tenant))
    if (e.actorTenant) ownTenants.add(normLow(e.actorTenant))
    if (e.step.actor.tenant) ownTenants.add(normLow(e.step.actor.tenant))
    addLabel(merged)
    for (const cap of [
      ...(e.actorPersona?.startsWith('cap:') ? [e.actorPersona] : []),
      ...(e.consumedCapabilities ?? []),
    ]) {
      const em = capIdx.emitterActorOf(cap)
      if (!em) continue
      const emLabel = mergeLabelCI(em.actor, em.roleLabel)
      if (em.tenant) ownTenants.add(normLow(em.tenant))
      addLabel(emLabel)
      if (
        targetTenant &&
        hasAuthorityInTenant({ actor: em.actor, role: em.role, roleLabel: emLabel }, targetTenant)
          .authorized
      ) {
        authorizedInTarget = true
      }
    }
    const resolvedAct = resolveEntryActor(capIdx, e)
    if (resolvedAct) namedActors.add(normLow(resolvedAct))
    if (
      targetTenant &&
      hasAuthorityInTenant(
        { actor: act, role: idn.role ?? e.step.actor.role, roleLabel: merged },
        targetTenant,
      ).authorized
    ) {
      authorizedInTarget = true
    }
  }
  for (const e of entries) if (e) inspect(e)
  if (namedActors.size > 0) {
    for (const e of idx.entriesById.values()) {
      const act = actorOfEntry(e)?.trim()
      if (act && namedActors.has(normLow(act))) inspect(e)
    }
  }
  return { ownTenants, authorizedInTarget }
}
/**
 * c60-96d53360f6 G4: the replay's request-target less the query pairs carrying its own replayed signature artifact
 * (the capability, never an object selector), dropped on both sides alike, so a readback of the signed object (with
 * or without the signed query) binds on every other plane. Only a
 * pair whose decoded value digests to the carried artifact drops; an ambiguous carrier or undecodable pair keeps all.
 */
function withoutReplayedArtifact(e: HEntry, plane: CarrierPlane): HEntry {
  const pq = e.step.pathAndQuery
  const at = pq?.indexOf('?') ?? -1
  if (plane.kind !== 'carried' || !plane.artifact || !pq || at < 0) return e
  const kept = pq
    .slice(at + 1)
    .split('&')
    .filter(seg => {
      const parsed = parseQueryPairs(`?${seg}`)
      const value = parsed.kind === 'parsed' ? parsed.pairs[0]?.[1] : undefined
      return value === undefined || sha256Hex(value.trim()) !== plane.artifact
    })
  const path = pq.slice(0, at)
  return {
    ...e,
    step: { ...e.step, pathAndQuery: kept.length ? `${path}?${kept.join('&')}` : path },
  }
}
// @syntactic-regex: wire-grammar RFC 3986 query / fragment, RFC 6265 cookie-pair and RFC 9110 list delimiters
const CARRIED_VALUE_DELIMS = /[?&#;,\s]+/
/** One text's nested readings: percent-decoded, and every string of the JSON document it spells (repeated keys kept). */
function nestedReadings(text: string): string[] {
  const out: string[] = []
  try {
    out.push(decodeURIComponent(text))
  } catch {
    // An invalid percent escape has only its verbatim reading.
  }
  const doc = text.trim()
  if (!doc.startsWith('{') && !doc.startsWith('[') && !doc.startsWith('"')) return out
  const wj = parseWireJsonText(doc)
  const stack: unknown[] = wj.kind === 'invalid_or_truncated' ? [] : [orderedJsonReading(wj)]
  while (stack.length > 0) {
    const n = stack.pop()
    if (typeof n === 'string') out.push(n)
    else if (n !== null && typeof n === 'object') for (const v of Object.values(n)) stack.push(v)
  }
  return out
}
/**
 * Whether one request text carries a value digesting to `digest`: whole, a `k=v` value or a path segment, at any nesting
 * of percent / form encoding and JSON (c60-2caac25e38: a link inside a form field, a query value or JSON-in-form). Each
 * reading is split again; only one strictly shorter than its text is read further, so the worklist ends without a cap.
 */
function textCarriesDigest(text: string, digest: string): boolean {
  const seen = new Set([text])
  const work = [text]
  while (work.length > 0) {
    const item = work.pop()!
    // A form / query value is read whole before the wider split: an unescaped `,` or `?` inside it is its own data.
    const parts = [...item.split('&'), ...item.split(CARRIED_VALUE_DELIMS)].flatMap(p => {
      const eq = p.indexOf('=')
      return eq < 0 ? [p] : [p, p.slice(eq + 1)]
    })
    const pieces = [item, ...parts, ...item.split(CARRIED_VALUE_DELIMS).flatMap(p => p.split('/'))]
    for (const v of new Set(pieces.flatMap(p => [p, p.replaceAll('+', ' ')]))) {
      if (sha256Hex(v.trim()) === digest) return true
      for (const next of nestedReadings(v)) {
        if (next.length >= v.length || seen.has(next)) continue
        seen.add(next)
        work.push(next)
      }
    }
  }
  return false
}
/**
 * qa-lane-d2: the source request itself already carried the artifact (target, any header or body value), so its response
 * merely echoes a presented link and issues nothing. An ambiguous carrier or unreadable body counts as carried.
 */
function requestPresentsArtifact(e: HEntry, plane: CarrierPlane, digest: string): boolean {
  if (plane.kind === 'ambiguous' || plane.artifact === digest) return true
  if (rawRequestBodyText(e) === null) return true
  const stack: unknown[] = [
    e.step.pathAndQuery ?? e.step.route,
    e.step.requestHeaders,
    rawRequestBodyText(e),
    ...reqPlane(e).readings,
  ]
  while (stack.length > 0) {
    const n = stack.pop()
    if (typeof n === 'string') {
      if (textCarriesDigest(n, digest)) return true
    } else if (n !== null && typeof n === 'object') for (const v of Object.values(n)) stack.push(v)
  }
  return false
}
/**
 * qa-lane-d2: the resource the source exchange ISSUED the replayed artifact for (a response signed URL or a PRG
 * `Location` carrying that exact artifact). A merely presented link (a workspace-wide share token) names no resource.
 */
function issuedArtifactResource(
  e: HEntry | undefined,
  plane: CarrierPlane,
  replayed: string | undefined,
  issuedResource: string,
  prg: ReturnType<typeof prgIssuedArtifact>,
): string {
  if (!e || !replayed) return ''
  const resource =
    (extractIssuedSigDigest(e) === replayed ? issuedResource : '') ||
    (prg?.digest === replayed ? prg.resource : '')
  return resource && !requestPresentsArtifact(e, plane, replayed) ? resource : ''
}
/**
 * The source only issued, forwarded or opened the replayed link for the replayed resource itself, and served no tenant or
 * scope the replay did not: one object, one link, so the opener's own persona tenant is no scope the link crossed from.
 */
function linkUsedOnOwnResource(
  sE: HEntry | undefined,
  presented: string | undefined,
  prg: ReturnType<typeof prgIssuedArtifact>,
  [s, r]: readonly [HostAuthzDimension, HostAuthzDimension],
  replayed: string | undefined,
): boolean {
  if (!replayed || !r.requestSignedResource) return false
  const named = [
    { digest: extractIssuedSigDigest(sE), resource: s.issuedSignedResource },
    { digest: prg?.digest, resource: prg?.resource },
    { digest: presented, resource: s.requestSignedResource },
  ]
  return (
    named.some(l => l.digest === replayed && l.resource === r.requestSignedResource) &&
    // A clipped replay may serve the source's tenant unseen: the veto holds.
    (r.tenantsClipped || [...s.responseTenants].every(t => r.responseTenants.has(t))) &&
    (!s.responseScope || !r.responseScope || s.responseScope === r.responseScope)
  )
}
export function hydrateCryptoScope(h: HCtx): void {
  const { out, idx } = h
  rolesOf(h, CRYPTO_ROLES)
  const tRec = recOf(h, 'tamperedSignatureControl'),
    sRec = recOf(h, 'sourceValidIssuance'),
    rRec = recOf(h, 'replayedAcceptance')
  const tE = entryOf(h, 'tamperedSignatureControl'),
    sE = entryOf(h, 'sourceValidIssuance'),
    rE = entryOf(h, 'replayedAcceptance')
  const planes = [carrierPlane(tRec, tE), carrierPlane(sRec, sE), carrierPlane(rRec, rE)] as const
  const prg = prgIssuedArtifact(sE)
  const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_HANDLE_RE),
    sDim = hostAuthzDim(sE, capIdx),
    rDim = hostAuthzDim(rE, capIdx)
  const hostKnown = collectHostKnownTenants(
    idx.personaRoleLabels ?? h.econCtx?.personaRoleLabels,
    idx.entriesById.values(),
    e => [
      ...(e.actorTenant ? [e.actorTenant.toLowerCase()] : []),
      ...(e.step.actor.tenant ? [e.step.actor.tenant.toLowerCase()] : []),
    ],
  )
  const rbIds =
    h.econCtx?.verifiedPostMutationReadbackId !== undefined
      ? h.econCtx.verifiedPostMutationReadbackId
        ? [h.econCtx.verifiedPostMutationReadbackId]
        : []
      : (h.econCtx?.postChainReadbackExchangeIds ?? [])
  const replayThin = Boolean(rE && (!rRec || !hasSubstantivePayload(rRec) || isEntryStub(rE)))
  const postRb =
    rE && stepMutatesState(rE.step) && rbIds.length > 0
      ? mapIds(rbIds, idx.entriesById).find(rb =>
          Boolean(
            rb.exchangeId !== rE.exchangeId &&
            rb.exchangeId !== tE?.exchangeId &&
            rb.exchangeId !== sE?.exchangeId &&
            is2xx(rb.step.status) &&
            stepReadsState(rb.step) &&
            isPosTs(rb.timestampMs) &&
            (!isPosTs(rE.timestampMs) || rb.timestampMs! >= rE.timestampMs!) &&
            hasEntryBody(rb) &&
            !isEntryStub(rb) &&
            !isMaskedReadPayload(rb.step.json, rb.step.body) &&
            (restReadbackOnTarget(
              withoutReplayedArtifact(rb, planes[2]),
              withoutReplayedArtifact(rE, planes[2]),
            ) ||
              readbackRefsTargetEntity(rb, rE)) &&
            // c60-dcd72edc4a: a thin replay owns the delta only as the sole bound writer in host order (BH38).
            (!replayThin ||
              isBoundReadbackDelta(rb, rE, idx.entriesById) ||
              isReadbackOfNewlyCreatedEntity(rb, rE, idx.entriesById)),
          ),
        )
      : undefined
  const rbDim = postRb ? hostAuthzDim(postRb, capIdx) : null
  const same = Boolean(sRec && rRec && sRec.id === rRec.id),
    emitted = new Set(sE?.emittedCapabilities ?? [])
  const linked = same
    ? undefined
    : rE?.cryptoAttestations?.find(a => emitted.has(a.derivedFromCapabilityId))?.artifactDigest
  const rAtt = linked ?? attDigest(rE),
    rArt = rAtt ?? (planes[2].kind === 'carried' ? planes[2].artifact : undefined)
  const labels = idx.personaRoleLabels ?? h.econCtx?.personaRoleLabels
  // A clipped source may serve the replay's tenant unseen: its tenant is unread, never the opener's own persona tenant.
  const artSrcT = sDim.tenantsClipped ? '' : sDim.tenant,
    artRSelT = selectHostBoundCryptoTargetTenant(rDim.responseTenants, artSrcT, hostKnown),
    artDstT =
      artRSelT ||
      (rbDim ? selectHostBoundCryptoTargetTenant(rbDim.responseTenants, artSrcT, hostKnown) : '') ||
      artSrcT ||
      rDim.tenant
  const bind = same
    ? UNBOUND
    : bindCryptoCarriers(
        planes,
        tE,
        capIdx,
        {
          t: attDigest(tE),
          s: linked ?? attDigest(sE),
          r: rAtt,
          issued: prg?.digest === null ? null : (extractIssuedSigDigest(sE) ?? prg?.digest),
        },
        bearer => carrierOnlyDelta([tRec, tE], [rRec, rE], bearer),
        isPeerArtifactControl(
          tE,
          rE,
          artDstT,
          idx,
          labels,
          capIdx,
          Boolean(artSrcT && artDstT && artSrcT !== artDstT),
        ),
      )
  // ORACLE-SHAPE-9: a bearer credential is not bound to a URL resource, so only a host-known tenant pair scopes it.
  const sSigned = bind.bearer
      ? ''
      : issuedArtifactResource(sE, planes[1], rArt, sDim.issuedSignedResource, prg),
    rSigned = bind.bearer ? '' : rDim.requestSignedResource
  // Veto evidence, never scope credit: a link the source issued, forwarded or presented for the replayed resource itself.
  const sPresented =
      planes[1].kind === 'carried' && planes[1].artifact ? sDim.requestSignedResource : '',
    sVeto =
      sSigned ||
      ([sDim.issuedSignedResource, prg?.resource, sPresented].includes(rSigned) ? rSigned : '')
  const srcT = bind.bearer ? sDim.personaTenant : sDim.tenantsClipped ? artDstT : artSrcT,
    rSelT = bind.bearer
      ? selectHostBoundCryptoTargetTenant(rDim.responseTenants, srcT, hostKnown)
      : artRSelT
  const dstT = bind.bearer
    ? rSelT ||
      (rbDim ? selectHostBoundCryptoTargetTenant(rbDim.responseTenants, srcT, hostKnown) : '') ||
      srcT ||
      rDim.tenant
    : artDstT
  const presented = planes[1].kind === 'carried' ? planes[1].artifact : undefined,
    ownUse = !bind.bearer && linkUsedOnOwnResource(sE, presented, prg, [sDim, rDim], rArt)
  if (postRb) out.persistedImpact = true
  if (ownUse ? dstT : srcT) out.sourceTenant = ownUse ? dstT : srcT
  if (dstT) out.targetTenant = dstT
  if (sVeto) out.sourceSignedResource = sVeto
  if (rSigned) out.targetSignedResource = rSigned
  const bearerAuth =
    bind.bearer && dstT && dstT !== srcT
      ? bearerActorOwnTenantsAndAuth([sE, rE], idx, labels, capIdx, dstT)
      : null
  const bearerKnown =
    hostKnown.has(srcT) &&
    hostKnown.has(dstT) &&
    (srcT === dstT ||
      Boolean(bearerAuth && !bearerAuth.authorizedInTarget && !bearerAuth.ownTenants.has(dstT)))
  const [srcS, dstS] = bind.bearer
    ? bearerKnown
      ? [`tenant:${srcT}`, `tenant:${dstT}`]
      : ['', '']
    : ownUse
      ? [`resource:${rSigned}`, `resource:${rSigned}`]
      : sSigned && rSigned && sSigned !== rSigned
        ? [`resource:${sSigned}`, `resource:${rSigned}`]
        : sDim.responseScope && rDim.responseScope
          ? [sDim.responseScope, rDim.responseScope]
          : sSigned && rSigned
            ? [`resource:${sSigned}`, `resource:${rSigned}`]
            : [srcT ? `tenant:${srcT}` : '', dstT ? `tenant:${dstT}` : '']
  if (srcS) out.sourceScope = srcS
  if (dstS) out.targetScope = dstS
  out.tamperedSignatureDigest = bind.tampered
  out.tamperedSignatureCarrier = bind.carrier
  out.signatureDigest = bind.valid
  out.replayedSignatureDigest = bind.replayed
}
const fold = (t: string): string => t.trim().toLowerCase()
/**
 * Case-folded non-empty string AND number leaves of a {@link spelledJsonReading} by exact path (JSON-encoded segments),
 * each value tagged with its wire type (`s`/`n`: a string `"5"` and a number `5` are different values at one path),
 * the string leaf paths, every untagged spelling (a number also as its double reading), its keys and every node path
 * it fills (any value type, containers included).
 */
function jsonStringLeaves(root: unknown): {
  leaves: Map<string, string>
  strs: Set<string>
  spellings: Set<string>
  keys: Set<string>
  paths: Set<string>
} {
  const leaves = new Map<string, string>(),
    [strs, spellings, keys, paths] = [
      new Set<string>(),
      new Set<string>(),
      new Set<string>(),
      new Set<string>(),
    ],
    stack: Array<readonly [unknown, readonly (string | number)[]]> = [[root, []]]
  while (stack.length > 0) {
    const [n, at] = stack.pop()!,
      p = JSON.stringify(at),
      leaf = typeof n === 'string' ? readSpelledLeaf(n) : null
    paths.add(p)
    if (leaf && fold(leaf.spelling)) {
      const v = fold(leaf.spelling),
        num = leaf.valueType === 'json_number'
      leaves.set(p, `${num ? 'n' : 's'}${v}`)
      spellings.add(v)
      if (num) spellings.add(String(Number(v)))
      else strs.add(p)
    } else if (Array.isArray(n)) n.forEach((v, i) => stack.push([v, [...at, i]]))
    else if (n !== null && typeof n === 'object')
      for (const [k, v] of Object.entries(n)) {
        if (fold(k)) keys.add(fold(k))
        stack.push([v, [...at, k]])
      }
  }
  return { leaves, strs, spellings, keys, paths }
}
/**
 * One spelled reading ({@link spelledJsonReading}) of an entry's response JSON: its complete raw wire text, or the
 * host's own pre-parsed record when no text was kept (`responseDigestText`, the text a derived digest names). `null`:
 * absent, cut or a repeated key.
 */
function completeResponseJson(e: HEntry | undefined): { readonly value: unknown } | null {
  const wj = e ? parseWireJsonText(responseDigestText(e) ?? '') : null
  return wj?.kind === 'unique' ? { value: spelledJsonReading(wj) } : null
}
/**
 * QA-A66FA24EF: whether `cache_primed`'s clean control already exposes the victim's data, judged on sealed wire only
 * (a body digest that differs by one dynamic field proves nothing). Clear (`false`) only when both responses are
 * complete JSON with one reading, the victim prime carries >= 1 string leaf at a path the control does not fill at all,
 * none of the differing victim values (string or number) recurs anywhere in the control (string or number leaf, or
 * key) — including leaves at control-filled paths so reordered/relocated exposed data never escapes the veto — and the
 * control never names the victim's host-attested tenant. A path both bodies fill never clears, even with differing
 * values: a per-response dynamic field (render stamp, request id, token) differs there on the same victim data
 * (pmr-6c1391696311). Any absent / cut / lossy / ambiguous body, or no victim-only string leaf, is exposed.
 */
function cleanControlHoldsVictimData(ctrl: HEntry | undefined, prime: HEntry | undefined): boolean {
  const [c, p] = [completeResponseJson(ctrl), completeResponseJson(prime)]
  if (!c || !p || !prime) return true
  const [held, victim] = [jsonStringLeaves(c.value), jsonStringLeaves(p.value)]
  const anywhere = new Set([...held.spellings, ...held.keys])
  const differing = [...victim.leaves].filter(([at, v]) => held.leaves.get(at) !== v)
  const only = differing.filter(([at]) => victim.strs.has(at) && !held.paths.has(at))
  const tenant =
    [prime.actorTenant, prime.step.actor.tenant, resolveEntryIdentity(prime).tenant]
      .map(t => (typeof t === 'string' ? fold(t) : ''))
      .find(Boolean) ?? ''
  return (
    only.length === 0 ||
    differing.some(([, v]) => anywhere.has(v.slice(1))) ||
    (tenant !== '' && anywhere.has(tenant))
  )
}
export function hydrateParserCache(h: HCtx): void {
  const { out, raw } = h
  rolesOf(h, PARSER_ROLES)
  const { mode, inferredDifferentialKind } = resolveParserCacheMode(raw)
  if (mode) out.mode = mode
  if (mode === 'cache_primed') {
    const ck = pickStr(raw, 'cacheKey', 256),
      prime = recOf(h, 'victimOrPrimeRequest')
    if (ck) out.cacheKey = ck
    if (prime?.artifactDigest) out.victimArtifactDigest = prime.artifactDigest
    out.cleanControlContainsVictimData = cleanControlHoldsVictimData(
      entryOf(h, 'cleanControl'),
      entryOf(h, 'victimOrPrimeRequest'),
    )
    return
  }
  if (mode !== 'parser_differential') return
  const dk =
    hasOwn(raw, 'differentialKind') && raw.differentialKind !== undefined
      ? pickEnum(raw, 'differentialKind', DIFF_KIND_SET)
      : inferredDifferentialKind
  const df = pickStr(raw, 'differentialFeature', 128),
    ik = pickEnum(raw, 'impactKind', IMPACT_KIND_SET)
  if (dk) out.differentialKind = dk
  if (df) out.differentialFeature = df
  if (ik) out.impactKind = ik
  const c = entryOf(h, 'cleanControl'),
    p = entryOf(h, 'differentialProbe'),
    att = [c, p].flatMap(e => e?.wireCredentialProvenance?.vaultHeaderNames ?? []),
    es = [...h.idx.entriesById.values()],
    rawT = es.map(e => e.actorTenant ?? e.step.actor.tenant),
    ts = exactTenants(rawT, hostKnownTenants(es)),
    // BH46: both arms address the same object (header selectors + body); else no request differential.
    bound = Boolean(
      dk &&
      c &&
      p &&
      custodyHeadersAgree(c.step.requestHeaders, p.step.requestHeaders, att) &&
      differentialSelectorsBound(dk, c.step.requestHeaders, p.step.requestHeaders, att, ts) &&
      [c, p].every(e => rawRequestBodyText(e) !== null) &&
      differentialBodiesBound(dk, reqBodyOf(c), reqBodyOf(p)),
    )
  const wire = (e: HEntry): string | null =>
    dk === 'path_normalization'
      ? entryUrl(e)
      : dk === 'content_type_confusion'
        ? headerLookupCIStrict(e.step.requestHeaders, 'content-type')
        : dk === 'duplicate_json_key'
          ? rawRequestBodyText(e)
          : canonicalDiffHeaders(e.step.requestHeaders, att)
  const [cv, pv] = bound ? [wire(c!), wire(p!)] : [null, null]
  if (cv !== null && pv !== null) {
    out.canonicalValue = cv
    out.variantValue =
      dk === 'content_type_confusion'
        ? pv || cv
        : dk === 'duplicate_json_key'
          ? pv.length > 0 && hasDuplicateJsonKeyInRaw(pv)
            ? pv
            : cv
          : pv
  } else out.canonicalValue = out.variantValue = ''
  const rbE = entryOf(h, 'postMutationReadback')
  if (ik === 'mutation' && recOf(h, 'postMutationReadback'))
    out.mutationPersisted = Boolean(
      rbE && !isEntryStub(rbE) && isBoundReadbackDelta(rbE, p, h.idx.entriesById),
    )
}

export const SCOPED_CTL = wordSet('dual_tenant_abac temporal_revocation cryptographic_scope_replay')

export type EconOpCtx = {
  baseRec?: HRec | undefined
  finRec?: HRec | undefined
  actRecs: readonly HRec[]
  idx: HIndex
  fallbackSig: string
  econCtx?: EconomicAutoHydrateContext | undefined
}

export const SERIAL_STATUS: ReadonlySet<number> = new Set([200, 201, 204, 403, 409, 412, 429])
export const LEDGER_ARRAY_KEYS = ['entries', 'transactions', 'ledger'] as const
const LEDGER_AMOUNT_KEYS: ReadonlySet<string> = keyVarSet('amount amount_cents delta')
const LEDGER_GROUP_KEYS: ReadonlySet<string> = keyVarSet(
  'tenant_id tenant org_id account_id wallet_id',
)
const LEDGER_DIR_KEYS: ReadonlySet<string> = keyVarSet('type direction entry_type kind')
const LEDGER_STATUS_KEYS: ReadonlySet<string> = wordSet('status state')
const LEDGER_CURRENCY_KEYS: ReadonlySet<string> = keyVarSet(
  'currency currency_code asset unit denom',
)
const LEDGER_CREDIT_RE =
  /^(?:credit|deposit|inflow|topup|top_up|settlement|settlement_credit|payout_credit|adjustment_credit|income|mint)$/i
const LEDGER_DEBIT_RE =
  /^(?:debit|withdrawal|outflow|charge|purchase|payment|spend|fee|payout|transfer_out|refund|chargeback|debit_adjustment|expense)$/i
const LEDGER_NONFINAL_RE =
  /^(?:failed|fail|pending|processing|queued|reversed|void|voided|declined|cancelled|canceled|rejected|expired|draft|unconfirmed)$/i
export function extractLedgerBalanceMap(json: unknown): Record<string, number> | undefined {
  const items = ledgerRows(json, LEDGER_ARRAY_KEYS)
  if (items.length === 0) return undefined
  if (isClippedSnapshot(items) || mixedUnitRows(items, LEDGER_CURRENCY_KEYS)) return undefined // BH87: one unit
  if (isLedgerPage(json, items)) return undefined // BH92: a page of the history sums no balance
  const totals = new Map<string, number>()
  for (const item of items) {
    if (!isPlainRec(item)) return undefined // BH87: an unread row makes the ledger no read
    let amt: number | undefined,
      dir = '',
      group = ''
    for (const [ek, ev] of Object.entries(item)) {
      const lk = ek.toLowerCase(),
        sv = typeof ev === 'string' ? ev.trim() : ''
      if (LEDGER_AMOUNT_KEYS.has(lk)) {
        if (typeof ev !== 'number' || !Number.isFinite(ev)) return undefined
        amt ??= ev
      } else if (!dir && LEDGER_DIR_KEYS.has(lk) && sv) dir = sv
      else if (LEDGER_GROUP_KEYS.has(lk)) {
        // n6: a numeric id keeps its account, an unnamable one is no read. A numeric tenant / org id shares no namespace
        // with the account ids a transfer leg names, so it keys no account; a row with no account id is then no read.
        const gk = acctKeyOf(ev),
          orgNum = typeof ev === 'number' && !ACCT_ID_KEYS.includes(lk)
        if (gk === null || (orgNum && !rowNamesAcct(item))) return undefined
        if (!orgNum) group ||= gk ?? ''
      } else if (LEDGER_STATUS_KEYS.has(lk) && LEDGER_NONFINAL_RE.test(sv)) return undefined
    }
    if (amt === undefined) return undefined
    if (dir && !LEDGER_DEBIT_RE.test(dir) && !LEDGER_CREDIT_RE.test(dir)) return undefined
    const key = group && !FORBIDDEN_KEYS.has(group) ? group : 'default'
    totals.set(
      key,
      (totals.get(key) ?? 0) + (dir && LEDGER_DEBIT_RE.test(dir) && amt > 0 ? -amt : amt),
    )
  }
  return totals.size > 0 && !(totals.has('default') && totals.size > 1) // BH87: the placeholder never names an account
    ? Object.assign(Object.create(null) as Record<string, number>, Object.fromEntries(totals))
    : undefined
}
export const isHostPseudoOpEntry = (e: HEntry | undefined): boolean =>
  Boolean(
    e &&
    (e.evidenceRole === 'host_capability_op' ||
      e.evidenceRole === 'host_crypto_op' ||
      e.step.evidenceRole === 'host_capability_op' ||
      e.step.evidenceRole === 'host_crypto_op' ||
      e.op === 'capability' ||
      e.op === 'crypto' ||
      /^(?:SEAL|SIGN|DERIVE)$/i.test(e.step.method)),
  )
export const isRaceOpEntry = (e: HEntry | undefined): boolean =>
  Boolean(e && (e.op === 'race' || Boolean(e.raceBatchId?.trim())))
/**
 * pmr-87718e1de873: credit polarity. A real (non-pseudo-op) step that provably writes: an `unknown` effect (persisted /
 * repeated-key / target-less read verb, unread or truncated `POST`) is no write, so it never licenses a credit.
 */
export const isRealMut = (e: HEntry): boolean => stepMutatesState(e.step) && !isHostPseudoOpEntry(e)
/** Veto polarity: a real step that may write (a confounding writer unless it provably reads). */
export const isMayMut = (e: HEntry): boolean => stepMayMutate(e.step) && !isHostPseudoOpEntry(e)
export const isOkMutation = (e: HEntry): boolean => is2xx(e.step.status) && isRealMut(e)
export const methodRouteFam = (e: HEntry): string =>
  `${up(e.step.method)}|${routeFamily(entryRoute(e))}`
export function filterEconomicActionRecords(
  actRecs: readonly HRec[],
  entriesById: EntryMap,
): HRec[] {
  const real = actRecs.filter(a => !isHostPseudoOpEntry(entriesById.get(a.id)))
  const mutating = real.filter(a => {
    const e = entriesById.get(a.id)
    return e ? stepMutatesState(e.step) : !isReadMethod(a.method)
  })
  return mutating.length > 0 ? mutating : real
}
export const actorRouteKey = (e: HEntry): string => {
  const act = normLow(actorOfEntry(e)),
    fam = routeFamily(entryRoute(e))
  return act && fam ? `${act}|${up(e.step.method)}|${fam}` : ''
}
