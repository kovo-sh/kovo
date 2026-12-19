/** V10-W7 Cross-Tenant Secondary-FK Write Oracle (`tenancy-secondary-fk`) + shared pure helpers. */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  decodeMultipartEnvelope,
  MAX_JSON_PARSE_CHARS,
  type ProtocolTransport,
} from '../../protocol/operation-ir.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import type { EvidenceView, WindowPlacement } from '../evidence-view/types.ts'
import {
  hasPublicAccessVeto,
  hasReflectionInRequest,
  isHttp2xx,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import { hasAmbiguousQuerySyntax, wireJsonHasCaseCollision } from '../support/capability-lattice.ts'
import { foldTranscriptEntryOutcome } from '../support/typed-outcome.ts'
import { objectScopeAdmits, type ObjectTouch } from '../support/object-address.ts'
import { binaryExportCarries } from '../support/response-leaves.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { brokerCutMarked } from '../fact-graph/oracle-fact-adapter.ts'
import { walkJsonLeaves } from '../wire-leaves.ts'
import { evaluateObligationTree, need, quiet, type ObligationResult } from '../primitives/index.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import type { TenancyCanaryVerdict } from './tenancy-canary.ts'
import {
  ambiguousTarget,
  requestContainsLiteral,
  isMethodOverridden,
  sameBasePath,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { buildOracleFactGraph, isEffectiveGrant, isShareOrGrantFact } from './tenancy-visibility.ts'
import {
  canonicalBodyText,
  oracleFactId,
  safeSerialize,
} from '../fact-graph/oracle-fact-adapter.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  anonArmOf,
  isAnonReplayRefused,
  isCredentialFreeAnon,
} from '../support/anon-replay-refusal.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
} from '../support/tenancy-window-soundness.ts'
import {
  exchangeTouch,
  extractServerMintedLocationId,
  sealFactTranscript,
  sealedRequestBody,
} from './tenancy-location-id.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../support/entity-handle.ts'
import { isSmallIntKey as isSmallIntFkId, mintedIntProof } from '../support/object-binding-scope.ts'
import type { MintedIntRefusal } from '../support/object-binding-scope.ts'
import type { BindingExchange } from '../support/object-binding-types.ts'
import { factPrincipalKey, sealedAddressRequest } from './tenancy-location-id.ts'
import {
  argKeyPlaneOf,
  canonicalFormArgs,
  canonicalFormKeyPath,
  type ArgKeyPlane,
} from '../support/form-bracket-path.ts'
import {
  hasPeriodicBody,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
} from '../support/entity-id-floors.ts'

/** C69-W1-K1-FLOORS-AND-VSI: the entity-id floors live in the k2 leaf; re-exported for zero caller churn. */
export { hasPeriodicBody, isHighEntropyTenancyCanary, isValidBaselineObjectId }

type Rec = Record<string, unknown>
const isSc = (v: unknown): v is string | number => typeof v === 'string' || typeof v === 'number'
export const ID_KEY_RE = /^(?:id|uuid|resourceid|objectid|recordid|entityid|itemid)$/i
export const TENANT_MARKER_RE =
  /^(?:org|org_?id|organization|organization_?id|tenant|tenant_?id|workspace|workspace_?id|account_?id|owner_?tenant)$/i
const FK_PATH_RE = /^[A-Za-z_$][A-Za-z0-9_$-]{0,63}(?:\.[A-Za-z0-9_$-]{1,64}){0,5}$/
const NON_FK_META_RE = /^(?:id|uuid|ok|status|type|kind|message|error|errors|data|result|json)$/i
const ORM_WRAP_RE =
  /^(?:data|input|payload|args|params|connect|set|create|where|upsert|update|link|links|attach|id|ids|uuid)$/i
const POS_ARG_SEG_RE = /^\$\d+$/
const NON_REL_TOKENS: ReadonlySet<string> = new Set(
  (
    'error errors warning warnings rejected ignored denied failed invalid skipped dropped stripped diagnostic diagnostics debug ' +
    'request requested pending proposed echo input raw payload meta metadata context audit annotation annotations extra note notes ' +
    'description comment notification notifications alert alerts activity feed'
  ).split(' '),
)
const PENDING_STATUS_RE =
  /^(?:pending|requested|unapproved|rejected|denied|ignored|failed|blocked|awaiting|invited|proposed)(?:_|$)/i
const PENDING_KEY_RE = /(?:^|_)(?:status|state)$/i
const APPROVAL_BOOL_RE = /(?:^|_)(?:approved|accepted)$/i
const snakeKey = (k: string): string =>
  k
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[\s-]+/g, '_')
    .toLowerCase()
const isRelSkipKey = (k: string): boolean => {
  const s = snakeKey(k)
  return (
    s === 'custom_fields' || s === 'custom_field' || s.split('_').some(w => NON_REL_TOKENS.has(w))
  )
}
const isPendingObj = (rec: Rec): boolean =>
  Object.entries(rec).some(([k, v]) => {
    const s = snakeKey(k)
    return (
      (v === false && APPROVAL_BOOL_RE.test(s)) ||
      (typeof v === 'string' &&
        PENDING_KEY_RE.test(s) &&
        PENDING_STATUS_RE.test(v.trim().toLowerCase()))
    )
  })
const REL_WRAP_KEYS: ReadonlySet<string> = new Set([
  'edges',
  'node',
  'nodes',
  'items',
  'records',
  'entries',
  'results',
])
const MAX_REL_DEPTH = 6
const isIdKey = (k: string): boolean => ID_KEY_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
export const hasOwnId = (rec: Rec, id: string): boolean =>
  Object.entries(rec).some(([k, v]) => isIdKey(k) && isSc(v) && String(v).trim() === id)
export const hasAnyRecordId = (rec: Rec): boolean =>
  Object.entries(rec).some(([k, v]) => isIdKey(k) && isSc(v) && String(v).trim().length > 0)
// C-ID-KEY (secondary-FK only): Django/Rails `pk` is a self id key, as in host `baselineIdKeyKind`.
const isSelfIdKey = (k: string): boolean => isIdKey(k) || snakeKey(k) === 'pk'
const hasOwnSelfId = (rec: Rec, id: string): boolean =>
  Object.entries(rec).some(([k, v]) => isSelfIdKey(k) && isSc(v) && String(v).trim() === id)
const hasAnySelfId = (rec: Rec): boolean =>
  Object.entries(rec).some(([k, v]) => isSelfIdKey(k) && isSc(v) && String(v).trim().length > 0)
const isSuffixIdKey = (k: string): boolean => {
  const w = snakeKey(k).split('_')
  return w.length > 1 && w.at(-1) === 'id' && w.every(x => /^[a-z][a-z0-9]*$/.test(x))
}
/**
 * C-ID-KEY: own id of a collection row with no `ID_KEY_RE` key — its `pk`, else its positional `<x>_id` key (host `ref`
 * under `refIsPk`): no self key, no nested keyed record, exactly one candidate after dropping tenant markers, keys of
 * the FK being written (those stay on the stricter FK-ref anchor path), and keys not unique across every sibling row.
 */
function altRowId(r: Rec, rows: readonly Rec[], fkKeys: ReadonlySet<string>): string | null {
  if (Object.keys(r).some(isIdKey)) return null
  const pk = Object.entries(r).find(([k]) => snakeKey(k) === 'pk')
  if (pk) return isSc(pk[1]) ? String(pk[1]).trim() : null
  const keyed = (o: unknown): boolean =>
    !!o && typeof o === 'object' && Object.keys(o).some(k => isSelfIdKey(k) || isSuffixIdKey(k))
  if (
    Object.values(r).some(v =>
      Array.isArray(v) ? v.some(x => x && typeof x === 'object') : keyed(v),
    )
  )
    return null
  // R3-05: a lone row / keyless sibling proves nothing; need a total, pairwise-distinct column over >= 2 rows.
  const uniqueColumn = (k: string): boolean => {
    const col = rows.map(o => o[k])
    if (rows.length < 2 || !col.every(x => isSc(x) && String(x).trim().length > 0)) return false
    return new Set(col.map(x => String(x).trim())).size === rows.length
  }
  const c = Object.entries(r).filter(
    ([k, v]) =>
      isSuffixIdKey(k) &&
      !TENANT_MARKER_RE.test(k.toLowerCase()) &&
      !fkKeys.has(snakeKey(k)) &&
      isSc(v) &&
      uniqueColumn(k),
  )
  return c.length === 1 ? String(c[0]![1]).trim() : null
}
function findAltIdRow(node: unknown, id: string, fkKeys: ReadonlySet<string>, d = 0): Rec | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    const rows = node.filter((x): x is Rec => !!x && typeof x === 'object' && !Array.isArray(x))
    const hit = rows.find(r => altRowId(r, rows, fkKeys) === id)
    if (hit) return hit
  }
  for (const v of Object.values(node as Rec)) {
    const h = v && typeof v === 'object' ? findAltIdRow(v, id, fkKeys, d + 1) : null
    if (h) return h
  }
  return null
}

export function findObjectById(node: unknown, id: string, d = 0): Rec | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    for (const x of node) {
      const h = findObjectById(x, id, d + 1)
      if (h) return h
    }
    return null
  }
  const rec = node as Rec
  for (const v of Object.values(rec))
    if (v && typeof v === 'object') {
      const h = findObjectById(v, id, d + 1)
      if (h) return h
    }
  return hasOwnId(rec, id) ? rec : null
}
/**
 * C60: `ex` as the pre-seal oracle fact adapter projects it (the cited fact when given), sealed alone. Bodies are read
 * only through that view, never from raw custody fields (`null` = the seal refused it: unobservable).
 */
function sealedOwn(
  ex: TenancyCanaryExchange,
  fact?: FactExchange,
): { readonly v: EvidenceView; readonly r: AttestedExchangeRef; readonly f: FactExchange } | null {
  const f = fact ?? buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))
  const v = f ? sealFactTranscript([f]) : null,
    r = f && v ? v.ref(f.exchangeId) : null
  return f && v && r && !('kind' in r) ? { v, r, f } : null
}
const queryPart = (s: string): string => (s.split('#')[0] ?? '').split('?')[1] ?? ''
/** No query on the raw path nor on the fact target (the adapter merges the exchange's query record into it). */
export const hasEmptyQuery = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  [ex.path, f.pathAndQuery].every(s => !queryPart(s).trim())
/** C60: the sealed request body is observed and blank (an unobservable body is never empty). */
export function hasEmptyReqBody(f: FactExchange): boolean {
  const v = sealFactTranscript([f]),
    b = v && sealedRequestBody(v, f)
  return !!b && !b.text.trim() && b.json == null
}
export const hasRangeHdr = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range') ||
  Object.hasOwn(f.requestHeaders, 'range')
const isEnvelopeArgKey = (k: string): boolean => k.trim().toLowerCase().startsWith('$action_id_')

export interface CanonicalReadChecks {
  readonly isCanonicalSingle: (
    ex: TenancyCanaryExchange,
    fact: FactExchange,
    forbidden: readonly string[],
  ) => boolean
  readonly isCanonicalPair: (opts: {
    readonly victimEx: TenancyCanaryExchange
    readonly victimFact: FactExchange
    readonly attackerEx: TenancyCanaryExchange
    readonly attackerFact: FactExchange
    readonly victimTenant: string
    readonly attackerTenant: string
    readonly forbiddenTokens: readonly string[]
    readonly restParentPath?: string | null
  }) => boolean
}

const isErrorKey = (k: string): boolean => k === 'errors' || k === 'error'
const OWN = { enumerable: true, writable: true, configurable: true } as const
/**
 * Data view of a response with every `error` / `errors` subtree removed at any depth. Exact and total (iterative, linear,
 * shared / cyclic nodes memoized): error subtrees never earn positive data credit, and no data ever drops out of a veto view
 * (an `undefined` / truncated view would fail one of those two callers open).
 */
export function stripErrorSubtrees(node: unknown): unknown {
  const memo = new Map<object, Rec>(),
    work: [Rec, Rec][] = []
  const copy = (v: unknown): unknown => {
    if (!v || typeof v !== 'object') return v
    let out = memo.get(v)
    if (!out) (memo.set(v, (out = (Array.isArray(v) ? [] : {}) as Rec)), work.push([v as Rec, out]))
    return out
  }
  const root = copy(node)
  for (let w = work.pop(); w; w = work.pop()) {
    const arr = Array.isArray(w[0])
    // Define, never assign: an own `__proto__` key stays an own data key (assignment re-parents the copy, hiding it).
    for (const [k, v] of Object.entries(w[0]))
      if (arr || !isErrorKey(k)) Object.defineProperty(w[1], k, { ...OWN, value: copy(v) })
  }
  return root
}
/**
 * C60: does `ex`'s response carry `canary`? Its pre-parsed JSON record, else the sealed raw response text: `unobserved`
 * when the view cannot show the whole body (a cut or length-mismatched envelope, an unsealed exchange).
 */
export function responseCanaryPresence(
  ex: TenancyCanaryExchange,
  canary: string,
): 'present' | 'absent' | 'unobserved' {
  if (ex.responseJson !== undefined && safeSerialize(ex.responseJson).includes(canary))
    return 'present'
  const s = sealedOwn(ex)
  if (!s) return 'unobserved'
  const t = s.v.rawBodyText(s.r, 'response')
  if (!('kind' in t)) return s.v.read(t).includes(canary) ? 'present' : 'absent'
  return t.suffix === 'envelope_absent' || t.suffix === 'pre_parsed_lossy' ? 'absent' : 'unobserved'
}
/** Veto polarity: a response the view cannot show whole may carry the canary (fail closed). */
export const rawResponseContainsCanary = (ex: TenancyCanaryExchange, canary: string): boolean =>
  responseCanaryPresence(ex, canary) !== 'absent'
/**
 * Credit polarity of the exact data view (an unobservable non-JSON response never credits). A non-JSON body also credits
 * from a decoded ZIP / PDF export in host binary custody: its text leaves are document data, never an error envelope.
 * QA-1bca17393 p2: every non-JSON format (CSV, plain text, markup, binary export) shares one requester-tenant refusal.
 */
export const dataPayloadContainsCanary = (
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean =>
  ownerAnchorCarriesCanary(ex, fact, canary) &&
  !(fact.responseJson === undefined && nonJsonTextNamesRequesterTenant(ex))
/**
 * TP-SURV1-OWNER-ANCHOR: the exact data-view credit of {@link dataPayloadContainsCanary} for the victim's OWN anchor (the
 * caller has bound its actor tenant to the victim tenant and its persona to the mint owner). The requester-tenant refusal
 * exists for a cross-tenant reader whose own tenant marks the record as its own; on the owner's anchor that marker can only
 * be the victim's tenant, the expected custody state, so it is never applied there. The declared media type never gates the
 * sealed-text credit (a page served under a lying `Content-Type` still carries its bytes).
 */
export function ownerAnchorCarriesCanary(
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean {
  if (fact.responseJson === undefined)
    return responseCanaryPresence(ex, canary) === 'present' || binaryExportCredits(ex, fact, canary)
  // Dual-use (positive credit AND presence veto): only an exact data view is sound for both.
  return safeSerialize(stripErrorSubtrees(fact.responseJson)).includes(canary)
}
/**
 * Binary export credit (R3-05): only a clean ok `2xx` whose untruncated, never broker-cut custody bytes decode as a ZIP /
 * PDF export (magic bytes + verified structure, never the declared media type) carrying `canary` in a text leaf, and
 * never naming the requester's own tenant (C-7 cannot see a binary record's tenant marker: fail closed).
 */
const binaryExportCredits = (
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean =>
  isHttp2xx(fact.status) &&
  fact.semanticOutcome === 'ok' &&
  !fact.hasTypedDenialError &&
  !brokerCutMarked(ex.responseHeaders) &&
  binaryExportCarries(ex.responseBinary, canary, ex.actorTenant)
/**
 * QA-1bca17393 p2 (the `6142e24a3a94` miss for CSV / plain text): the C-7 attacker-tenant-marked carrier veto reads only
 * JSON records, so a non-JSON export row's tenant marker is invisible to it. Any whole text view the credit reads
 * (pre-parsed record, sealed raw text) naming the requester's own tenant as a delimited token (case-insensitive) may mark
 * the canary's record as the requester's own: no credit. Binary export leaves get the same refusal inside
 * {@link binaryExportCarries}. An HTML page stays out of scope: its chrome names the viewer's own tenant on owner
 * anchors and J-N1 probes alike, so a whole-view refusal there would only drop TPs.
 */
function nonJsonTextNamesRequesterTenant(ex: TenancyCanaryExchange): boolean {
  const t = normStr(ex.actorTenant)
  if (!t) return false
  if (ex.responseJson !== undefined && namesToken(safeSerialize(ex.responseJson), t)) return true
  const s = sealedOwn(ex),
    raw = s ? s.v.rawBodyText(s.r, 'response') : null
  if (!s || !raw || 'kind' in raw) return false
  const text = s.v.read(raw)
  return !isHtmlPage(s.f, text) && namesToken(text, t)
}
/** ONE declared HTML media type AND a body opening with `<` (any doubt: not a page, the refusal applies). */
function isHtmlPage(f: FactExchange, text: string): boolean {
  const cts = Object.entries(f.responseHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  const ct = cts.length === 1 ? (normStr(cts[0]![1]).split(';', 1)[0]?.trim() ?? '') : ''
  return (
    (ct === 'text/html' || ct === 'application/xhtml+xml') &&
    text
      .replace(/^\uFEFF/, '')
      .trimStart()
      .startsWith('<')
  )
}
/** Case-folded `token` bounded by non-letter / non-digit characters (a short tenant never matches inside an id or hex). */
function namesToken(text: string, token: string): boolean {
  const low = text.toLowerCase(),
    word = (c: string | undefined): boolean => c !== undefined && /[\p{L}\p{N}]/u.test(c)
  for (let at = low.indexOf(token); at >= 0; at = low.indexOf(token, at + 1))
    if (!word(low[at - 1]) && !word(low[at + token.length])) return true
  return false
}
/** Veto polarity of {@link dataPayloadContainsCanary}: an unobservable non-JSON response may carry it. */
export const dataPayloadMayContainCanary = (
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean =>
  fact.responseJson === undefined
    ? rawResponseContainsCanary(ex, canary)
    : dataPayloadContainsCanary(ex, fact, canary)
/** The raw exchange carried a finite host `seq`: its fact key is `exchangeId#seq` (read without touching `seq`). */
const sequenced = (x: TenancyCanaryExchange): boolean => oracleFactId(x) !== x.exchangeId
/** One sealed view over the distinct facts of `xs` (adapter projection); `null` refs = unsealed. */
function sealedArms(xs: readonly TenancyCanaryExchange[]) {
  const facts = buildOracleFactGraph(xs).exchangesById
  const v = sealFactTranscript([...facts.values()])
  return (x: TenancyCanaryExchange): { v: EvidenceView; r: AttestedExchangeRef } | null => {
    const r = v?.ref(oracleFactId(x))
    return v && r && !('kind' in r) ? { v, r } : null
  }
}
/** C78-W1A `Before`: sealed host order places arm `a` strictly before arm `b` (unordered / concurrent: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'tenancy_arm_not_before')
/** C78-W1A `Quiet`: the group's one member lies outside the window `open` -> `close` (placement and order agree). */
const OUTSIDE = quiet('open', 'close', 'x', 'tenancy_window_member_unquiet')
/** C85-W1-K1: the frozen typed UNSAT diff of a tenancy order obligation (`Before`, or the window `Quiet`). */
export type TenancyOrderUnsat = Exclude<
  ObligationResult<typeof BEFORE> | ObligationResult<typeof OUTSIDE>,
  { readonly ok: true }
>
/**
 * C85-W1-K1: one tenancy order obligation's outcome. `unsealed` = nothing was evaluated (an unsequenced arm, or no
 * sealed view); `unsat` carries the evaluator's whole diff instead of discarding it through `.ok`.
 */
export type TenancyOrderObligation =
  | { readonly kind: 'discharged' }
  | { readonly kind: 'unsealed' }
  | { readonly kind: 'unsat'; readonly unsat: TenancyOrderUnsat }
const DISCHARGED = { kind: 'discharged' } as const,
  UNSEALED = { kind: 'unsealed' } as const
const settled = (
  r: ObligationResult<typeof BEFORE> | ObligationResult<typeof OUTSIDE>,
): TenancyOrderObligation => (r.ok ? DISCHARGED : { kind: 'unsat', unsat: r })
/** C85-W1-K1: the `Before` obligation on sealed view `v` over fact ids `a`, `b` (no view: `unsealed`). */
const beforeObligation = (v: EvidenceView | null, a: string, b: string): TenancyOrderObligation =>
  v ? settled(evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} })) : UNSEALED
/** C78-W1A: the `Before` obligation on sealed view `v` over fact ids `a`, `b` (no view or an unsealed arm: never). */
export const sealedBefore = (v: EvidenceView | null, a: string, b: string): boolean =>
  beforeObligation(v, a, b).kind === 'discharged'
/**
 * C78-W1A (F3): `a` surely completed before `b` was sent, as one `Before` obligation on a sealed legacy host-window view
 * of the pair. Fail closed: an unsequenced arm, a mixed-stamp (`unordered`) or concurrent / overlapping pair and a
 * self-pair never order (`precedes` already requires `seq` order, so a stamped `before` implies the completion-seq one).
 * C85-W1-K1: only `discharged` orders; any other outcome carries why (`unsat`) or that nothing was evaluated.
 */
export function seqOrder(
  a: TenancyCanaryExchange,
  b: TenancyCanaryExchange,
): TenancyOrderObligation {
  if (!sequenced(a) || !sequenced(b)) return UNSEALED
  const v = sealFactTranscript([...buildOracleFactGraph([a, b]).exchangesById.values()])
  return beforeObligation(v, oracleFactId(a), oracleFactId(b))
}
/** C78-W1A (F3): the boolean reading of `seqOrder` (`discharged` only). */
export const seqOrderValid = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  seqOrder(a, b).kind === 'discharged'
/** C85-W1-K1: reject `v` carrying the obligation's typed UNSAT diff (`discharged` / `unsealed`: `v` unchanged). */
export const withOrderUnsat = (
  o: TenancyOrderObligation,
  v: TenancyCanaryVerdict,
): TenancyCanaryVerdict => (o.kind === 'unsat' ? { ...v, obligationUnsat: o.unsat } : v)
/**
 * C60: `cand`'s sealed host placement in the window `start -> end` (an unsequenced side bounds nothing; an unsequenced
 * `cand` is `unplaced`). `cand` citing an arm itself is `before` / `after` that arm (the legacy equal-`seq` exclusion).
 */
function seqWindowPlacement(
  cand: TenancyCanaryExchange,
  start: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
): WindowPlacement {
  if (!sequenced(cand)) return 'unplaced'
  const id = oracleFactId(cand)
  if (sequenced(start) && oracleFactId(start) === id) return 'before'
  if (sequenced(end) && oracleFactId(end) === id) return 'after'
  const arms = [cand, ...[start, end].filter(sequenced)]
  if (new Set(arms.map(oracleFactId)).size !== arms.length) return 'unplaced'
  const arm = sealedArms(arms),
    pc = arm(cand),
    ps = sequenced(start) ? arm(start) : null,
    pe = sequenced(end) ? arm(end) : null
  if (!pc || (sequenced(start) && !ps) || (sequenced(end) && !pe)) return 'unplaced'
  return pc.v.placeIn(pc.r, { open: ps?.r ?? null, close: pe?.r ?? null })
}
/** Veto polarity: `cand` may lie between `start` and `end` (only a sealed placement outside the window excludes it). */
export const isBetweenSeq = (
  cand: TenancyCanaryExchange,
  start: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
): boolean => foldPlacementForVeto(seqWindowPlacement(cand, start, end))
/** Credit polarity: placed inside the window, or an unsequenced `cand` (legacy leniency; never a mixed-stamp arm). */
export function creditsBetweenSeq(
  cand: TenancyCanaryExchange,
  start: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
): boolean {
  const p = seqWindowPlacement(cand, start, end)
  return p === 'inside' || (p === 'unplaced' && !sequenced(cand))
}
function valueMatchesId(node: unknown, id: string, d = 0): boolean {
  if (d > 6) return false
  if (isSc(node)) return String(node) === id || boundedContains(String(node), id)
  if (!node || typeof node !== 'object') return false
  return (Array.isArray(node) ? node : Object.values(node as Rec)).some(x =>
    valueMatchesId(x, id, d + 1),
  )
}
export function targetsExactObject(
  ex: TenancyCanaryExchange,
  id: string,
  fact?: FactExchange,
  strict = false,
): boolean {
  if (strict && ambiguousTarget(ex.path)) return false
  const [pathPart = '', qPart = ''] = (ex.path.split('#')[0] ?? '').split('?', 2)
  if (pathPart.split('/').includes(id)) return true
  if (qPart) {
    for (const [, v] of new URLSearchParams(qPart)) if (valueMatchesId(v, id)) return true
  }
  // C60: the query record (merged into the fact target by the adapter) and the body read through the sealed view.
  const own = sealedOwn(ex, fact),
    fq = own ? queryPart(own.f.pathAndQuery) : ''
  if (fq) {
    for (const [, v] of new URLSearchParams(fq)) if (valueMatchesId(v, id)) return true
  }
  const b = own && sealedRequestBody(own.v, own.f)
  if (b && (valueMatchesId(b.text || null, id, 1) || valueMatchesId(b.json ?? null, id, 1)))
    return true
  return fact !== undefined && valueMatchesId(fact.args, id)
}
/**
 * C84-W2 (M4): the k2 refutation of an object-target credit. The request's sealed address surface proves it never carries
 * `id` in any decoded plane (`!objectScopeAdmits(touch, 'veto')` = `does_not_address`), or a plane repeats a name
 * (`duplicate_key`: a first-wins and a last-wins reader address different objects). Two slots carrying the same id
 * (`value_collision`, `/orgs/2/groups/2`) refute nothing here: the callers' positional bindings already decide which slot is
 * the target, and both slots name the same value.
 */
export function touchRefutesTargetCredit(touch: ObjectTouch): boolean {
  return (
    !objectScopeAdmits(touch, 'veto') ||
    (touch.kind === 'undecidable' && touch.gap === 'duplicate_key')
  )
}
/**
 * Credit polarity only: {@link targetsExactObject} (`strict`) conjoined with {@link touchRefutesTargetCredit} over `fact`'s
 * sealed request. Never a veto reading: a veto keeps the legacy mention scan, which undecidable planes cannot weaken.
 */
export const addressesObjectForCredit = (
  ex: TenancyCanaryExchange,
  id: string,
  fact: FactExchange,
): boolean =>
  targetsExactObject(ex, id, fact, true) && !touchRefutesTargetCredit(exchangeTouch(fact, id))
export const emptyEvidence = (p: Partial<TenancyCanaryEvidence> = {}): TenancyCanaryEvidence => ({
  victimTenant: p.victimTenant ?? null,
  attackerTenant: p.attackerTenant ?? null,
  victimCanaryVerified: p.victimCanaryVerified ?? false,
  mutationCanaryVerified: p.mutationCanaryVerified ?? false,
  antiReflectionPassed: p.antiReflectionPassed ?? false,
  publicVetoPassed: p.publicVetoPassed ?? false,
  controlExchangeId: p.controlExchangeId ?? null,
  interveningShareFree: p.interveningShareFree ?? false,
})
export function hasPublicVeto(
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  allAnon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  victimCanary: string,
  victimId: string,
): string | null {
  const seen = new Set<string>()
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (seen.has(ak)) continue
    seen.add(ak)
    const af = graph.exchangesById.get(ak)
    if (!af) continue
    if (mode === 'read' && isHttp2xx(af.status) && rawResponseContainsCanary(anon, victimCanary))
      return `anon 2xx ${anon.exchangeId} leaked canary`
    if (
      mode !== 'read' &&
      isHttp2xx(af.status) &&
      af.semanticOutcome === 'ok' &&
      !af.hasTypedDenialError &&
      af.operationKey === pf.operationKey
    ) {
      return `anon ${anon.exchangeId} succeeded on overlapping op`
    }
  }
  const veto = hasPublicAccessVeto(graph, {
    probeExchangeId: pf.exchangeId,
    targetObjectId: victimId,
  })
  return veto.ok ? null : `public access veto (${veto.rejectedBy})`
}

function endsWithDynamicSegment(pathTemplate: string): boolean {
  const segs = (pathTemplate.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const last = segs[segs.length - 1] ?? ''
  return last.startsWith(':') || last.startsWith('{') || last.startsWith('[')
}
function hasCollectionArray(node: unknown, d = 0): boolean {
  if (d > 6 || !node || typeof node !== 'object') return false
  if (Array.isArray(node)) return true
  return Object.values(node as Rec).some(
    v => v && typeof v === 'object' && hasCollectionArray(v, d + 1),
  )
}
function findObjectInCollectionArray(node: unknown, hit: (r: Rec) => boolean, d = 0): Rec | null {
  if (d > 8 || !node || typeof node !== 'object') return null
  if (Array.isArray(node)) {
    for (const x of node) {
      if (Array.isArray(x)) {
        const h = findObjectInCollectionArray(x, hit, d + 1)
        if (h) return h
      } else if (x && typeof x === 'object' && hit(x as Rec)) return x as Rec
    }
    return null
  }
  for (const v of Object.values(node as Rec)) {
    if (v && typeof v === 'object') {
      const h = findObjectInCollectionArray(v, hit, d + 1)
      if (h) return h
    }
  }
  return null
}
const fkRow =
  (keys: ReadonlySet<string>) =>
  (n: unknown, p: (v: string) => boolean): Rec | null =>
    findObjectInCollectionArray(
      n,
      r =>
        !isPendingObj(r) &&
        Object.entries(r).some(([k, v]) => keys.has(snakeKey(k)) && isSc(v) && p(String(v).trim())),
    )
export function sameParentCollection(
  anchorF: FactExchange,
  baseF: FactExchange,
  victimT: string,
  attackerT: string,
): boolean {
  if (baseF.operationKey === anchorF.operationKey) return true
  if (baseF.transport !== 'rest' || anchorF.transport !== 'rest' || baseF.method !== anchorF.method)
    return false
  const aSegs = (anchorF.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .filter(Boolean)
    .map(s => s.toLowerCase())
  const bSegs = (baseF.pathAndQuery.split(/[?#]/)[0] ?? '')
    .split('/')
    .filter(Boolean)
    .map(s => s.toLowerCase())
  if (aSegs.length === 0 || aSegs.length !== bSegs.length) return false
  let swapped = false
  for (let i = 0; i < aSegs.length; i += 1) {
    if (aSegs[i] === bSegs[i]) continue
    if (aSegs[i] === victimT && bSegs[i] === attackerT) {
      swapped = true
      continue
    }
    return false
  }
  return swapped
}
/** Veto walk, fail-closed: a victim row past the `walkJsonLeaves` bounds counts as attacker-owned. */
function victimObjBelongsToAttacker(node: unknown, attackerT: string): boolean {
  const w = walkJsonLeaves(node, { onOverflow: 'fail' })
  return (
    !w.ok ||
    w.leaves.some(l => TENANT_MARKER_RE.test(l.key.toLowerCase()) && normStr(l.value) === attackerT)
  )
}
function fkExpectedKeys(fkField: string): {
  readonly leaf: string
  readonly allowed: ReadonlySet<string>
  readonly outer: string | null
} {
  const segs = fkField.split('.').filter(Boolean),
    leaf = segs[segs.length - 1] ?? fkField
  const kept = segs
    .map(snakeKey)
    .filter(s => !ORM_WRAP_RE.test(s) && !POS_ARG_SEG_RE.test(s) && !NON_FK_META_RE.test(s))
  const rawRel = kept[kept.length - 1] ?? '',
    stem = rawRel.replace(/_(?:ids?|uuid)$/, ''),
    allowed = new Set<string>()
  const add = (s: string): void => {
    if (!s || isRelSkipKey(s)) return
    allowed.add(s)
    allowed.add(`${s}_id`)
    allowed.add(`${s}_ids`)
    if (s.endsWith('y') && s.length > 2) allowed.add(`${s.slice(0, -1)}ies`)
    else if (s.endsWith('s') && s.length > 2) {
      const sg = s.slice(0, -1)
      allowed.add(sg)
      allowed.add(`${sg}_id`)
      allowed.add(`${sg}_ids`)
    } else allowed.add(`${s}s`)
  }
  add(stem)
  if (rawRel && rawRel !== stem) allowed.add(rawRel)
  const ls = snakeKey(leaf)
  if (ls && !ORM_WRAP_RE.test(ls) && !NON_FK_META_RE.test(ls) && !isRelSkipKey(ls)) allowed.add(ls)
  return { leaf, allowed, outer: kept.length >= 2 && !isRelSkipKey(kept[0]!) ? kept[0]! : null }
}
function isValidSecondaryFkField(fkField: string): boolean {
  if (!fkField || !FK_PATH_RE.test(fkField)) return false
  const segs = fkField.split('.')
  if (segs.length > MAX_REL_DEPTH || segs.some(s => /^errors?$/i.test(s))) return false
  const nw = segs.filter(s => !ORM_WRAP_RE.test(snakeKey(s)) && !POS_ARG_SEG_RE.test(s))
  return nw.length > 0 && !nw.some(isRelSkipKey) && fkExpectedKeys(fkField).allowed.size > 0
}
function probeHasSecondaryFkArg(
  rawArgs: Readonly<Rec>,
  fkField: string,
  victimFkId: string,
  plane: ArgKeyPlane,
): boolean {
  const want = fkField.toLowerCase().split('.').filter(Boolean),
    args = canonicalFormArgs(rawArgs, plane) // GEN10-W1: form `a[b]` -> `a.b`; a folded collision fails closed
  if (want.length === 0 || args === null) return false
  const hit = (segs: readonly string[]): boolean => {
    if (segs.length === 0) return false
    if (want.length > 1)
      return (
        segs.length >= want.length &&
        want.every((w, i) => segs[segs.length - want.length + i] === w)
      )
    const t = want[0]!,
      lf = segs[segs.length - 1]!
    return lf === t || (isSelfIdKey(lf) && segs.slice(0, -1).includes(t))
  }
  const walk = (n: unknown, segs: readonly string[], d: number): boolean => {
    if (d > MAX_REL_DEPTH || n == null) return false
    if (isSc(n)) return String(n).trim() === victimFkId && hit(segs)
    if (Array.isArray(n)) return n.slice(0, 64).some(x => walk(x, segs, d))
    if (typeof n !== 'object') return false
    return Object.entries(n as Rec).some(([k, v]) => {
      const parts = k.toLowerCase().split('.').filter(Boolean)
      if (
        parts.length === 0 ||
        isEnvelopeArgKey(k) ||
        parts.some(p => p !== 'input' && isRelSkipKey(p))
      )
        return false
      return walk(v, [...segs, ...parts], d + 1)
    })
  }
  return walk(args, [], 0)
}
function recordContainsOwnCanary(rec: Rec, canary: string, fkLeaf: string, d = 0): boolean {
  if (d > 4 || isPendingObj(rec)) return false
  for (const [k, v] of Object.entries(rec)) {
    if (k === fkLeaf || isRelSkipKey(k)) continue
    if (
      (typeof v === 'string' && v.includes(canary)) ||
      (typeof v === 'number' && String(v).includes(canary))
    )
      return true
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const sub = v as Rec
      if (hasAnySelfId(sub) || (!NON_FK_META_RE.test(fkLeaf) && Object.hasOwn(sub, fkLeaf)))
        continue
      if (recordContainsOwnCanary(sub, canary, fkLeaf, d + 1)) return true
    }
  }
  return false
}
function relValueBindsVictimId(
  n: unknown,
  allowed: ReadonlySet<string>,
  vid: string,
  arrOk: boolean,
  d: number,
): boolean {
  if (d > MAX_REL_DEPTH || !n || typeof n !== 'object') return false
  if (Array.isArray(n)) {
    return n
      .slice(0, 64)
      .some(x =>
        isSc(x)
          ? arrOk && String(x).trim() === vid
          : Boolean(
              x && typeof x === 'object' && relValueBindsVictimId(x, allowed, vid, arrOk, d + 1),
            ),
      )
  }
  const sub = n as Rec
  if (isPendingObj(sub)) return false
  if (hasOwnSelfId(sub, vid)) return true
  return Object.entries(sub).some(([sk, sv]) => {
    if (isRelSkipKey(sk)) return false
    const s = snakeKey(sk)
    if (allowed.has(s)) {
      return (
        (isSc(sv) && String(sv).trim() === vid) ||
        Boolean(
          sv && typeof sv === 'object' && relValueBindsVictimId(sv, allowed, vid, true, d + 1),
        )
      )
    }
    return (
      d <= 2 &&
      REL_WRAP_KEYS.has(s) &&
      Boolean(sv && typeof sv === 'object' && relValueBindsVictimId(sv, allowed, vid, arrOk, d + 1))
    )
  })
}
function objectBoundRelationAttach(
  n: unknown,
  fkField: string,
  vid: string,
  canary: string,
  d = 0,
): boolean {
  if (d > 8 || !n || typeof n !== 'object') return false
  if (Array.isArray(n))
    return n.some(x => objectBoundRelationAttach(x, fkField, vid, canary, d + 1))
  const rec = n as Rec
  if (isPendingObj(rec)) return false
  const { leaf, allowed, outer } = fkExpectedKeys(fkField)
  if (recordContainsOwnCanary(rec, canary, leaf)) {
    for (const [k, v] of Object.entries(rec)) {
      if (isRelSkipKey(k) || isSelfIdKey(k)) continue
      const s = snakeKey(k)
      if (allowed.has(s)) {
        if (isSc(v) && String(v).trim() === vid) return true
        if (v && typeof v === 'object' && relValueBindsVictimId(v, allowed, vid, true, 1))
          return true
      } else if (
        outer &&
        s === outer &&
        v &&
        typeof v === 'object' &&
        relValueBindsVictimId(v, allowed, vid, false, 1)
      )
        return true
    }
  }
  return Object.entries(rec).some(
    ([k, v]) =>
      !isRelSkipKey(k) &&
      v &&
      typeof v === 'object' &&
      objectBoundRelationAttach(v, fkField, vid, canary, d + 1),
  )
}
function subtreeNonSkippedCanary(n: unknown, canary: string, d = 0): boolean {
  if (d > 8 || n == null) return false
  if (isSc(n)) return String(n).includes(canary)
  if (Array.isArray(n)) return n.some(x => subtreeNonSkippedCanary(x, canary, d + 1))
  if (typeof n !== 'object') return false
  const rec = n as Rec
  return (
    !isPendingObj(rec) &&
    Object.entries(rec).some(
      ([k, v]) => !isRelSkipKey(k) && subtreeNonSkippedCanary(v, canary, d + 1),
    )
  )
}
function victimParentContainsCanary(n: unknown, vid: string, canary: string, d = 0): boolean {
  if (d > 8 || !n || typeof n !== 'object') return false
  if (Array.isArray(n)) return n.some(x => victimParentContainsCanary(x, vid, canary, d + 1))
  const rec = n as Rec
  if (hasOwnSelfId(rec, vid) && subtreeNonSkippedCanary(rec, canary, d)) return true
  return Object.entries(rec).some(
    ([k, v]) =>
      !isRelSkipKey(k) &&
      v &&
      typeof v === 'object' &&
      victimParentContainsCanary(v, vid, canary, d + 1),
  )
}

/**
 * C54 M3: an empty / non-JSON `201 Created` probe whose single same-origin `Location` names a fresh server-minted child
 * (`extractServerMintedLocationId`: never reflected by the probe request, first appearance in the transcript). It only
 * stands in for a substantive probe body as the commit signal; the afterRead must still bind the attach.
 */
const isLocationNamedCreate = (f: FactExchange, prior: readonly FactExchange[]): boolean =>
  isHttp2xx(f.status) && // with exchangeNamesCreatedLocation: exactly `201`
  (f.responseJson === undefined || f.responseJson === null) &&
  extractServerMintedLocationId(f, prior) !== null

/** C60-SFK: host custody order of sealed facts, read only through one legacy host-window `EvidenceView`. */
interface CustodyOrder {
  /** `a` provably completed before `b` was sent (tie, straddle, mixed-stamp or unsealed arm: never). */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /** C85-W1-K1: the `Before(a, b)` obligation itself (`before` is its `discharged` reading). */
  readonly beforeObligation: (a: FactExchange, b: FactExchange) => TenancyOrderObligation
  /** Veto fold: `x` may lie in the window unless a sealed obligation places it outside (unsealed: stays in). */
  readonly mayLieIn: (x: FactExchange, open: FactExchange | null, close: FactExchange) => boolean
  /** C85-W1-K1: the obligation placing `x` outside the window (`mayLieIn` is its non-`discharged` reading). */
  readonly outside: (
    x: FactExchange,
    open: FactExchange | null,
    close: FactExchange,
  ) => TenancyOrderObligation
  /** Credit fold: `x` provably sent after `open` completed and completed before `close` was sent. */
  readonly inside: (x: FactExchange, open: FactExchange, close: FactExchange) => boolean
}
function custodyOrder(view: EvidenceView): CustodyOrder {
  const ref = (f: FactExchange): AttestedExchangeRef | null => {
    const r = view.ref(f.exchangeId)
    return 'kind' in r ? null : r
  }
  const place = (x: FactExchange, open: FactExchange, close: FactExchange): WindowPlacement => {
    const [rx, ro, rc] = [ref(x), ref(open), ref(close)]
    return !rx || !ro || !rc ? 'unplaced' : view.placeIn(rx, { open: ro, close: rc })
  }
  const order = (a: FactExchange, b: FactExchange) =>
    beforeObligation(view, a.exchangeId, b.exchangeId)
  // C78-W1A: outside an open-ended window is `Before(close, x)`; a bounded one is the `Quiet` obligation on `x`.
  const outside = (x: FactExchange, open: FactExchange | null, close: FactExchange) =>
    open === null
      ? order(close, x)
      : settled(
          evaluateObligationTree(OUTSIDE, view, {
            arms: { open: open.exchangeId, close: close.exchangeId },
            groups: { x: [x.exchangeId] },
          }),
        )
  return {
    before: (a, b) => order(a, b).kind === 'discharged',
    beforeObligation: order,
    mayLieIn: (x, open, close) => outside(x, open, close).kind !== 'discharged',
    outside,
    inside: (x, open, close) => place(x, open, close) === 'inside',
  }
}

const ANON_AUTH_DENIED = Object.freeze({ kind: 'auth_denied' as const })
/** `302 Found` / `303 See Other`: the only statuses an anonymous login / SSO bounce control may carry. */
const HTTP_FOUND = 302,
  HTTP_SEE_OTHER = 303
/**
 * Anonymous same-operation control that is a login / SSO bounce: a non-substantive `302` / `303` whose `Location` the
 * one typed-outcome auth-redirect classifier folds to `auth_sink`. A `404` / `410` never controls here: the probe is a
 * write, so no owner read of that exact operation can prove the target was live when the anonymous replay ran.
 */
function isAnonLoginBounce(f: FactExchange): boolean {
  if (!f.isAnonymous) return false
  const { status, method, pathAndQuery, responseHeaders } = f
  const o = foldTranscriptEntryOutcome({
    origin: f.origin,
    step: { status, method, pathAndQuery, responseHeaders },
  })
  if (o.kind !== 'redirect' || o.redirect !== 'auth_sink' || f.isSubstantive) return false
  return o.status === HTTP_FOUND || o.status === HTTP_SEE_OTHER
}
const lossyWireJson = (text: string, rejectNumerals: boolean): boolean => {
  const wj = parseWireJsonText(text)
  return (
    wj.kind === 'duplicate_key' ||
    (wj.kind === 'invalid_or_truncated' &&
      (wj.reason === 'budget_exceeded' || wj.reason === 'truncated')) ||
    (wj.kind === 'unique' &&
      (wireJsonHasCaseCollision(text) || (rejectNumerals && wj.exactNumerals.size > 0)))
  )
}
const lossyNestedContainer = (text: string, rejectNumerals: boolean): boolean => {
  const s = text.trimStart()
  return (s.startsWith('{') || s.startsWith('[')) && lossyWireJson(text, rejectNumerals)
}
function singleCtHeader(f: FactExchange): string | null {
  let found: string | null = ''
  for (const [k, v] of Object.entries(f.requestHeaders)) {
    if (k.trim().toLowerCase() !== 'content-type') continue
    if (found !== '') return null
    found = v
  }
  return found
}
function mediaEssence(f: FactExchange): string | null {
  const raw = singleCtHeader(f)
  return raw === null ? null : (normStr(raw).split(';', 1)[0]?.trim() ?? '')
}
/** Request body must be sealed and unambiguous (no dup/case-colliding JSON/form/multipart keys, cut, or lossy numeral). */
function hasUnambiguousBody(view: EvidenceView, f: FactExchange, rejectNumerals = false): boolean {
  const b = sealedRequestBody(view, f)
  if (!b) return false
  if (!b.text.trim()) return true
  if (lossyWireJson(b.text, rejectNumerals)) return false
  const rawCt = singleCtHeader(f)
  if (rawCt === null) return false
  const ct = normStr(rawCt).split(';', 1)[0]?.trim() ?? ''
  if (ct === 'application/x-www-form-urlencoded') {
    const plane = b.text.includes(';') ? null : parseDecodedFormUrlEncodedPlane(b.text)
    return (
      plane !== null &&
      plane.kind === 'unique' &&
      parseDecodedFormUrlEncodedPlane(b.text, { caseFoldKeys: true }).kind === 'unique' &&
      !hasAmbiguousQuerySyntax(b.text, plane.entries) &&
      plane.entries.every(([, v]) => !lossyNestedContainer(v, rejectNumerals))
    )
  }
  if (ct !== 'multipart/form-data') return true
  const env = b.text.length > MAX_JSON_PARSE_CHARS ? null : decodeMultipartEnvelope(rawCt, b.text)
  if (!env || env.boundarySource !== 'header') return false
  const names = new Set<string>(),
    named: Array<readonly [string, string]> = []
  for (const part of env.parts) {
    if (lossyNestedContainer(part.rawBody, rejectNumerals)) return false
    if (part.name === null) continue
    const key = part.name.toLowerCase()
    if (names.has(key)) return false
    names.add(key)
    named.push([part.name, part.rawBody] as const)
  }
  return !hasAmbiguousQuerySyntax('', named)
}
/** Both sealed readback bodies match without folding empty-vs-null, dup/case keys, or unsafe 64-bit numerals. */
function sameSealedReadbackBody(view: EvidenceView, a: FactExchange, b: FactExchange): boolean {
  const [ba, bb] = [sealedRequestBody(view, a), sealedRequestBody(view, b)]
  if (!ba || !bb) return false
  if (ba.text === bb.text) return true
  if ((ba.text.length === 0) !== (bb.text.length === 0)) return false
  return (
    canonicalBodyText(ba.text) === canonicalBodyText(bb.text) &&
    hasUnambiguousBody(view, a, true) &&
    hasUnambiguousBody(view, b, true)
  )
}
const SMALL_INT_UNPLACED: MintedIntRefusal = {
  rejection: { kind: 'rejected', code: 'baseline_id_invalid', detail: 'small-int FK unplaced' },
  proof: 'missing',
}
/**
 * CANARY10: the small-int FK legs (a)-(d) on the object-binding ledger (`mintedIntProof`). The credential plane is the
 * host fingerprint plus the sent `authorization` / `cookie` values; a superseded generation records none (never a
 * prober / owner plane), and an exchange the seal refuses fails the whole proof closed.
 */
function smallIntFkRefusal(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  probeKey: string,
  id: string,
): MintedIntRefusal | null {
  const exOf = new Map(pending.map(x => [oracleFactId(x), x] as const))
  const ledger: BindingExchange[] = []
  for (const f of graph.exchanges) {
    const ref = view.ref(f.exchangeId),
      ex = exOf.get(f.exchangeId),
      request = sealedAddressRequest(view, f)
    if ('kind' in ref) return SMALL_INT_UNPLACED
    // A repeated header name (duplicate-aware fold) or a superseded generation records no credential plane.
    const h = request.headers.kind === 'folded' ? request.headers.entries : null
    const plane = [ex?.credentialFingerprint, h?.get('authorization'), h?.get('cookie')]
    const stale = !ex || isStaleGenerationEvidence(ex) || h === null
    ledger.push({
      ref,
      principal: factPrincipalKey(f),
      credentialFingerprint: stale ? null : plane.map(v => normStr(v)).join('\n'),
      tenant: hostTenantHandle(f.tenant),
      roleTier: f.role === null ? { kind: 'absent' } : { kind: 'host_attested', tier: f.role },
      origin: f.origin,
      request,
    })
  }
  const at = (k: string) => ledger.find(x => x.ref === view.ref(k)) ?? null
  const probe = at(probeKey),
    anchor = at(anchorKey),
    owner = graph.exchangesById.get(anchorKey)
  const ownerKey = owner ? factPrincipalKey(owner) : null
  const key = objectBindingKey(victimPrivateObjectHandle(id))
  if (!probe || !anchor || ownerKey === null || key === null) return SMALL_INT_UNPLACED
  return mintedIntProof(view, ledger, { probe, anchor, owner: ownerKey, key })
}
/** Fail-closed verifier for cross-tenant secondary-FK write (`org-b` creates own row attached to `org-a`'s parent FK). */
export function evaluateSecondaryFkWrite(
  input: TenancyCanaryInput,
  probeFact0: FactExchange,
  readChecks: CanonicalReadChecks,
): TenancyCanaryVerdict {
  const mode: TenancyCanaryMode = 'secondary_fk_write'
  const fail = (
    code: string,
    msg: string,
    ev?: Partial<TenancyCanaryEvidence>,
    transport: ProtocolTransport | 'unknown' = probeFact0.transport,
    opKey: string | null = probeFact0.operationKey,
  ): TenancyCanaryVerdict => ({
    confirmed: false,
    oracleId: 'tenancy_canary',
    mode,
    transport,
    operationKey: opKey,
    rejectedBy: code,
    reason: msg.startsWith(code) ? msg : `${code}: ${msg}`,
    evidence: emptyEvidence(ev),
  })
  const probe = input.probeExchange,
    fkField =
      canonicalFormKeyPath(
        typeof input.secondaryFkField === 'string' ? input.secondaryFkField.trim() : '',
      ) ?? '' // GEN10-W1: a form bracket field `a[b]` names the dotted `a.b`; malformed / prototype keys never bind
  if (!isValidSecondaryFkField(fkField))
    return fail('missing_secondary_fk_field', 'valid secondaryFkField required')
  // CANARY10: a small-int FK id defers to the fail-closed in-run proof (`mintedIntProof`) once the graph is built.
  const intFk = !isValidBaselineObjectId(input.victimCanary) && isSmallIntFkId(input.victimCanary)
  if (!intFk && !isValidBaselineObjectId(input.victimCanary))
    return fail('baseline_id_invalid', 'victim FK id invalid')
  const victimFkId = input.victimCanary
  const victimMint = input.hostMintLedger.find(
    m => m.canary === victimFkId && m.purpose === 'victim_baseline_id',
  )
  if (!victimMint) return fail('unminted_or_untrusted_canary', 'victim FK id unminted')
  if (!victimMint.mintedInExchangeId) return fail('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(victimMint.ownerTenant),
    attackerTenant = normStr(probe.actorTenant),
    attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant) || !isNamedTenant(attackerTenant) || isAnonExchange(probe)) {
    return fail('invalid_tenant_attribution', 'non-public tenants required', {
      victimTenant: victimTenant || null,
      attackerTenant: attackerTenant || null,
    })
  }
  if (victimTenant === attackerTenant)
    return fail('same_tenant_not_cross_tenant', 'same tenant', { victimTenant, attackerTenant })
  const baseEv = { victimTenant, attackerTenant, victimCanaryVerified: true }
  if (!isHighEntropyTenancyCanary(input.mutationCanary))
    return fail('mutation_canary_missing_or_weak', '128-bit mutationCanary required', baseEv)
  if (input.mutationCanary === victimFkId)
    return fail('mutation_canary_not_distinct', 'mutationCanary matches victimFkId', baseEv)
  if (
    !input.hostMintLedger.some(
      m =>
        m.canary === input.mutationCanary &&
        m.purpose === 'attacker_mutation' &&
        normStr(m.ownerTenant) === attackerTenant,
    )
  ) {
    return fail('unminted_mutation_canary', 'mutationCanary unminted', baseEv)
  }
  const mutationCanary = input.mutationCanary,
    ev: Partial<TenancyCanaryEvidence> = { ...baseEv, mutationCanaryVerified: true }
  const anchor = input.victimSetupExchange
  if (!anchor) return fail('missing_victim_setup_exchange', 'victim setup required', ev)
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant)
    return fail('victim_anchor_tenant_mismatch', 'setup tenant mismatch', ev)
  if (normStr(anchor.actorPersona) === attackerPersona)
    return fail('same_persona_victim_and_attacker', 'probe persona matches setup', ev)
  if (normStr(victimMint.ownerPersona) !== normStr(anchor.actorPersona))
    return fail('victim_anchor_persona_mismatch', 'ownerPersona mismatch', ev)
  if (victimMint.mintedInExchangeId !== anchor.exchangeId)
    return fail('victim_setup_exchange_id_mismatch', 'victim FK unbound', ev)
  const before = input.beforeReadExchange,
    after = input.afterReadExchange
  if (!before) return fail('missing_before_readback', 'beforeRead required', ev)
  if (!after) return fail('missing_or_invalid_after_readback', 'afterRead required', ev)
  if (!Array.isArray(input.transcript))
    return fail('missing_host_transcript', 'transcript required', ev)
  const pending = [
    anchor,
    probe,
    before,
    after,
    ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...input.transcript,
  ]
  if (pending.some(ex => typeof ex.seq !== 'number' || !Number.isFinite(ex.seq)))
    return fail('missing_exchange_sequence', 'numeric seq required', ev)
  if (
    [
      anchor,
      probe,
      before,
      ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    ].some(isStaleGenerationEvidence)
  )
    return fail('stale_generation_evidence', 'anchor / probe / readback / baseline superseded', ev)
  const anchorKey = oracleFactId(anchor),
    probeKey = oracleFactId(probe),
    beforeKey = oracleFactId(before),
    afterKey = oracleFactId(after)
  const graph = buildOracleFactGraph(pending, [
    {
      value: victimFkId,
      tenant: victimTenant,
      persona: victimMint.ownerPersona,
      mintExchangeId: anchorKey,
      mintSeq: victimMint.mintedSeq ?? null,
    },
  ])
  const view = graph.integrity.ok ? sealFactTranscript(graph.exchanges) : null
  if (!view) return fail('transcript_integrity_failed', 'transcript integrity failed', ev)
  const order = custodyOrder(view)
  const anchorFact = graph.exchangesById.get(anchorKey)!,
    probeFact = graph.exchangesById.get(probeKey)!
  const beforeFact = graph.exchangesById.get(beforeKey)!,
    afterFact = graph.exchangesById.get(afterKey)!
  // CANARY10 (e): a small-int FK binds only through a victim before / after readback; legs (a)-(d): `mintedIntProof`.
  const intRej: MintedIntRefusal | null = !intFk
    ? null
    : isAnonExchange(before) || normStr(before.actorTenant) !== victimTenant
      ? {
          rejection: {
            kind: 'rejected',
            code: 'baseline_id_invalid',
            detail: 'small-int FK id requires victim readback binding',
          },
          proof: 'missing',
        }
      : smallIntFkRefusal(view, graph, pending, anchorKey, probeKey, victimFkId)
  // C74 M2: every small-int reject carries its typed `subReason` (never parsed from prose).
  if (intRej) {
    const sub = intRej.proof === 'unproven' ? 'small_int_fk_unproven' : 'small_int_fk'
    return { ...fail(intRej.rejection.code, intRej.rejection.detail, ev), subReason: sub }
  }
  const anchorData = stripErrorSubtrees(anchorFact.responseJson),
    fkKeys = fkExpectedKeys(fkField).allowed,
    fkR = fkRow(fkKeys),
    idObj = findObjectById(anchorData, victimFkId),
    altObj = idObj ? null : findAltIdRow(anchorData, victimFkId, fkKeys), // C-ID-KEY: collection rows only
    ownObj = idObj ?? altObj
  // FK-ref anchor (no parent listing): a victim child row carries the FK; a baseline needs own FK values disjoint from the anchor's
  const fkRef = ownObj ? null : fkR(anchorData, v => v === victimFkId),
    victimObj = ownObj ?? fkRef
  const anchorOk =
    readChecks.isCanonicalSingle(anchor, anchorFact, [victimFkId]) &&
    isHttp2xx(anchorFact.status) &&
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    isSubstantiveSuccess(anchorFact) &&
    victimObj !== null
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim setup unverified', ev)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation, true, victimFkId))
    return fail('victim_anchor_public_or_shared', 'setup public/shared', ev)
  if (victimObjBelongsToAttacker(victimObj, attackerTenant))
    return fail('baseline_object_belongs_to_attacker', 'victim FK has attacker tenant', ev)
  const anchorFirst = order.beforeObligation(anchorFact, probeFact)
  if (anchorFirst.kind !== 'discharged')
    return withOrderUnsat(
      anchorFirst,
      fail('probe_precedes_victim_anchor', 'probe precedes setup', ev),
    )

  const anchorIsCollection =
    !targetsExactObject(anchor, victimFkId, anchorFact) &&
    !endsWithDynamicSegment(anchorFact.pathTemplate) &&
    (fkRef ?? altObj ?? findObjectInCollectionArray(anchorData, r => hasOwnId(r, victimFkId))) !==
      null
  const attPool = [
    ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    before,
    ...(input.controlExchanges ?? []),
    ...input.transcript,
  ]
  const seenAtt = new Set<string>(),
    baselines: TenancyCanaryExchange[] = []
  for (const ex of attPool) {
    const ek = oracleFactId(ex)
    if (seenAtt.has(ek) || ek === probeKey || ek === afterKey) continue
    seenAtt.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    // C85-W1-K1: a pre-probe sight carries the unmet `Before(probe, x)` diff; the parent-collection arm carries none.
    const sight = order.outside(ef, null, probeFact)
    if (
      !isAnonExchange(ex) &&
      normStr(ex.actorTenant) === attackerTenant &&
      ef.isReadOperation &&
      isHttp2xx(ef.status) &&
      (sight.kind !== 'discharged' ||
        (anchorIsCollection &&
          sameParentCollection(anchorFact, ef, victimTenant, attackerTenant))) &&
      (rawResponseContainsCanary(ex, victimFkId) || dataPayloadContainsCanary(ex, ef, victimFkId))
    ) {
      const msg = 'victim FK already present in attacker collection'
      const v = fail('baseline_object_in_attacker_collection', msg, {
        ...ev,
        antiReflectionPassed: true,
      })
      return withOrderUnsat(sight, v)
    }
    if (
      anchorIsCollection &&
      !isStaleGenerationEvidence(ex) &&
      !isAnonExchange(ex) &&
      normStr(ex.actorTenant) === attackerTenant &&
      normStr(ex.origin) === normStr(anchorFact.origin) &&
      normStr(ex.origin) === normStr(probeFact.origin) &&
      order.inside(ef, anchorFact, probeFact) &&
      isHttp2xx(ef.status) &&
      ef.semanticOutcome === 'ok' &&
      !ef.hasTypedDenialError &&
      !endsWithDynamicSegment(ef.pathTemplate) &&
      hasCollectionArray(stripErrorSubtrees(ef.responseJson)) &&
      !targetsExactObject(ex, victimFkId, ef) &&
      (!fkRef ||
        (fkR(
          stripErrorSubtrees(ef.responseJson),
          v => isValidBaselineObjectId(v) || (intFk && isSmallIntFkId(v)),
        ) &&
          !fkR(ef.responseJson, v => !!fkR(anchorData, w => w === v)))) &&
      readChecks.isCanonicalPair({
        victimEx: anchor,
        victimFact: anchorFact,
        attackerEx: ex,
        attackerFact: ef,
        victimTenant,
        attackerTenant,
        forbiddenTokens: [victimFkId],
      })
    ) {
      baselines.push(ex)
    }
  }
  const explicitBaseOk =
    !input.attackerBaselineExchange ||
    baselines.some(b => oracleFactId(b) === oracleFactId(input.attackerBaselineExchange!))
  if (!anchorIsCollection || baselines.length === 0 || !explicitBaseOk) {
    return fail(
      'missing_attacker_baseline_control',
      'collection setup and attacker parent-collection baseline required',
      {
        ...ev,
        antiReflectionPassed: true,
      },
    )
  }
  // C47: every pool (caller-split control / anon included) stays in the window; only a clean refusal leaves it.
  for (const ex of pending) {
    const ek = oracleFactId(ex)
    const ef = graph.exchangesById.get(ek)
    if (ek === anchorKey || ek === probeKey || !ef) continue
    // C60 n6: a write straddling the probe (completion seq after it) still lies in the window.
    const quietness = order.outside(ef, anchorFact, probeFact)
    if (
      quietness.kind !== 'discharged' &&
      !ef.isReadOperation &&
      (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef)) && // pre-C47 any-2xx floor
      (targetsExactObject(ex, victimFkId, ef) ||
        requestContainsLiteral(ef, victimFkId) ||
        rawResponseContainsCanary(ex, victimFkId))
    ) {
      const v = fail(
        'intervening_victim_mutation',
        `mutation ${ex.exchangeId} touched victim FK before probe`,
        { ...ev, interveningShareFree: false },
      )
      return withOrderUnsat(quietness, v) // C85-W1-K1: the unmet window `Quiet` diff (intruder `ex`)
    }
  }

  const beforeTenant = normStr(before.actorTenant),
    isVictimReadback = !isAnonExchange(before) && beforeTenant === victimTenant
  if (isAnonExchange(before) || (beforeTenant !== attackerTenant && !isVictimReadback)) {
    return fail('before_readback_tenant_mismatch', 'beforeRead tenant mismatch', ev)
  }
  // C85-W1-K1: the first unmet order obligation (beforeRead -> probe, then anchor -> victim readback) rides the reject.
  const beforeFirst = order.beforeObligation(beforeFact, probeFact)
  const rbFirst =
    beforeFirst.kind !== 'discharged' || !isVictimReadback || beforeKey === anchorKey
      ? beforeFirst
      : order.beforeObligation(anchorFact, beforeFact)
  if (rbFirst.kind !== 'discharged')
    return withOrderUnsat(rbFirst, fail('before_readback_not_before_probe', 'beforeRead order', ev))
  if (
    !beforeFact.isReadOperation ||
    !isHttp2xx(beforeFact.status) ||
    beforeFact.semanticOutcome !== 'ok' ||
    beforeFact.hasTypedDenialError ||
    hasRangeHdr(before, beforeFact)
  )
    return fail('before_readback_not_ok', 'beforeRead not 2xx', ev)
  if (
    rawResponseContainsCanary(before, mutationCanary) ||
    dataPayloadContainsCanary(before, beforeFact, mutationCanary)
  ) {
    return fail('mutation_canary_already_present_before', 'mutationCanary present before', ev)
  }
  if (probeFact.isReadOperation)
    return fail('write_delete_probe_is_read_op', 'mutating probe required', ev)
  if (
    !isHttp2xx(probeFact.status) ||
    probeFact.semanticOutcome !== 'ok' ||
    probeFact.hasTypedDenialError ||
    !(isSubstantiveSuccess(probeFact) || isLocationNamedCreate(probeFact, graph.exchanges))
  ) {
    return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}"`, ev)
  }
  if (!requestContainsLiteral(probeFact, mutationCanary))
    return fail('mutation_canary_not_sent_by_attacker', 'probe omitted mutationCanary', ev)
  const plane = argKeyPlaneOf(sealedRequestBody(view, probeFact))
  if (
    !probeFact.decodeSucceeded ||
    !probeHasSecondaryFkArg(probeFact.args, fkField, victimFkId, plane)
  ) {
    return fail('probe_victim_fk_not_submitted', 'probe omitted victimFkId', ev)
  }
  for (const ex of pending) {
    const ek = oracleFactId(ex)
    if (ek === probeKey) continue
    const ef = graph.exchangesById.get(ek)
    if (
      ef &&
      (hasReflectionInRequest(ef, mutationCanary) || requestContainsLiteral(ef, mutationCanary))
    ) {
      return fail('mutation_canary_provenance_tainted', `tainted by ${ex.exchangeId}`, {
        ...ev,
        antiReflectionPassed: false,
      })
    }
  }
  const expectedRbTenant = isVictimReadback ? victimTenant : attackerTenant
  if (isAnonExchange(after) || normStr(after.actorTenant) !== expectedRbTenant)
    return fail('missing_or_invalid_after_readback', 'afterRead tenant', ev)
  if (normStr(after.actorPersona) !== normStr(before.actorPersona))
    return fail('after_readback_persona_mismatch', 'afterRead persona', ev)
  if (isStaleGenerationEvidence(after))
    return fail('after_readback_session_unverified', 'afterRead superseded generation', ev)
  const bAuth = beforeFact.requestHeaders['authorization'] ?? '',
    bCookie = beforeFact.requestHeaders['cookie'] ?? ''
  const aAuth = afterFact.requestHeaders['authorization'] ?? '',
    aCookie = afterFact.requestHeaders['cookie'] ?? ''
  if ((bAuth || bCookie || aAuth || aCookie) && (bAuth !== aAuth || bCookie !== aCookie))
    return fail('after_readback_persona_mismatch', 'cred mismatch', ev)
  const afterFirst = order.beforeObligation(probeFact, afterFact)
  if (afterFirst.kind !== 'discharged')
    return withOrderUnsat(afterFirst, fail('after_readback_precedes_probe', 'afterRead order', ev))
  if (
    !afterFact.isReadOperation ||
    !sameConcreteTarget(beforeFact, afterFact) ||
    !sameQueryReading(beforeFact.pathAndQuery, afterFact.pathAndQuery) ||
    !sameBodyReading(beforeFact, afterFact) ||
    !sameBodyReading(afterFact, beforeFact) ||
    !sameSealedReadbackBody(view, beforeFact, afterFact) ||
    hasRangeHdr(after, afterFact)
  ) {
    return fail('readback_operation_mismatch', 'afterRead target mismatch', ev)
  }
  if (
    !isHttp2xx(afterFact.status) ||
    afterFact.semanticOutcome !== 'ok' ||
    afterFact.hasTypedDenialError ||
    !isSubstantiveSuccess(afterFact)
  ) {
    return fail('after_readback_not_ok', 'afterRead not ok', ev)
  }
  const afterData = stripErrorSubtrees(afterFact.responseJson)
  if (isVictimReadback) {
    if (
      isShareOrGrantFact(beforeFact, false, true, victimFkId) ||
      isShareOrGrantFact(afterFact, false, true, victimFkId)
    ) {
      return fail('victim_anchor_public_or_shared', 'victim readback public/shared', {
        ...ev,
        antiReflectionPassed: true,
      })
    }
    const bound =
      findObjectById(afterData, victimFkId) !== null
        ? victimParentContainsCanary(afterData, victimFkId, mutationCanary) ||
          objectBoundRelationAttach(afterData, fkField, victimFkId, mutationCanary)
        : addressesObjectForCredit(before, victimFkId, beforeFact) &&
          addressesObjectForCredit(after, victimFkId, afterFact) &&
          subtreeNonSkippedCanary(afterData, mutationCanary)
    if (!bound)
      return fail('secondary_fk_not_persisted_in_object', 'victim afterRead unbound', {
        ...ev,
        antiReflectionPassed: true,
      })
  } else if (!objectBoundRelationAttach(afterData, fkField, victimFkId, mutationCanary)) {
    return fail('secondary_fk_not_persisted_in_object', `unbound ${fkField}=${victimFkId}`, {
      ...ev,
      antiReflectionPassed: true,
    })
  }
  const allAnon = [...(input.anonExchanges ?? []), ...input.transcript.filter(isAnonExchange)]
  if (!allAnon.some(a => !isStaleGenerationEvidence(a)))
    return fail('missing_publicness_control', 'anon control required', {
      ...ev,
      antiReflectionPassed: true,
    })
  const pubReason = hasPublicVeto(graph, mode, allAnon, probeFact, victimFkId, victimFkId)
  if (pubReason)
    return fail('public_route_or_anon_canary_leak', pubReason, {
      ...ev,
      antiReflectionPassed: true,
      publicVetoPassed: false,
    })
  if (
    isVictimReadback &&
    allAnon.some(a => {
      const af = graph.exchangesById.get(oracleFactId(a))
      return Boolean(af && isHttp2xx(af.status) && rawResponseContainsCanary(a, mutationCanary))
    })
  )
    return fail('public_route_or_anon_canary_leak', 'anon leaked mutationCanary', {
      ...ev,
      antiReflectionPassed: true,
      publicVetoPassed: false,
    })
  const evPub: Partial<TenancyCanaryEvidence> = {
    ...ev,
    antiReflectionPassed: true,
    publicVetoPassed: true,
  }
  let anonControlId: string | null = null
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (ak === probeKey || !isAnonExchange(anon) || isStaleGenerationEvidence(anon)) continue
    const af = graph.exchangesById.get(ak)
    if (!af || !order.before(anchorFact, af) || !order.before(probeFact, af)) continue
    if (
      af.origin !== probeFact.origin ||
      af.transport !== probeFact.transport ||
      af.operationKey !== probeFact.operationKey ||
      !sameBasePath(af.pathAndQuery, probeFact.pathAndQuery)
    )
      continue
    // QA 4c9322568 (n21): an anon denial binds the probe's single decoded query & body reading, never a dup-key alias.
    if (!sameQueryReading(af.pathAndQuery, probeFact.pathAndQuery)) continue
    if (!hasUnambiguousBody(view, af) || !hasUnambiguousBody(view, probeFact)) continue
    if (
      af.transport === 'rest'
        ? !sameConcreteTarget(af, probeFact) || !sameBodyReading(af, probeFact)
        : mediaEssence(af) === null || mediaEssence(af) !== mediaEssence(probeFact)
    )
      continue
    // DJ-K1: the canonical anonymous refusal (credential-free, not overridden, canary-free data payload); the login
    // bounce stays a secondary-FK extra under the same identity and leak bars.
    const arm = anonArmOf(anon, af),
      leaks = dataPayloadMayContainCanary(anon, af, victimFkId)
    if (
      isAnonReplayRefused(arm, ANON_AUTH_DENIED, leaks) ||
      (!leaks && isCredentialFreeAnon(arm) && !isMethodOverridden(af) && isAnonLoginBounce(af))
    ) {
      anonControlId = anon.exchangeId
      break
    }
  }
  if (!anonControlId)
    return fail('missing_same_operation_anon_control', 'anon 401/403/login bounce required', evPub)
  const excluded = new Set([
    anchorKey,
    beforeKey,
    probeKey,
    afterKey,
    ...baselines.map(oracleFactId),
  ])
  for (const ex of pending) {
    const ek = oracleFactId(ex)
    if (excluded.has(ek)) continue
    excluded.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    if (order.mayLieIn(ef, null, afterFact) && isEffectiveGrant(ef, ex.isShareOrGrantMutation)) {
      const grant = fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
      const cite = { exchangeIds: [ex.exchangeId], scope: 'in_window', role: 'grant' } as const
      return ex.exchangeId ? { ...grant, citations: cite } : grant
    }
    if (
      order.mayLieIn(ef, beforeFact, afterFact) &&
      !ef.isReadOperation &&
      (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef))
    ) {
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    }
  }
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode,
    transport: probeFact.transport,
    operationKey: probeFact.operationKey,
    rejectedBy: null,
    reason: `Confirmed cross-tenant secondary_fk_write (${attackerTenant} -> ${victimTenant}.${fkField}) on ${probeFact.operationKey}`,
    evidence: emptyEvidence({
      ...evPub,
      controlExchangeId: anonControlId,
      interveningShareFree: true,
    }),
  }
}
