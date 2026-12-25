/**
 * V10-W7 cross-tenant secondary-FK write oracle, Leaf 0 (C95-S4 strangler split of `tenancy-secondary-fk.ts`): the
 * shared pure tenancy helpers (sealed canary presence, host order obligations, exact-object targeting, the evidence and
 * reject-verdict builders, the legacy `seq` window readers), the sealed request-body ambiguity reading and the custody order every secondary-FK stage
 * reads. Imports no other split module.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope, MAX_JSON_PARSE_CHARS } from '../../protocol/operation-ir.ts'
import type { EvidenceView, WindowPlacement } from '../evidence-view/types.ts'
import { isRpcEventStream, rpcStreamReplyOf } from '../fact-graph/builder.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  canonicalBodyText,
  oracleFactId,
  safeSerialize,
} from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { evaluateObligationTree, need, quiet, type ObligationResult } from '../primitives/index.ts'
import { hasAmbiguousQuerySyntax, wireJsonHasCaseCollision } from '../support/capability-lattice.ts'
import {
  binaryExportCarries,
  binaryExportPresence,
  namesToken,
} from '../support/response-leaves.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import { ambiguousTarget } from '../support/tenancy-visibility-helpers.ts'
import { normStr } from '../support/tenant-identity.ts'
import {
  stripErrorSubtrees,
  touchRefutesTargetCredit,
  valueMatchesId,
} from '../support/tenancy-response-leaf-primitives.ts'
import type { TenancyCanaryVerdict } from './tenancy-canary-primitives.ts'
import { buildOracleFactGraph } from './tenancy-visibility.ts'
import { exchangeTouch, sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'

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
export const hasRangeHdr = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
  Object.keys(ex.requestHeaders ?? {}).some(k => k.toLowerCase() === 'range') ||
  Object.hasOwn(f.requestHeaders, 'range')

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
 * Reject DIAGNOSTIC for a probe whose data view did not credit `canary` (both codes reject; never a veto or a credit).
 * A raw view that cannot show the body whole (`unobserved`) is not evidence of an error envelope when host binary
 * custody decoded the export whole and no text leaf carries the canary: that probe simply lacks the data. A cut,
 * undecodable or binary-member export stays `unobserved` (the canary may hide there), so it keeps the envelope code.
 */
export function probeCanaryAbsenceCode(
  ex: TenancyCanaryExchange,
  canary: string,
): 'canary_only_in_error_envelope' | 'canary_absent_from_probe_data' {
  const raw = responseCanaryPresence(ex, canary)
  const absent =
    raw === 'absent' ||
    (raw === 'unobserved' && binaryExportPresence(ex.responseBinary, canary) === 'absent')
  return absent ? 'canary_absent_from_probe_data' : 'canary_only_in_error_envelope'
}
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
 * TP-SURV1-OWNER-ANCHOR: the exact data-view credit of {@link dataPayloadContainsCanary} for principal_b's OWN anchor (the
 * caller has bound its actor tenant to the principal_b tenant and its persona to the mint owner). The requester-tenant refusal
 * exists for a cross-tenant reader whose own tenant marks the record as its own; on the owner's anchor that marker can only
 * be principal_b's tenant, the expected custody state, so it is never applied there. The declared media type never gates the
 * sealed-text credit (a page served under a lying `Content-Type` still carries its bytes).
 */
export function ownerAnchorCarriesCanary(
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean {
  // WCC-03: an event stream credits its one trusted JSON-RPC reply only, never a push, a comment or a flawed stream.
  if (isRpcEventStream(fact)) {
    const s = sealedOwn(ex, fact),
      t = s ? s.v.rawBodyText(s.r, 'response') : null
    if (!s || !t || 'kind' in t) return false
    const reply = rpcStreamReplyOf(fact, s.v.read(t))
    return safeSerialize(stripErrorSubtrees(reply?.json)).includes(canary)
  }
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
  !carriesBrokerCutMark(ex.responseHeaders) &&
  binaryExportCarries(ex.responseBinary, canary, ex.actorTenant)
/**
 * QA-1bca17393 p2 (the `6142e24a3a94` miss for CSV / plain text): the C-7 principal_a-tenant-marked carrier veto reads only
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
/** The raw exchange carried a finite host `seq`: its fact key is `exchangeId#seq` (read without touching `seq`). */
export const sequenced = (x: TenancyCanaryExchange): boolean => oracleFactId(x) !== x.exchangeId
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
export function seqWindowPlacement(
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
export function mediaEssence(f: FactExchange): string | null {
  const raw = singleCtHeader(f)
  return raw === null ? null : (normStr(raw).split(';', 1)[0]?.trim() ?? '')
}
/** Request body must be sealed and unambiguous (no dup/case-colliding JSON/form/multipart keys, cut, or lossy numeral). */
export function hasUnambiguousBody(
  view: EvidenceView,
  f: FactExchange,
  rejectNumerals = false,
): boolean {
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
/** C60-SFK: host custody order of sealed facts, read only through one legacy host-window `EvidenceView`. */
export interface CustodyOrder {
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
export function custodyOrder(view: EvidenceView): CustodyOrder {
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

/** A secondary-FK stage's reject: the verdict it settles (the first stage to reject settles the oracle). */
export interface SecondaryFkStageRejected {
  readonly kind: 'rejected'
  readonly verdict: TenancyCanaryVerdict
}
/** The secondary-FK reject-verdict builder, bound to the pre-graph probe fact's transport / operation key. */
export type SecondaryFkFail = (
  code: string,
  msg: string,
  ev?: Partial<TenancyCanaryEvidence>,
) => TenancyCanaryVerdict
export function secondaryFkFail(probeFact0: FactExchange): SecondaryFkFail {
  const mode: TenancyCanaryMode = 'secondary_fk_write'
  return (code, msg, ev) => ({
    confirmed: false,
    oracleId: 'tenancy_canary',
    mode,
    transport: probeFact0.transport,
    operationKey: probeFact0.operationKey,
    rejectedBy: code,
    reason: msg.startsWith(code) ? msg : `${code}: ${msg}`,
    evidence: emptyEvidence(ev),
  })
}
export const secondaryFkRejected = (verdict: TenancyCanaryVerdict): SecondaryFkStageRejected => ({
  kind: 'rejected',
  verdict,
})
/** A stage-local rejecter: the stage's typed reject carrying the {@link SecondaryFkFail} verdict. */
export const secondaryFkStageFail =
  (verdictOf: SecondaryFkFail) =>
  (code: string, msg: string, ev?: Partial<TenancyCanaryEvidence>): SecondaryFkStageRejected =>
    secondaryFkRejected(verdictOf(code, msg, ev))
