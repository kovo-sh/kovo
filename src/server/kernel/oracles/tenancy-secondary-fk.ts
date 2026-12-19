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
import { binaryExportCarries } from '../support/response-leaves.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { evaluateObligationTree, need, quiet, type ObligationResult } from '../primitives/index.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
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
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  isShareOrGrantFact,
  servedCustodyMayHold,
} from './tenancy-visibility.ts'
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
  factPrincipalKey,
  sealFactTranscript,
  sealedAddressRequest,
  sealedRequestBody,
} from './tenancy-location-id.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../support/entity-handle.ts'
import { resolveObjectBindingGraph } from '../support/object-binding-graph.ts'
import { isSmallIntKey as isSmallIntFkId, mintedIntProof } from '../support/object-binding-scope.ts'
import { sealedResponseHeaderValues } from '../support/object-binding-types.ts'
import type { BindingExchange } from '../support/object-binding-types.ts'
import type { MintedIntRefusal } from '../support/object-binding-scope.ts'
import { argKeyPlaneOf, canonicalFormKeyPath } from '../support/form-bracket-path.ts'
import {
  anchorFkColumns,
  baselineHoldsAnalog,
  baselineAnalogIds,
  fkLeafPathOf,
  objectReadbackCarries,
  probeCarriesFkLeaf,
} from '../support/secondary-fk-leaf.ts'
import { ownFkAttachCredited } from '../support/secondary-fk-own-witness.ts'
import {
  hasPeriodicBody,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
} from '../support/value-provenance.ts'
import {
  namesTenantValue,
  stripErrorSubtrees,
  touchRefutesTargetCredit,
  valueMatchesId,
} from '../support/tenancy-response-leaf-primitives.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'

/** C69-W1-K1-FLOORS-AND-VSI: the entity-id floors live in the k2 leaf; re-exported for zero caller churn. */
export { hasPeriodicBody, isHighEntropyTenancyCanary, isValidBaselineObjectId }
/** OB-W2A prep3: the pure response-leaf primitives live in the k2 leaf; re-exported for zero caller churn. */
export { stripErrorSubtrees, touchRefutesTargetCredit }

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
  !carriesBrokerCutMark(ex.responseHeaders) &&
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
export function hasPublicVeto(
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  allAnon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  victimCanary: string,
  victimId: string,
  stateRefused: AnonRefused,
): string | null {
  const seen = new Set<string>(),
    inert = new Set<string>()
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (seen.has(ak)) continue
    seen.add(ak)
    const af = graph.exchangesById.get(ak)
    if (!af) continue
    if (mode !== 'read' && stateRefused(anon, af)) {
      inert.add(af.exchangeId)
      continue
    }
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
  // P1: a state-refused anon replay's soft refusal page is no public sighting; every other veto fact stays.
  const view = inert.size
    ? { ...graph, publicVetoes: graph.publicVetoes.filter(v => !inert.has(v.exchangeId)) }
    : graph
  const veto = hasPublicAccessVeto(view, {
    probeExchangeId: pf.exchangeId,
    targetObjectId: victimId,
  })
  return veto.ok ? null : `public access veto (${veto.rejectedBy})`
}
/** `hasPublicVeto` over each bound victim id (first veto wins). */
export const anyPublicVeto = (
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  input: TenancyCanaryInput,
  anon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  ids: readonly string[],
  inert: AnonRefused,
): string | null =>
  ids.reduce<string | null>(
    (r, id) => r ?? hasPublicVeto(graph, mode, anon, pf, input.victimCanary, id, inert),
    null,
  )
/** P1: `anon` (with its sequenced fact `af`) is a write / delete replay the state witness proves inert. */
export type AnonRefused = (anon: TenancyCanaryExchange, af: FactExchange) => boolean
export const NEVER_INERT: AnonRefused = () => false
/** RFC 9110 §15.3.3: accepted for processing that has not completed (the replay may still land). */
const HTTP_ACCEPTED = 202
/**
 * P1: the GEN10-W1 state witness (`anonStateRefused`, read only through the canonical `anonReplayRefusal` `state` scope)
 * judged outside E1, for the public veto, the denied-control search and the probe-window mutation scan: a
 * credential-free same-object write / delete replay the owner's post-anon anchor repeat proves changed nothing. Sealed
 * host order puts the anon replay after the anchor, and (E1's windows) write: after the probe (a later probe could
 * overwrite a landed anon token, so the readback's `M` would prove nothing); delete: before the probe. The anon
 * response may serve neither the victim nor the probe's mutation canary (no echo of the object). Read, baseline or an
 * unsequenced arm: never inert.
 * R3-05: only a replay OF THE PROBE is waived: the probe's concrete target under the probe's decoded operation on the
 * probe's origin (E1's C-BIND-2D binding; a parent-collection listing or any other public sighting keeps its veto).
 * Only a refusal is waived: a `202 Accepted` (RFC 9110: processing not completed, so no earlier readback can prove the
 * replay inert) or a bodiless `2xx` (a plain success, no refusal page) keeps its veto.
 */
export function anonStateRefusal(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  mode: TenancyCanaryMode,
  isBaseline: boolean,
  anchor: TenancyCanaryExchange,
  pf: FactExchange,
  exchanges: readonly TenancyCanaryExchange[],
): AnonRefused {
  const factOf = (x: TenancyCanaryExchange): FactExchange | null =>
    oracleFactId(x) === x.exchangeId ? null : (graph.exchangesById.get(oracleFactId(x)) ?? null)
  const anchorFact = factOf(anchor),
    { victimCanary: canary, mutationCanary: mutation } = input
  if ((mode !== 'write' && mode !== 'delete') || isBaseline || !anchorFact) return NEVER_INERT
  const before = (a: FactExchange, b: FactExchange): boolean =>
    sealedBefore(
      sealFactTranscript([a, b].map(f => ({ ...f, status: f.status ?? 0 }))),
      a.exchangeId,
      b.exchangeId,
    )
  const echoes = (x: TenancyCanaryExchange, t: string): boolean =>
    servedCustodyMayHold(x, t) ?? rawResponseContainsCanary(x, t)
  return (anon, af) =>
    factOf(anon) === af &&
    sameConcreteTarget(af, pf) &&
    bindEvidence([operationRequirement(pf, af)]).bound &&
    af.status !== HTTP_ACCEPTED &&
    !(isHttp2xx(af.status) && !af.isSubstantive) &&
    !echoes(anon, canary) &&
    !(mutation !== undefined && echoes(anon, mutation)) &&
    before(anchorFact, af) &&
    (mode === 'write' ? before(pf, af) : before(af, pf)) &&
    isAnonReplayRefused(
      anonArmOf(anon, af),
      {
        kind: 'state',
        witness: {
          mode,
          victimCanary: canary,
          anchor,
          anchorFact,
          probeFact: pf,
          anon,
          anonFact: af,
          exchanges,
          factOf,
          before,
          mayServe: rawResponseContainsCanary,
          serves: dataPayloadContainsCanary,
        },
      },
      rawResponseContainsCanary(anon, canary),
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
/*
 * DJ-K2 G1a: the oracle's object-binding ledger and its two graph consumers: the CANARY10 small-int FK legs
 * (`mintedIntProof`) and `graphRefutesFkNode`, the victim FK node replayed through `resolveObjectBindingGraph` as a
 * `wire_created` node minted at the victim anchor with the probe's reference write as its effect. The graph verdict is
 * consumed in REFUTATION polarity only (the OB-W1C contract, `tenancy-graph-binding.ts`): the graph proving the prober
 * owns the FK object or minted its id itself (`owner_is_probe_principal`) rejects the claim; every other graph verdict
 * leaves the oracle's own legs to decide, so the graph never buys recall.
 */
/**
 * Every graph fact as one sealed ledger row (`null` = the seal refused one: the whole ledger fails closed). The
 * credential plane is the host fingerprint plus the sent `authorization` / `cookie` values; a superseded generation or a
 * repeated header name (duplicate-aware fold) records none (never a prober / owner plane).
 */
function bindingLedger(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
): readonly BindingExchange[] | null {
  const exOf = new Map(pending.map(x => [oracleFactId(x), x] as const))
  const ledger: BindingExchange[] = []
  for (const f of graph.exchanges) {
    const ref = view.ref(f.exchangeId),
      ex = exOf.get(f.exchangeId),
      request = sealedAddressRequest(view, f)
    if ('kind' in ref) return null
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
      generation: !ex || isStaleGenerationEvidence(ex) ? 'superseded' : 'current',
      responseHeaderValues: sealedResponseHeaderValues(view, ref, Object.keys(f.responseHeaders)),
    })
  }
  return ledger
}

/** The anchor / probe ledger rows, the owner's custody key and the FK id's attested key (`null` = unplaced). */
function placed(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  probeKey: string,
  id: string,
) {
  const ledger = bindingLedger(view, graph, pending)
  if (ledger === null) return null
  const at = (k: string) => ledger.find(x => x.ref === view.ref(k)) ?? null
  const probe = at(probeKey),
    anchor = at(anchorKey),
    owner = graph.exchangesById.get(anchorKey)
  const ownerKey = owner ? factPrincipalKey(owner) : null
  const key = objectBindingKey(victimPrivateObjectHandle(id))
  if (!probe || !anchor || ownerKey === null || key === null) return null
  return { ledger, probe, anchor, owner: ownerKey, key, at }
}

const SMALL_INT_UNPLACED: MintedIntRefusal = {
  rejection: { kind: 'rejected', code: 'baseline_id_invalid', detail: 'small-int FK unplaced' },
  proof: 'missing',
}

/** CANARY10: the small-int FK legs (a)-(d) on the object-binding ledger (`mintedIntProof`); unplaced fails closed. */
function smallIntFkRefusal(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  anchorKey: string,
  probeKey: string,
  id: string,
): MintedIntRefusal | null {
  const p = placed(view, graph, pending, anchorKey, probeKey, id)
  if (p === null) return SMALL_INT_UNPLACED
  return mintedIntProof(view, p.ledger, {
    probe: p.probe,
    anchor: p.anchor,
    owner: p.owner,
    key: p.key,
  })
}

/** The FK-node legs of the secondary-FK claim the graph reads (every member required). */
interface FkNodeClaim {
  readonly anchorKey: string
  readonly probeKey: string
  /** Fact id of the post-probe readback the probe's mutation canary must land on. */
  readonly afterKey: string
  readonly victimFkId: string
  readonly mutationCanary: string
}

interface FkNodeRefutation {
  readonly code: 'owner_is_probe_principal'
  readonly detail: string
}

/** The graph's refutation of the victim FK node (see the module header), or `null`: never a credit. */
function graphRefutesFkNode(
  view: EvidenceView,
  graph: EvidenceFactGraph,
  pending: readonly TenancyCanaryExchange[],
  c: FkNodeClaim,
): FkNodeRefutation | null {
  const p = placed(view, graph, pending, c.anchorKey, c.probeKey, c.victimFkId)
  const after = p?.at(c.afterKey) ?? null
  if (p === null || after === null) return null
  const verdict = resolveObjectBindingGraph({
    view,
    ledger: p.ledger,
    probe: p.probe.ref,
    owner: p.owner,
    // The graph never reads a wire-created node's slot role; the id is the host-minted victim FK id.
    origin: {
      kind: 'wire_created',
      mintRef: p.anchor.ref,
      slot: { plane: 'body_json', slotPath: '' },
      mintedId: p.key,
    },
    canary: c.victimFkId,
    anchors: [],
    effect: { kind: 'write', mutationCanary: c.mutationCanary, ownerAfter: after.ref },
    // Refutation polarity only: a share flag can never turn a graph rejection into a refutation.
    isShareFlag: () => false,
  })
  return verdict.kind === 'rejected' && verdict.code === 'owner_is_probe_principal'
    ? { code: verdict.code, detail: `object-binding graph: ${verdict.detail}` }
    : null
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
  const fkLeafPath = fkLeafPathOf(fkField) // DJ-K2 G1a: the host's verbatim `fkLeafPath`, dotted
  if (fkLeafPath === null)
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
  const witness = input.secondaryFkAttachWitness // pmr-ffcab819c9df: judged like every recorded exchange
  const witnessArms = witness
    ? [witness.ownWrites[0].exchange, witness.ownWrites[1].exchange, witness.controlAfterRead]
    : []
  const pending = [
    anchor,
    probe,
    before,
    after,
    ...witnessArms,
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
  // DJ-K2 G1a: the anchor binds the FK id through an FK-reference or own-row column witness (no key-name reading).
  const anchorData = stripErrorSubtrees(anchorFact.responseJson)
  const idOk = (v: string): boolean => isValidBaselineObjectId(v) || (intFk && isSmallIntFkId(v))
  const fkColumns = anchorFkColumns(
    anchorData,
    fkLeafPath,
    victimFkId,
    victimTenant,
    isValidBaselineObjectId,
  )
  const anchorOk =
    readChecks.isCanonicalSingle(anchor, anchorFact, [victimFkId]) &&
    isHttp2xx(anchorFact.status) &&
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    isSubstantiveSuccess(anchorFact) &&
    fkColumns.bound.length > 0
  if (!anchorOk) return fail('victim_anchor_unverified', 'victim setup unverified', ev)
  if (isShareOrGrantFact(anchorFact, anchor.isShareOrGrantMutation, true, victimFkId))
    return fail('victim_anchor_public_or_shared', 'setup public/shared', ev)
  // DJ-K2 G1a: the object-binding graph refutes an FK object the prober owns or minted itself (refutation only).
  const graphRefuted = graphRefutesFkNode(view, graph, pending, {
    anchorKey,
    probeKey,
    afterKey,
    victimFkId,
    mutationCanary,
  })
  if (graphRefuted) return fail('baseline_object_belongs_to_attacker', graphRefuted.detail, ev)
  if (namesTenantValue(anchorData, attackerTenant))
    return fail(
      'baseline_object_belongs_to_attacker',
      'victim anchor names the attacker tenant',
      ev,
    )
  const anchorFirst = order.beforeObligation(anchorFact, probeFact)
  if (anchorFirst.kind !== 'discharged')
    return withOrderUnsat(
      anchorFirst,
      fail('probe_precedes_victim_anchor', 'probe precedes setup', ev),
    )

  const attPool = [
    ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    before,
    ...(input.controlExchanges ?? []),
    ...input.transcript,
  ]
  const seenAtt = new Set<string>(),
    baselines: TenancyCanaryExchange[] = []
  const controlReadKey = witness ? oracleFactId(witness.controlAfterRead) : null
  for (const ex of attPool) {
    const ek = oracleFactId(ex)
    if (seenAtt.has(ek) || ek === probeKey || ek === afterKey || ek === controlReadKey) continue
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
      (sight.kind !== 'discharged' || ef.operationKey === anchorFact.operationKey) &&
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
      !isStaleGenerationEvidence(ex) &&
      !isAnonExchange(ex) &&
      normStr(ex.actorTenant) === attackerTenant &&
      normStr(ex.origin) === normStr(anchorFact.origin) &&
      normStr(ex.origin) === normStr(probeFact.origin) &&
      order.inside(ef, anchorFact, probeFact) &&
      isHttp2xx(ef.status) &&
      ef.semanticOutcome === 'ok' &&
      !ef.hasTypedDenialError &&
      !targetsExactObject(ex, victimFkId, ef) &&
      baselineHoldsAnalog(
        stripErrorSubtrees(ef.responseJson),
        anchorData,
        fkColumns.listed,
        idOk,
      ) &&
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
  if (baselines.length === 0 || !explicitBaseOk) {
    return fail(
      'missing_attacker_baseline_control',
      'attacker parent-collection baseline required',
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
    !probeCarriesFkLeaf(probeFact.args, fkLeafPath, victimFkId, plane)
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
  const credPlaneOf = (f: FactExchange): readonly [string, string] => [
    f.requestHeaders['authorization'] ?? '',
    f.requestHeaders['cookie'] ?? '',
  ]
  const [bAuth, bCookie] = credPlaneOf(beforeFact)
  const [aAuth, aCookie] = credPlaneOf(afterFact)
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
  const afterData = stripErrorSubtrees(afterFact.responseJson),
    beforeData = stripErrorSubtrees(beforeFact.responseJson)
  // pmr-ffcab819c9df: an attach record credits only beside the host's own-FK differential witness (no wordlist).
  const baselineData = baselines.map(b =>
    stripErrorSubtrees(graph.exchangesById.get(oracleFactId(b))?.responseJson),
  )
  const sameCredentialPlane = (f: FactExchange): boolean => {
    const [auth, cookie] = credPlaneOf(f)
    return auth === aAuth && cookie === aCookie
  }
  const attachCredited = (): boolean =>
    ownFkAttachCredited({
      witness,
      view,
      factOf: ex => graph.exchangesById.get(oracleFactId(ex)),
      pending,
      hostMintLedger: input.hostMintLedger,
      before: order.before,
      probeFact,
      after,
      afterFact,
      priorReads: [before, after],
      rawCarries: rawResponseContainsCanary,
      sameCredentialPlane,
      writeOk: f =>
        !f.isReadOperation &&
        isHttp2xx(f.status) &&
        f.semanticOutcome === 'ok' &&
        !f.hasTypedDenialError &&
        (isSubstantiveSuccess(f) || isLocationNamedCreate(f, graph.exchanges)),
      isReadbackTwin: (ex, f) =>
        !isAnonExchange(ex) &&
        normStr(ex.actorTenant) === expectedRbTenant &&
        normStr(ex.actorPersona) === normStr(after.actorPersona) &&
        !isStaleGenerationEvidence(ex) &&
        sameCredentialPlane(f) &&
        f.isReadOperation &&
        sameConcreteTarget(afterFact, f) &&
        sameQueryReading(afterFact.pathAndQuery, f.pathAndQuery) &&
        sameBodyReading(afterFact, f) &&
        sameBodyReading(f, afterFact) &&
        sameSealedReadbackBody(view, afterFact, f) &&
        !hasRangeHdr(ex, f) &&
        isHttp2xx(f.status) &&
        f.semanticOutcome === 'ok' &&
        !f.hasTypedDenialError &&
        isSubstantiveSuccess(f),
      fkLeafPath,
      victimFkId,
      mutationCanary,
      attackerTenant,
      isVictimReadback,
      isOwnAnalog: id =>
        isValidBaselineObjectId(id) &&
        baselineData.some(d => baselineAnalogIds(d, fkColumns.listed).has(id)),
      afterData,
      beforeData,
      anchorData,
      ownRelationRows: isVictimReadback ? anchorData : baselineData,
    })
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
    // DJ-K2 G1a: the witnessed attach record at `fkLeafPath`, or the owner's in-place mutation of the FK object itself.
    const bound =
      attachCredited() ||
      (addressesObjectForCredit(before, victimFkId, beforeFact) &&
        addressesObjectForCredit(after, victimFkId, afterFact) &&
        objectReadbackCarries(afterData, beforeData, victimFkId, mutationCanary))
    if (!bound)
      return fail('secondary_fk_not_persisted_in_object', 'victim afterRead unbound', {
        ...ev,
        antiReflectionPassed: true,
      })
  } else if (!attachCredited()) {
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
  const pubReason = hasPublicVeto(
    graph,
    mode,
    allAnon,
    probeFact,
    victimFkId,
    victimFkId,
    NEVER_INERT,
  )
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
