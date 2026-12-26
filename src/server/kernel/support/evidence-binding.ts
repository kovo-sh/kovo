/**
 * C-BIND-1 evidence-binding primitive (pure kernel support).
 *
 * One typed entry point, {@link bindEvidence}, decides whether a citation (control, readback, baseline, peer exchange)
 * is bound to the claim it supports along each required dimension:
 *   - `object`       the same concrete entity id, never a route family or template (`impact_step`: the same method,
 *                    exact target, decoded operation and canonical arguments, REST body included);
 *   - `principal`    the same credential fingerprint (or host-attested actor id); an anonymous exchange binds none;
 *   - `operation`    the same decoded operation (opId on single-endpoint GraphQL / JSON-RPC / tRPC / Socket.IO / Next);
 *   - `requestPlane` header parity apart from credentials and volatile transport headers;
 *   - `origin`       the same normalized http(s) origin (for citations that carry no decodable request, e.g. browser
 *                    navigations or host-projected flow facts); an unparseable origin is unobserved.
 *
 * The binding vocabulary (dimensions, reasons, reject suffixes) and the shared reason fold live in the import-free
 * `evidence-binding-types.ts`, which `kernel/evidence-view/` also uses: the view never imports this module.
 * It owns no matching logic: every dimension delegates to the existing kernel binding helper. A `null` fact means the
 * host did not observe it (including a codec sentinel opId) and always fails closed as unbound. Pure and synchronous.
 */
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import { canonicalMethod, isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { hasMediaType, isGenericAccept } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { isBrowserAmbientHeader } from './viewer-planes.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import { normalizeHttpOrigin } from './host-exchange-witness.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import {
  entryOperation,
  isObservedOperation,
  operationsAgree,
  requestOperation,
  type RecordedRequest,
  type RecordedStepEntry,
} from './observed-operation.ts'
import {
  credentialHeaderEntries,
  credentialPlaneMatch,
  isMaskedWireValue,
  nonCredHeadersCover,
  nonCredHeadersMatch,
  repeatsHeaderName,
  type HeaderPlane,
} from './request-credentials.ts'
import {
  evidenceBindingRejectSuffix,
  foldEvidenceBinding,
  type EvidenceBinding,
  type EvidenceBindingDimension,
  type EvidenceUnboundReason,
} from './evidence-binding-types.ts'
import {
  armIdentitiesAdmit,
  armIdentityOfRecord,
  type ArmIdentityPairing,
  type RecordedArmIdentity,
} from './arm-identity-relation.ts'
import { negotiationLinesOf, negotiationPlanesBind } from './negotiation-binding.ts'
import {
  deniedBodyBinds,
  foldUnreservedEscapes,
  jsonLeafDiffs,
  pairValueDiffs,
  sortedPairs,
  sortedQuery,
  type DeniedControlBody,
} from './request-plane-diffs.ts'
import { buildImpactClassLabels, buildImpactClassCwes } from '../../oracle-spec.ts'
export { foldUnreservedEscapes }

export {
  evidenceBindingRejectSuffix,
  type EvidenceBinding,
  type EvidenceBindingDimension,
  type EvidenceBindingRejectSuffix,
  type EvidenceContradictionReason,
  type EvidenceGapReason,
  type EvidenceUnboundReason,
  type UnboundEvidence,
} from './evidence-binding-types.ts'

/**
 * C106-W0: the exact-object target reader of an `exact_id` citation (`citation` addresses exactly `objectId`). The calling
 * k3 oracle supplies its own kernel reader (required, no default), so this k2 primitive never imports an oracle; the
 * empty-id, unobserved-citation and template-placeholder vetoes below still run first.
 */
export type ExactObjectTargetReader = (citation: OracleExchangeLike, objectId: string) => boolean

/** One dimension a citation must bind to its claim; `null` = the host did not observe that fact (fails closed). */
export type EvidenceBindingRequirement =
  | {
      readonly dimension: 'object'
      readonly via: 'exact_id'
      readonly claimObjectId: string | null
      readonly citation: OracleExchangeLike | null
      readonly targetsObject: ExactObjectTargetReader
    }
  | {
      readonly dimension: 'object'
      readonly via: 'impact_step'
      readonly claim: BindingStep | null
      readonly citation: BindingStep | null
    }
  | {
      readonly dimension: 'principal' | 'requestPlane'
      readonly claim: HeaderPlane | null
      readonly citation: HeaderPlane | null
    }
  | {
      /** C-BIND-2B: host-attested actor ids (records that carry no credential headers); blank = unobserved. */
      readonly dimension: 'principal'
      readonly via: 'actor_id'
      readonly claimActorId: string | null
      readonly citationActorId: string | null
    }
  | {
      readonly dimension: 'operation'
      readonly claim: DecodedRequest | null
      readonly citation: DecodedRequest | null
    }
  | {
      readonly dimension: 'origin'
      readonly claim: string | null
      readonly citation: string | null
    }

/** {@link evidenceBindingRejectSuffix} of an operation-only binding (`null` when bound); any other suffix is missing. */
export function operationBindingSuffix(
  b: EvidenceBinding,
): 'operation_unbound' | 'operation_unobserved' | null {
  if (b.bound) return null
  return evidenceBindingRejectSuffix(b) === 'operation_unbound'
    ? 'operation_unbound'
    : 'operation_unobserved'
}

export type { RecordedRequest, RecordedStepEntry }

/**
 * BH88: a transcript step's decoded operation only when its request-target reads one way on the wire, exactly as
 * `EvidenceView.decodedOperation` reads it (`parseQueryPairs`, the view's lossless query parse). A repeated decoded
 * query key, a second `?` or an undecodable escape is unobserved: the codec folds `?query=B&query=A` last-wins into
 * `A` while a first-wins server routes `B` (GraphQL GET `query`, tRPC `input`). Recorded-request callers
 * ({@link operationRequirement}) keep their own repeated-key rules (query-differential operand carriers repeat keys).
 */
function wireOperation(target: string, decoded: DecodedRequest | null): DecodedRequest | null {
  const q = parseQueryPairs(target)
  if (q.kind !== 'parsed' || q.secondQuestionMark) return null
  return new Set(q.pairs.map(([key]) => key)).size === q.pairs.length ? decoded : null
}

/** `operation` requirement over two host-recorded requests: the citation is the claim's decoded operation. */
export const operationRequirement = (
  claim: RecordedRequest,
  citation: RecordedRequest,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: requestOperation(claim),
  citation: requestOperation(citation),
})

/** The request-target a transcript entry's decode reads (`entryOperation`'s own fallback order). */
const entryTarget = ({ step }: RecordedStepEntry): string => step.pathAndQuery ?? step.route ?? '/'

/** BH85: `operation` requirement over two transcript entries (one GraphQL / RPC path never stands in for another op). */
export const entryOperationRequirement = (
  claim: RecordedStepEntry,
  citation: RecordedStepEntry,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: wireOperation(entryTarget(claim), entryOperation(claim)),
  citation: wireOperation(entryTarget(citation), entryOperation(citation)),
})

/** `principal` requirement over host-attested actor ids: the citation was issued by the claim's actor. */
export const actorIdRequirement = (
  claimActorId: string | null | undefined,
  citationActorId: string | null | undefined,
): EvidenceBindingRequirement => ({
  dimension: 'principal',
  via: 'actor_id',
  claimActorId: claimActorId ?? null,
  citationActorId: citationActorId ?? null,
})

/** Route-template placeholder shapes (`:id`, `*rest`, `{id}`, `[id]`, `<id>`) name a family, never a concrete object. */
const isTemplatePlaceholder = (id: string): boolean =>
  id.startsWith(':') ||
  id.startsWith('*') ||
  ['{}', '[]', '<>'].some(([open, close]) => id.startsWith(open!) && id.endsWith(close!))

/** Credential fingerprint: sorted principal-credential header pairs; `null` for an anonymous exchange. */
const principalFingerprint = (ex: HeaderPlane): string | null => {
  const entries = credentialHeaderEntries(ex)
  return entries.length > 0 ? JSON.stringify(entries) : null
}

function assertNeverRequirement(r: never): never {
  throw new TypeError(`unknown evidence binding requirement ${JSON.stringify(r)}`)
}

/** First unbound reason of one requirement, `null` when it binds. */
function unboundReason(r: EvidenceBindingRequirement): EvidenceUnboundReason | null {
  switch (r.dimension) {
    case 'object': {
      if (r.via === 'exact_id') {
        const id = r.claimObjectId?.trim() ?? ''
        if (!id || !r.citation) return 'unobserved_fact'
        if (isTemplatePlaceholder(id)) return 'object_not_exact'
        return r.targetsObject(r.citation, id) ? null : 'object_not_exact'
      }
      if (!r.claim || !r.citation) return 'unobserved_fact'
      return sameImpactTarget(r.citation, r.claim) ? null : 'object_not_exact'
    }
    case 'principal': {
      if ('via' in r) {
        const [claimed = '', cited = ''] = [r.claimActorId, r.citationActorId].map(a =>
          (a ?? '').trim().toLowerCase(),
        )
        if (!claimed || !cited) return 'unobserved_fact'
        return claimed === cited ? null : 'principal_mismatch'
      }
      if (!r.claim || !r.citation) return 'unobserved_fact'
      const claimed = principalFingerprint(r.claim),
        cited = principalFingerprint(r.citation)
      if (claimed === null || cited === null) return 'anonymous_principal'
      return claimed === cited ? null : 'principal_mismatch'
    }
    case 'requestPlane':
      if (!r.claim || !r.citation) return 'unobserved_fact'
      return nonCredHeadersMatch(r.claim, r.citation) ? null : 'request_plane_mismatch'
    case 'operation':
      if (!isObservedOperation(r.claim) || !isObservedOperation(r.citation))
        return 'unobserved_fact'
      return operationsAgree(r.claim, r.citation) ? null : 'operation_mismatch'
    case 'origin': {
      const claimed = normalizeHttpOrigin(r.claim),
        cited = normalizeHttpOrigin(r.citation)
      if (claimed === null || cited === null) return 'unobserved_fact'
      return claimed === cited ? null : 'origin_mismatch'
    }
    default:
      return assertNeverRequirement(r)
  }
}

/**
 * Bind a citation to its claim along every required dimension: each requirement's first unbound reason, folded by the
 * shared {@link foldEvidenceBinding} (missing evidence wins over a contradiction anywhere in the list, order-free).
 */
export function bindEvidence(required: readonly EvidenceBindingRequirement[]): EvidenceBinding {
  return foldEvidenceBinding(
    required.map(r => ({ dimension: r.dimension, reason: unboundReason(r) })),
  )
}

// ===== c60 control binding: one control / readback pairing primitive over every sealed request plane =====

/**
 * Every sealed request plane of one exchange as {@link sameTargetExceptValue} reads it. `null` = the host did not
 * observe that plane (unparseable origin, no request-target, unrecorded header plane, lossy / cut body): it never
 * binds. `body` is the raw wire request body (`''` = no body on the wire). `armIdentity` is the broker's sealed egress
 * identity of the arm (required: only the KIS decoder's version-gated `legacy_pre_w1` marker reads as a pre-W1 legacy
 * record; `null` or any unattested reading never binds; see `arm-identity-relation.ts`).
 */
export interface SealedRequestPlanes {
  readonly origin: string | null
  readonly method: string | null
  readonly pathAndQuery: string | null
  readonly headers: HeaderPlane | null
  readonly body: string | null
  readonly armIdentity: RecordedArmIdentity
}

/**
 * What a control may legitimately vary from its probe. `none`: a repeated read (every plane identical; the query
 * compares key-sorted, so reordered keys still bind). `one_value`: a differential twin whose request differs from the
 * probe in at most one decoded query value or one body leaf value (same keys, same structure, same headers). Every kind
 * but `denied_control` binds the whole credential plane too (c60-fce987ea7f G1: a selector cookie rides it).
 */
export type ControlVariation =
  | { readonly kind: 'none' }
  /**
   * `none` over a read whose arms straddle a host-attested session transition (a login-stage readback group: the
   * enrollment witness, the wrong-factor jar, the pre- and post-login reads): every wire plane binds as for `none`, but
   * the principals differ by construction and the oracle binds each through its own session custody, so the arm
   * relation is `any_attested`.
   */
  | { readonly kind: 'transition_read' }
  | { readonly kind: 'one_value' }
  /** A same-method write of the probe's exact target with another body (a benign write twin of a restricted write). */
  | { readonly kind: 'other_body' }
  /**
   * The control addresses the probe's exact object (origin, path, query, non-credential headers) through another
   * operation on it: method and body may differ (a pre-chain denied read of the object the terminal probe writes); a
   * body-addressed (GraphQL / RPC) operation binds its decoded operation and arguments at the caller, which owns the
   * sealed decoded request. `principal`: `same` binds the credential plane too; `other` is a cross-principal readback;
   * `denied` is a pre-chain denied control of the probe's object by the probe's own principal (`principal_subset`: the
   * probe's own credential plane plus only attested carriers; never a swapped cookie or credential, and c60-81a80963da
   * never anonymous beside a credentialed probe); `same_or_anonymous` is a same-principal or credential-free readback
   * (`control_subset`); `capability` is the denied control of a persona-less capability-derived probe (`carrier_shed`:
   * the probe's own plane minus only its host-attested capability carrier, so a session riding beside the capability
   * stays bound). `other` binds the cookie plane (`other_principal`: a selector cookie rides it, so a reader re-carries
   * the probe's cookie plane, none, or a wholly disjoint jar); `unattested_reader` (rk2) is a readback whose caller could
   * not bind its reader to another host-attested principal, so a disjoint jar never binds (`unattested_reader`: no wire
   * reading tells it from a selector-only cookie swap beside an off-plane session). `body` (c60-96d53360f6 G4):
   * `free` is a readback: the caller binds a body-addressed read's arguments, and the read may drop the write's
   * request-initiator context and anti-forgery token carrier (a safe-method read never carries them).
   * `same_method` is a control of the probe's write (a one-shot REST write denied before the chain): a same-method
   * control binds its body too (a body field can select another object behind one target), and every initiator-context
   * and token-carrier header binds, since a pre-chain control differing there is refused by the CSRF / origin guard
   * alone and isolates no pre-chain principal state (P0 8372d3c44e). A control by another method carries no body or
   * the probe's body values (route-keyed P1: a body field can select another object), and a safe-method one (a `GET`
   * pre-chain control of the object a write probe mutates, exempt from CSRF / origin guards) may drop the write's
   * initiator context and token carrier, never add or swap one. `state_readback` is a `free` readback whose caller
   * reads the object state a script's own read returned (recorded as sent, never host-aligned): it alone drops one
   * arm's lone generic `Accept` (recall-0e2d272afe). A `free` pairing binds negotiation exactly: an S1-RK5 media-type
   * reference is compared for the representation its negotiation selects (P0 afd12d4401).
   */
  | {
      readonly kind: 'any_operation'
      readonly principal:
        | 'same'
        | 'other'
        | 'unattested_reader'
        | 'denied'
        | 'same_or_anonymous'
        | 'capability'
      readonly body: 'same_method' | 'free' | 'state_readback'
    }
  /**
   * A denied control of the probe (missing / invalid token or factor, or anonymous): same origin, method, path and
   * query; every non-credential header the probe carries the control carries with the same value apart from
   * request-initiator context. `principal`: `same` = the probe's own credential plane (an anonymous control drops it);
   * `credential_free` = the probe's own request replayed with no credential (its sealed identity is credential-free, never a
   * session, c60-8c7ee98750); `other` = a cross-principal control (its principal binds elsewhere); `caller_bound` = a
   * control whose principal differs by construction and which the oracle binds through its own custody checks (a
   * leaked-credential redemption's controls: `any_attested`). `body` (c60-8c7ee98750): the control's body and
   * decoded arguments relate to the probe's by `body` ({@link DeniedControlBody}: `equal` unless the oracle names an
   * attested factor field or a twin leaf it binds itself), whatever the control's credential custody.
   */
  | {
      readonly kind: 'denied_control'
      readonly principal: 'same' | 'credential_free' | 'other' | 'caller_bound'
      readonly body: DeniedControlBody
    }
  /**
   * The accepted same-origin token-bearing control of a cross-origin CSRF probe (`validCsrfControl` only): the
   * `denied_control` / `same` pairing, but the browser-ambient framing a same-origin page adds to its own write
   * (`isBrowserAmbientHeader`: `Origin`, `Referer`, `X-Requested-With`, `Sec-Fetch-*`, the anti-forgery carrier) may
   * differ, be added or be dropped. Every other non-credential header binds exactly as for `denied_control`: the
   * control never adds (an `X-Note` / mode / selector header the probe omits), drops nor swaps one, and its credential
   * plane is the probe's (`control_subset`: only its own attested token / factor carrier may be added).
   */
  | { readonly kind: 'csrf_valid_control' }

/** The sealed `content-type` declares an `application/x-www-form-urlencoded` body. */
const declaresForm = (p: SealedRequestPlanes): boolean =>
  hasMediaType(p.headers!.requestHeaders, 'application/x-www-form-urlencoded')

/**
 * Differing values of two raw request bodies: equal text, one-reading JSON leaves, else urlencoded pairs only when
 * BOTH sealed `content-type`s declare `application/x-www-form-urlencoded`. pmr-9b6a432f0900: any other unparsed body
 * (multipart, XML, text, budget-truncated or malformed JSON) has no field reading here and fails closed (`null`).
 */
function bodyValueDiffs(probe: SealedRequestPlanes, control: SealedRequestPlanes): number | null {
  const [a, b] = [probe.body!, control.body!]
  // c60-80c664c601 G8: a masked / redacted placeholder hides the wire value, so two copies never compare equal.
  if (isMaskedWireValue(a) || isMaskedWireValue(b)) return null
  if (a === b) return 0
  const [ja, jb] = [parseWireJsonText(a), parseWireJsonText(b)]
  if (ja.kind === 'unique' && jb.kind === 'unique')
    return jsonLeafDiffs(ja.value, jb.value, ja.exactNumerals, jb.exactNumerals)
  if (ja.kind !== 'invalid_or_truncated' || jb.kind !== 'invalid_or_truncated') return null
  if (!declaresForm(probe) || !declaresForm(control)) return null
  return pairValueDiffs(sortedPairs(a), sortedPairs(b))
}

/**
 * Target-selecting header parity: every non-credential, non-volatile header ({@link nonCredHeadersMatch}). rk2 G9: RFC
 * 9110 §12 proactive negotiation (`Accept`, `Accept-Language`) binds too: a vendor media type
 * (`application/vnd.org-b+json`) can select another tenant's representation behind one route. COUNCIL-ARM-IDENTITY
 * W1-KERNEL: every pairing binds it exactly through {@link negotiationPlanesBind} (raw header-name repeats first, then
 * absent binds only absent; host controls carry the probe's recorded negotiation, `withRecordedNegotiation`). A state
 * readback alone (`negotiation: 'state_readback'`: a script's own read, never aligned) may omit one side's lone generic
 * `Accept` ({@link isGenericAccept}: JSON / any-media ranges, `q` only): it names no representation a tenant selects.
 * P0 afd12d4401: a media-type reference never does (its `Accept` selects the representation it types). Only `content-type`,
 * which frames the request body, drops with a body-free variation (a compared body's `content-type` binds). A readback
 * (`initiatorFree`: `any_operation` / `body: 'free'`, the read of a cross-origin or CSRF-protected write) also drops
 * request-initiator context and the anti-forgery token carrier: a safe-method read never carries the write's token,
 * and neither plane selects a target. A control of the probe's write (`body: 'same_method'`) binds both.
 */
function targetHeadersMatch(
  a: SealedRequestPlanes,
  b: SealedRequestPlanes,
  bodyBound: boolean,
  initiator: InitiatorPlane,
  negotiation: NegotiationPlane,
): boolean {
  const framed = bodyBound && (Boolean(a.body) || Boolean(b.body))
  const isInitiator = (lk: string): boolean =>
    isInitiatorContextHeader(lk) || isAntiForgeryCarrierHeader(lk)
  const lone = negotiation === 'state_readback' && loneGenericAccept(a.headers!, b.headers!)
  if (!negotiationBinds(a.headers!, b.headers!, lone)) return false
  const skip = (lk: string): boolean =>
    (initiator !== 'bound' && isInitiator(lk)) ||
    (!framed && isBodyFramingHeader(lk)) ||
    (lone && lk === 'accept')
  if (!nonCredHeadersMatch(withoutHeaders(a.headers!, skip), withoutHeaders(b.headers!, skip)))
    return false
  if (initiator !== 'drop_only') return true
  // `drop_only`: every initiator / token-carrier header `b` carries, `a` carries with the same visible value.
  if (repeatsHeaderName(a.headers!) || repeatsHeaderName(b.headers!)) return false
  const initiatorPairs = ({ headers }: SealedRequestPlanes): [string, string][] =>
    Object.entries(headers!.requestHeaders)
      .map(([k, v]): [string, string] => [k.trim().toLowerCase(), v.trim()])
      .filter(([lk]) => isInitiator(lk))
  const probeSide = new Map(initiatorPairs(a))
  return initiatorPairs(b).every(([lk, v]) => !isMaskedWireValue(v) && probeSide.get(lk) === v)
}

/** The header plane minus every header `skip` names (lowercase trimmed name); raw names and repeats are kept. */
const withoutHeaders = (h: HeaderPlane, skip: (lowerName: string) => boolean): HeaderPlane => ({
  ...h,
  requestHeaders: Object.fromEntries(
    Object.entries(h.requestHeaders).filter(([k]) => !skip(k.trim().toLowerCase())),
  ),
})

/**
 * The two arms' negotiation binds ({@link negotiationPlanesBind} over the raw lines: a repeated `Accept` never binds;
 * other repeats are {@link nonCredHeadersMatch}'s), `dropAccept`: apart from a {@link loneGenericAccept}.
 */
const negotiationBinds = (a: HeaderPlane, b: HeaderPlane, dropAccept: boolean): boolean => {
  const lines = (h: HeaderPlane) => negotiationLinesOf(Object.entries(h.requestHeaders))
  const kept = (h: HeaderPlane) => (dropAccept ? lines(h)?.filter(x => !isAcceptLine(x)) : lines(h))
  return negotiationPlanesBind(kept(a), kept(b)).ok
}
const isAcceptLine = ([k]: readonly [string, string]): boolean =>
  k.trim().toLowerCase() === 'accept'

/** recall-0e2d272afe: one arm carries one generic `Accept` line ({@link isGenericAccept}), the other none at all. */
const loneGenericAccept = (a: HeaderPlane, b: HeaderPlane): boolean => {
  const lines = [a, b].flatMap(h => Object.entries(h.requestHeaders).filter(isAcceptLine))
  return lines.length === 1 && isGenericAccept(lines[0]![1])
}

/**
 * COUNCIL-ARM-IDENTITY W1-KERNEL (no control selector drop): a denied / CSRF-valid control carries every non-credential
 * selector header the probe carries, with the same value, and adds none, apart from the headers `skip` names (body
 * framing, request-initiator context, the anti-forgery carrier or browser-ambient framing). No control may drop one:
 * an anonymous-looking control (scrubbed `Cookie` / `Authorization` lines beside a vault-authenticated session) is no
 * proof the dropped `X-Org-Id` selector was not what refused it. Proactive negotiation binds exactly too.
 */
const deniedSelectorsBind = (
  probe: HeaderPlane,
  control: HeaderPlane,
  skip: (lowerName: string) => boolean,
): boolean =>
  negotiationBinds(probe, control, false) &&
  // Mutual cover: each side covers the other, so a one-way cover's credential-free drop never applies either way.
  nonCredHeadersCover(probe, control, skip) &&
  nonCredHeadersCover(control, probe, skip)

/**
 * How a pairing reads request-initiator context and the anti-forgery token carrier: `bound` (a same-method control of
 * the probe's write), `free` (a readback), `drop_only` (a safe-method control of another method: it may drop them,
 * never add or swap one).
 */
type InitiatorPlane = 'bound' | 'free' | 'drop_only'

/**
 * How a pairing reads proactive negotiation: `exact` ({@link negotiationPlanesBind}), or `state_readback` (a state
 * readback's {@link loneGenericAccept} drops; P0 afd12d4401: only `any_operation` / `body: 'state_readback'`).
 */
type NegotiationPlane = 'exact' | 'state_readback'
const negotiationPlaneOf = (v: ControlVariation): NegotiationPlane =>
  v.kind === 'any_operation' && v.body === 'state_readback' ? 'state_readback' : 'exact'

/**
 * c60-fce987ea7f G1 / c60-96d53360f6: the credential plane of a non-denied pairing is the probe's own, every cookie pair
 * and credential header by exact value (a swapped `current_org` cookie beside the same session never binds); only a
 * cross-principal readback (`principal: 'other'`) binds its reader elsewhere, a pre-chain denied control
 * (`principal: 'denied'`) is the probe's own plane plus attested carriers (`principal_subset`), a
 * `same_or_anonymous` readback is credential-free or that plane (`control_subset`), a `capability` control sheds only
 * the probe's attested capability carrier (`carrier_shed`), an `other` reader re-carries the probe's cookie plane or none
 * (`other_principal`: its own credential headers, never a swapped selector cookie beside the probe's session), and an
 * `unattested_reader` never carries a wholly disjoint jar.
 */
function credentialsBind(
  probe: HeaderPlane,
  control: HeaderPlane,
  varied: Exclude<ControlVariation, { readonly kind: 'denied_control' | 'csrf_valid_control' }>,
): boolean {
  if (varied.kind !== 'any_operation' || varied.principal === 'same')
    return credentialPlaneMatch(probe, control, 'identical')
  if (varied.principal === 'denied') return credentialPlaneMatch(probe, control, 'principal_subset')
  if (varied.principal === 'same_or_anonymous')
    return credentialPlaneMatch(probe, control, 'control_subset')
  if (varied.principal === 'capability') return credentialPlaneMatch(probe, control, 'carrier_shed')
  if (varied.principal === 'unattested_reader')
    return credentialPlaneMatch(probe, control, 'unattested_reader')
  return credentialPlaneMatch(probe, control, 'other_principal')
}

/**
 * rk2 G9: the one RFC 9110 §8.3 header framing the request body (`content-type`), free where the body plane is; proactive
 * negotiation (`Accept`, `Accept-Language`) can select a target's representation and always binds.
 */
const isBodyFramingHeader = (lk: string): boolean => lk === 'content-type'

/**
 * Fetch-standard request-initiator context (`Origin`, `Referer`, `Sec-Fetch-*`): who sent the request, never which
 * target it reads. A denied control (a cross-origin CSRF probe's same-origin control) may differ there.
 */
const isInitiatorContextHeader = (lk: string): boolean =>
  lk === 'origin' || lk === 'referer' || lk.startsWith('sec-fetch-')

/**
 * The canonical anti-forgery token carrier header (`core/http/credential-headers.ts` wire vocabulary): the one value a
 * CSRF control and its probe differ on by design (valid / missing / mismatched token), whose state the oracle checks
 * itself (`csrfToken`); it carries a token, never a target selector.
 */
const isAntiForgeryCarrierHeader = (lk: string): boolean => ANTI_FORGERY_HEADER_NAMES.includes(lk)

/** The planes' decoded operation (`null` = unobserved: a repeated key or an undecodable carrier). */
const planesOperation = (p: SealedRequestPlanes): DecodedRequest | null =>
  requestOperation({
    origin: p.origin ?? '',
    method: p.method!,
    pathAndQuery: p.pathAndQuery!,
    requestHeaders: p.headers!.requestHeaders,
    requestBody: p.body ?? undefined,
  })

/**
 * c60-fce987ea7f G6: a body- or carrier-addressed operation (GraphQL, tRPC, JSON-RPC, ...) binds through its decoded
 * operation and canonical arguments: both sides decode to one observed operation whose argument leaves differ in
 * exactly `wireDiffs` values. A raw diff that no argument reflects (a GraphQL inline literal or selection edit inside
 * one document string) never binds; a REST request on both sides binds on its planes alone.
 */
function decodedArgsBind(
  probe: SealedRequestPlanes,
  control: SealedRequestPlanes,
  wireDiffs: number,
): boolean {
  const [a, b] = [planesOperation(probe), planesOperation(control)]
  if (a?.transport === 'rest' && b?.transport === 'rest') return true
  if (!isObservedOperation(a) || !isObservedOperation(b) || !operationsAgree(a, b)) return false
  return jsonLeafDiffs(a.args, b.args) === wireDiffs
}

/** The request-target's path (query dropped). */
const pathOf = (pathAndQuery: string): string => pathAndQuery.split('?', 1)[0]!

/**
 * c60-4198fac91a / c60-c02f9f85c1: the one control / twin / readback pairing check. The control reads the probe's own
 * target on EVERY sealed request plane (origin, method, path, query, non-credential non-volatile headers such as an
 * org / tenant selector, body), apart from the one value `varied` admits. A route, template or family match alone
 * never binds: a selector header, query key or body field can address another object behind one route. Any
 * unobserved plane on either side fails closed. Pure and synchronous.
 */
export function sameTargetExceptValue(
  probe: SealedRequestPlanes,
  control: SealedRequestPlanes,
  varied: ControlVariation,
): boolean {
  const planes = [probe, control]
  const k = varied.kind
  const bodyFree = k !== 'none' && k !== 'transition_read' && k !== 'one_value'
  if (planes.some(p => p.pathAndQuery === null || p.method === null || p.headers === null))
    return false
  if (!bodyFree && planes.some(p => p.body === null)) return false
  // systemic-26480daf7e: the ONE arm-relation check of every pairing (sealed egress identities, `armPairingOf`).
  if (!armIdentitiesAdmit(probe.armIdentity, control.armIdentity, armPairingOf(varied)))
    return false
  const [po, co] = [normalizeHttpOrigin(probe.origin), normalizeHttpOrigin(control.origin)]
  if (po === null || po !== co) return false
  const sameMethod = probe.method!.trim().toUpperCase() === control.method!.trim().toUpperCase()
  if (k !== 'any_operation' && !sameMethod) return false
  if (pathOf(probe.pathAndQuery!) !== pathOf(control.pathAndQuery!)) return false
  const [ph, ch] = [probe.headers!, control.headers!]
  const headersBind =
    k === 'denied_control'
      ? deniedSelectorsBind(
          ph,
          ch,
          lk =>
            isBodyFramingHeader(lk) ||
            isInitiatorContextHeader(lk) ||
            isAntiForgeryCarrierHeader(lk),
        ) &&
        // systemic-26480daf7e: a cross-principal control re-carries the probe's cookie plane, none, or a disjoint jar
        // (`other_principal`); it never swaps a selector cookie beside the probe's session.
        credentialPlaneMatch(
          ph,
          ch,
          varied.principal === 'other' || varied.principal === 'caller_bound'
            ? 'other_principal'
            : 'control_subset',
        )
      : k === 'csrf_valid_control'
        ? deniedSelectorsBind(
            ph,
            ch,
            lk => isBodyFramingHeader(lk) || isBrowserAmbientHeader(lk),
          ) && credentialPlaneMatch(ph, ch, 'control_subset')
        : targetHeadersMatch(
            probe,
            control,
            !bodyFree,
            initiatorPlaneOf(varied, probe, control),
            negotiationPlaneOf(varied),
          ) && credentialsBind(ph, ch, varied)
  if (!headersBind) return false
  const queryDiffs = pairValueDiffs(
    sortedQuery(probe.pathAndQuery!),
    sortedQuery(control.pathAndQuery!),
  )
  if (queryDiffs === null) return false
  switch (k) {
    case 'other_body':
      return queryDiffs === 0
    case 'denied_control':
      return queryDiffs === 0 && deniedBodyBinds(probe, control, varied.body)
    case 'csrf_valid_control':
      return queryDiffs === 0 && deniedBodyBinds(probe, control, CSRF_VALID_BODY)
    case 'any_operation':
      // c60-96d53360f6 G4 / route-keyed P1: a readback's body is free (the caller binds its arguments); a control by
      // another method carries the probe's body values (a body field can select another object), or no body only as a
      // bodiless read (`GET` / `HEAD`): a bodyless `DELETE` (or any other state-changing / `OPTIONS` / `TRACE` /
      // `QUERY`) control never binds a body-addressed write by its empty body alone (QA route-keyed P2).
      return (
        queryDiffs === 0 &&
        (varied.body !== 'same_method' ||
          (!sameMethod && control.body === '' && isBodilessReadMethod(control.method)) ||
          bodiesBind(probe, control))
      )
    case 'none':
    case 'transition_read':
    case 'one_value': {
      const bodyDiffs = bodyValueDiffs(probe, control)
      if (bodyDiffs === null) return false
      const diffs = queryDiffs + bodyDiffs
      return diffs <= (k === 'one_value' ? 1 : 0) && decodedArgsBind(probe, control, diffs)
    }
    default:
      return assertNeverVariation(varied)
  }
}

const CSRF_VALID_BODY = Object.freeze({ kind: 'csrf_valid' } as const)

/** A state readback by any principal (`restReadbackOnTarget`: the caller reads the object state it returned). */
const READBACK_ANY_PRINCIPAL = Object.freeze({
  kind: 'any_operation',
  principal: 'other',
  body: 'state_readback',
} as const)

/**
 * A transcript entry whose request planes the pairing reads: its recorded request plus the wire body custody, and the
 * broker's sealed egress arm identity (`armIdentityOfRecord`: a receipt transcript entry's schema carries none, so an
 * absent field is that format's explicit pre-W1 record; a recorded `null` / unattested identity never binds).
 */
type PlaneEntry = RecordedStepEntry &
  Parameters<typeof stepRequestBody>[0] & {
    readonly armIdentity?: RecordedArmIdentity
  }

/**
 * The sealed request planes of a transcript entry (its request-target, never the `route` template). An entry recording
 * no origin takes `fallbackOrigin` (a hop's target origin); an absent or `null` header record is unrecorded (fails
 * closed; systemic-26b15aeae5: never an observed empty plane). The body is the entry's recorded wire body
 * (`stepRequestBody`: `null` when only a lossy decoded record or the host carrier holds it).
 */
export const entryRequestPlanes = (
  e: PlaneEntry,
  fallbackOrigin: string | null,
): SealedRequestPlanes => ({
  origin: e.origin?.trim() ? e.origin : fallbackOrigin,
  method: e.step.method,
  pathAndQuery: e.step.pathAndQuery ?? null,
  headers:
    e.step.requestHeaders === null || e.step.requestHeaders === undefined
      ? null
      : { requestHeaders: e.step.requestHeaders, attestedAuthHeaders: [] },
  body: stepRequestBody(e),
  armIdentity: armIdentityOfRecord(e.armIdentity),
})

/**
 * c60-96d53360f6 G4: readback `rb` reads REST `target`'s exact object on every sealed request plane (origin, path,
 * query, selector headers and cookies; any principal, any operation: `sameTargetExceptValue` `any_operation` /
 * `other`), never a route family or parent / child template. A pair recording no origin on either side shares the
 * transcript's one origin; a one-sided origin never binds. A non-REST pair never binds by its planes (one shared GraphQL
 * / RPC endpoint names every object): callers bind it by a concrete entity id.
 */
export function restReadbackOnTarget(rb: PlaneEntry, target: PlaneEntry): boolean {
  if (entryOperation(rb)?.transport !== 'rest' || entryOperation(target)?.transport !== 'rest')
    return false
  const [t, r] = entryPairPlanes(target, rb)
  return sameTargetExceptValue(t, r, READBACK_ANY_PRINCIPAL)
}

/**
 * c60-96d53360f6 G4: readback `rb` repeats every sealed plane of `target` but its request line and body (origin,
 * non-credential selector headers apart from content negotiation, request-initiator context and the anti-forgery
 * token carrier, and for a `same` principal every cookie and credential by value, or none: a credential-free readback
 * carries no selector to swap and binds no wider than an `other` reader). For a caller whose own object binding reads
 * the request-target and body (path ids, query and body arguments, returned records): the route family it starts from
 * is then never alone.
 */
export function readbackPlanesBind(
  rb: PlaneEntry,
  target: PlaneEntry,
  principal: 'same' | 'other',
): boolean {
  // COUNCIL-ARM-IDENTITY W1-KERNEL: the arm relation is `sameTargetExceptValue`'s one check (`armPairingOf`): a
  // same-principal readback is the target's own wire or credential-free; a cookie-free reader holding another
  // credential never binds. `retargeted` keeps the target's own sealed identity.
  const [t, r] = entryPairPlanes(target, rb)
  const retargeted = { ...t, method: r.method, pathAndQuery: r.pathAndQuery, body: r.body }
  // `control_subset` over a readback plane with no attested headers: credential-free, or exactly the target's.
  const reader = principal === 'same' ? 'same_or_anonymous' : 'other'
  return sameTargetExceptValue(retargeted, r, {
    kind: 'any_operation',
    principal: reader,
    body: 'state_readback',
  })
}

/** One transcript's shared origin for a pair recording none on either side (a one-sided origin stays unbound). */
const TRANSCRIPT_ORIGIN = 'http://transcript.invalid'

/** {@link entryRequestPlanes} of two entries of one transcript: a pair recording no origin shares the transcript's. */
export function entryPairPlanes(
  a: PlaneEntry,
  b: PlaneEntry,
): readonly [SealedRequestPlanes, SealedRequestPlanes] {
  const shared = a.origin?.trim() || b.origin?.trim() ? null : TRANSCRIPT_ORIGIN
  return [entryRequestPlanes(a, shared), entryRequestPlanes(b, shared)]
}

/** Both bodies are observed and carry no differing value ({@link bodyValueDiffs}); an unobserved body binds nothing. */
const bodiesBind = (probe: SealedRequestPlanes, control: SealedRequestPlanes): boolean =>
  probe.body !== null && control.body !== null && bodyValueDiffs(probe, control) === 0

/** A readback pairing (`any_operation` / `body: 'free' | 'state_readback'`); a `same_method` control is never one. */
const isReadbackPairing = (v: ControlVariation): boolean =>
  v.kind === 'any_operation' && v.body !== 'same_method'

/**
 * route-keyed P1 (pmr-6d2ef2cf0a31): a readback reads initiator context and the token carrier free; a `same_method`
 * control by another, bodiless read method (a `GET` / `HEAD` pre-chain control of the object a write probe mutates:
 * CSRF / origin guards exempt it, and it never carries the write's token) may drop them; a same-method control binds
 * them (P0 8372d3c44e). QA route-keyed P2: `OPTIONS`, `TRACE` and `QUERY` never count as that safe read here.
 */
function initiatorPlaneOf(
  v: ControlVariation,
  probe: SealedRequestPlanes,
  control: SealedRequestPlanes,
): InitiatorPlane {
  if (isReadbackPairing(v)) return 'free'
  const otherMethod = canonicalMethod(probe.method) !== canonicalMethod(control.method)
  return v.kind === 'any_operation' && otherMethod && isBodilessReadMethod(control.method)
    ? 'drop_only'
    : 'bound'
}

/**
 * systemic-26480daf7e: how a pairing reads the arms' sealed egress identities. A repeated read, a twin and a benign
 * write ride the probe's own wire (`same_principal`); a same-principal denied / CSRF-valid / pre-chain / capability
 * control or reader is the probe's wire or credential-free (`same_or_credential_free`: an added attested factor atom
 * fails closed); a cross-principal control or reader (`other`, `unattested_reader`) is any exactly-related attested
 * principal (`any_principal`: never a swapped selector atom beside the probe's own principal).
 */
function armPairingOf(v: ControlVariation): ArmIdentityPairing {
  switch (v.kind) {
    case 'none':
    case 'one_value':
    case 'other_body':
      return 'same_principal'
    case 'transition_read':
      return 'any_attested'
    case 'csrf_valid_control':
      return 'same_or_credential_free'
    case 'denied_control':
      switch (v.principal) {
        case 'same':
          return 'same_or_credential_free'
        case 'credential_free':
          return 'credential_free'
        case 'other':
          return 'any_principal'
        case 'caller_bound':
          return 'any_attested'
        default:
          return assertNeverVariation(v)
      }
    case 'any_operation':
      if (v.principal === 'same') return 'same_principal'
      return v.principal === 'other' || v.principal === 'unattested_reader'
        ? 'any_principal'
        : 'same_or_credential_free'
    default:
      return assertNeverVariation(v)
  }
}

function assertNeverVariation(v: never): never {
  throw new TypeError(`unknown control variation ${JSON.stringify(v)}`)
}

/** Canonical machine-readable labels for a *verified* impact class. */
export interface EvidenceClassLabel {
  vulnClass: string
  cwe: string
  category: string
}

const IMPACT_CLASS_LABELS: Record<string, EvidenceClassLabel> = buildImpactClassLabels()

export const IMPACT_CLASS_CWES: Record<string, number[]> = buildImpactClassCwes()

/** Label for a verified impact class, or null when the class has no single canonical label. */
export function evidenceClassLabel(
  impactClass: string | null | undefined,
): EvidenceClassLabel | null {
  return impactClass ? (IMPACT_CLASS_LABELS[impactClass] ?? null) : null
}

/**
 * Align a claim's machine-readable class with the *verified* evidence class. Only applied when the
 * evidence class is specific (mass assignment, csrf, markup, disclosure, business logic) and the
 * declared CWE is outside that class's family: e.g. a `tenant_id` overpost reported as BOLA
 * (CWE-639) is mass assignment (CWE-915). Authorization evidence never relabels a claim.
 */
export function alignClaimClass(
  claim: { cwe?: string | null; category?: string | null; vulnClass?: string | null },
  impactClass: string | null | undefined,
): EvidenceClassLabel | null {
  const label = evidenceClassLabel(impactClass)
  if (!label) return null
  const family = (impactClass ? IMPACT_CLASS_CWES[impactClass] : undefined) ?? []
  const declared = /(\d+)/.exec(claim.cwe ?? '')?.[1]
  if (declared !== undefined && family.includes(Number(declared))) return null
  return label
}
