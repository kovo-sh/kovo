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
import { hasMediaType } from '../../core/http/header-read.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { stepRequestBody } from './v8-family-evidence.ts'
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
import { armIdentitiesAdmit } from './arm-identity-relation.ts'
import { negotiationLinesOf, negotiationPlanesBind } from './negotiation-binding.ts'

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
 * binds. `body` is the raw wire request body (`''` = no body on the wire).
 */
export interface SealedRequestPlanes {
  readonly origin: string | null
  readonly method: string | null
  readonly pathAndQuery: string | null
  readonly headers: HeaderPlane | null
  readonly body: string | null
}

/**
 * What a control may legitimately vary from its probe. `none`: a repeated read (every plane identical; the query
 * compares key-sorted, so reordered keys still bind). `one_value`: a differential twin whose request differs from the
 * probe in at most one decoded query value or one body leaf value (same keys, same structure, same headers). Every kind
 * but `denied_control` binds the whole credential plane too (c60-fce987ea7f G1: a selector cookie rides it).
 */
export type ControlVariation =
  | { readonly kind: 'none' }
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
   * initiator context and token carrier, never add or swap one.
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
      readonly body: 'same_method' | 'free'
    }
  /**
   * A denied control of the probe (missing / invalid token or factor, or anonymous): same origin, method, path and
   * query; body free (callers bind the decoded operation); every non-credential header the probe carries the control
   * carries with the same value apart from request-initiator context. `principal`: `same` = the probe's own credential
   * plane (an anonymous control drops it); `other` = a cross-principal control (its principal binds elsewhere).
   */
  | { readonly kind: 'denied_control'; readonly principal: 'same' | 'other' }
  /**
   * The accepted same-origin token-bearing control of a cross-origin CSRF probe (`validCsrfControl` only): the
   * `denied_control` / `same` pairing, but the browser-ambient framing a same-origin page adds to its own write
   * (`isBrowserAmbientHeader`: `Origin`, `Referer`, `X-Requested-With`, `Sec-Fetch-*`, the anti-forgery carrier) may
   * differ, be added or be dropped. Every other non-credential header binds exactly as for `denied_control`: the
   * control never adds (an `X-Note` / mode / selector header the probe omits), drops nor swaps one, and its credential
   * plane is the probe's (`control_subset`: only its own attested token / factor carrier may be added).
   */
  | { readonly kind: 'csrf_valid_control' }

/** R3-05: decodes only `%XX` escapes of RFC 3986 unreserved chars (equal in every decoder); `+` stays raw (never `%20`). */
export function foldUnreservedEscapes(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const hex = s[i] === '%' ? s.slice(i + 1, i + 3) : ''
    const ch = hex.length === 2 ? String.fromCharCode(Number(`0x${hex}`)) : ''
    const alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
    if (ch && (alnum || '-._~'.includes(ch))) {
      out += ch
      i += 2
    } else out += s[i]
  }
  return out
}

/**
 * `key=value` pairs of a query / urlencoded body stably sorted by key (repeated keys keep their wire order). Only
 * unreserved escapes fold ({@link foldUnreservedEscapes}): `+` vs `%20` read differently across servers, never equal.
 */
function sortedPairs(text: string): (readonly [string, string])[] {
  const pairs = text.split('&').map(raw => {
    const seg = foldUnreservedEscapes(raw)
    const eq = seg.indexOf('=')
    return eq < 0 ? ([seg, ''] as const) : ([seg.slice(0, eq), seg.slice(eq)] as const)
  })
  return pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/** The request-target's query pairs (`[]` when it carries no `?`). */
function sortedQuery(pathAndQuery: string): (readonly [string, string])[] {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? [] : sortedPairs(pathAndQuery.slice(at + 1))
}

/** Differing values of two key-aligned pair lists (`null` = a key or arity differs: another request). */
function pairValueDiffs(
  a: readonly (readonly [string, string])[],
  b: readonly (readonly [string, string])[],
): number | null {
  if (a.length !== b.length) return null
  let diffs = 0
  for (let i = 0; i < a.length; i++) {
    if (a[i]![0] !== b[i]![0]) return null
    if (a[i]![1] !== b[i]![1]) diffs += 1
  }
  return diffs
}

const isJsonContainer = (v: unknown): v is object => typeof v === 'object' && v !== null

/** RFC 6901 pointer token of one object key / array index (`parseWireJsonText`'s `exactNumerals` keys). */
const pointerToken = (k: string): string => `/${k.replaceAll('~', '~0').replaceAll('/', '~1')}`

/** No exact-numeral side table: every number leaf is exactly its double (a decoded record, never wire text). */
const NO_EXACT_NUMERALS: ReadonlyMap<string, string> = new Map()

/**
 * Differing scalar leaves of two JSON values of one shape (`null` = keys, arity or container shape differ, or a leaf is
 * masked). c60-80c664c601: a numeral the IEEE-754 double cannot carry (`9007199254740993`) compares by its exact wire
 * text from `exactNumerals` (JSON pointer -> verbatim numeral), never as the double it rounds to.
 */
function jsonLeafDiffs(
  a: unknown,
  b: unknown,
  exactA: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
  exactB: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
): number | null {
  const stack: [unknown, unknown, string][] = [[a, b, '']]
  let diffs = 0
  while (stack.length > 0) {
    const [x, y, at] = stack.pop()!
    if (!isJsonContainer(x) || !isJsonContainer(y)) {
      if (isJsonContainer(x) || isJsonContainer(y)) return null
      // c60-80c664c601 G8: a masked / redacted placeholder leaf hides the wire value, so it equals nothing.
      if ([x, y].some(v => typeof v === 'string' && isMaskedWireValue(v))) return null
      const [ex, ey] = [exactA.get(at), exactB.get(at)]
      if (x !== y || ex !== ey) diffs += 1
      continue
    }
    if (Array.isArray(x) !== Array.isArray(y)) return null
    const [kx, ky] = [Object.keys(x).sort(), Object.keys(y).sort()]
    if (kx.length !== ky.length || kx.some((k, i) => k !== ky[i])) return null
    for (const k of kx)
      stack.push([
        (x as Record<string, unknown>)[k],
        (y as Record<string, unknown>)[k],
        at + pointerToken(k),
      ])
  }
  return diffs
}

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
 * W1-KERNEL: every pairing, a read pairing included, binds it exactly through {@link negotiationPlanesBind} (raw
 * header-name repeats first, then absent binds only absent): a one-sided `Accept` never binds, since host controls
 * carry the probe's recorded wire negotiation (`withRecordedNegotiation`). Only `content-type`,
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
): boolean {
  const framed = bodyBound && (Boolean(a.body) || Boolean(b.body))
  const isInitiator = (lk: string): boolean =>
    isInitiatorContextHeader(lk) || isAntiForgeryCarrierHeader(lk)
  if (!negotiationBinds(a.headers!, b.headers!)) return false
  const skip = (lk: string): boolean =>
    (initiator !== 'bound' && isInitiator(lk)) || (!framed && isBodyFramingHeader(lk))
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
 * The two arms' proactive negotiation binds ({@link negotiationPlanesBind} over the raw recorded negotiation lines: a
 * repeated `Accept` never binds; any other repeated name is {@link nonCredHeadersMatch}'s raw-identical rule).
 */
const negotiationBinds = (a: HeaderPlane, b: HeaderPlane): boolean =>
  negotiationPlanesBind(
    negotiationLinesOf(Object.entries(a.requestHeaders)),
    negotiationLinesOf(Object.entries(b.requestHeaders)),
  ).ok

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
  negotiationBinds(probe, control) &&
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

/**
 * c60-96d53360f6 G3: a denied control runs the probe's decoded operation over the probe's own argument shape. A body-
 * or carrier-addressed operation (GraphQL, tRPC, JSON-RPC, ...) names its object through its arguments, so the control
 * decodes to the probe's operation with the same argument keys, arity and containers: an added, dropped or renamed
 * argument (a second id, an org selector) or a masked one never binds. Argument values stay free (a CSRF control writes
 * its own value beside the probe's canary; the oracle binds the written object through its readbacks). A REST pair
 * binds on its planes alone (its body carries the token / factor the control varies). An unobserved body or operation
 * on either side, or another operation, is the caller's own decoded-operation check (every `denied_control` caller
 * binds `armOperation`).
 */
function deniedArgsBind(probe: SealedRequestPlanes, control: SealedRequestPlanes): boolean {
  if (probe.body === null || control.body === null) return true
  const [a, b] = [planesOperation(probe), planesOperation(control)]
  if (a?.transport === 'rest' && b?.transport === 'rest') return true
  // An undecoded or other operation is the caller's own decoded-operation verdict (`operation_unobserved` / `_unbound`).
  if (!isObservedOperation(a) || !isObservedOperation(b) || !operationsAgree(a, b)) return true
  return jsonLeafDiffs(a.args, b.args) !== null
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
  const bodyFree = k !== 'none' && k !== 'one_value'
  if (planes.some(p => p.pathAndQuery === null || p.method === null || p.headers === null))
    return false
  if (!bodyFree && planes.some(p => p.body === null)) return false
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
        (varied.principal === 'other' || credentialPlaneMatch(ph, ch, 'control_subset'))
      : k === 'csrf_valid_control'
        ? deniedSelectorsBind(
            ph,
            ch,
            lk => isBodyFramingHeader(lk) || isBrowserAmbientHeader(lk),
          ) && credentialPlaneMatch(ph, ch, 'control_subset')
        : targetHeadersMatch(probe, control, !bodyFree, initiatorPlaneOf(varied, probe, control)) &&
          credentialsBind(ph, ch, varied)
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
    case 'csrf_valid_control':
      return queryDiffs === 0 && deniedArgsBind(probe, control)
    case 'any_operation':
      // c60-96d53360f6 G4 / route-keyed P1: a readback's body is free (the caller binds its arguments); a control by
      // another method carries the probe's body values (a body field can select another object), or no body only as a
      // bodiless read (`GET` / `HEAD`): a bodyless `DELETE` (or any other state-changing / `OPTIONS` / `TRACE` /
      // `QUERY`) control never binds a body-addressed write by its empty body alone (QA route-keyed P2).
      return (
        queryDiffs === 0 &&
        (varied.body === 'free' ||
          (!sameMethod && control.body === '' && isBodilessReadMethod(control.method)) ||
          bodiesBind(probe, control))
      )
    case 'none':
    case 'one_value': {
      const bodyDiffs = bodyValueDiffs(probe, control)
      if (bodyDiffs === null) return false
      const diffs = queryDiffs + bodyDiffs
      return diffs <= (k === 'none' ? 0 : 1) && decodedArgsBind(probe, control, diffs)
    }
    default:
      return assertNeverVariation(varied)
  }
}

const READBACK_ANY_PRINCIPAL = Object.freeze({
  kind: 'any_operation',
  principal: 'other',
  body: 'free',
} as const)

/**
 * A transcript entry whose request planes the pairing reads: its recorded request plus the wire body custody, and the
 * broker's sealed egress arm identity (absent = a legacy snapshot).
 */
type PlaneEntry = RecordedStepEntry &
  Parameters<typeof stepRequestBody>[0] & {
    readonly armIdentity?: Readonly<HostArmIdentity> | null
  }

/**
 * The sealed request planes of a transcript entry (its request-target, never the `route` template). An entry recording
 * no origin takes `fallbackOrigin` (a hop's target origin); `null` headers = unrecorded (fails closed). The body is the
 * entry's recorded wire body (`stepRequestBody`: `null` when only a lossy decoded record or the host carrier holds it).
 */
export const entryRequestPlanes = (
  e: PlaneEntry,
  fallbackOrigin: string | null,
): SealedRequestPlanes => ({
  origin: e.origin?.trim() ? e.origin : fallbackOrigin,
  method: e.step.method,
  pathAndQuery: e.step.pathAndQuery ?? null,
  headers:
    e.step.requestHeaders === null
      ? null
      : { requestHeaders: e.step.requestHeaders ?? {}, attestedAuthHeaders: [] },
  body: stepRequestBody(e),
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
  // COUNCIL-ARM-IDENTITY W1-KERNEL: a same-principal readback's host identity is the target's own wire or
  // credential-free (`relateArms`); a cookie-free reader holding another credential never binds.
  const sameScope = armIdentitiesAdmit(
    target.armIdentity,
    rb.armIdentity,
    'same_or_credential_free',
  )
  if (principal === 'same' && !sameScope) return false
  const [t, r] = entryPairPlanes(target, rb)
  const retargeted = { ...t, method: r.method, pathAndQuery: r.pathAndQuery, body: r.body }
  // `control_subset` over a readback plane with no attested headers: credential-free, or exactly the target's.
  const reader = principal === 'same' ? 'same_or_anonymous' : 'other'
  return sameTargetExceptValue(retargeted, r, {
    kind: 'any_operation',
    principal: reader,
    body: 'free',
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

/** A readback pairing (`any_operation` / `body: 'free'`); a control of the probe's write (`same_method`) is never one. */
const isReadbackPairing = (v: ControlVariation): boolean =>
  v.kind === 'any_operation' && v.body === 'free'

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

function assertNeverVariation(v: never): never {
  throw new TypeError(`unknown control variation ${JSON.stringify(v)}`)
}
