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
import { hasMediaType, isContentNegotiationHeader } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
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
  nonCredHeadersCover,
  nonCredHeadersMatch,
  type HeaderPlane,
} from './request-credentials.ts'
import {
  evidenceBindingRejectSuffix,
  foldEvidenceBinding,
  type EvidenceBinding,
  type EvidenceBindingDimension,
  type EvidenceUnboundReason,
} from './evidence-binding-types.ts'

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
   * sealed decoded request. `principal`: `same` binds the credential plane too; `other` is a cross-principal readback.
   */
  | { readonly kind: 'any_operation'; readonly principal: 'same' | 'other' }
  /**
   * A denied control of the probe (missing / invalid token or factor, or anonymous): same origin, method, path and
   * query; body free (callers bind the decoded operation); every non-credential header the probe carries the control
   * carries with the same value apart from request-initiator context. `principal`: `same` = the probe's own credential
   * plane (an anonymous control drops it); `other` = a cross-principal control (its principal binds elsewhere).
   */
  | { readonly kind: 'denied_control'; readonly principal: 'same' | 'other' }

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

/** Differing scalar leaves of two JSON values of one shape (`null` = keys, arity or container shape differ). */
function jsonLeafDiffs(a: unknown, b: unknown): number | null {
  const stack: [unknown, unknown][] = [[a, b]]
  let diffs = 0
  while (stack.length > 0) {
    const [x, y] = stack.pop()!
    if (!isJsonContainer(x) || !isJsonContainer(y)) {
      if (isJsonContainer(x) || isJsonContainer(y)) return null
      if (x !== y) diffs += 1
      continue
    }
    if (Array.isArray(x) !== Array.isArray(y)) return null
    const [kx, ky] = [Object.keys(x).sort(), Object.keys(y).sort()]
    if (kx.length !== ky.length || kx.some((k, i) => k !== ky[i])) return null
    for (const k of kx)
      stack.push([(x as Record<string, unknown>)[k], (y as Record<string, unknown>)[k]])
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
  if (a === b) return 0
  const [ja, jb] = [parseWireJsonText(a), parseWireJsonText(b)]
  if (ja.kind === 'unique' && jb.kind === 'unique') return jsonLeafDiffs(ja.value, jb.value)
  if (ja.kind !== 'invalid_or_truncated' || jb.kind !== 'invalid_or_truncated') return null
  if (!declaresForm(probe) || !declaresForm(control)) return null
  return pairValueDiffs(sortedPairs(a), sortedPairs(b))
}

/**
 * Target-selecting header parity: every non-credential, non-volatile header ({@link nonCredHeadersMatch}) apart from
 * RFC 9110 §12 content negotiation, which picks a representation of the target and never another target. A compared
 * body's `content-type` still binds (it frames how the body plane reads); a body-free variation drops it.
 */
function targetHeadersMatch(
  a: SealedRequestPlanes,
  b: SealedRequestPlanes,
  bodyBound: boolean,
): boolean {
  const framed = bodyBound && (Boolean(a.body) || Boolean(b.body))
  const plane = ({ headers }: SealedRequestPlanes): HeaderPlane => {
    const kept = Object.entries(headers!.requestHeaders).filter(([k]) => {
      const lk = k.trim().toLowerCase()
      return !isContentNegotiationHeader(lk) || (framed && lk === 'content-type')
    })
    return { ...headers!, requestHeaders: Object.fromEntries(kept) }
  }
  return nonCredHeadersMatch(plane(a), plane(b))
}

/**
 * c60-fce987ea7f G1: the credential plane of a non-denied pairing. Repeated reads and twins tolerate one session
 * credential rotating in place; a pre-chain denied control is the probe's own credential plane exactly; a
 * cross-principal readback (`principal: 'other'`) binds its reader elsewhere.
 */
function credentialsBind(
  probe: HeaderPlane,
  control: HeaderPlane,
  varied: Exclude<ControlVariation, { readonly kind: 'denied_control' }>,
): boolean {
  if (varied.kind !== 'any_operation') return credentialPlaneMatch(probe, control, 'rotating')
  return varied.principal === 'other' || credentialPlaneMatch(probe, control, 'identical')
}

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
      ? nonCredHeadersCover(
          ph,
          ch,
          lk =>
            isContentNegotiationHeader(lk) ||
            isInitiatorContextHeader(lk) ||
            isAntiForgeryCarrierHeader(lk),
        ) &&
        (varied.principal === 'other' || credentialPlaneMatch(ph, ch, 'control_subset'))
      : targetHeadersMatch(probe, control, !bodyFree) && credentialsBind(ph, ch, varied)
  if (!headersBind) return false
  const queryDiffs = pairValueDiffs(
    sortedQuery(probe.pathAndQuery!),
    sortedQuery(control.pathAndQuery!),
  )
  if (queryDiffs === null) return false
  switch (k) {
    case 'other_body':
    case 'denied_control':
    case 'any_operation':
      return queryDiffs === 0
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

function assertNeverVariation(v: never): never {
  throw new TypeError(`unknown control variation ${JSON.stringify(v)}`)
}
