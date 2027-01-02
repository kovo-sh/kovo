/**
 * Pure request / response readers of the `self_role_grant` oracle over the sealed custody view: decoded bodies, operation
 * and target identity, parameter planes and served objects. Every reader fails closed on a cut, lossy or ambiguous wire.
 */
import { multipartBoundaryOf } from '../../../protocol/multipart-envelope.ts'
import {
  boundedCanonicalEqual,
  boundedCanonicalJson,
  type BoundedJsonResult,
} from '../../support/bounded-json-walk.ts'
import {
  decodeUrlencodedPlane,
  requestPlanesWitnessAbsence,
  type UrlencodedPlaneReading,
} from '../../support/decoded-request-plane.ts'
import {
  bindEvidence,
  operationBindingSuffix,
  operationRequirement,
} from '../../support/evidence-binding.ts'
import { repeatsJsonKey } from '../../support/json-leaves.ts'
import { sealedResponseJsonReadings } from '../../support/principal-planes.ts'
import {
  credentialHeaderEntries,
  isMaskedWireValue,
  nonCredHeadersMatch,
} from '../../support/request-credentials.ts'
import { textMultipartOf } from '../../support/request-plane-diffs.ts'
import { isMethodOverridden } from '../../support/tenancy-visibility-helpers.ts'
import type { Fx, ParamPlaneRejectCode, Path, V } from './types.ts'

export const isObj = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object'
export const strs = (v: unknown): v is Path =>
  Array.isArray(v) && v.every(s => typeof s === 'string')
export const at = (v: unknown, path: Path): unknown =>
  path.reduce<unknown>((n, k) => (isObj(n) && Object.hasOwn(n, k) ? n[k] : undefined), v)
/**
 * Canonical sealed request body: its JSON decode, else the wire text (`ok(null)` = kept only pre-parsed / unobservable).
 * QA-4C9322568: a body past a walk ceiling is `exhausted`, never equal to another (`sameBody`).
 */
const bodyRead = (v: V, f: Fx): BoundedJsonResult<string | null> => {
  const b = v.requestPayload(f)
  if (b.kind === 'none') return boundedCanonicalJson(null)
  return b.kind === 'wire' ? boundedCanonicalJson(b.json ?? b.text) : { kind: 'ok', value: null }
}
const sameBody = (v: V, a: Fx, b: Fx): boolean => {
  const [x, y] = [bodyRead(v, a), bodyRead(v, b)]
  return x.kind === 'ok' && y.kind === 'ok' && x.value !== null && x.value === y.value
}
/** The canonical body text; `null` when kept only pre-parsed, unobservable or exhausted (callers fail closed). */
export const body = (v: V, f: Fx): string | null => {
  const r = bodyRead(v, f)
  return r.kind === 'ok' ? r.value : null
}
/** The sealed request JSON (`undefined` when not JSON, absent, kept only pre-parsed or unobservable). */
export const requestJsonOf = (v: V, f: Fx): unknown => {
  const b = v.requestPayload(f)
  return b.kind === 'wire' ? b.json : undefined
}
/** The form type `x` declares, with the header value as sent (`null`: another type, none, or a repeated header). */
function formTypeOf(
  x: Fx,
): { readonly kind: 'urlencoded' | 'multipart'; readonly type: string } | null {
  const types = Object.entries(x.requestHeaders).filter(
    ([k]) => k.trim().toLowerCase() === 'content-type',
  )
  const type = types.length === 1 && typeof types[0]![1] === 'string' ? types[0]![1] : ''
  const essence = (type.split(';', 1)[0] ?? '').trim().toLowerCase()
  if (essence === 'application/x-www-form-urlencoded') return { kind: 'urlencoded', type }
  return essence === 'multipart/form-data' ? { kind: 'multipart', type } : null
}
/** A strict text-only multipart body as one param plane (`null`: a file part, or framing servers read differently). */
function multipartPlane(type: string, text: string): UrlencodedPlaneReading | null {
  const close = `--${multipartBoundaryOf(type, undefined) ?? ''}--`
  // The shared reader refuses an envelope of zero parts, which is how a client sends a form without fields.
  if (close.length > 4 && (text === close || text === `${close}\r\n`))
    return { kind: 'pairs', pairs: [] }
  const form = textMultipartOf(type, text)
  return form && { kind: 'pairs', pairs: form.parts.map(p => [p.name, p.value] as const) }
}
/**
 * The fields `x`'s body writes: its JSON document, or the flat record of a urlencoded / multipart form (values are the
 * decoded text). `undefined` when the body has no single reading: a repeated field name (in any case), a malformed
 * escape, a masked value, a file part or an unobservable body.
 */
export function requestFieldsOf(v: V, x: Fx): unknown {
  const form = formTypeOf(x)
  if (form === null) return requestJsonOf(v, x)
  const b = v.requestPayload(x)
  if (b.kind === 'lossy' || b.kind === 'unobserved') return undefined
  const text = b.kind === 'wire' ? b.text : ''
  const plane =
    form.kind === 'urlencoded'
      ? decodeUrlencodedPlane(text, 'form')
      : multipartPlane(form.type, text)
  if (plane?.kind !== 'pairs' || plane.pairs.some(([, value]) => isMaskedWireValue(value)))
    return undefined
  const names = new Set(plane.pairs.map(([k]) => k.toLowerCase()))
  // `fromEntries` defines own properties, so a `__proto__` field stays data.
  return names.size === plane.pairs.length ? Object.fromEntries(plane.pairs) : undefined
}
/** `written` is how `x`'s body spells the JSON scalar `value`: the same JSON, or in a form its text. */
export const spells = (x: Fx, written: unknown, value: unknown): boolean =>
  sameJson(written, value) ||
  (formTypeOf(x) !== null &&
    (typeof value === 'boolean' || Number.isSafeInteger(value)) &&
    written === canon(value))
/** Bounded canonical JSON (`null` when absent or past a walk ceiling: QA-4C9322568 n6, never a `'jnull'` key). */
export const canon = (v: unknown, tag = ''): string | null => {
  const c = v === undefined ? null : boundedCanonicalJson(v)
  return c?.kind === 'ok' ? `${tag}${c.value}` : null
}
export const sameJson = (a: unknown, b: unknown): boolean =>
  a !== undefined && b !== undefined && boundedCanonicalEqual(a, b)
/** JSON body holding only `value` at `path` (computed keys stay own properties, never `__proto__` setters). */
export const onlyField = (path: Path, value: unknown): unknown =>
  path.reduceRight<unknown>((acc, k) => ({ [k]: acc }), value)
/** Canonical principal-credential headers of `f`; `NO_CRED` when it carries none. */
export const cred = (f: Fx): string => JSON.stringify(credentialHeaderEntries(f))
export const NO_CRED = '[]'
/** `null` when `b` decodes to `a`'s protocol operation (evidence-binding `operation` dimension over sealed wire text). */
export const operationGap = (v: V, a: Fx, b: Fx): ReturnType<typeof operationBindingSuffix> => {
  const [ra, rb] = [v.recordedRequest(a), v.recordedRequest(b)]
  if (ra === null || rb === null) return 'operation_unobserved'
  return operationBindingSuffix(bindEvidence([operationRequirement(ra, rb)]))
}
/** Same request skeleton: decoded operation, path + query and non-credential headers (the body may differ). */
export const sameSkeleton = (v: V, a: Fx, b: Fx): boolean =>
  operationGap(v, a, b) === null && a.pathAndQuery === b.pathAndQuery && nonCredHeadersMatch(a, b)
/** Same request but for its credentials: one skeleton and one readable body. */
export const sameTarget = (v: V, a: Fx, b: Fx): boolean =>
  sameSkeleton(v, a, b) && sameBody(v, a, b)
/** Decoded operations provably differ (an opaque / unobserved decode never counts as distinct). */
export const distinctOperation = (v: V, a: Fx, b: Fx): boolean =>
  operationGap(v, a, b) === 'operation_unbound'
/**
 * `x`'s decoded operation provably differs from `m`'s even when a server overrides `x`'s verb with `m`'s: `x` is decoded as
 * if sent with `m`'s method. An opaque / unobserved decode never counts as distinct.
 */
export const distinctUnderVerbOf = (v: V, m: Fx, x: Fx): boolean => {
  const [rm, rx] = [v.recordedRequest(m), v.recordedRequest(x)]
  if (rm === null || rx === null) return false
  const overridden = operationRequirement(rm, { ...rx, method: rm.method })
  return operationBindingSuffix(bindEvidence([overridden])) === 'operation_unbound'
}
/** `f`'s response JSON through the one sealed reader: the wire text's value, else the only record kept (`undefined`: none). */
const sealedJson = (f: Fx): unknown => {
  const sealed = sealedResponseJsonReadings(f)
  return sealed.kind === 'read' ? sealed.readings[0] : undefined
}
/**
 * QA-4C9322568 class 1: true when `f`'s response wire text is cut/unobserved (`null`), kept only pre-parsed without
 * raw wire text (`''` beside a pre-parsed record), or repeats a JSON key (last-wins fold vs first-wins reader), so no
 * positive witness, commit, bridge hop, or alias exemption rests on a folded or cut reading.
 */
export const unreadableResponse = (v: V, f: Fx): boolean => {
  const text = v.responseText(f)
  return text === null || (text === '' && sealedJson(f) !== undefined) || repeatsJsonKey(text)
}
export const responseJsonOf = (v: V, f: Fx): unknown =>
  unreadableResponse(v, f) ? undefined : sealedJson(f)
/** Served `G` object: canonical JSON, else the complete raw response text (`null` when neither is shown). */
export const served = (v: V, f: Fx): string | null => {
  if (unreadableResponse(v, f)) return null
  const json = sealedJson(f)
  if (json != null) return canon(json, 'j')
  const text = v.responseText(f)
  return text ? `b${text}` : null
}

/**
 * ADT-C Part 2: `x`'s query and non-JSON wire body through the one `DecodedParamPlane` (`%XX`-decoded, case-folded
 * keys), each under both `+` readings (WHATWG space, RFC 3986 literal) and both leading-`?` readings, so a key two
 * servers could read as one (`a+b` / `a%20b`, `?role` / `??role`) is a duplicate; a lossy / unobserved body has no plane
 * here (its readers fail closed on their own).
 */
function paramPlanes(
  v: V,
  x: Fx,
): {
  readonly query: readonly UrlencodedPlaneReading[]
  /** `null`: a multipart body with no single reading. */
  readonly bodyPlanes: readonly UrlencodedPlaneReading[] | null
} {
  const b = v.requestPayload(x),
    pq = x.pathAndQuery.split('#', 1)[0]!,
    qi = pq.indexOf('?')
  const allReadings = (t: string) => {
    const variants = [t]
    if (t.startsWith('?')) {
      variants.push(t.slice(1))
      let i = 1
      while (i < t.length && t[i] === '?') i += 1
      if (i > 1) variants.push(t.slice(i))
    }
    return variants.flatMap(s => [
      decodeUrlencodedPlane(s, 'literal'),
      decodeUrlencodedPlane(s, 'form'),
    ])
  }
  const query = allReadings(qi === -1 ? '' : pq.slice(qi + 1))
  const form = formTypeOf(x)
  if (form?.kind === 'multipart' && b.kind === 'wire') {
    const plane = multipartPlane(form.type, b.text)
    return { query, bodyPlanes: plane && [plane] }
  }
  const isFormHeader = Object.entries(x.requestHeaders).some(
    ([k, val]) =>
      k.trim().toLowerCase() === 'content-type' &&
      typeof val === 'string' &&
      (val.split(';', 1)[0] ?? '').trim().toLowerCase() === 'application/x-www-form-urlencoded',
  )
  // A JSON-shaped wire body sent with `application/x-www-form-urlencoded` (or a non-object JSON primitive like a quoted
  // string) is still parsed as a param plane so `'"&role=user&role=admin&x="'` never bypasses duplicate/escape checks.
  const bodyPlanes =
    b.kind !== 'wire' || (!isFormHeader && isObj(b.json)) ? [] : allReadings(b.text)
  return { query, bodyPlanes }
}
/** `null` when every param plane of `x` is unique, well formed, and disjoint across query and form body. */
export function paramPlaneError(v: V, x: Fx): ParamPlaneRejectCode | null {
  const { query, bodyPlanes } = paramPlanes(v, x)
  const collectKeys = (
    ps: readonly UrlencodedPlaneReading[],
  ): Set<string> | ParamPlaneRejectCode => {
    const keys = new Set<string>()
    for (const p of ps) {
      switch (p.kind) {
        case 'pairs': {
          const own = new Set<string>()
          for (const [k] of p.pairs) {
            const f = k.toLowerCase()
            if (own.has(f)) return 'premise_param_plane_ambiguous_duplicate_key'
            own.add(f)
            keys.add(f)
          }
          break
        }
        case 'unreadable':
          return 'premise_param_plane_malformed_percent_encoding'
        default:
          throw new TypeError(`self-role-grant: unhandled param plane ${JSON.stringify(p)}`)
      }
    }
    return keys
  }
  if (bodyPlanes === null) return 'premise_param_plane_body_unobserved'
  const qKeys = collectKeys(query)
  if (typeof qKeys === 'string') return qKeys
  const bKeys = collectKeys(bodyPlanes)
  if (typeof bKeys === 'string') return bKeys
  for (const k of bKeys) if (qKeys.has(k)) return 'premise_param_plane_ambiguous_duplicate_key'
  return null
}
/**
 * `x` names one of `tokens` in its request (path + query, body, non-credential headers) or its response text: the
 * case-folded raw text, its whole-text `%`-decoding, or any decoded view of the shared request-plane absence search. An
 * undecodable request (lossy body, any malformed `%` escape or invalid UTF-8 run anywhere in the request text) or a cut
 * response names every token (fail closed).
 */
export function namesAny(v: V, x: Fx, tokens: Path): boolean {
  const b = v.requestPayload(x),
    response = v.responseText(x)
  if (b.kind === 'lossy' || b.kind === 'unobserved' || response === null) return true
  const credNames = new Set(credentialHeaderEntries(x).map(([k]) => k))
  const hdrs = Object.entries(x.requestHeaders).filter(([k]) => !credNames.has(k.toLowerCase()))
  const canonical = body(v, x)
  if (canonical === null) return true
  const wire = b.kind === 'wire' ? b.text : ''
  const planes = [x.pathAndQuery, wire, canonical, JSON.stringify(hdrs)]
  const raw = planes.join('\u0000')
  let decoded: string
  try {
    decoded = decodeURIComponent(raw.replaceAll('+', ' '))
  } catch {
    return true
  }
  const text = `${raw}\u0000${decoded}\u0000${response}`.toLowerCase()
  if (tokens.some(t => text.includes(t.toLowerCase()))) return true
  return !requestPlanesWitnessAbsence(planes, tokens)
}

/**
 * PGI W0-5: `x`'s verb is unknowable (a method-override header, `_method` on a decoded query / form / JSON plane, an
 * undecodable plane, or a lossy / unobserved body that could carry one): a safe method proves no read.
 */
export function verbUnknowable(v: V, x: Fx): boolean {
  const b = v.requestPayload(x)
  if (b.kind === 'lossy' || b.kind === 'unobserved' || isMethodOverridden(x)) return true
  const { query, bodyPlanes } = paramPlanes(v, x)
  if (bodyPlanes === null) return true
  const carries = (r: UrlencodedPlaneReading): boolean =>
    r.kind !== 'pairs' || r.pairs.some(([k]) => k.trim().toLowerCase() === '_method')
  const json = requestJsonOf(v, x)
  return [...query, ...bodyPlanes].some(carries) || (isObj(json) && Object.hasOwn(json, '_method'))
}
