/**
 * How `auth_state_machine` reads one recorded exchange (pure, fail closed): the request as the sealed view decodes it, its
 * canonical signature, and the clean-success / authorization-denial reading of its response.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { isHttp2xx, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { pathOnly, reqBody, serialize } from './identity-binding.ts'
import { exchangeRefusal, isRefusedExchange } from '../support/canonical-refusal.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { CRED_HDRS } from '../support/identity-binding-cred-plane.ts'

export const CRED_SET: ReadonlySet<string> = new Set(CRED_HDRS),
  NO_SKIP: ReadonlySet<string> = new Set()
/** Per-request volatile headers excluded from control / readback parity. */
export const VOLATILE_HDRS: ReadonlySet<string> = new Set(
  'date x-request-id x-correlation-id traceparent tracestate content-length idempotency-key x-csrf-token x-xsrf-token'.split(
    ' ',
  ),
)
/** A request as the sealed view decodes it. `ex` is the header / target projection (its body fields are the sealed ones);
 * `body: null` = kept only pre-parsed or unobservable, so its signature never matches and it never carries a parameter. */
export interface SealedReq {
  readonly ex: FactExchange
  readonly body: { readonly json: unknown; readonly text: string } | null
}
export function sealedReq(v: FactCustodyView, ex: FactExchange): SealedReq {
  const b = v.requestPayload(ex)
  const body =
    b.kind === 'wire'
      ? { json: b.json, text: b.text }
      : b.kind === 'none'
        ? { json: undefined, text: '' }
        : null
  return { ex: { ...ex, requestBody: body?.text ?? null, requestJson: body?.json }, body }
}
export const sigEq = (a: string | null, b: string | null): boolean => a !== null && a === b
export const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
export const sameOp = (a: FactExchange, b: FactExchange): boolean =>
  a.origin === b.origin && a.method === b.method && pathOnly(a) === pathOnly(b)
export const sameShape = (a: FactExchange, b: FactExchange): boolean =>
  sameOp(a, b) && a.pathAndQuery === b.pathAndQuery && reqBody(a) === reqBody(b)
export const isCleanOk = (ex: FactExchange): boolean =>
  isHttp2xx(ex.status) &&
  ex.semanticOutcome === 'ok' &&
  !ex.hasTypedDenialError &&
  !ex.isMasked &&
  !ex.isJobStub
/**
 * Canonical refusal (`canonical-refusal.ts`, c60-4dbb02aa5b) on a wire `401` / `403` / `404` or code basis (C70-W1A): a
 * soft-200 write error, message text (a prose-only GraphQL `data: null` included) or a partially committed GraphQL
 * mutation never manufactures a denied baseline / control or excuses an in-window exchange.
 */
export const wireOrCode = (ex: FactExchange): boolean =>
  isHttpDeniedOrNotFound(ex.status) || ex.semanticOutcomeBasis === 'code'
export const HTTP_ACCEPTED = 202
export const isDenied = (ex: FactExchange): boolean => isRefusedExchange(ex) && wireOrCode(ex)
/** BH51: B / N custody denial of an existing object; a not-found baseline is an absent object, never a delta. */
export const isAuthzDenied = (ex: FactExchange): boolean =>
  exchangeRefusal(ex) === 'auth_denied' && wireOrCode(ex)
/** Canonical request minus the flawed parameter (key or value) and `skip` headers: N must equal T but for the parameter.
 * `null` when the sealed body is unobserved or a query/form plane is unreadable (compare with `sigEq`: never matches). */
export function requestSig(sr: SealedReq, param: string, skip: ReadonlySet<string>): string | null {
  const { ex, body } = sr
  if (body === null) return null
  const d = param.toLowerCase()
  const keep = ([k, v]: readonly [string, unknown]): boolean =>
    k.toLowerCase() !== d && !(typeof v === 'string' && v.toLowerCase() === d)
  const strip = (v: unknown, depth: number): unknown =>
    depth > 6
      ? ['v', v]
      : Array.isArray(v)
        ? ['a', v.map(x => strip(x, depth + 1))]
        : isRec(v)
          ? [
              'o',
              Object.entries(v)
                .filter(keep)
                .sort(([a], [b]) => (a < b ? -1 : 1))
                .map(([k, x]) => [k, strip(x, depth + 1)]),
            ]
          : ['v', v]
  // n10 + R3-05: decode through the shared lossless `DecodedParamPlane` (leading `?` stays part of the first key, `+`
  // stays literal so RFC 3986 and form parsers never alias, malformed `%`/UTF-8 fails closed to `null`), then stably sort
  // `[k, v]` tuples on the case-folded key alone so repeated / case-colliding keys keep wire order and decoded `=` never
  // shifts the key/value boundary.
  const pairs = (q: string): (readonly [string, string])[] | null => {
    const decoded = decodeUrlencodedPlane(q, 'literal')
    if (decoded.kind !== 'pairs') return null
    return [...decoded.pairs].filter(keep).sort(([a], [b]) => {
      const x = a.toLowerCase(),
        y = b.toLowerCase()
      return x < y ? -1 : x > y ? 1 : 0
    })
  }
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  const qPairs = qi < 0 ? [] : pairs(q.slice(qi + 1))
  if (qPairs === null) return null
  let bodySig: unknown
  if (body.json !== undefined) {
    bodySig = ['json', strip(body.json, 0)]
  } else {
    if (
      headerCI(ex.requestHeaders, 'content-type') === '' ||
      hasMediaType(ex.requestHeaders, 'application/x-www-form-urlencoded')
    ) {
      const bPairs = pairs(body.text)
      if (bPairs === null) return null
      bodySig = ['form', bPairs]
    } else {
      bodySig = ['raw', body.text]
    }
  }
  const hdrs = Object.entries(ex.requestHeaders)
    .filter(([k]) => !skip.has(k) && !VOLATILE_HDRS.has(k))
    .filter(keep)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return serialize([pathOnly(ex), qPairs, bodySig, hdrs])
}
