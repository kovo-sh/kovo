/**
 * Canonical request signature of `auth_state_machine`: two custody steps pair only when their signatures are equal.
 * Lossless on purpose, since a folded difference pairs two different requests: a JSON number is compared by its wire
 * numeral (`9007199254740993` is not `9007199254740992`) and the path by its exact case (opaque ids are case-sensitive).
 * Pure and synchronous.
 */
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import type { SealedReq } from './auth-state-machine-readback.ts'
import { decodeUrlencodedPlane } from './decoded-request-plane.ts'

/** Per-request volatile headers excluded from control / readback parity. */
export const VOLATILE_HDRS: ReadonlySet<string> = new Set(
  'date x-request-id x-correlation-id traceparent tracestate content-length idempotency-key x-csrf-token x-xsrf-token'.split(
    ' ',
  ),
)

const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Canonical request minus the flawed parameter (key or value) and `skip` headers: N must equal T but for the parameter.
 * `null` when the sealed body is unobserved, its JSON has no single reading, or a query/form plane is unreadable
 * (compare with `sigEq`: never matches). */
export function requestSig(sr: SealedReq, param: string, skip: ReadonlySet<string>): string | null {
  const { ex, body } = sr
  if (body === null) return null
  const d = param.toLowerCase()
  const keep = ([k, v]: readonly [string, string]): boolean =>
    k.toLowerCase() !== d && v.toLowerCase() !== d
  // Every string / number leaf is its tagged wire spelling; only a string leaf can be the parameter's value.
  const keepMember = ([k, v]: readonly [string, unknown]): boolean => {
    const leaf = typeof v === 'string' ? readSpelledLeaf(v) : null
    return leaf?.valueType === 'json_string' ? keep([k, leaf.spelling]) : k.toLowerCase() !== d
  }
  const strip = (v: unknown, depth: number): unknown =>
    depth > 6
      ? ['v', v]
      : Array.isArray(v)
        ? ['a', v.map(x => strip(x, depth + 1))]
        : isRec(v)
          ? [
              'o',
              Object.entries(v)
                .filter(keepMember)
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
    const wire = parseWireJsonText(body.text)
    if (wire.kind !== 'unique') return null
    bodySig = ['json', strip(spelledJsonReading(wire), 0)]
  } else if (
    headerCI(ex.requestHeaders, 'content-type') === '' ||
    hasMediaType(ex.requestHeaders, 'application/x-www-form-urlencoded')
  ) {
    const bPairs = pairs(body.text)
    if (bPairs === null) return null
    bodySig = ['form', bPairs]
  } else {
    bodySig = ['raw', body.text]
  }
  const hdrs = Object.entries(ex.requestHeaders)
    .filter(([k]) => !skip.has(k) && !VOLATILE_HDRS.has(k))
    .filter(keep)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return JSON.stringify([qi < 0 ? q : q.slice(0, qi), qPairs, bodySig, hdrs])
}
