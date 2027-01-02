/** Whether an owner's request sent a canary or an id (pure), in any spelling a credit may rest on. */
import type { FactExchange } from '../fact-graph/types.ts'
import { sealedRef } from './tenancy-html-response-plane.ts'
import { requestContainsLiteral, sealedRequestOf } from './tenancy-visibility-helpers.ts'
import { requestCarriesCanary } from './formatted-canary-custody.ts'

/**
 * CFVC R3: does `f`'s request send token `c` (a canary or an id)? The literal reading ({@link requestContainsLiteral}:
 * an unsealed request may) or the exact credit-only carrier ({@link requestCarriesCanary}: the `encodeURIComponent`
 * target spelling, a decoded query, or a decoded form body under exactly one sealed
 * `application/x-www-form-urlencoded` `Content-Type` line; a JSON / `text/plain` body is never percent-decoded). A
 * superset of the literal reading that only adds exact sends, so it is sound in both polarities: a credit (a `%40` form
 * create / PATCH) and a veto (another principal sent it).
 */
export function requestSends(f: FactExchange, c: string): boolean {
  if (requestContainsLiteral(f, c)) return true
  const req = sealedRequestOf(f),
    s = sealedRef(f)
  const ct = s?.v.wireHeaders(s.r, 'request', 'content-type') // raw lines: several never decode
  const contentType = s && ct && !('kind' in ct) && ct.length === 1 ? s.v.read(ct[0]!) : null
  return (
    req !== null &&
    requestCarriesCanary({ target: f.pathAndQuery, contentType, body: req.text ?? '' }, c)
  )
}
