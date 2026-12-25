/**
 * The ONE login / IdP bounce reading (carved out of `canonical-refusal.ts` as a leaf: it imports only the protocol codec
 * and fact types, so file-SCC oracles such as `family-2` read it without pulling the canonical refusal module into the
 * kernel import cycle). Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import type { FactExchange } from '../fact-graph/types.ts'

/**
 * A login / IdP bounce under the ONE protocol codec (`auth_redirect` on any status: a `3xx` `Location` or a Server Action
 * `x-action-redirect`), decoded from the wire status and request / response headers alone (the bounce lives there; no
 * body read). A typed structured denial flag never lifts it to an attested authorization denial.
 */
export const isLoginBounce = (f: FactExchange): boolean => {
  const decoded = decodeProtocolResponse(
    { origin: f.origin, method: f.method, path: f.pathAndQuery, headers: f.requestHeaders },
    { status: f.status ?? 0, headers: f.responseHeaders },
  )
  return decoded.outcome === 'denied' && decoded.denial.basis === 'auth_redirect'
}
