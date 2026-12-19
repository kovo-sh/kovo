/**
 * Broker-observed CSRF wire binding (layer `boundary`, c111 W0-A): the carriers the shared binder (`bindCsrfCarrier`)
 * actually put the persona's anti-forgery token on, accumulated over every hop of one exchange (an H1 redirect chain
 * keeps a token an earlier hop carried). A header carrier covers both a synchronizer token and a double-submit cookie
 * value mirrored into the anti-forgery header; `form_field` covers urlencoded / structured or raw multipart fields and
 * same-`<form>` companions; `json_field` a JSON body key.
 *
 * The ONE source of the wire-request `csrf` attestation: `host_bound` only when the binder put a token on the wire,
 * `bind_no_token` when a bind was requested but it put none (a token-less app, a cross-origin hop, a caller-owned
 * carrier), `not_bound` when no bind was requested, and `bind_unattested` when a bind was requested but no broker
 * binding record reached the projection (never a fabricated `host_bound`).
 */
import type { RuntimeWireRequestAttestation } from '../../core/ports/kovo-scan-runtime.ts'

export type CsrfWireCarrier = 'header' | 'form_field' | 'json_field'

/** Sorted, unique carriers of one exchange; empty = the broker put no anti-forgery token on the wire. */
export type CsrfWireCarriers = readonly CsrfWireCarrier[]

/** Union of the carriers two hops bound (sorted, unique): a later hop never erases an earlier hop's token. */
export function mergeCsrfWireCarriers(a: CsrfWireCarriers, b: CsrfWireCarriers): CsrfWireCarriers {
  return [...new Set([...a, ...b])].sort()
}

/**
 * The wire-request `csrf` state of one exchange from the broker's binding record (`undefined` = no record reached the
 * projection: an unattested result, fail closed as `bind_unattested` when a bind was requested).
 */
export function wireRequestCsrfOf(
  bindRequested: boolean,
  carriers: CsrfWireCarriers | undefined,
): RuntimeWireRequestAttestation['csrf'] {
  if (carriers !== undefined && carriers.length > 0) return 'host_bound'
  if (!bindRequested) return 'not_bound'
  return carriers === undefined ? 'bind_unattested' : 'bind_no_token'
}
