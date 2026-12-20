/**
 * DJ-BHW S3: the entity handles one recorded request addresses (`layer: verify`; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist). The host's ONE handle extractor: it reads only the kernel's own codecs, so host anchor picks and the
 * kernel's slot judges never disagree on how a request is decoded:
 *  - every decoded request-path segment (`requestPathSegments`) is a `path` handle at its segment index;
 *  - every isolated map KEY of the query / form / JSON body key planes (`decodeKeyAddressSlots`: `items[<h>][qty]`,
 *    `{"items":{"<h>":{..}}}`) is a `form_key` / `body_json_key` handle. A value leaf never is (a value is a link).
 * A key plane the grammar cannot read exactly contributes no key handle (the kernel's CE-01 path slot still judges the
 * path ones); a malformed path escape is `request_undecodable` (fail closed: no handle is read from it).
 */
import type { EntityHandle } from '../../kernel/causal/entity-binding.ts'
import { requestPathSegments } from '../../kernel/support/object-address.ts'
import {
  decodeKeyAddressSlots,
  foldRequestHeaders,
  type AddressCarrier,
  type AddressRequest,
  type KeyAddressCarrier,
} from '../../kernel/support/object-address-planes.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Where a host-read handle sits: a decoded path segment, or an isolated map key of the request. */
export type HostAddressCarrier =
  | Extract<AddressCarrier, { readonly plane: 'path' }>
  | KeyAddressCarrier

/** One typed handle reading the request addresses, at its carrier. */
export interface AddressedHandle {
  readonly handle: EntityHandle
  readonly carrier: HostAddressCarrier
}

/** The request planes the extractor reads (a recorded exchange, or a raw run fact normalized by the caller). */
export type AddressedRequest = Pick<
  RecordedProveExchange,
  'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'
>

/** Typed handle readings of one decoded value (a canonical safe-integer spelling also reads as a number). */
export function handleReadings(value: string): readonly EntityHandle[] {
  if (value.length === 0) return []
  const n = Number(value)
  const numeric = Number.isSafeInteger(n) && String(n) === value
  return numeric
    ? [
        { kind: 'string', value },
        { kind: 'number', value: n },
      ]
    : [{ kind: 'string', value }]
}

/** The request as the kernel's address-plane codecs read it (no principal-credential header names are attested). */
export const addressRequestOf = (req: AddressedRequest): AddressRequest => ({
  method: req.method,
  target: req.pathAndQuery,
  headers: foldRequestHeaders(req.requestHeaders),
  attestedAuthHeaders: [],
  body: req.requestBody ?? null,
})

/** Every typed handle reading `req` addresses at a path segment or an isolated map key (module doc). */
export function addressedHandlesOf(
  req: AddressedRequest,
): readonly AddressedHandle[] | 'request_undecodable' {
  const segments = requestPathSegments(req.pathAndQuery)
  if (segments === null) return 'request_undecodable'
  const path = segments.flatMap((segment, index) => {
    const carrier = { plane: 'path', index, terminal: index === segments.length - 1 } as const
    return handleReadings(segment).map(handle => ({ handle, carrier }))
  })
  const keys = decodeKeyAddressSlots(addressRequestOf(req))
  const keyed = keys.gap !== null ? [] : keys.slots
  return [
    ...path,
    ...keyed.flatMap(slot =>
      handleReadings(slot.exact).map(handle => ({ handle, carrier: slot.carrier })),
    ),
  ]
}

