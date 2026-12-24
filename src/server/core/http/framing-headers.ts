/**
 * The ONE extractor of a recorded request's framing: the header pairs that shape the request without naming its sender
 * or its send. Replayed reads (`prove-rbac-*`) re-send them; the role-denial ledger compares them as request parity.
 */
import { CREDENTIAL_HEADERS } from './credential-headers.ts'
import { isVolatileTransportHeader } from './header-read.ts'

declare const FRAMING_HEADER_SET: unique symbol

/** Non-credential, non-volatile request header pairs sorted by name; minted only by {@link framingHeadersOf}. */
export type FramingHeaderSet = readonly (readonly [name: string, value: string])[] & {
  readonly [FRAMING_HEADER_SET]: true
}

/**
 * The framing of `headers`. The canonical credential names and the volatile transport names never pass; `isExcluded`
 * names what else the caller's evidence ties to the sender (attested custody names, anti-forgery carriers).
 */
export function framingHeadersOf(
  headers: Readonly<Record<string, string>> | null | undefined,
  isExcluded: (lowerName: string, value: string) => boolean,
): FramingHeaderSet {
  return Object.entries(headers ?? {})
    .filter(([name, value]) => {
      const lower = name.trim().toLowerCase()
      return (
        lower !== '' &&
        !CREDENTIAL_HEADERS.has(lower) &&
        !isVolatileTransportHeader(lower) &&
        !isExcluded(lower, value)
      )
    })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)) as readonly (readonly [
    string,
    string,
  ])[] as FramingHeaderSet
}

/** A request the host composes itself, with no recorded framing to carry. */
export const NO_FRAMING_HEADERS: FramingHeaderSet = framingHeadersOf({}, () => false)
