/**
 * The ONE minter of ceiling-bounded wire header values (split from `gateway-types.ts`): a header value is either the
 * `complete` joined text or a `clipped` prefix that says so and keeps the wire length, so no transport or egress reader
 * slices a raw value itself. Pure, synchronous, zero I/O.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { HEADER_VALUE_CEILING_CHARS } from './gateway-types.ts'

/** One header value as host custody keeps it: the whole joined text, or the prefix of a value cut at its ceiling. */
export type WireHeaderValue =
  | { readonly kind: 'complete'; readonly text: string }
  | { readonly kind: 'clipped'; readonly prefix: string; readonly wireChars: number }

/** Repeated lines joined with `, `; an HTTP/2 pseudo-header (`:status`) arrives as a number at runtime. */
export const joinedHeaderValue = (v: string | readonly string[]): string =>
  Array.isArray(v) ? v.join(', ') : String(v)

/** Mint one header value (repeated lines joined with `, `) under `ceilingChars` (a registered header ceiling). */
export function mintWireHeaderValue(
  raw: string | readonly string[],
  ceilingChars: number = HEADER_VALUE_CEILING_CHARS,
): WireHeaderValue {
  const text = joinedHeaderValue(raw)
  return text.length <= ceilingChars
    ? { kind: 'complete', text }
    : { kind: 'clipped', prefix: text.slice(0, ceilingChars), wireChars: text.length }
}

/** The kept text, for a consumer that carries the `clipped` state beside it. */
export function wireHeaderText(value: WireHeaderValue): string {
  switch (value.kind) {
    case 'complete':
      return value.text
    case 'clipped':
      return value.prefix
    default:
      return assertNever(value, 'WireHeaderValue')
  }
}

declare const lowerCaseHeadersBrand: unique symbol

/**
 * A header section keyed by lower-cased names, one entry per name. Minted only by {@link clipWireHeaders},
 * {@link headersToRecord} and {@link emptyLowerCaseHeaders} (for `canonicalizeUniqueHeaders`), so a display-case bag cannot reach a reader or gap fill that looks
 * names up in lower case.
 */
export type LowerCaseHeaders = Record<string, string> & {
  readonly [lowerCaseHeadersBrand]: true
}

export function headersToRecord(initHeaders?: HeadersInit): LowerCaseHeaders {
  // WHATWG `Headers` iterates lower-cased names. Repeated Set-Cookie entries keep the last value here.
  return Object.fromEntries(new Headers(initHeaders)) as LowerCaseHeaders
}

/** A section without a header (and without a prototype), for a caller that adds lower-cased names itself. */
export const emptyLowerCaseHeaders = (): LowerCaseHeaders =>
  Object.create(null) as LowerCaseHeaders

/** A header map under the broker value ceiling, with the names whose value was cut (empty = every value is whole). */
export interface ClippedHeaderPlane {
  readonly headers: Readonly<LowerCaseHeaders>
  readonly clippedNames: ReadonlySet<string>
}

/** Project a parsed header map onto its lower-cased, ceiling-bounded plane, recording every clipped name. */
export function clipWireHeaders(headers: IncomingHttpHeaders | HeaderBag): ClippedHeaderPlane {
  const out = new Map<string, string>()
  const clippedNames = new Set<string>()
  for (const [name, raw] of Object.entries(headers ?? {})) {
    if (raw === undefined) continue
    const lower = name.toLowerCase()
    const value = mintWireHeaderValue(raw)
    if (value.kind === 'clipped') clippedNames.add(lower)
    out.set(lower, wireHeaderText(value))
  }
  return { headers: Object.fromEntries(out) as LowerCaseHeaders, clippedNames }
}
