/**
 * COUNCIL-ARM-IDENTITY W0-NEG: the ONE parser-free binding of two request arms' RFC 9110 §12 proactive negotiation
 * planes (`Accept`, `Accept-Language`). A server may branch on either (a vendor media type
 * `application/vnd.org-b+json` selecting another tenant's representation behind one route) while still answering
 * `application/json` and omitting `Vary`, so no response fact ever proves a negotiation header was ignored.
 *
 * One rule, in order:
 *  1. Raw repeats first: an arm whose header lines repeat a name once trimmed and lowercased (`Accept` + `accept`) has
 *     two readings a first-wins server may pick between; it never binds (`duplicate_header_key`), before any value is
 *     inspected.
 *  2. Exact match per proactive negotiation name: the trimmed field values are byte-identical, where an absent header
 *     reads as its RFC 9110 wildcard and nothing else (§12.5.1: an absent `Accept` is the any-media range; §12.5.4: an
 *     absent `Accept-Language` is `*`). A one-sided `Accept: application/json` or vendor type never binds (`negotiation_differs`).
 *
 * Host-dispatched controls copy the probe's recorded wire negotiation lines (`withRecordedNegotiation`), so an aligned
 * control binds here without any kernel exemption.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { WireHeaderLine } from '../ir/types-wire.ts'

/** Why two arms' negotiation planes do not bind (`kernel-support` reject codes). */
export type NegotiationRejectCode = 'duplicate_header_key' | 'negotiation_differs'

export type NegotiationBinding =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: NegotiationRejectCode }

/**
 * The field value an absent proactive negotiation header reads as (RFC 9110 §12.5.1 / §12.5.4), keyed by the trimmed
 * lowercase name; `null` = not a proactive negotiation header (`Content-Type` frames a body and binds elsewhere).
 */
function absentNegotiationValue(lower: string): string | null {
  switch (lower) {
    case 'accept':
      return '*/*'
    case 'accept-language':
      return '*'
    default:
      return null
  }
}

/** True when `lower` (a trimmed lowercase wire name) is a proactive negotiation request header. */
export const isProactiveNegotiationHeader = (lower: string): boolean =>
  absentNegotiationValue(lower) !== null

/** The arm's trimmed proactive negotiation values by lowercase name; `null` when any header name repeats. */
function negotiationPlane(lines: readonly WireHeaderLine[]): ReadonlyMap<string, string> | null {
  const seen = new Set<string>()
  const plane = new Map<string, string>()
  for (const [rawName, rawValue] of lines) {
    const lower = rawName.trim().toLowerCase()
    if (seen.has(lower)) return null
    seen.add(lower)
    if (isProactiveNegotiationHeader(lower)) plane.set(lower, rawValue.trim())
  }
  return plane
}

/**
 * Whether arms `a` and `b` (each its raw request header lines in wire order) carry the same proactive negotiation:
 * raw repeats first, then an exact per-name match with absent ≡ the RFC 9110 wildcard (module doc).
 */
export function negotiationPlanesBind(
  a: readonly WireHeaderLine[],
  b: readonly WireHeaderLine[],
): NegotiationBinding {
  const pa = negotiationPlane(a)
  const pb = negotiationPlane(b)
  if (pa === null || pb === null) return { ok: false, reason: 'duplicate_header_key' }
  for (const name of new Set([...pa.keys(), ...pb.keys()])) {
    const absent = absentNegotiationValue(name)
    if ((pa.get(name) ?? absent) !== (pb.get(name) ?? absent))
      return { ok: false, reason: 'negotiation_differs' }
  }
  return { ok: true }
}
