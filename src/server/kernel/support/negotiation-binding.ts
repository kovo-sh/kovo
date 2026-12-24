/**
 * COUNCIL-ARM-IDENTITY W0-NEG: the ONE parser-free binding of two request arms' RFC 9110 §12 proactive negotiation
 * planes (`Accept`, `Accept-Language`). A server may branch on either (a vendor media type
 * `application/vnd.org-b+json` selecting another tenant's representation behind one route) while still answering
 * `application/json` and omitting `Vary`, so no response fact ever proves a negotiation header was ignored.
 *
 * One rule, in order:
 *  0. Observed planes only (QA c60-31457d59f2): an arm whose request header plane was never recorded (`null` /
 *     `undefined`) carries no readable negotiation; it never binds (`negotiation_unobserved`), not even another
 *     unrecorded arm. An observed empty plane (`[]`) omits every negotiation line.
 *  1. Raw repeats first: an arm whose header lines repeat a name once trimmed and lowercased (`Accept` + `accept`) has
 *     two readings a first-wins server may pick between; it never binds (`duplicate_header_key`), before any value is
 *     inspected.
 *  2. Exact match per proactive negotiation name: both arms carry it with byte-identical trimmed field values, or both
 *     omit it. An absent line never reads as the RFC 9110 wildcard (c60-54db0bb06b): a transport fills an absent
 *     `Accept` with its own default on the wire, so absent and an explicit any-media range (or any one-sided `Accept`, vendor type
 *     or `application/json`) never bind (`negotiation_differs`). The broker records the effective wire `Accept`.
 *
 * Host-dispatched controls copy the probe's recorded wire negotiation lines (`withRecordedNegotiation`), so an aligned
 * control binds here without any kernel exemption.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { WireHeaderLine } from '../ir/types-wire.ts'

/** Why two arms' negotiation planes do not bind (`kernel-support` reject codes). */
export type NegotiationRejectCode =
  | 'negotiation_unobserved'
  | 'duplicate_header_key'
  | 'negotiation_differs'

/** One arm's raw request header lines in wire order; `null` / `undefined` = the host recorded no header plane. */
export type NegotiationArm = readonly WireHeaderLine[] | null | undefined

export type NegotiationBinding =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: NegotiationRejectCode }

/** True when `lower` (a trimmed lowercase wire name) is a proactive negotiation request header. */
export const isProactiveNegotiationHeader = (lower: string): boolean =>
  lower === 'accept' || lower === 'accept-language'

/**
 * An arm's recorded request header record as the negotiation lines {@link negotiationPlanesBind} reads: every raw
 * proactive negotiation line in wire order (a case-variant repeat kept, so it still never binds); `undefined` when the
 * host recorded no header plane (`null` / `undefined`: `negotiation_unobserved`). Other repeated names are the caller's
 * own raw header-plane binding.
 */
export function negotiationLinesOf(
  headers: Readonly<Record<string, string>> | null | undefined,
): NegotiationArm {
  if (headers === null || headers === undefined) return undefined
  return Object.entries(headers).filter(([k]) =>
    isProactiveNegotiationHeader(k.trim().toLowerCase()),
  )
}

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
 * observed planes only, raw repeats first, then an exact per-name match where absent binds only absent (module doc).
 */
export function negotiationPlanesBind(a: NegotiationArm, b: NegotiationArm): NegotiationBinding {
  if (a === null || a === undefined || b === null || b === undefined)
    return { ok: false, reason: 'negotiation_unobserved' }
  const pa = negotiationPlane(a)
  const pb = negotiationPlane(b)
  if (pa === null || pb === null) return { ok: false, reason: 'duplicate_header_key' }
  for (const name of new Set([...pa.keys(), ...pb.keys()]))
    if (pa.get(name) !== pb.get(name)) return { ok: false, reason: 'negotiation_differs' }
  return { ok: true }
}
