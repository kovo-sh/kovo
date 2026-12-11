/**
 * Core-owned host-literal predicates for the target load policy (`target-load-policy.ts`) and the egress / transport
 * boundary.
 *
 * They sit in the `core` layer so `core` callers never import upward from boundary (`boundary/egress/**`); boundary
 * modules import this file directly, keeping one canonical definition.
 *
 * Zero I/O, zero module-level mutable state.
 */
import ipaddr from 'ipaddr.js'

/** Strip IPv6 literal brackets and any `%zone` suffix from a host or address. */
export function stripBracketsAndZone(address: string): string {
  const bare = address.trim().replace(/^\[|\]$/g, '')
  const zoneIdx = bare.indexOf('%')
  return zoneIdx >= 0 ? bare.slice(0, zoneIdx) : bare
}

/** True for `localhost` and any loopback IP literal (`127.0.0.0/8`, `::1`, IPv4-mapped loopback). */
export function isLoopbackLiteral(host: string): boolean {
  const bare = stripBracketsAndZone(host)
  if (!bare) return false
  if (bare.toLowerCase() === 'localhost') return true
  if (!ipaddr.isValid(bare)) return false
  return ipaddr.process(bare).range() === 'loopback'
}
