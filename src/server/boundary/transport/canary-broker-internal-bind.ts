/**
 * Socket verification of the broker's internal sentinel listener: the OS-bound address class (never a configured or
 * advertised name) and the `InternalSentinelPort` ADT the prove host reads. Pure functions over listener facts.
 */
import { ipRangeOf } from '../../core/ports/floor-and-load.ts'
import type {
  CanaryInternalSentinelSource,
  InternalSentinelPort,
  InternalSentinelUnavailableReason,
} from './canary-broker-types.ts'

/** Class of an OS-bound listener address: a verified non-wildcard loopback / private literal, else the refusal. */
export type InternalBindAddressClass =
  | { readonly kind: 'verified'; readonly addressClass: 'loopback' | 'private' }
  | { readonly kind: 'rejected'; readonly reason: 'wildcard_bind' | 'non_private_bind' }

/**
 * Classify `server.address().address`: `0.0.0.0` / `::` (every interface, public ones included) is a wildcard bind,
 * loopback and RFC1918 / link-local / ULA literals are verified, everything else (a public or reserved literal, a
 * non-literal) is non-private. IPv4-mapped IPv6 literals classify by their embedded IPv4 address.
 */
export function classifyInternalBindAddress(address: string): InternalBindAddressClass {
  const ip = ipRangeOf(address)
  const range = ip ? (ip.embeddedIpv4 ?? ip).range : null
  if (range === 'unspecified') return { kind: 'rejected', reason: 'wildcard_bind' }
  if (range === 'loopback') return { kind: 'verified', addressClass: 'loopback' }
  if (range === 'private' || range === 'linkLocal' || range === 'uniqueLocal')
    return { kind: 'verified', addressClass: 'private' }
  return { kind: 'rejected', reason: 'non_private_bind' }
}

/** True for the sources co-bound beside a public base (their external base is never attested disjoint). */
export function isCoBoundInternalSource(source: CanaryInternalSentinelSource | null): boolean {
  return source === 'auto_private_sibling' || source === 'relay_internal_socket'
}

/** Live facts of the internal listener the port is derived from. */
export interface InternalListenerFacts {
  /** OS `server.address().address` of the bound internal listener, else null (not bound). */
  readonly address: string | null
  readonly source: CanaryInternalSentinelSource | null
  /** A co-bind refused at start-up (reported while nothing is bound). */
  readonly refusal: InternalSentinelUnavailableReason | null
  /** True iff the private internal TLS listener is bound. */
  readonly tls: boolean
  /** True iff the minted internal base (`imdsBaseUrl()`) is private. */
  readonly basePrivate: boolean
}

/** The socket-verified `InternalSentinelPort` of the internal listener facts. */
export function internalSentinelPortOf(facts: InternalListenerFacts): InternalSentinelPort {
  if (facts.address === null || facts.source === null)
    return { kind: 'unavailable', reason: facts.refusal ?? 'not_bound' }
  const bind = classifyInternalBindAddress(facts.address)
  if (bind.kind === 'rejected') return { kind: 'unavailable', reason: bind.reason }
  if (!facts.basePrivate) return { kind: 'unavailable', reason: 'internal_base_not_private' }
  return {
    kind: 'bound',
    address: facts.address,
    addressClass: bind.addressClass,
    tls: facts.tls,
    source: facts.source,
  }
}
