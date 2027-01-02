/**
 * Typed egress-isolation denial codes (`egress_denied:<EgressDenyCode>`) on the broker's refusal path.
 *
 * The egress gateway refuses a dial with a closed `EgressDenyCode` (`private_ip_blocked`, `metadata_blocked`, ...).
 * The broker used to audit that code and then throw an untyped `BrokerDenied(reason)`, so the seam refusal, the prove
 * transport error and the script's `catch (e) { e.reasonCode }` saw only `BROKER_DENIED`. Every broker throw site for
 * an egress-isolation refusal now goes through `egressDenied`, so the code stays one closed, discriminated string
 * from the gateway to the script: `egress_denied:private_ip_blocked`, never an opaque message.
 */
import { EgressDeniedError, type EgressDenyCode } from '../egress/gateway-types.ts'
import { BrokerDenied } from './broker-types.ts'

/** Script- and seam-visible code of one egress-isolation refusal. */
export type EgressDeniedCode = `egress_denied:${EgressDenyCode}`

/**
 * Script- and seam-visible code of a broker egress refusal: a gateway isolation denial, or `egress_no_address` (a
 * DNS-pinned hop whose validated set holds no dialable address, `preferredPinnedAddress`).
 */
export type EgressRefusalCode = EgressDeniedCode | 'egress_no_address'

const EGRESS_DENIED_PREFIX = 'egress_denied:'
const EGRESS_NO_ADDRESS: EgressRefusalCode = 'egress_no_address'

/** Compile-time-exhaustive membership of the gateway's closed `EgressDenyCode` enum. */
const EGRESS_DENY_CODES: Readonly<Record<EgressDenyCode, true>> = Object.freeze({
  invalid_url: true,
  scheme_blocked: true,
  userinfo_blocked: true,
  host_denied: true,
  scope_denied: true,
  dns_empty: true,
  dns_failed: true,
  metadata_blocked: true,
  private_ip_blocked: true,
  public_ip_blocked: true,
  loopback_blocked: true,
  lab_not_running: true,
  redirect_blocked: true,
  redirect_limit: true,
  response_too_large: true,
  proxy_connect_denied: true,
  proxy_auth_required: true,
  kill_switch_active: true,
  tunnel_lifetime_exceeded: true,
})

const isEgressDenyCode = (value: string): value is EgressDenyCode =>
  Object.hasOwn(EGRESS_DENY_CODES, value)

export function egressDeniedCodeOf(code: EgressDenyCode): EgressDeniedCode {
  return `${EGRESS_DENIED_PREFIX}${code}`
}

/** The broker refusal of one egress-isolation denial, carrying its typed code (the message stays secret-free prose). */
export function egressDenied(code: EgressDenyCode, reason: string): BrokerDenied {
  return new BrokerDenied(reason, egressDeniedCodeOf(code))
}

/**
 * The typed egress code a send failure carries, else `null`: a gateway `EgressDeniedError` raised mid-exchange, or a
 * broker / seam refusal whose `reasonCode` is already a well-formed `egress_denied:*` code or `egress_no_address`.
 * Anything else (including a malformed `egress_denied:` string) is not an egress refusal.
 */
export function egressDeniedCodeIn(err: unknown): EgressRefusalCode | null {
  if (err instanceof EgressDeniedError) return egressDeniedCodeOf(err.code)
  if (err === null || typeof err !== 'object') return null
  const { reasonCode } = err as { reasonCode?: unknown }
  if (reasonCode === EGRESS_NO_ADDRESS) return EGRESS_NO_ADDRESS
  if (typeof reasonCode !== 'string' || !reasonCode.startsWith(EGRESS_DENIED_PREFIX)) return null
  const code = reasonCode.slice(EGRESS_DENIED_PREFIX.length)
  return isEgressDenyCode(code) ? egressDeniedCodeOf(code) : null
}
