
import { FORBIDDEN_CALLER_HEADERS, SYNTHETIC_INVALID_BEARER_SENTINEL } from '../boundary/transport/request-admission.ts'

export { SYNTHETIC_INVALID_BEARER_SENTINEL }
const SYNTHETIC_INVALID_PROBE_AUTH_RE = /^[ \t]*Bearer[ \t]+kovo-invalid-probe[ \t]*$/i

/** True ONLY for the exact fixed low-entropy synthetic sentinel `Bearer kovo-invalid-probe` (never real/high-entropy tokens). */
export function isSyntheticInvalidProbeAuthorization(value: string): boolean {
  return SYNTHETIC_INVALID_PROBE_AUTH_RE.test(value)
}

export type V9BrokerPolicyReason = 'origin_not_in_persona_allowlist' | 'header_cookie_direct' | 'header_auth_direct' | 'forbidden_header'

/** Structured policy rejection raised BEFORE the broker (never on the wire, never in the broker audit log). */
export class V9BrokerPolicyRejection extends Error {
  readonly reason: V9BrokerPolicyReason
  readonly origin: string
  readonly header?: string
  readonly principalId?: string
  readonly originAllowlist?: readonly string[]
  constructor(input: { reason: V9BrokerPolicyReason; origin: string; header?: string; principalId?: string; originAllowlist?: readonly string[] }) {
    super(`local broker-policy rejection (${input.reason}) for ${input.origin}`)
    this.name = 'V9BrokerPolicyRejection'
    this.reason = input.reason; this.origin = input.origin
    if (input.header !== undefined) this.header = input.header
    if (input.principalId !== undefined) this.principalId = input.principalId
    if (input.originAllowlist !== undefined) this.originAllowlist = [...input.originAllowlist]
  }
}

/** Lower-cased URL origin (`scheme://host[:port]`) or `null` when unparseable / non-http(s). */
export function normalizeOriginEntry(raw: string): string | null {
  try {
    const u = new URL(raw.trim())
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin.toLowerCase() : null
  } catch { return null }
}

/** Normalized, de-duplicated allowlist (unparseable entries dropped — they can never match a broker origin). */
export function normalizeOriginAllowlist(list: readonly string[] | undefined): string[] | undefined {
  if (!Array.isArray(list)) return undefined
  return [...new Set(list.map(normalizeOriginEntry).filter((o): o is string => o !== null))]
}

/** `true` when the allowlist is unknown (`undefined`) or contains `origin`; an empty known allowlist admits nothing. */
export function personaAllowsOrigin(allowlist: readonly string[] | undefined, origin: string): boolean {
  if (allowlist === undefined) return true
  const target = normalizeOriginEntry(origin)
  return target !== null && allowlist.some(entry => normalizeOriginEntry(entry) === target)
}

const reasonForHeader = (lower: string): V9BrokerPolicyReason =>
  lower === 'cookie' ? 'header_cookie_direct' : (lower === 'authorization' || lower === 'proxy-authorization') ? 'header_auth_direct' : 'forbidden_header'

/**
 * First caller header the broker is GUARANTEED to deny. On a persona arm, caller-set `Authorization` is always denied
 * (the broker owns persona credentials). On `anon`, `Authorization` is deferred to the broker unless `includeAuthorization`
 * is set, in which case ONLY the exact fixed low-entropy sentinel `Bearer kovo-invalid-probe` is admitted.
 */
export function findDeterministicHeaderViolation(
  headers: Readonly<Record<string, string>> | undefined,
  opts: { includeAuthorization?: boolean; personaHandle?: string } = {},
): { reason: V9BrokerPolicyReason; header: string } | null {
  const onPersonaArm = typeof opts.personaHandle === 'string' && !isAnonId(opts.personaHandle)
  for (const [name, value] of Object.entries(headers ?? {})) {
    const lower = name.trim().toLowerCase()
    if (!FORBIDDEN_CALLER_HEADERS.test(lower)) continue
    if (lower === 'authorization') {
      if (onPersonaArm) return { reason: 'header_auth_direct', header: name }
      if (opts.includeAuthorization !== true) continue
      if (isSyntheticInvalidProbeAuthorization(value)) continue
    }
    return { reason: reasonForHeader(lower), header: name }
  }
  return null
}

const isAnonId = (id: string): boolean => { const l = id.trim().toLowerCase(); return l === '' || l === 'anon' || l === 'anonymous' }
