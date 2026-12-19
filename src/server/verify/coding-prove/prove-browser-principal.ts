/**
 * Browser principal identity (`layer: verify`): who a persona label IS when the `browser_exec` render sweep and the
 * live-page witness ask "is this viewer a DIFFERENT principal than the planting writer?".
 *
 * A label is never the identity. Two labels are ONE principal when they canonicalize to the same `principalId` (an
 * unauthenticated alias folds to `anonymous`) or when they share any host-known credential fingerprint: the persona's
 * host credential identity (`credentialFingerprintOf`) and, for a recorded exchange, the fingerprint its broker wire
 * record carried. One wire credential behind two labels is never two principals (fail closed: not distinct).
 * Pure, synchronous, zero I/O.
 */
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'

/** The persona's host credential identity (`credentialFingerprintOf`); `null` = none attested yet. */
export type BrowserCredentialOf = (persona: string) => string | null

export interface BrowserPrincipal {
  /** Canonical principal id of the label (trimmed; unauthenticated aliases fold to `anonymous`). */
  readonly principalId: string
  /** Every host-known credential fingerprint this principal rode (deduplicated; empty = none attested). */
  readonly credentials: readonly string[]
}

/**
 * The principal behind `persona`: its canonical id plus its host credential fingerprint and, when the caller judges a
 * recorded exchange, that exchange's wire fingerprint (`wire`, `null` = none recorded).
 */
export function browserPrincipalOf(
  persona: string,
  credentialOf: BrowserCredentialOf,
  wire: string | null,
): BrowserPrincipal {
  const known = [credentialOf(persona), wire].filter(
    (c): c is string => typeof c === 'string' && c.length > 0,
  )
  return Object.freeze({
    principalId: canonicalPersonaId(persona.trim()),
    credentials: Object.freeze([...new Set(known)]),
  })
}

/** `true` only for two different principals: different `principalId`s AND no shared credential fingerprint. */
export function distinctPrincipals(a: BrowserPrincipal, b: BrowserPrincipal): boolean {
  if (a.principalId === b.principalId) return false
  return !a.credentials.some(c => b.credentials.includes(c))
}
