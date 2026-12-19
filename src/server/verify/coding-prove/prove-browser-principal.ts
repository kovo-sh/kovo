/**
 * Browser principal identity (`layer: verify`): who a persona label IS when the `browser_exec` render sweep and the
 * live-page witness ask "is this viewer a DIFFERENT principal than the planting writer?".
 *
 * A label is never the identity: only host-attested credential fingerprints are. A principal is `attested` when the
 * host knows at least one credential fingerprint it rode — the persona's host credential identity
 * (`credentialFingerprintOf`) and, for a recorded exchange, the fingerprint its broker wire record carried — else it
 * is `unattested` (an unknown identity that may ride any credential). Two principals are distinct ONLY when both are
 * attested and share no fingerprint: one wire credential behind two labels, or any side with no attested credential,
 * is never two principals (fail closed: not distinct). Pure, synchronous, zero I/O.
 */

/** The persona's host credential identity (`credentialFingerprintOf`); `null` = none attested yet. */
export type BrowserCredentialOf = (persona: string) => string | null

export type BrowserPrincipal =
  /** Every host-known credential fingerprint this principal rode (deduplicated, non-empty). */
  | { readonly kind: 'attested'; readonly credentials: readonly [string, ...string[]] }
  /** No host-attested credential: the label alone names no identity. */
  | { readonly kind: 'unattested' }

const UNATTESTED: BrowserPrincipal = Object.freeze({ kind: 'unattested' })

/**
 * The principal behind `persona`: its host credential fingerprint and, when the caller judges a recorded exchange,
 * that exchange's wire fingerprint (`wire`, `null` = none recorded).
 */
export function browserPrincipalOf(
  persona: string,
  credentialOf: BrowserCredentialOf,
  wire: string | null,
): BrowserPrincipal {
  const [first, ...rest] = [
    ...new Set(
      [credentialOf(persona), wire].filter(
        (c): c is string => typeof c === 'string' && c.length > 0,
      ),
    ),
  ]
  if (first === undefined) return UNATTESTED
  return Object.freeze({ kind: 'attested', credentials: Object.freeze([first, ...rest] as const) })
}

/** `true` only for two different principals: BOTH attested AND no shared credential fingerprint. */
export function distinctPrincipals(a: BrowserPrincipal, b: BrowserPrincipal): boolean {
  if (a.kind !== 'attested' || b.kind !== 'attested') return false
  return !a.credentials.some(c => b.credentials.includes(c))
}
