/** The one fingerprint that says whether two requests carried the same login. */
import { createHash } from 'node:crypto'
import { isPrincipalCredentialHeader } from '../../core/http/credential-headers.ts'
import { cookieValueStrength } from '../identity/cookie-ablation.ts'

function firstValue(v: string | readonly string[] | undefined): string {
  return (Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : '').trim()
}

function decodedCookieValue(raw: string): string {
  try {
    return decodeURIComponent(raw)
  } catch (err) {
    if (err instanceof URIError) return raw // malformed %-escape: compare the raw octets
    throw err
  }
}

/**
 * Deterministic 16-byte (32 hex) SHA-256 fingerprint of the principal's auth material: the identity projection of
 * `core/http/credential-headers.ts` (`authorization` scheme case-folded, forwarding credentials, and the broker/vault
 * `attestedHeaderNames`) plus identity-strength cookies. A cookie whose value is echoed verbatim by a non-identity
 * request header is double-submit anti-forgery material and drops out structurally (no name list). Persona labels
 * and unattested headers (locale, tracing) are NOT inputs, so two aliases sharing one session / API key hash
 * identically. Returns `'anon'` when no auth material is present. Raw values are only hashed, never stored.
 */
export function computeCredentialFingerprint(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  attestedHeaderNames: readonly string[],
  cookieHeader?: string | null,
): string {
  const attested = new Set(attestedHeaderNames.map(h => h.toLowerCase()))
  const material: Array<[string, string]> = []
  const echoedValues = new Set<string>()
  let cookies = typeof cookieHeader === 'string' ? cookieHeader : ''
  for (const [rawName, rawValue] of Object.entries(headers)) {
    const name = rawName.trim().toLowerCase()
    const value = firstValue(rawValue)
    if (!value) continue
    if (!isPrincipalCredentialHeader(name, attested)) echoedValues.add(decodedCookieValue(value))
    else if (name === 'cookie') cookies = cookies ? `${cookies}; ${value}` : value
    else if (name === 'authorization' || name === 'proxy-authorization') {
      const [scheme = '', ...rest] = value.split(/\s+/)
      material.push([
        `h:${name}`,
        rest.length > 0 ? `${scheme.toLowerCase()} ${rest.join(' ')}` : scheme,
      ])
    } else material.push([`h:${name}`, value])
  }
  for (const pair of cookies.split(';')) {
    const eq = pair.indexOf('=')
    const name = eq > 0 ? pair.slice(0, eq).trim() : ''
    const value = eq > 0 ? pair.slice(eq + 1).trim() : ''
    if (
      !name ||
      !value ||
      cookieValueStrength(value) === 0 ||
      echoedValues.has(decodedCookieValue(value))
    )
      continue
    material.push([`c:${name}`, value])
  }
  if (material.length === 0) return 'anon'
  const canonical = [...new Map(material).entries()].sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  )
  return createHash('sha256')
    .update(`kovo.credential-fingerprint.v1\0${JSON.stringify(canonical)}`)
    .digest()
    .subarray(0, 16)
    .toString('hex')
}
