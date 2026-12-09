/**
 * Canonical auth-scheme normalization for discovered endpoint `auth_requirement` values.
 * Pure leaf helper; zero app-specific vocabulary.
 */

/** Canonical auth-scheme labels surfaced to planners/workers. Unknown scheme names pass through cleaned. */
export type CanonicalAuthScheme = 'bearer' | 'apiKey' | 'cookie' | 'basic' | 'oauth2' | 'service' | 'none' | 'optional'

const SCHEME_TOKEN_RE = /^[A-Za-z0-9_.:-]{1,40}$/

function canonicalSchemeToken(raw: string): string | null {
  const token = raw.trim()
  if (!token) return null
  const lower = token.toLowerCase()
  if (/^(?:none|public|anonymous|anon|unauthenticated|noauth|no[-_]auth)$/.test(lower)) return 'none'
  if (lower === 'optional') return 'optional'
  if (/^(?:persona|user|member|authenticated|logged[-_]?in)(?::|$)/.test(lower)) return 'authenticated'
  if (/(?:^|[^a-z])(?:mtls|hmac|signature|signed|service|internal|machine|s2s)(?:[^a-z]|$)|^(?:service|internal|machine)/.test(lower)) return 'service'
  if (/oauth|openid|oidc/.test(lower)) return 'oauth2'
  if (/bearer|jwt/.test(lower)) return 'bearer'
  if (/api[-_]?key|apikey|x[-_]api|token[-_]?header/.test(lower)) return 'apiKey'
  if (/cookie|session/.test(lower)) return 'cookie'
  if (/basic/.test(lower)) return 'basic'
  return SCHEME_TOKEN_RE.test(token) ? token : null
}

/**
 * Normalize an OpenAPI security requirement (`bearerAuth|apiKeyHeader`), endpoint `auth_requirement`
 * column value, or observed auth context into canonical scheme labels (`bearer|apiKey`).
 */
export function normalizeAuthScheme(raw?: string | null): string | undefined {
  if (typeof raw !== 'string' || !raw.trim()) return undefined
  const out: string[] = []
  for (const part of raw.split(/[|,\s]+/)) {
    const token = canonicalSchemeToken(part)
    if (token && !out.includes(token)) out.push(token)
    if (out.length >= 3) break
  }
  return out.length ? out.join('|') : undefined
}
