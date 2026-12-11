/**
 * One secret-free code sanitizer for the read-only forensics scripts (`scripts/lib/sqlite-funnel-reader.mjs`,
 * `scripts/recall-factory.mjs`, `scripts/kovo-why.ts`). Every code they print is either identifier-shaped or
 * `redacted`, and all three reject credential tokens identically through `isCredentialShapedCode`.
 *
 * Credential shapes come from the canonical browser-safe `src/secret-redaction.ts` (known token prefixes, JWTs) plus
 * a prefix rule for truncated or partial tokens (`ghp_…`, `AKIA…`, `eyJ…`) that the full-token patterns miss.
 */
import { JWT_RE, KNOWN_CREDENTIAL_TOKEN_RE } from '../../src/secret-redaction.ts'

const REDACTED_CODE = 'redacted'

const CODE_RE = /^[A-Za-z][A-Za-z0-9_.:-]{0,79}$/
const SECRET_PREFIX_RE =
  /^(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abprs]|eyJ|AKIA|ASIA|glpat|npm_)[A-Za-z0-9_-]*/
const LONG_DIGITS_RE = /\d{8,}/
const LONG_OPAQUE_SEGMENT_RE = /[A-Za-z0-9]{32,}/
const IPV4_LIKE_RE = /\d{1,3}\.\d{1,3}\.\d{1,3}/
const DOMAIN_LIKE_RE =
  /[A-Za-z0-9-]+\.(?:com|net|org|io|dev|app|local|localhost|internal|test|sh|co|ai)\b/i

/**
 * True when a string is, or embeds, a credential token. `String.prototype.search` ignores the shared `/g` patterns'
 * `lastIndex`, so this function has no hidden state.
 */
export function isCredentialShapedCode(value: string): boolean {
  if (value.search(KNOWN_CREDENTIAL_TOKEN_RE) >= 0 || value.search(JWT_RE) >= 0) return true
  return SECRET_PREFIX_RE.test(value) && /[0-9]/.test(value) && value.length >= 16
}

/**
 * Accept only identifier-shaped enum codes. Everything else (URLs, paths, emails, IPs, hosts, credential tokens, long
 * opaque ids, prose, non-strings) becomes `redacted`. An absent value (`undefined` / `null` / `''`) returns `fallback`.
 */
export function sanitizeSecretFreeCode(value: unknown, fallback: string | null): string | null {
  if (value === undefined || value === null || value === '') return fallback
  if (typeof value !== 'string' || !CODE_RE.test(value) || isCredentialShapedCode(value))
    return REDACTED_CODE
  if (LONG_DIGITS_RE.test(value) || LONG_OPAQUE_SEGMENT_RE.test(value)) return REDACTED_CODE
  if (IPV4_LIKE_RE.test(value) || DOMAIN_LIKE_RE.test(value)) return REDACTED_CODE
  return value
}
