/**
 * CWE-306 `missing_authentication` label canonicalization: the single alias resolver over the kernel's auth-state
 * differential label (`kernel/support/missing-authentication.ts`); the kernel label check is reused, never re-implemented.
 */
import { isMissingAuthenticationLabel } from '../../kernel/support/missing-authentication.ts'

const MISSING_AUTHENTICATION_ORACLE = 'missing_authentication'

/** Explicit CWE-306 aliases (never `unauthenticated_*`, which stays on the `auth_bypass` claim family). */
const MISSING_AUTH_ALIASES: ReadonlySet<string> = new Set([
  'missing_auth',
  'missing_authn',
  'missing_authentication_for_critical_function',
  'cwe-306',
  'cwe_306',
])

/** True for the kernel `missing_authentication` label or one of its explicit CWE-306 aliases (case-insensitive). */
function isMissingAuthClass(label: string | null | undefined): boolean {
  if (typeof label !== 'string') return false
  return isMissingAuthenticationLabel(label) || MISSING_AUTH_ALIASES.has(label.trim().toLowerCase())
}

/** Canonical kernel label for a CWE-306 alias; any other label is returned unchanged. */
export function canonicalMissingAuthLabel(label: string): string {
  return isMissingAuthClass(label) ? MISSING_AUTHENTICATION_ORACLE : label
}
