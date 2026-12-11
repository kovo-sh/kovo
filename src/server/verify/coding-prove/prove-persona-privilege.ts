/**
 * Host-resolved declared privilege of a configured prove persona (`layer: verify`, pure, no I/O).
 *
 * The ONE persona rank the coding-prove host reads (`kovo.personas[i].rank`, signed-URL mint privilege, the
 * `protocol_state` writer authority, single-hop arm assignment): the core declared-role ladder (`rankRole`, exact
 * canonical match) over the persona's configured role, after a purely structural membership split (`role@tenant`,
 * `role (tenant)`). Free-text labels are never word-searched: `superadmin@acme` ranks as `superadmin`, while an opaque
 * label (`User Admin@acme`, `Billing Manager`) stays `undeclared` and is never treated as a low-privilege actor.
 */
import { isPrivilegedRole, rankRole } from '../../core/auth/persona-rank.ts'
import type { SignedUrlPersonaPrivilege } from '../../kernel/oracles/signed-url-upload-policy.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'

/** The persona facts the privilege resolution reads (`CodingProvePersonaInfo` satisfies it). */
export interface PrivilegePersona {
  readonly id: string
  readonly role: string | null
  readonly authenticated: boolean
}

/**
 * `low`: declared role at or below the member tier; `privileged`: declared role strictly above it; `undeclared`: an
 * authenticated persona whose role is absent / opaque (callers fail closed: never low, never a privileged control).
 */
export type DeclaredPersonaPrivilege = 'anon' | 'low' | 'privileged' | 'undeclared'

/** Structural `role@tenant` / `role (tenant)` membership: the role token alone. */
const MEMBERSHIP_ROLE_RE = /^([^@()]+?)\s*(?:@[^@()\s]+|\([^()]+\))$/

/** The declared canonical role token of a configured role string, else `null`. */
function declaredRoleToken(role: string | null): string | null {
  const r = (role ?? '').trim()
  if (!r) return null
  if (rankRole(r) >= 0) return r
  const token = MEMBERSHIP_ROLE_RE.exec(r)?.[1]?.trim() ?? ''
  return rankRole(token) >= 0 ? token : null
}

/** Ascending declared rank of an authenticated persona (core ladder), else `null` (unauthenticated / undeclared). */
export function declaredPersonaRank(p: PrivilegePersona): number | null {
  const token = p.authenticated ? declaredRoleToken(p.role) : null
  return token === null ? null : rankRole(token)
}

/** Declared privilege tier of a persona; the anonymous alias and unauthenticated ids are `anon`. */
export function declaredPersonaPrivilege(p: PrivilegePersona): DeclaredPersonaPrivilege {
  if (!p.authenticated || canonicalPersonaId(p.id) === ANONYMOUS_PERSONA) return 'anon'
  const token = declaredRoleToken(p.role)
  if (token === null) return 'undeclared'
  return isPrivilegedRole(token) ? 'privileged' : 'low'
}

/** Signed-URL mint privilege: only a declared low persona is an `unprivileged` minter (undeclared fails closed). */
export function signedUrlMintPrivilege(p: PrivilegePersona): SignedUrlPersonaPrivilege {
  const d = declaredPersonaPrivilege(p)
  return d === 'anon' ? 'anon' : d === 'low' ? 'unprivileged' : 'privileged'
}

/** `protocol_state` writer authority: only a declared low persona is a `low_priv` writer (undeclared fails closed). */
export const writerAuthorityPrivilege = (p: PrivilegePersona): 'low_priv' | 'elevated' =>
  declaredPersonaPrivilege(p) === 'low' ? 'low_priv' : 'elevated'

/** Privilege lookup over the configured personas (exact id, then canonical alias); an unknown id is `anon`. */
export function personaPrivilegeLookup(
  personas: readonly PrivilegePersona[],
): (persona: string) => DeclaredPersonaPrivilege {
  const byId = new Map(personas.map(p => [p.id, p]))
  return persona => {
    const p = byId.get(persona) ?? byId.get(canonicalPersonaId(persona))
    return p ? declaredPersonaPrivilege(p) : 'anon'
  }
}
