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
import type { WireCredentialProvenance } from '../../core/ports/kernel-host-ports.ts'
import type { SignedUrlPersonaPrivilege } from '../../kernel/oracles/signed-url-upload-policy.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'

/** The persona facts the privilege resolution reads (`CodingProvePersonaInfo` satisfies it). */
export interface PrivilegePersona {
  readonly id: string
  readonly role: string | null
  readonly authenticated: boolean
}

/**
 * `low`: declared role at or below the member tier; `privileged`: declared role strictly above it; `anon`: a declared
 * unauthenticated persona (stored writes additionally need broker-attested zero wire credentials,
 * `storedWriterPrivilegeOf`); `undeclared`: an absent / opaque role or an unknown persona id (callers fail closed:
 * never low, never anon, never a privileged control).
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

/**
 * `protocol_state` writer authority: only a declared low persona is a `low_priv` writer. The kernel tier is binary, so
 * every other state maps to `elevated`, its fail-closed "not attested low" tier (a role-dependent premise refuses it):
 * `anon` / `undeclared` never read as a low-privilege writer, and an `elevated` claim is never minted from them.
 */
export function writerAuthorityPrivilege(p: PrivilegePersona): 'low_priv' | 'elevated' {
  const d = declaredPersonaPrivilege(p)
  switch (d) {
    case 'low':
      return 'low_priv'
    case 'privileged':
    case 'anon':
    case 'undeclared':
      return 'elevated'
    default:
      return assertNever(d, 'declared persona privilege')
  }
}

/** Wire facts of one write: the broker's own attested credential record, `null` when the host recorded none. */
export type StoredWriteWire = Readonly<WireCredentialProvenance> | null

/** The configured persona of an id (exact, then canonical alias), else `undefined`. */
function configuredPersonaOf(
  byId: ReadonlyMap<string, PrivilegePersona>,
  persona: string,
): PrivilegePersona | undefined {
  return byId.get(persona) ?? byId.get(canonicalPersonaId(persona))
}

/**
 * Privilege lookup over the configured personas (exact id, then canonical alias). An unconfigured anonymous alias is
 * declared `anon`; any other unknown id is `undeclared` (never a control, never a probe, never silently `anon`).
 */
export function personaPrivilegeLookup(
  personas: readonly PrivilegePersona[],
): (persona: string) => DeclaredPersonaPrivilege {
  const byId = new Map(personas.map(p => [p.id, p]))
  return persona => {
    const p = configuredPersonaOf(byId, persona)
    if (p) return declaredPersonaPrivilege(p)
    return canonicalPersonaId(persona) === ANONYMOUS_PERSONA ? 'anon' : 'undeclared'
  }
}

/**
 * Whether the broker attests the write carried no credential at all: a recorded, unauthenticated, unmutated hop with
 * no credential source, no auth header (vault- or caller-set) and no cookie (vault or session jar). An absent record
 * is unknown custody, never credential-free.
 */
function isWireCredentialFree(wire: StoredWriteWire): boolean {
  if (wire === null) return false
  return (
    !wire.authenticated &&
    !wire.authMutated &&
    wire.personaHandle === null &&
    [
      wire.sources,
      wire.headerNames,
      wire.cookieNames,
      wire.vaultCookieNames,
      wire.jarCookieNames,
      wire.vaultHeaderNames,
      wire.callerAuthHeaderNames,
    ].every(names => names.length === 0)
  )
}

/**
 * Writer privilege of a stored write (stored browser execution, stored expression evaluation, file-boundary writes):
 * a configured authenticated persona keeps its declared tier (`privileged` / `low` / `undeclared`); an unknown id is
 * `undeclared`; an unauthenticated writer is `anon` ONLY when the broker attests the write exchange carried zero wire
 * credentials (`isWireCredentialFree`). A jar-cookie / header-carrying "anonymous" write, or one without a host wire
 * record, is `undeclared`: the server may have authenticated the credential it rode on.
 */
export function storedWriterPrivilegeOf(
  personas: readonly PrivilegePersona[],
  writer: string,
  wire: StoredWriteWire,
): DeclaredPersonaPrivilege {
  const p = configuredPersonaOf(new Map(personas.map(c => [c.id, c])), writer)
  const anonymous = canonicalPersonaId(writer) === ANONYMOUS_PERSONA
  if (p === undefined && !anonymous) return 'undeclared'
  if (p !== undefined && p.authenticated && !anonymous) return declaredPersonaPrivilege(p)
  return isWireCredentialFree(wire) ? 'anon' : 'undeclared'
}
