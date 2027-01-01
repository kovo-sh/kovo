/**
 * Host-resolved declared privilege of a configured prove persona (`layer: verify`, pure, no I/O).
 *
 * The ONE persona rank the coding-prove host reads (`kovo.personas[i].rank`, signed-URL mint privilege, the
 * `protocol_state` writer authority, single-hop arm assignment): the core declared-role ladder over the persona's
 * TYPED privilege facts (`declaredPersonaRole`: vault-attested `platformScope`, then the typed `PersonaPrivilege` tier,
 * then the exact canonical role after a purely structural membership split). Free-text labels are never
 * word-searched: `superadmin@acme` ranks as `superadmin`, a typed `admin` privilege ranks as `admin` whatever its label
 * says, while an opaque label (`User Admin@acme`, `Billing Manager`) with no typed privilege stays `undeclared` and is
 * never treated as a low-privilege actor.
 */
import {
  declaredPersonaRole,
  isPrivilegedRole,
  rankRole,
  type TypedPersonaPrivilege,
} from '../../core/auth/persona-rank.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import type { SignedUrlPersonaPrivilege } from '../../kernel/oracles/signed-url-upload-policy.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { attestedBare } from './prove-prior-run-custody.ts'

/** The persona facts the privilege resolution reads (`CodingProvePersonaInfo` satisfies it). */
export interface PrivilegePersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly authenticated: boolean
}

/**
 * `low`: declared role at or below the member tier; `privileged`: declared role strictly above it; `anon`: a declared
 * unauthenticated persona (stored writes additionally need broker-attested zero wire credentials,
 * `storedWriterPrivilegeOf`); `undeclared`: an absent / opaque role or an unknown persona id (callers fail closed:
 * never low, never anon, never a privileged control).
 */
export type DeclaredPersonaPrivilege = 'anon' | 'low' | 'privileged' | 'undeclared'

/** Ascending declared rank of an authenticated persona (core ladder), else `null` (unauthenticated / undeclared). */
export function declaredPersonaRank(p: PrivilegePersona): number | null {
  const role = p.authenticated ? declaredPersonaRole(p) : null
  return role === null ? null : rankRole(role)
}

/** Declared privilege tier of a persona; the anonymous alias and unauthenticated ids are `anon`. */
export function declaredPersonaPrivilege(p: PrivilegePersona): DeclaredPersonaPrivilege {
  if (!p.authenticated || canonicalPersonaId(p.id) === ANONYMOUS_PERSONA) return 'anon'
  const role = declaredPersonaRole(p)
  if (role === null) return 'undeclared'
  return isPrivilegedRole(role) ? 'privileged' : 'low'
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

/**
 * The broker's record of one write, `null` when the host recorded none. `wireAuthCustody` covers every hop;
 * `wireCredentialProvenance` is recorded for a signed-in persona's hop only (`personaHopWireProvenance`), so an
 * anonymous write normally has none.
 */
export type StoredWriteWire = Readonly<
  Pick<HostExchangeFact, 'wireAuthCustody' | 'wireCredentialProvenance'>
> | null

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
 * Whether the broker attests the write carried no credential at all: its custody holds no atom, no persona binding and
 * no vault value (`attestedBare`), and a credential record beside it, if any, names none either. A write without custody
 * is unknown, never credential-free.
 */
function isWireCredentialFree(fact: StoredWriteWire): boolean {
  if (!attestedBare(fact?.wireAuthCustody)) return false
  const wire = fact?.wireCredentialProvenance
  return (
    wire === undefined ||
    (!wire.authenticated &&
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
      ].every(names => names.length === 0))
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
