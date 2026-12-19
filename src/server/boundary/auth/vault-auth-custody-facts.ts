/**
 * Run-scoped `ObservedAuthCustodyFacts` from the operator's vault-resolved personas: the live producer behind
 * `HostFactLog.authCustody()` (C51), so custody-gated oracles settle on the run's own login custody instead of an
 * always-`unobserved` log.
 *
 * Only what the operator attested or the host's own login adapter used is bound — nothing is defaulted and no path
 * is inferred:
 * - attested principals: each persona's operator-configured login identifier (`loginConfig.email`), digested;
 * - verified login targets: the operator-configured `loginUrl` of a JSON-adapter persona (the host itself POSTs the
 *   persona credential there; an unset URL contributes nothing, never the adapter's conventional fallback path);
 * - credential carriers: the persona's minted session carrier (`header:authorization` for a bearer session,
 *   `header:<name>` for a custom header, `cookie:<name>` for each cookie of a JSON-adapter login jar).
 *
 * Browser-captured and imported sessions contribute their principal only: their minters and carriers are proved by the
 * login capture (`deriveObservedAuthCustodyFacts`), not by the resolved persona.
 *
 * PGI M3 (Seam Edge E2): the same vault custody, kept PER PERSONA (`deriveVaultProberIdentities`): the exact identity
 * values each persona's operator login identifier and vault credentials attest, bound beside the run fact log as its
 * prober identity port (`verify/fact-log-prober-identity.ts`), never folded into an unattributed run-wide digest.
 */
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
  isAuthCarrierNamespace,
  type AuthCustodyRoute,
  type ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { decodeJwtPayloadObject } from './persona-auth-tokens.ts'
import type { MintedPersonaSession } from '../custody/vault-bundle.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'

/** JSON-adapter login POST target, or `null` when the operator configured none (or it is not an HTTP(S) URL). */
function jsonLoginTarget(persona: ResolvedPersona): AuthCustodyRoute | null {
  const config = persona.loginConfig
  if (config?.adapter !== 'json' || !config.loginUrl || !URL.canParse(config.loginUrl)) return null
  const url = new URL(config.loginUrl)
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  return { origin: url.origin, method: 'POST', path: url.pathname }
}

/** Carrier namespaces of the persona's minted session (cookie jars only when the host's JSON login minted them). */
function sessionCarriers(persona: ResolvedPersona, session: MintedPersonaSession): string[] {
  switch (session.headerType) {
    case 'bearer':
      return ['header:authorization']
    case 'header':
      return session.headerName ? [`header:${session.headerName.toLowerCase()}`] : []
    case 'cookie':
      return persona.loginConfig?.adapter === 'json' && session.adapterUsed === 'json'
        ? (session.bundle?.cookies ?? []).map(cookie => `cookie:${cookie.name}`)
        : []
    default:
      return assertNever(session.headerType, 'Unhandled persona session carrier')
  }
}

export function deriveVaultAuthCustodyFacts(
  personas: ReadonlyMap<string, ResolvedPersona>,
): ObservedAuthCustodyFacts {
  const verifiedLoginTargets: AuthCustodyRoute[] = []
  const principals: string[] = []
  const namespaces: string[] = []
  for (const persona of personas.values()) {
    const email = persona.loginConfig?.email
    if (email) principals.push(attestPrincipalValue(email))
    const target = jsonLoginTarget(persona)
    if (target) verifiedLoginTargets.push(target)
    if (persona.session) namespaces.push(...sessionCarriers(persona, persona.session))
  }
  return freezeObservedAuthCustodyFacts({
    verifiedLoginTargets,
    idpOrigins: [],
    attestedPrincipalValues: principals,
    authLifecycleNamespaces: namespaces.filter(isAuthCarrierNamespace),
    publicRoutes: [],
  })
}

/**
 * C50: custody identifiers carried by vault credentials: the login identifier plus the RFC 7519 `sub` of each JWT
 * credential value (an optional `Bearer ` scheme is stripped). Opaque credentials attest no identity.
 */
function credentialCustodyIdentifiers(
  login: string | undefined,
  credentials: readonly (string | undefined)[],
): readonly string[] {
  const out = new Set<string>()
  const id = login?.trim()
  if (id) out.add(id)
  for (const tok of credentials) {
    const raw = (tok ?? '').trim()
    const jwt = raw.toLowerCase().startsWith('bearer ') ? raw.slice(7).trim() : raw
    if (jwt.split('.').length !== 3) continue
    const sub = decodeJwtPayloadObject(jwt)?.sub
    if ((typeof sub === 'string' && sub.trim()) || typeof sub === 'number')
      out.add(String(sub).trim())
  }
  return Object.freeze([...out].sort())
}

/** C50: vault custody identifiers of a run persona (login identifier, JWT `sub` of its session / secret). */
export function personaCustodyIdentifiers(p: ResolvedPersona | undefined): readonly string[] {
  if (!p) return []
  return credentialCustodyIdentifiers(p.loginConfig?.email, [p.session?.value, p.secret])
}

/**
 * PGI M3 (E2): each vault persona's exact identity values ({@link personaCustodyIdentifiers}), keyed by persona
 * handle. A persona whose vault attests none is absent (its prober identity stays unattested, fail closed).
 */
export function deriveVaultProberIdentities(
  personas: ReadonlyMap<string, ResolvedPersona>,
): ReadonlyMap<string, readonly string[]> {
  const out = new Map<string, readonly string[]>()
  for (const [handle, persona] of personas) {
    const ids = personaCustodyIdentifiers(persona)
    if (ids.length > 0) out.set(handle, ids)
  }
  return out
}
