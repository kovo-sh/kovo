/**
 * Run-scoped `ObservedAuthCustodyFacts` from the operator's vault-resolved personas: the live producer behind
 * `HostFactLog.authCustody()` (C51), so custody-gated oracles settle on the run's own login custody instead of an
 * always-`unobserved` log.
 *
 * Only what the operator attested or the host's own login adapter used is bound — nothing is defaulted and no path
 * is inferred:
 * - attested principals: every custody identifier of each persona ({@link personaCustodyIdentifiers}), digested;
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
import { type GuestEntryPage, staticPageUrlOf } from '../../core/http/guest-entry-page.ts'
import { sameSessionRoute } from '../../core/http/session-end-wire.ts'
import { loginTargetsOf } from '../../../domain/persona.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { deriveObservedAuthCustodyFacts } from './observed-custody-manifest.ts'
import { basicAuthorizationUserId, bearerOf, decodeJwtClaims } from './auth-credential-codec.ts'
import { staticPersonaFrame } from '../custody/persona-extra-headers.ts'
import { parseCookieHeaderPairs } from '../transport/broker-jar-cookies.ts'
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
    principals.push(...personaCustodyIdentifiers(persona).map(attestPrincipalValue))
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
 * The run's ONE custody fact set: the vault-resolved personas' own custody unioned with every login-capture fact
 * (`deriveObservedAuthCustodyFacts` over each persona's persisted custody manifest), so a browser-login persona's
 * value-flow sign-in target and traced minters reach `verifiedLoginTargets`. Re-frozen (validated, deduped, sorted).
 */
export function mergeAuthCustodyFacts(
  facts: readonly ObservedAuthCustodyFacts[],
): ObservedAuthCustodyFacts {
  return freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: facts.flatMap(f => f.verifiedLoginTargets),
    idpOrigins: facts.flatMap(f => f.idpOrigins),
    attestedPrincipalValues: facts.flatMap(f => f.attestedPrincipalValues),
    authLifecycleNamespaces: facts.flatMap(f => f.authLifecycleNamespaces),
    publicRoutes: facts.flatMap(f => f.publicRoutes),
  })
}

/**
 * The ONE auth custody of a grant's accounts, for the scan's fact log and every retest's: what the vault holds of each
 * account, and what its recorded browser sign-in showed.
 */
export const authCustodyFactsOfGrant = (
  personas: ReadonlyMap<string, ResolvedPersona>,
): ObservedAuthCustodyFacts =>
  mergeAuthCustodyFacts([
    deriveVaultAuthCustodyFacts(personas),
    ...[...personas.values()].map(persona =>
      deriveObservedAuthCustodyFacts({ manifest: persona.custodyManifest ?? null, exchanges: [] }),
    ),
  ])

/** The run's session-lifecycle routes from the vault personas' persisted login-capture custody manifests. */
export interface VaultSessionLifecycleRoutes {
  /** Every persona capture's minters (`refreshTuples`) and login form entry pages (`loginEntryRoutes`). */
  readonly loginRoutes: readonly AuthCustodyRoute[]
  /** Every persona capture's wire-attested `sessionEndRoutes`, minus any route another capture proved a login route. */
  readonly sessionEndRoutes: readonly AuthCustodyRoute[]
}

/**
 * Session-lifecycle routes of the vault personas' login captures: one persona's sign-in route that cleared a stale
 * cookie is never another persona's session end, so every capture's login routes mask every capture's session ends.
 */
export function deriveVaultSessionLifecycleRoutes(
  personas: ReadonlyMap<string, ResolvedPersona>,
): VaultSessionLifecycleRoutes {
  const manifests = [...personas.values()].flatMap(p => p.custodyManifest ?? [])
  const loginRoutes = manifests.flatMap(m => [...m.refreshTuples, ...m.loginEntryRoutes])
  const sessionEndRoutes = manifests
    .flatMap(m => m.sessionEndRoutes)
    .filter(route => !loginRoutes.some(login => sameSessionRoute(login, route)))
  return { loginRoutes, sessionEndRoutes }
}

/** Every persona sign-in capture's same-origin redirect targets. No login target: a redirect alone mints no credential. */
export const vaultAuthRedirectTargets = (
  personas: ReadonlyMap<string, Pick<ResolvedPersona, 'custodyManifest'>>,
): readonly AuthCustodyRoute[] =>
  [...personas.values()].flatMap(p => p.custodyManifest?.redirectTargets ?? [])

/**
 * The pages each persona's sign-in passed while it was still signed out: those its capture saw store a cookie, then its
 * sign-in pages (captured, or recorded by the operator), whose cookies nobody may have seen.
 */
export function vaultGuestEntryPages(
  personas: ReadonlyMap<
    string,
    Pick<ResolvedPersona, 'custodyManifest' | 'loginConfig' | 'session'>
  >,
): GuestEntryPage[] {
  return [...personas.values()].flatMap(({ custodyManifest, loginConfig, session }) => {
    const manifest = session?.custodyManifest ?? custodyManifest
    const seen = (manifest?.guestEntryRoutes ?? []).map(({ origin, path, cookieDomains }) => ({
      url: `${origin}${path}`,
      cookieDomains,
    }))
    const signInPages = [
      ...(manifest?.loginEntryRoutes ?? []).map(({ origin, path }) => `${origin}${path}`),
      loginTargetsOf(loginConfig).loginUrl ?? '',
    ].flatMap(raw => {
      const page = URL.parse(raw)
      const url = page === null ? null : staticPageUrlOf(page)
      return url === null ? [] : [{ url, cookieDomains: null }]
    })
    return [...seen, ...signInPages]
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
    const jwt = bearerOf(raw) ?? raw
    if (jwt.split('.').length !== 3) continue
    const sub = decodeJwtClaims(jwt)?.sub
    if ((typeof sub === 'string' && sub.trim()) || typeof sub === 'number')
      out.add(String(sub).trim())
  }
  return Object.freeze([...out].sort())
}

/**
 * The `Authorization` field values the persona vault itself puts on the wire: a static persona's credential frame
 * (`staticPersonaFrame`, the broker's frame builder: primary credential header plus vault extra headers), or a login
 * persona's minted custom-header session carried on `Authorization`. A model-/script-supplied header is never read.
 */
function vaultAuthorizationValues(p: ResolvedPersona): readonly string[] {
  const isAuthorization = (name: string | null | undefined) =>
    name?.toLowerCase() === 'authorization'
  if (p.authKind === 'login')
    return p.session?.headerType === 'header' && isAuthorization(p.session.headerName)
      ? [p.session.value]
      : []
  return Object.entries(staticPersonaFrame(p, p.secret).headers).flatMap(([name, value]) =>
    isAuthorization(name) ? [value] : [],
  )
}

/**
 * The cookie values the persona vault itself puts on the wire: each pair of a static persona's `Cookie` frame
 * (`staticPersonaFrame`, e.g. an imported / pre-warmed cookie-jar persona with no login config), or of a login
 * persona's minted cookie session (flat `Cookie` value plus its bundle jar). A model-/script-supplied cookie is never read.
 */
function vaultCookieValues(p: ResolvedPersona): readonly string[] {
  const pairs = (header: string) => [...parseCookieHeaderPairs(header).values()]
  if (p.authKind === 'login')
    return p.session?.headerType === 'cookie'
      ? [...pairs(p.session.value), ...(p.session.bundle?.cookies ?? []).map(c => c.value)]
      : []
  return Object.entries(staticPersonaFrame(p, p.secret).headers).flatMap(([name, value]) =>
    name.toLowerCase() === 'cookie' ? pairs(value) : [],
  )
}

/**
 * Whether the vault itself holds a static persona's primary credential: a cookie jar with a non-empty value
 * ({@link vaultCookieValues}), or a non-empty bearer / header secret. An extra header is never the primary credential;
 * a login persona's identity comes from its login identifier, never from a declaration.
 */
function holdsStaticPrimaryCredential(p: ResolvedPersona): boolean {
  switch (p.authKind) {
    case 'cookie':
      return vaultCookieValues(p).some(v => v.trim() !== '')
    case 'bearer':
    case 'header':
      return p.secret.trim() !== ''
    case 'login':
      return false
    default:
      return assertNever(p.authKind, 'Unhandled persona auth kind')
  }
}

/**
 * The operator-declared principal of a static cookie, bearer or header persona (vault `.principal` sidecar), only while
 * the vault holds that persona's primary credential ({@link holdsStaticPrimaryCredential}): never a request-, probe- or
 * credential-supplied value. Undeclared (or no vault credential) attests nothing.
 */
function declaredStaticPrincipal(p: ResolvedPersona): readonly string[] {
  const id = p.principalIdentifier?.trim()
  return id && holdsStaticPrimaryCredential(p) ? [id] : []
}

/**
 * C50: vault custody identifiers of a run persona: its login identifier, the JWT `sub` of its session / secret and of
 * each cookie its vault sends ({@link vaultCookieValues}), the RFC 7617 `Basic` user-id of each `Authorization`
 * value its vault sends ({@link vaultAuthorizationValues}; decoded on the host, the password half never leaves the
 * codec), and a static persona's operator-declared principal ({@link declaredStaticPrincipal}). An opaque API key /
 * token / session cookie attests no identity on its own.
 */
export function personaCustodyIdentifiers(p: ResolvedPersona | undefined): readonly string[] {
  if (!p) return []
  const ids = credentialCustodyIdentifiers(p.loginConfig?.email, [
    p.session?.value,
    p.secret,
    ...vaultCookieValues(p),
  ])
  const basic = vaultAuthorizationValues(p).flatMap(v => basicAuthorizationUserId(v)?.trim() || [])
  const declared = [...basic, ...declaredStaticPrincipal(p)]
  return declared.length === 0 ? ids : Object.freeze([...new Set([...ids, ...declared])].sort())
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
