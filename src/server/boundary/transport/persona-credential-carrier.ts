/**
 * Persona credential carrier ADT: how one persona's live credential rides the wire and how an adopted (rotated /
 * re-minted) credential is written back. Every persona auth shape is an explicit variant — a header credential
 * (bearer / API-key header, static or login-minted), a cookie credential (static `Cookie` persona or a login cookie
 * session), and a composite bundle session — so custody never treats a cookie or bundle session as "no credential".
 *
 * - `header` / `cookie`: the minted / escrowed secret IS the carried value; adopting it rewrites the persona.
 * - `bundle`: a multi-frame credential (cookies + headers + storage per origin). A single minted secret cannot
 *   represent it, so it is never adopted from a string; recovery degrades with a typed reason instead.
 */
import { bearerToken68 } from '../../core/http/auth-credentials.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { MintedPersonaSession } from '../custody/vault-bundle.ts'
import { adoptPersonaSession, recordAdoptedNeedle } from '../custody/session-snapshot-store.ts'
import { decodeJwtClaims, earliestJwtExpMs } from '../auth/auth-credential-codec.ts'
import { extractCandidateEphemeralTokens } from './broker-ephemeral-tokens.ts'

/** A carrier whose credential is one header value the custody can replace and write back. */
interface AdoptableCarrier {
  /** Request header carrying the credential (`Cookie` for cookie carriers). */
  readonly header: string
  readonly bearer: boolean
  readonly current: string
  /** Write an adopted credential back onto the grant persona (old value kept for redaction). */
  readonly adopt: (token: string) => void
}

export type PersonaCredentialCarrier =
  | (AdoptableCarrier & { readonly kind: 'header' })
  | (AdoptableCarrier & { readonly kind: 'cookie' })
  | { readonly kind: 'bundle'; readonly frames: number }

export type AdoptablePersonaCarrier = Extract<PersonaCredentialCarrier, AdoptableCarrier>

function assertNeverCarrier(value: never): never {
  throw new Error(`unhandled persona credential carrier ${String(value)}`)
}

/**
 * `prev` with an adopted credential `token` (prior value kept for redaction): its expiry is the token's OWN JWT `exp`
 * (`undefined` = unknown), never `prev`'s, so a stale expiry never re-expires the adopted credential.
 */
export function adoptedSession(prev: MintedPersonaSession, token: string): MintedPersonaSession {
  return {
    ...prev,
    value: token,
    expiresAt: earliestJwtExpMs([token]) ?? undefined,
    scrubTokens: [...(prev.scrubTokens ?? []), prev.value],
  }
}

function loginCarrier(persona: ResolvedPersona): PersonaCredentialCarrier | null {
  const session = persona.session
  if (!session) return null
  if (session.bundle) {
    const { cookies, headers, attachments } = session.bundle
    const frames =
      (cookies?.length ?? 0) + Object.keys(headers ?? {}).length + (attachments?.length ?? 0)
    return { kind: 'bundle', frames }
  }
  const adopt = (token: string): void =>
    adoptPersonaSession(persona, adoptedSession(session, token))
  if (session.headerType === 'cookie')
    return { kind: 'cookie', header: 'Cookie', bearer: false, current: session.value, adopt }
  const header =
    session.headerType === 'bearer' ? 'Authorization' : (session.headerName ?? persona.headerName)
  if (!header) return null
  const bearer = session.headerType === 'bearer'
  return { kind: 'header', header, bearer, current: session.value, adopt }
}

/**
 * The persona's credential carrier, or `null` when it carries no credential at all (no persona, a login persona
 * without a minted session, a header persona without a configured header name).
 */
export function personaCredentialCarrier(
  persona: ResolvedPersona | undefined,
): PersonaCredentialCarrier | null {
  if (!persona) return null
  const adoptSecret = (format: (token: string) => string) => (token: string) => {
    persona.secretHistory = [...(persona.secretHistory ?? []), persona.secret]
    persona.secret = format(token)
    recordAdoptedNeedle(
      persona,
      persona.authKind === 'cookie' ? 'cookie' : 'header',
      persona.secret,
    )
  }
  switch (persona.authKind) {
    case 'login':
      return loginCarrier(persona)
    case 'cookie':
      return {
        kind: 'cookie',
        header: 'Cookie',
        bearer: false,
        current: persona.secret,
        adopt: adoptSecret(token => token),
      }
    case 'bearer':
    case 'header': {
      const prefixed = bearerToken68(persona.secret)
      const header = persona.authKind === 'bearer' ? 'Authorization' : persona.headerName
      if (!header) return null
      return {
        kind: 'header',
        header,
        bearer: persona.authKind === 'bearer' || prefixed !== null,
        current: prefixed ?? persona.secret,
        adopt: adoptSecret(token => (prefixed !== null ? `Bearer ${token}` : token)),
      }
    }
    default:
      return assertNeverCarrier(persona.authKind)
  }
}

/**
 * A fresh copy of the read-only persona header plane with the carrier's credential header replaced by `token`
 * (case-insensitive header match); an absent plane yields just the carrier header.
 */
export function withCarrierCredential(
  headers: HeaderBag,
  carrier: AdoptablePersonaCarrier,
  token: string,
): Record<string, string> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(headers ?? {}))
    if (k.toLowerCase() !== carrier.header.toLowerCase()) out.set(k, v)
  out.set(carrier.header, carrier.bearer ? `Bearer ${token}` : token)
  return Object.fromEntries(out)
}

/** The adoptable view of a carrier (`null` for a bundle session, which a single secret cannot represent). */
export function adoptableCarrier(
  carrier: PersonaCredentialCarrier | null,
): AdoptablePersonaCarrier | null {
  if (carrier === null) return null
  switch (carrier.kind) {
    case 'header':
    case 'cookie':
      return carrier
    case 'bundle':
      return null
    default:
      return assertNeverCarrier(carrier)
  }
}

/** Typed degraded reason of a carrier no custody path could adopt a credential into. */
export function remintDegradedReason(carrier: PersonaCredentialCarrier | null): string {
  if (carrier === null) return 'remint_unsupported_credential'
  switch (carrier.kind) {
    case 'bundle':
      return `remint_unsupported_bundle_session: ${carrier.frames} credential frames`
    case 'header':
    case 'cookie':
      return 'remint_failed'
    default:
      return assertNeverCarrier(carrier)
  }
}

const JWT_SHAPE_RE = /^eyJ[\w-]+\.[\w-]+\.[\w-]+$/

/**
 * Principal of a JWT credential from its decoded (unverified) claim set: the `sub` and, when present, `iss` claims.
 * `null` when the token is not a JWT, is undecodable, or names no `sub` — no structural principal proof.
 */
function jwtPrincipal(token: string): { readonly sub: string; readonly iss: string | null } | null {
  if (!JWT_SHAPE_RE.test(token)) return null
  const claims = decodeJwtClaims(token)
  if (!claims || typeof claims.sub !== 'string' || claims.sub === '') return null
  if (claims.iss !== undefined && typeof claims.iss !== 'string') return null
  return { sub: claims.sub, iss: claims.iss ?? null }
}

/**
 * Rotated-credential candidates in a persona mutation response (the shared ephemeral-token extraction) that are
 * provably the SAME principal as the persona's live credential: both JWTs whose decoded claim sets carry an equal
 * `sub` and an equal `iss` (absent on both, or the same value). A mutation response may carry ANOTHER principal's
 * credential (an admin creating a user receives the new user's token) and a liveness probe is status-only, so an
 * unbound candidate is never escrowed. An opaque (non-JWT) live credential has no structural principal proof:
 * nothing is escrowed and recovery falls through to re-mint / degraded. Never keyed on field names.
 */
function rotatedCredentialCandidates(
  headers: HeaderBag,
  body: string,
  mediaType: string,
  current: string,
): string[] {
  const live = jwtPrincipal(current)
  if (!live) return []
  return extractCandidateEphemeralTokens({ ...headers }, body, mediaType).tokens.filter(token => {
    if (token === current) return false
    const candidate = jwtPrincipal(token)
    return candidate !== null && candidate.sub === live.sub && candidate.iss === live.iss
  })
}

/**
 * Rotation-escrow candidates for a carrier: only a header carrier escrows in-band rotations, and only principal-bound
 * ones (see `rotatedCredentialCandidates`) — the single place escrow is filtered. A cookie carrier's
 * rotation travels as `Set-Cookie` into the broker session jar (the jar is its custody), and a bundle session is
 * never adopted from a single secret.
 */
export function carrierRotationCandidates(
  carrier: PersonaCredentialCarrier,
  response: {
    /** Read-only response header plane (absent = no header-borne rotation). */
    readonly headers: HeaderBag
    readonly body: string
    readonly mediaType: string
  },
): string[] {
  switch (carrier.kind) {
    case 'header':
      return rotatedCredentialCandidates(
        response.headers,
        response.body,
        response.mediaType,
        carrier.current,
      )
    case 'cookie':
    case 'bundle':
      return []
    default:
      return assertNeverCarrier(carrier)
  }
}
