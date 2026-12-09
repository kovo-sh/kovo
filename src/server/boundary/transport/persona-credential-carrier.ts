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
import type { ResolvedPersona } from '../custody/vault-types.ts'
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

function loginCarrier(persona: ResolvedPersona): PersonaCredentialCarrier | null {
  const session = persona.session
  if (!session) return null
  if (session.bundle) {
    const { cookies, headers, attachments } = session.bundle
    const frames =
      (cookies?.length ?? 0) + Object.keys(headers ?? {}).length + (attachments?.length ?? 0)
    return { kind: 'bundle', frames }
  }
  const adopt = (token: string): void => {
    persona.session = {
      ...session,
      value: token,
      scrubTokens: [...(session.scrubTokens ?? []), session.value],
    }
  }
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
      const prefixed = /^Bearer\s+(\S+)$/i.exec(persona.secret.trim())
      const header = persona.authKind === 'bearer' ? 'Authorization' : persona.headerName
      if (!header) return null
      return {
        kind: 'header',
        header,
        bearer: persona.authKind === 'bearer' || prefixed !== null,
        current: prefixed?.[1] ?? persona.secret,
        adopt: adoptSecret(token => (prefixed ? `Bearer ${token}` : token)),
      }
    }
    default:
      return assertNeverCarrier(persona.authKind)
  }
}

/** Persona headers with the carrier's credential header replaced by `token` (case-insensitive header match). */
export function withCarrierCredential(
  headers: Record<string, string>,
  carrier: AdoptablePersonaCarrier,
  token: string,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers))
    if (k.toLowerCase() !== carrier.header.toLowerCase()) out[k] = v
  out[carrier.header] = carrier.bearer ? `Bearer ${token}` : token
  return out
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
const CHAR_CLASSES = [/[a-z]/, /[A-Z]/, /\d/, /[-_]/, /[+/=]/, /[.~]/]
/** Shannon entropy floor (bits per character) of a rotated high-entropy credential. */
const MIN_CREDENTIAL_BITS_PER_CHAR = 3

const charClassMask = (v: string): number =>
  CHAR_CLASSES.reduce((m, re, i) => (re.test(v) ? m | (1 << i) : m), 0)
function bitsPerChar(v: string): number {
  const freq = new Map<string, number>()
  for (const ch of v) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let bits = 0
  for (const n of freq.values()) bits -= (n / v.length) * Math.log2(n / v.length)
  return bits
}

/**
 * Rotated-credential candidates in a persona mutation response (the shared ephemeral-token extraction), kept only when
 * structurally shaped like the persona's live credential: JWT <-> JWT, else an alphabet within the live credential's
 * character classes and a length within 2x — plus a high-entropy floor. Never keyed on field names.
 */
function rotatedCredentialCandidates(
  headers: Record<string, string>,
  body: string,
  mediaType: string,
  current: string,
): string[] {
  const liveJwt = JWT_SHAPE_RE.test(current)
  const liveMask = charClassMask(current)
  return extractCandidateEphemeralTokens(headers, body, mediaType).filter(
    token =>
      token !== current &&
      bitsPerChar(token) >= MIN_CREDENTIAL_BITS_PER_CHAR &&
      (liveJwt
        ? JWT_SHAPE_RE.test(token)
        : !JWT_SHAPE_RE.test(token) &&
          (charClassMask(token) & ~liveMask) === 0 &&
          token.length * 2 >= current.length &&
          token.length <= current.length * 2),
  )
}

/**
 * Rotation-escrow candidates for a carrier: only a header carrier escrows in-band rotations. A cookie carrier's
 * rotation travels as `Set-Cookie` into the broker session jar (the jar is its custody), and a bundle session is
 * never adopted from a single secret.
 */
export function carrierRotationCandidates(
  carrier: PersonaCredentialCarrier,
  response: {
    readonly headers: Record<string, string>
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
