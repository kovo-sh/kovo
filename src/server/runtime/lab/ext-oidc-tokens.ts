/**
 * The two kinds of token {@link MockOidcProvider} signs, and how it reads one of its own back. An ID token is for the app
 * that asked (`aud`: its client id). An access token is for an API (`aud`: RFC 9068 section 3) and says in `client_id`
 * which app it was given to (RFC 9068 section 2.2). Only access tokens have that text, also those signed before an update,
 * so it tells the kinds apart. Pure: no key, code or token is kept or logged here.
 */
import { verify } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import { z } from 'zod'

/** Whom a provider's access tokens are for, and every right they may hold. */
export interface OidcAccess {
  readonly audience: readonly string[]
  readonly scopes: readonly string[]
}

/** The rights of OpenID Connect itself: every provider gives them when asked. */
export const OPENID_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const

/** The rights of `asked` (a `scope` value) that `access` allows, in the order asked. */
export const grantedScope = (asked: string, { scopes }: OidcAccess): string =>
  asked
    .split(' ')
    .filter(scope => scopes.includes(scope))
    .join(' ')

/** One of a provider's own live tokens, its signature checked. `clientId`: the app it was given to. */
export interface OidcVerifiedToken {
  readonly kind: 'id_token' | 'access_token'
  readonly clientId: string
  readonly header: Readonly<Record<string, unknown>>
  readonly payload: Readonly<{ sub: string; exp: number } & Record<string, unknown>>
}

/** The provider a token must come from, and the time it must still be live at. */
interface OidcSigner {
  readonly issuer: string
  readonly kid: string
  readonly publicKey: KeyObject
  readonly nowMs: number
}

/** Verifies one of the signer's own tokens (signature, kid, issuer, expiry); null when invalid. */
export function verifyOidcToken(token: string, signer: OidcSigner): OidcVerifiedToken | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const [head, body, signature] = parts as [string, string, string]
  const signed = Buffer.from(`${head}.${body}`)
  if (!verify('sha256', signed, signer.publicKey, Buffer.from(signature, 'base64url'))) return null
  const header = z
    .looseObject({ alg: z.literal('RS256'), kid: z.literal(signer.kid) })
    .safeParse(decodeSegment(head))
  const common = z.looseObject({ iss: z.literal(signer.issuer), sub: z.string(), exp: z.number() })
  const claims = common.safeParse(decodeSegment(body))
  if (!header.success || !claims.success || claims.data.exp * 1000 <= signer.nowMs) return null
  const checked = { header: header.data, payload: claims.data }
  const { client_id: givenTo, aud } = claims.data
  if (typeof givenTo === 'string') return { kind: 'access_token', clientId: givenTo, ...checked }
  return typeof aud === 'string' ? { kind: 'id_token', clientId: aud, ...checked } : null
}

/** Decodes a signature-verified JWT segment (the provider produced it, so it is well-formed JSON). */
function decodeSegment(segment: string): unknown {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as unknown
}
