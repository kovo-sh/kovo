/**
 * The two kinds of token {@link MockOidcProvider} signs, and how it reads one of its own back. An ID token is for the app
 * that asked (`aud`: its client id). An access token is for an API (`aud`: RFC 9068 section 3) and says in `client_id`
 * which app it was given to (RFC 9068 section 2.2). Only access tokens have that text, also those signed before an update,
 * so it tells the kinds apart; Auth0 calls it `azp`. Pure: no key, code or token is kept or logged here.
 *
 * What the tokens of one provider say beyond that, and what it asks of a sign-in request, are its {@link OidcRules}.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, verify } from 'node:crypto'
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
export const grantedScope = (asked: string, { scopes }: Pick<OidcAccess, 'scopes'>): string =>
  asked
    .split(' ')
    .filter(scope => scopes.includes(scope))
    .join(' ')

/** Whether a `scope` value holds the right. */
export const hasScope = (scope: string, right: string): boolean => scope.split(' ').includes(right)

type Claims = Readonly<Record<string, unknown>>

/**
 * What a sign-in request says about an organization, a part of the provider's own with its members: nothing, its number or name,
 * nothing though the app needs one (`first`: the account's first), or `ticket`, the secret of an invitation to it.
 */
export type OidcOrganizationAsk =
  | { readonly kind: 'none' }
  | { readonly kind: 'first' }
  | { readonly kind: 'named'; readonly named: string }
  | {
      readonly kind: 'invited'
      readonly named: string
      readonly ticket: string
      readonly clientId: string
    }

/** Whether an account may sign in as asked. `organization`: the number of the one it signs in to; null for none. */
export type OidcAdmission =
  | { readonly kind: 'admitted'; readonly organization: string | null }
  | { readonly kind: 'no_member' }
  /** The invitation is not for this account and app, or not good any more. */
  | { readonly kind: 'not_invited' }
  /** An administrator of the tenant shut the account out. */
  | { readonly kind: 'blocked' }

/**
 * What an app was given. `audience`: the API its sign-in request named; null when it named none. `organization`: the number of the one
 * the account signed in to, or null. `session`: the number of the sign-in, which stays the same in its renewals; null when the provider
 * gives it none.
 */
export interface OidcGranted {
  readonly clientId: string
  readonly sub: string
  readonly audience: string | null
  readonly organization: string | null
  readonly session: string | null
  readonly scope: string
}

/** What a sign-in request asks for, or the error that goes back to the app. */
export type OidcRequestCheck =
  | {
      readonly kind: 'asks'
      readonly audience: string | null
      readonly organization: OidcOrganizationAsk
      readonly scope: string
    }
  | { readonly kind: 'refused'; readonly error: string; readonly description: string }

/** The answer of the token endpoint to one grant, before anything is signed. */
export interface OidcTokenPlan {
  /** The rights given. */
  readonly scope: string
  /** `sealed`: a text only the provider itself can read, for its own userinfo address. */
  readonly accessToken: {
    readonly kind: 'signed' | 'sealed'
    readonly lifetimeSec: number
    readonly claims: Claims
  }
  /** Null: the app did not ask to sign somebody in (`openid`). */
  readonly idToken: { readonly lifetimeSec: number; readonly claims: Claims } | null
  /** Which answers hold a refresh token: every one, only the one to a code, or none. */
  readonly refreshToken: 'always' | 'once' | 'never'
}

/** What a client gets for itself, without a user (`grant_type=client_credentials`): a signed access token, or an error. */
export type OidcServerGrant =
  | {
      readonly kind: 'issues'
      /** Stands for the client itself, so it is no account's. */
      readonly sub: string
      readonly scope: string
      readonly lifetimeSec: number
      readonly claims: Claims
    }
  | {
      readonly kind: 'refused'
      readonly status: number
      readonly error: string
      readonly description: string
    }

/** How one provider differs from the others: functions of the lab's settings, and of the accounts where an app may change them. */
export interface OidcRules {
  /** What its discovery document lists as `scopes_supported`. */
  readonly scopes: readonly string[]
  /** Whether it answers in a form that posts itself to the app, and so gives an ID token without a code (`ext-oidc-response.ts`). */
  readonly takesForms: boolean
  /** Reads a sign-in request whose client and return address are known already. `needsPkce`: nothing else would prove who redeems the code. */
  checkRequest(asked: URLSearchParams, needsPkce: boolean): OidcRequestCheck
  /** What the account says of itself now; null: there is none. `registered`: its claims in the provider's own list, or null. */
  account(sub: string, registered: Claims | null): Claims | null
  /** Asked for a client that has proved itself; one without a secret is asked for too. */
  serverGrant(clientId: string, form: URLSearchParams): OidcServerGrant
  /** The number of a new sign-in, no other one's; null when no token says one. */
  newSession(): string | null
  /**
   * Asked once the account has proved itself, and again at every token it gets: a code or a renewal ends with the membership. An
   * invitation is used up here, and only a sign-in request has one.
   */
  admission(sub: string, asked: OidcOrganizationAsk): OidcAdmission
  /** The rights a renewal asks for, never more than `given`; null when it asks for another API. */
  renewedScope(given: OidcGranted, form: URLSearchParams): string | null
  /**
   * Null when the lab no longer has what the grant is for. `subject`: the account's registered claims; `lifetimeSec`: the
   * provider's own setting; `jti`: a fresh id for the access token.
   */
  plan(
    grant: OidcGranted,
    at: {
      readonly iat: number
      readonly lifetimeSec: number
      readonly jti: string
      readonly subject: Claims
    },
  ): OidcTokenPlan | null
  /** What userinfo says of an account to the holder of the access token `payload`; null refuses it. */
  profile(subject: Claims, payload: Claims): Claims | null
}

/** The rules of the plain issuer, Google and Microsoft: one audience and one list of rights for every sign-in. */
export function plainOidcRules(access: OidcAccess, takesForms: boolean): OidcRules {
  const { audience, scopes } = access
  return {
    scopes,
    takesForms,
    checkRequest: asked => ({
      kind: 'asks',
      audience: null,
      organization: { kind: 'none' },
      scope: asked.get('scope') ?? 'openid',
    }),
    account: (_sub, registered) => registered,
    serverGrant: () => ({
      kind: 'refused',
      status: 400,
      error: 'unsupported_grant_type',
      description: 'grant_type client_credentials is not supported',
    }),
    newSession: () => null,
    admission: () => ({ kind: 'admitted', organization: null }),
    renewedScope: given => given.scope,
    plan: ({ clientId, scope: asked }, { lifetimeSec, jti, subject }) => {
      const scope = grantedScope(asked, access)
      // One audience as text, as providers send it (RFC 7519 section 4.1.3 allows both forms).
      const aud = audience.length === 1 ? audience[0] : audience
      const claims = { aud, scope, client_id: clientId, jti }
      return {
        scope,
        accessToken: { kind: 'signed', lifetimeSec, claims },
        idToken: hasScope(scope, 'openid') ? { lifetimeSec, claims: subject } : null,
        refreshToken: 'always',
      }
    },
    profile: subject => subject,
  }
}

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
  return header.success ? readClaims(header.data, decodeSegment(body), signer) : null
}

/** What an authentic token says, when it is from this issuer and still live. */
function readClaims(
  header: Claims,
  body: unknown,
  { issuer, nowMs }: Pick<OidcSigner, 'issuer' | 'nowMs'>,
): OidcVerifiedToken | null {
  const common = z.looseObject({ iss: z.literal(issuer), sub: z.string(), exp: z.number() })
  const claims = common.safeParse(body)
  if (!claims.success || claims.data.exp * 1000 <= nowMs) return null
  const checked = { header, payload: claims.data }
  const { client_id: named, azp, aud } = claims.data
  const givenTo = named ?? azp
  if (typeof givenTo === 'string') return { kind: 'access_token', clientId: givenTo, ...checked }
  return typeof aud === 'string' ? { kind: 'id_token', clientId: aud, ...checked } : null
}

/** Decodes a signature-verified JWT segment (the provider produced it, so it is well-formed JSON). */
function decodeSegment(segment: string): unknown {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8')) as unknown
}

// kovo-cap: physical:OIDC_SEAL_KEY_BYTES (AES-256 key)
const SEAL_KEY_BYTES = 32
// kovo-cap: physical:OIDC_SEAL_IV_BYTES (GCM nonce, NIST SP 800-38D section 8.2)
const SEAL_IV_BYTES = 12
// kovo-cap: physical:OIDC_SEAL_TAG_BYTES (full GCM tag)
const SEAL_TAG_BYTES = 16

/** The key of a provider's sealed tokens. It follows from the signing key, so there is nothing more to save. */
export const sealKeyOf = (privateExponent: string): Buffer =>
  Buffer.from(
    hkdfSync('sha256', privateExponent, '', 'kovo lab sealed access token', SEAL_KEY_BYTES),
  )

/** An access token nobody but its provider can read (AES-256-GCM). It has no dot, so nothing takes it for a JWT. */
export function sealOidcToken(payload: Claims, key: Buffer): string {
  const iv = randomBytes(SEAL_IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: SEAL_TAG_BYTES })
  const sealed = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()])
  return Buffer.concat([iv, sealed, cipher.getAuthTag()]).toString('base64url')
}

/** Reads a token {@link sealOidcToken} made with this key; null for any other text, and when it is not live. */
export function openOidcToken(
  token: string,
  signer: Pick<OidcSigner, 'issuer' | 'nowMs'>,
  key: Buffer,
): OidcVerifiedToken | null {
  const raw = Buffer.from(token, 'base64url')
  // One token has one spelling: the decoder skips characters that are not base64url.
  if (raw.length <= SEAL_IV_BYTES + SEAL_TAG_BYTES || raw.toString('base64url') !== token)
    return null
  const iv = raw.subarray(0, SEAL_IV_BYTES)
  const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: SEAL_TAG_BYTES })
  decipher.setAuthTag(raw.subarray(-SEAL_TAG_BYTES))
  const opened = [decipher.update(raw.subarray(SEAL_IV_BYTES, -SEAL_TAG_BYTES))]
  try {
    opened.push(decipher.final())
  } catch {
    // The tag does not fit: this provider did not make the token, which is the answer and no fault.
    return null
  }
  return readClaims({}, JSON.parse(Buffer.concat(opened).toString('utf8')), signer)
}
