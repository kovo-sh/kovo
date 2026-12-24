/**
 * The Google and Microsoft shapes of Kovo's fake sign-in provider: which path of which real host is which endpoint, the
 * claims an account carries at each provider, and the discovery and profile documents. Data and pure functions only;
 * `lab-idp.ts` serves them over {@link MockOidcProvider}, which owns every credential check and serves the plain OpenID
 * Connect issuer's own paths.
 *
 * Paths and fields follow the providers' published discovery documents and what the common client libraries hard-code
 * (Google: `/o/oauth2/auth`, `/oauth2/v4/token`, `/oauth2/v2/userinfo`, `/userinfo/v2/me` and every `tokeninfo` version
 * beside the documented ones).
 */
import { createHash } from 'node:crypto'
import { roleGroupClaims } from '../../../domain/lab-idp-claims.ts'
import type { LabClaimNames } from '../../../domain/lab-idp-claims.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_IDP_ORIGINS } from '../../core/auth/lab-idp-challenge.ts'
import type { OidcCheckedToken, OidcClaims } from './ext-mock-oidc.ts'
import type { LabIdpAccount, LabIdpProviderConfig, LabIdpVendorConfig } from './lab-idp-config.ts'

/** Google's token-check answers: the legacy v1 and v2 names, or the claim names of v3 and `oauth2.googleapis.com`. */
type GoogleTokenInfoVersion = 'v1' | 'v2' | 'v3'

export type LabIdpEndpoint =
  | { readonly kind: 'discovery'; readonly issuer: string; readonly tenant: string }
  | { readonly kind: 'authorize' }
  | { readonly kind: 'token' }
  | { readonly kind: 'jwks' }
  | { readonly kind: 'pem_keys' }
  | { readonly kind: 'tokeninfo'; readonly version: GoogleTokenInfoVersion }
  | { readonly kind: 'userinfo'; readonly profile: 'openid' | 'google_v2' | 'graph_me' }

const GOOGLE_ISSUER = LAB_IDP_ORIGINS.google
const MICROSOFT_LOGIN = LAB_IDP_ORIGINS.microsoft

/** The `iss` of every token the provider signs. */
export function labIdpIssuer(provider: LabIdpVendorConfig): string {
  switch (provider.kind) {
    case 'google':
      return GOOGLE_ISSUER
    case 'microsoft':
      return `${MICROSOFT_LOGIN}/${provider.tenantId}/v2.0`
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

const userinfo = (profile: 'openid' | 'google_v2' | 'graph_me'): LabIdpEndpoint => ({
  kind: 'userinfo',
  profile,
})

/** `at`: host and path. */
function googleEndpoint(at: string): LabIdpEndpoint | null {
  switch (at) {
    case 'accounts.google.com/.well-known/openid-configuration':
      return { kind: 'discovery', issuer: GOOGLE_ISSUER, tenant: '' }
    case 'accounts.google.com/o/oauth2/v2/auth':
    case 'accounts.google.com/o/oauth2/auth':
      return { kind: 'authorize' }
    case 'oauth2.googleapis.com/token':
    case 'www.googleapis.com/oauth2/v4/token':
      return { kind: 'token' }
    case 'www.googleapis.com/oauth2/v3/certs':
      return { kind: 'jwks' }
    case 'www.googleapis.com/oauth2/v1/certs':
      return { kind: 'pem_keys' }
    case 'openidconnect.googleapis.com/v1/userinfo':
    case 'www.googleapis.com/oauth2/v3/userinfo':
      return userinfo('openid')
    case 'www.googleapis.com/oauth2/v2/userinfo':
    case 'www.googleapis.com/oauth2/v1/userinfo':
    case 'www.googleapis.com/userinfo/v2/me':
      return userinfo('google_v2')
    case 'oauth2.googleapis.com/tokeninfo':
    case 'www.googleapis.com/oauth2/v3/tokeninfo':
      return { kind: 'tokeninfo', version: 'v3' }
    case 'www.googleapis.com/oauth2/v2/tokeninfo':
      return { kind: 'tokeninfo', version: 'v2' }
    case 'www.googleapis.com/oauth2/v1/tokeninfo':
      return { kind: 'tokeninfo', version: 'v1' }
    default:
      return null
  }
}

function microsoftEndpoint(tenantId: string, host: string, path: string): LabIdpEndpoint | null {
  if (host === 'graph.microsoft.com') {
    if (path === '/v1.0/me') return userinfo('graph_me')
    return path === '/oidc/userinfo' ? userinfo('openid') : null
  }
  if (host !== 'login.microsoftonline.com') return null
  const [, tenant = '', ...rest] = path.split('/')
  // An app may use one of these instead of its tenant id; both sign in work accounts.
  const alias = tenant === 'common' || tenant === 'organizations'
  if (!alias && tenant !== tenantId) return null
  switch (rest.join('/')) {
    case 'v2.0/.well-known/openid-configuration':
      // Under an alias Microsoft publishes the issuer as a template: each token names the account's own tenant.
      return {
        kind: 'discovery',
        issuer: `${MICROSOFT_LOGIN}/${alias ? '{tenantid}' : tenantId}/v2.0`,
        tenant,
      }
    case 'oauth2/v2.0/authorize':
      return { kind: 'authorize' }
    case 'oauth2/v2.0/token':
      return { kind: 'token' }
    case 'discovery/v2.0/keys':
      return { kind: 'jwks' }
    default:
      return null
  }
}

/** The endpoint a request to one of the provider's hosts is for; null when it serves none there. */
export function labIdpEndpoint(
  provider: LabIdpVendorConfig,
  host: string,
  path: string,
): LabIdpEndpoint | null {
  switch (provider.kind) {
    case 'google':
      return googleEndpoint(`${host}${path}`)
    case 'microsoft':
      return microsoftEndpoint(provider.tenantId, host, path)
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** The endpoint URLs a discovery document names. */
function endpointUrls(provider: LabIdpVendorConfig, tenant: string) {
  switch (provider.kind) {
    case 'google':
      return {
        authorization_endpoint: `${GOOGLE_ISSUER}/o/oauth2/v2/auth`,
        token_endpoint: 'https://oauth2.googleapis.com/token',
        userinfo_endpoint: 'https://openidconnect.googleapis.com/v1/userinfo',
        jwks_uri: 'https://www.googleapis.com/oauth2/v3/certs',
      }
    case 'microsoft':
      return {
        authorization_endpoint: `${MICROSOFT_LOGIN}/${tenant}/oauth2/v2.0/authorize`,
        token_endpoint: `${MICROSOFT_LOGIN}/${tenant}/oauth2/v2.0/token`,
        userinfo_endpoint: 'https://graph.microsoft.com/oidc/userinfo',
        jwks_uri: `${MICROSOFT_LOGIN}/${tenant}/discovery/v2.0/keys`,
      }
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** What each vendor's discovery document says differently; claims: the vendor's published ones the fake's tokens carry. */
function vendorCapabilities(provider: LabIdpVendorConfig) {
  const claims = ['iss', 'sub', 'aud', 'exp', 'iat', 'name', 'email']
  switch (provider.kind) {
    case 'google':
      return {
        subject_types_supported: ['public'],
        // Google grants refresh tokens by `access_type=offline`, not by a scope.
        scopes_supported: ['openid', 'email', 'profile'],
        claims_supported: [...claims, 'email_verified'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['plain', 'S256'],
      }
    case 'microsoft':
      // Microsoft accepts PKCE and refresh tokens but its document names neither; libraries that ask it see none.
      return {
        subject_types_supported: ['pairwise'],
        scopes_supported: ['openid', 'email', 'profile', 'offline_access'],
        claims_supported: [...claims, 'auth_time', 'nonce', 'preferred_username', 'tid', 'ver'],
      }
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** `scripts/idp-shape-drift.mts` compares this document with the vendor's live one. */
export function labIdpDiscovery(
  provider: LabIdpVendorConfig,
  at: Extract<LabIdpEndpoint, { kind: 'discovery' }>,
): Record<string, unknown> {
  return {
    issuer: at.issuer,
    ...endpointUrls(provider, at.tenant),
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
    ...vendorCapabilities(provider),
  }
}

const digest = (...parts: string[]): string =>
  createHash('sha256').update(parts.join('\0')).digest('hex')

/** A stable GUID for one account of one tenant (`oid`), so an app keeps its account link across lab boots. */
function stableGuid(...parts: string[]): string {
  const h = digest(...parts)
  const variant = ((Number.parseInt(h.slice(16, 17), 16) & 0x3) | 0x8).toString(16)
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`
}

/** The account's stable subject and claims at one provider, as that provider's ID token carries them. */
export function labIdpSubject(
  provider: LabIdpProviderConfig,
  account: LabIdpAccount,
  names: LabClaimNames,
): { sub: string; claims: OidcClaims } {
  const { email, name } = account
  switch (provider.kind) {
    case 'google':
      // Google sends no role or group claims.
      return {
        sub: `1${BigInt(`0x${digest('google', email)}`)
          .toString()
          .padStart(20, '0')
          .slice(0, 20)}`,
        claims: {
          email,
          email_verified: true,
          name,
          ...(account.hd === null ? {} : { hd: account.hd }),
        },
      }
    case 'microsoft': {
      const { tenantId } = provider
      return {
        sub: Buffer.from(
          digest('microsoft', tenantId, provider.client.clientId, email),
          'hex',
        ).toString('base64url'),
        claims: {
          ver: '2.0',
          tid: tenantId,
          oid: stableGuid(tenantId, email),
          name,
          preferred_username: email,
          email,
          ...roleGroupClaims(account, names),
        },
      }
    }
    case 'oidc':
      return {
        sub: digest('oidc', email).slice(0, 32),
        claims: {
          email,
          email_verified: true,
          name,
          preferred_username: email,
          ...roleGroupClaims(account, names),
        },
      }
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** The provider's userinfo answer in the shape of the endpoint the app called. */
export function labIdpProfile(
  profile: 'openid' | 'google_v2' | 'graph_me',
  claims: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  switch (profile) {
    case 'openid':
      return { ...claims }
    case 'google_v2': {
      const { sub, email_verified: verified, ...rest } = claims
      return { id: sub, verified_email: verified, ...rest }
    }
    case 'graph_me': {
      const [givenName = '', ...surname] = String(claims['name']).split(' ')
      return {
        '@odata.context': 'https://graph.microsoft.com/v1.0/$metadata#users/$entity',
        id: claims['oid'],
        displayName: claims['name'],
        givenName,
        surname: surname.join(' '),
        mail: claims['email'],
        userPrincipalName: claims['preferred_username'],
        businessPhones: [],
        jobTitle: null,
        mobilePhone: null,
        officeLocation: null,
        preferredLanguage: null,
      }
    }
    default:
      return assertNever(profile, 'labIdpProfile')
  }
}

const EMAIL_SCOPE = 'https://www.googleapis.com/auth/userinfo.email'

/** Google reports the short OpenID scopes under their full names. */
function googleScope(asked: string): string {
  switch (asked) {
    case 'email':
      return EMAIL_SCOPE
    case 'profile':
      return 'https://www.googleapis.com/auth/userinfo.profile'
    default:
      return asked
  }
}

/** Google's `tokeninfo` answer for a token the provider has checked: v3 writes every value as text, v1 and v2 do not. */
export function googleTokenInfo(
  version: GoogleTokenInfoVersion,
  { kind, header, payload, subject }: OidcCheckedToken,
  nowMs: number,
): Record<string, unknown> {
  const { sub, aud, exp } = payload
  const expiresIn = exp - Math.floor(nowMs / 1000)
  const scopes = String(payload['scope'] ?? '')
    .split(' ')
    .map(googleScope)
  const sharesEmail = kind === 'id_token' || scopes.includes(EMAIL_SCOPE)
  const { email, email_verified: verified } = subject
  switch (version) {
    case 'v3': {
      const says =
        kind === 'id_token'
          ? { ...payload, alg: header['alg'], kid: header['kid'], typ: header['typ'] }
          : {
              aud,
              sub,
              scope: scopes.join(' '),
              exp,
              expires_in: expiresIn,
              ...(sharesEmail ? { email, email_verified: verified } : {}),
              access_type: 'online',
            }
      const text = Object.entries(says).map(([name, value]) => [name, String(value)])
      return { azp: aud, ...Object.fromEntries(text) }
    }
    case 'v1':
    case 'v2': {
      const nonce = payload['nonce']
      return {
        issued_to: aud,
        audience: aud,
        user_id: sub,
        ...(kind === 'access_token' ? { scope: scopes.join(' ') } : {}),
        expires_in: expiresIn,
        ...(sharesEmail ? { email, verified_email: verified } : {}),
        ...(kind === 'access_token' ? { access_type: 'online' } : {}),
        // Only v1 describes who issued an ID token, and it has both names of the verified flag.
        ...(kind === 'id_token' && version === 'v1'
          ? {
              email_verified: verified,
              issuer: payload['iss'],
              issued_at: payload['iat'],
              ...(nonce === undefined ? {} : { nonce }),
            }
          : {}),
      }
    }
    default:
      return assertNever(version, 'googleTokenInfo')
  }
}
