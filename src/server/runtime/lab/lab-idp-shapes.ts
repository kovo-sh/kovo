/**
 * The vendor shapes of Kovo's fake sign-in provider (Auth0's own are in `lab-idp-auth0.ts`): which path of which real host is which endpoint, the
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
import type { OidcCheckedToken, OidcClaims, OidcClient } from './ext-mock-oidc.ts'
import { OPENID_SCOPES, plainOidcRules } from './ext-oidc-tokens.ts'
import type { OidcRules } from './ext-oidc-tokens.ts'
import { AUTH0_PATHS, auth0Issuer, auth0Rules, auth0Subject, auth0Url } from './lab-idp-auth0.ts'
import type { Auth0SignOutWay } from './lab-idp-auth0.ts'
import type { Auth0Directory } from './lab-idp-auth0-directory.ts'
import { AUTH0_MANAGEMENT_PATH } from './lab-idp-auth0-management.ts'
import type {
  LabIdpAccount,
  LabIdpAuth0Config,
  LabIdpProviderConfig,
  LabIdpVendorConfig,
} from './lab-idp-config.ts'

/** Google's token-check answers: the legacy v1 and v2 names, or the claim names of v3 and `oauth2.googleapis.com`. */
type GoogleTokenInfoVersion = 'v1' | 'v2' | 'v3'

export type LabIdpEndpoint =
  | { readonly kind: 'discovery'; readonly issuer: string; readonly tenant: string }
  | { readonly kind: 'authorize' }
  | { readonly kind: 'token' }
  | { readonly kind: 'jwks' }
  | { readonly kind: 'pem_keys' }
  | { readonly kind: 'tokeninfo'; readonly version: GoogleTokenInfoVersion }
  | { readonly kind: 'userinfo'; readonly profile: UserinfoProfile }
  /** The profile picture Google's `picture` claim links to; anyone may read it. */
  | { readonly kind: 'avatar' }
  /** Auth0's: ends a refresh token, and lets a browser sign out. */
  | { readonly kind: 'revoke' }
  | { readonly kind: 'management'; readonly tenant: LabIdpAuth0Config }
  | {
      readonly kind: 'sign_out'
      readonly way: Auth0SignOutWay
      readonly tenant: LabIdpAuth0Config
    }

/** Whose userinfo answer: Google's OpenID Connect one, its older v1/v2 one, Graph's two, or Auth0's. */
type UserinfoProfile = 'auth0' | 'google_openid' | 'google_v2' | 'graph_openid' | 'graph_me'

const GOOGLE_ISSUER = LAB_IDP_ORIGINS.google
const MICROSOFT_LOGIN = LAB_IDP_ORIGINS.microsoft
/** Where Google serves profile pictures; `kovo lab boot` routes the host to the fake (`SIGN_IN_PROVIDERS`). */
const GOOGLE_AVATARS = 'https://lh3.googleusercontent.com/a/'

/** The `iss` of every token the provider signs. */
export function labIdpIssuer(provider: LabIdpVendorConfig): string {
  switch (provider.kind) {
    case 'google':
      return GOOGLE_ISSUER
    case 'microsoft':
      return `${MICROSOFT_LOGIN}/${provider.tenantId}/v2.0`
    case 'auth0':
      return auth0Issuer(provider)
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

const userinfo = (profile: UserinfoProfile): LabIdpEndpoint => ({
  kind: 'userinfo',
  profile,
})

/** `at`: host and path. */
function googleEndpoint(at: string): LabIdpEndpoint | null {
  if (`https://${at}`.startsWith(GOOGLE_AVATARS)) return { kind: 'avatar' }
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
      return userinfo('google_openid')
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
    return path === '/oidc/userinfo' ? userinfo('graph_openid') : null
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

function auth0Endpoint(tenant: LabIdpAuth0Config, path: string): LabIdpEndpoint | null {
  switch (path) {
    case AUTH0_PATHS.discovery:
      return { kind: 'discovery', issuer: auth0Issuer(tenant), tenant: '' }
    case AUTH0_PATHS.jwks:
      return { kind: 'jwks' }
    case AUTH0_PATHS.authorize:
      return { kind: 'authorize' }
    case AUTH0_PATHS.token:
      return { kind: 'token' }
    case AUTH0_PATHS.userinfo:
      return userinfo('auth0')
    case AUTH0_PATHS.revoke:
      return { kind: 'revoke' }
    case AUTH0_PATHS.logout:
      return { kind: 'sign_out', way: 'v2', tenant }
    case AUTH0_PATHS.oidcLogout:
      return { kind: 'sign_out', way: 'oidc', tenant }
    default:
      return path.startsWith(AUTH0_MANAGEMENT_PATH) ? { kind: 'management', tenant } : null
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
    case 'auth0':
      return host === provider.domain ? auth0Endpoint(provider, path) : null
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
    case 'auth0':
      return {
        authorization_endpoint: auth0Url(provider, AUTH0_PATHS.authorize),
        token_endpoint: auth0Url(provider, AUTH0_PATHS.token),
        userinfo_endpoint: auth0Url(provider, AUTH0_PATHS.userinfo),
        jwks_uri: auth0Url(provider, AUTH0_PATHS.jwks),
        revocation_endpoint: auth0Url(provider, AUTH0_PATHS.revoke),
        // Every tenant since 14 November 2023 names it.
        end_session_endpoint: auth0Url(provider, AUTH0_PATHS.oidcLogout),
      }
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** What a provider's document says whose rules take forms (`OidcRules.takesForms`). */
const WITH_FORMS = {
  response_types_supported: ['code', 'id_token'],
  response_modes_supported: ['query', 'form_post'],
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
        // The tokens also carry `locale` and `hd`, which Google documents but leaves out of this list.
        claims_supported: [...claims, 'email_verified', 'given_name', 'family_name', 'picture'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['plain', 'S256'],
      }
    case 'microsoft':
      // Microsoft accepts PKCE and refresh tokens but its document names neither; libraries that ask it see none.
      return {
        ...WITH_FORMS,
        subject_types_supported: ['pairwise'],
        scopes_supported: ['openid', 'email', 'profile', 'offline_access'],
        claims_supported: [...claims, 'auth_time', 'nonce', 'preferred_username', 'tid', 'ver'],
      }
    case 'auth0':
      return {
        ...WITH_FORMS,
        subject_types_supported: ['public'],
        scopes_supported: OPENID_SCOPES,
        claims_supported: [...claims, 'auth_time', 'email_verified', 'nickname', 'picture'],
        grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: [
          'client_secret_basic',
          'client_secret_post',
          'none',
        ],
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

/**
 * The first and last name of a full one. Real accounts nearly always have both and apps rely on it, so a one-word name
 * gets a lab last name.
 */
function nameParts(name: string): { given: string; family: string } {
  const [given = '', ...rest] = name.trim().split(/\s+/)
  return { given, family: rest.join(' ') || 'Lab' }
}

/** The account's stable subject and claims at one provider, as that provider's ID token carries them. */
export function labIdpSubject(
  provider: LabIdpProviderConfig,
  account: LabIdpAccount,
  names: LabClaimNames,
): { sub: string; claims: OidcClaims } {
  const { email, name } = account
  switch (provider.kind) {
    case 'google': {
      // Every claim Google documents for `openid email profile`
      // (https://developers.google.com/identity/openid-connect/openid-connect#an-id-tokens-payload), except the optional
      // `profile` page URL, which its discovery document does not list. Google sends no role or group claims.
      const { given, family } = nameParts(name)
      return {
        sub: `1${BigInt(`0x${digest('google', email)}`)
          .toString()
          .padStart(20, '0')
          .slice(0, 20)}`,
        claims: {
          email,
          email_verified: true,
          name,
          given_name: given,
          family_name: family,
          picture: `${GOOGLE_AVATARS}${digest('google-picture', email).slice(0, 40)}=s96-c`,
          locale: 'en',
          ...(account.hd === null ? {} : { hd: account.hd }),
        },
      }
    }
    case 'microsoft': {
      // A v2.0 ID token has no given or family name and no picture unless the app registration adds optional claims:
      // https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference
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
    case 'auth0':
      return auth0Subject(provider, account)
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** The app's clients at the provider: Auth0 has several, one per app of the tenant. */
export const labIdpClients = (provider: LabIdpProviderConfig): readonly OidcClient[] =>
  provider.kind === 'auth0'
    ? provider.clients.map(
        ({
          logoutUris: _ofTheTenant,
          loginUri: _ofItsInvitations,
          organizationUsage: _ofTheRules,
          management: _ofTheRulesToo,
          webOrigins: _ofTheAnswers,
          ...client
        }) => client,
      )
    : [provider.client]

/** The word in `signIn.oidc.audience` that stands for the app's own client id. */
const AUDIENCE_CLIENT = 'client'

/**
 * What the provider's tokens say: whom access tokens are for, and the rights they may hold. Never the app's client id unless the lab file
 * asks for it: an API that checks `aud` would otherwise take an ID token too. `ownUserinfo`: the plain issuer's; `directory`: Auth0's
 * users, when an app may change them.
 */
export function labIdpRules(
  provider: LabIdpProviderConfig,
  ownUserinfo: string,
  directory: Auth0Directory | null,
  nowMs: () => number,
): OidcRules {
  switch (provider.kind) {
    case 'google':
      // An app may ask for the email and the profile by their full names, the ones Google reports.
      return plainOidcRules(
        {
          audience: [endpointUrls(provider, '').userinfo_endpoint],
          scopes: [...OPENID_SCOPES, EMAIL_SCOPE, PROFILE_SCOPE],
        },
        false,
      )
    case 'microsoft':
      return plainOidcRules(
        {
          audience: [endpointUrls(provider, provider.tenantId).userinfo_endpoint],
          scopes: OPENID_SCOPES,
        },
        true,
      )
    case 'oidc': {
      const { client, audience = [], scopes = [] } = provider
      const named = audience.map(name => (name === AUDIENCE_CLIENT ? client.clientId : name))
      return plainOidcRules(
        {
          audience: [...new Set([...named, ownUserinfo])],
          scopes: [...new Set([...OPENID_SCOPES, ...scopes])],
        },
        false,
      )
    }
    case 'auth0':
      return auth0Rules(provider, directory, nowMs)
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** The provider's userinfo answer in the shape of the endpoint the app called. */
export function labIdpProfile(
  profile: UserinfoProfile,
  claims: Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  switch (profile) {
    case 'auth0':
    case 'google_openid':
      return { ...claims }
    case 'graph_openid': {
      // All that Microsoft's userinfo can return: https://learn.microsoft.com/entra/identity-platform/userinfo
      // Its `picture` needs a Graph token and answers 404 for an account without a photo, as every lab account is.
      const { given, family } = nameParts(String(claims['name']))
      return {
        sub: claims['sub'],
        name: claims['name'],
        family_name: family,
        given_name: given,
        picture: 'https://graph.microsoft.com/v1.0/me/photo/$value',
        email: claims['email'],
      }
    }
    case 'google_v2': {
      const { sub, email_verified: verified, ...rest } = claims
      return { id: sub, verified_email: verified, ...rest }
    }
    case 'graph_me': {
      const { given, family } = nameParts(String(claims['name']))
      return {
        '@odata.context': 'https://graph.microsoft.com/v1.0/$metadata#users/$entity',
        id: claims['oid'],
        displayName: claims['name'],
        givenName: given,
        surname: family,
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

/** The one picture every lab account has: a grey head-and-shoulders outline. */
export const LAB_AVATAR_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" width="96" height="96" viewBox="0 0 96 96"><path fill="#dfe3e8" d="M0 0h96v96H0z"/>' +
  '<circle cx="48" cy="37" r="17" fill="#8a94a3"/><path fill="#8a94a3" d="M14 96a34 34 0 0 1 68 0z"/></svg>'

const EMAIL_SCOPE = 'https://www.googleapis.com/auth/userinfo.email'
const PROFILE_SCOPE = 'https://www.googleapis.com/auth/userinfo.profile'

/** Google reports the short OpenID scopes under their full names. */
function googleScope(asked: string): string {
  switch (asked) {
    case 'email':
      return EMAIL_SCOPE
    case 'profile':
      return PROFILE_SCOPE
    default:
      return asked
  }
}

/** Google's `tokeninfo` answer for a token the provider has checked: v3 writes every value as text, v1 and v2 do not. */
export function googleTokenInfo(
  version: GoogleTokenInfoVersion,
  { kind, clientId, header, payload, subject }: OidcCheckedToken,
  nowMs: number,
): Record<string, unknown> {
  const { sub, exp } = payload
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
              aud: clientId,
              sub,
              scope: scopes.join(' '),
              exp,
              expires_in: expiresIn,
              ...(sharesEmail ? { email, email_verified: verified } : {}),
              access_type: 'online',
            }
      const text = Object.entries(says).map(([name, value]) => [name, String(value)])
      return { azp: clientId, ...Object.fromEntries(text) }
    }
    case 'v1':
    case 'v2': {
      const nonce = payload['nonce']
      return {
        issued_to: clientId,
        audience: clientId,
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
