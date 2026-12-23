/**
 * The Google, Microsoft and plain OpenID Connect shapes of Kovo's fake sign-in provider: which path of which real host
 * is which endpoint, the claims an account carries there, and the discovery and profile documents. Data and pure
 * functions only; `lab-idp.ts` serves them over {@link MockOidcProvider}, which owns every credential check.
 *
 * Paths and fields follow the providers' published discovery documents and what the common client libraries hard-code
 * (Google: `/o/oauth2/auth`, `/oauth2/v4/token` and `/oauth2/v2/userinfo` beside the documented ones).
 */
import { createHash } from 'node:crypto'
import { roleGroupClaims } from '../../../domain/lab-idp-claims.ts'
import type { LabClaimNames } from '../../../domain/lab-idp-claims.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { OidcClaims } from './ext-mock-oidc.ts'
import type { LabIdpAccount, LabIdpProviderConfig } from './lab-idp-config.ts'

export type LabIdpEndpoint =
  | { readonly kind: 'discovery'; readonly issuer: string; readonly tenant: string }
  | { readonly kind: 'authorize' }
  | { readonly kind: 'token' }
  | { readonly kind: 'jwks' }
  | { readonly kind: 'pem_keys' }
  | { readonly kind: 'userinfo'; readonly profile: 'openid' | 'google_v2' | 'graph_me' }

const GOOGLE_ISSUER = 'https://accounts.google.com'
const MICROSOFT_LOGIN = 'https://login.microsoftonline.com'
/** Plain OpenID Connect issuer of a lab: a name only the lab's gate knows (`.test` is reserved, RFC 6761). */
const OIDC_ISSUER = 'https://mock-idp.test'
/** Tenant aliases a Microsoft app may use instead of its tenant id; both sign in work accounts. */
const MICROSOFT_ALIASES: readonly string[] = ['common', 'organizations']

/** The `iss` of every token the provider signs. */
export function labIdpIssuer(provider: LabIdpProviderConfig): string {
  switch (provider.kind) {
    case 'google':
      return GOOGLE_ISSUER
    case 'microsoft':
      return `${MICROSOFT_LOGIN}/${provider.tenantId}/v2.0`
    case 'oidc':
      return OIDC_ISSUER
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

const userinfo = (profile: 'openid' | 'google_v2' | 'graph_me'): LabIdpEndpoint => ({
  kind: 'userinfo',
  profile,
})

const GOOGLE_ENDPOINTS: ReadonlyMap<string, LabIdpEndpoint> = new Map<string, LabIdpEndpoint>([
  [
    'accounts.google.com/.well-known/openid-configuration',
    { kind: 'discovery', issuer: GOOGLE_ISSUER, tenant: '' },
  ],
  ['accounts.google.com/o/oauth2/v2/auth', { kind: 'authorize' }],
  ['accounts.google.com/o/oauth2/auth', { kind: 'authorize' }],
  ['oauth2.googleapis.com/token', { kind: 'token' }],
  ['www.googleapis.com/oauth2/v4/token', { kind: 'token' }],
  ['www.googleapis.com/oauth2/v3/certs', { kind: 'jwks' }],
  ['www.googleapis.com/oauth2/v1/certs', { kind: 'pem_keys' }],
  ['openidconnect.googleapis.com/v1/userinfo', userinfo('openid')],
  ['www.googleapis.com/oauth2/v3/userinfo', userinfo('openid')],
  ['www.googleapis.com/oauth2/v2/userinfo', userinfo('google_v2')],
  ['www.googleapis.com/oauth2/v1/userinfo', userinfo('google_v2')],
])

const OIDC_ENDPOINTS: ReadonlyMap<string, LabIdpEndpoint> = new Map<string, LabIdpEndpoint>([
  [
    'mock-idp.test/.well-known/openid-configuration',
    { kind: 'discovery', issuer: OIDC_ISSUER, tenant: '' },
  ],
  ['mock-idp.test/authorize', { kind: 'authorize' }],
  ['mock-idp.test/token', { kind: 'token' }],
  ['mock-idp.test/jwks.json', { kind: 'jwks' }],
  ['mock-idp.test/userinfo', userinfo('openid')],
])

function microsoftEndpoint(tenantId: string, host: string, path: string): LabIdpEndpoint | null {
  if (host === 'graph.microsoft.com') {
    if (path === '/v1.0/me') return userinfo('graph_me')
    return path === '/oidc/userinfo' ? userinfo('openid') : null
  }
  if (host !== 'login.microsoftonline.com') return null
  const [, tenant = '', ...rest] = path.split('/')
  const alias = MICROSOFT_ALIASES.includes(tenant)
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
  provider: LabIdpProviderConfig,
  host: string,
  path: string,
): LabIdpEndpoint | null {
  switch (provider.kind) {
    case 'google':
      return GOOGLE_ENDPOINTS.get(`${host}${path}`) ?? null
    case 'microsoft':
      return microsoftEndpoint(provider.tenantId, host, path)
    case 'oidc':
      return OIDC_ENDPOINTS.get(`${host}${path}`) ?? null
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

/** The endpoint URLs a discovery document names. */
function endpointUrls(provider: LabIdpProviderConfig, tenant: string) {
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
    case 'oidc':
      return {
        authorization_endpoint: `${OIDC_ISSUER}/authorize`,
        token_endpoint: `${OIDC_ISSUER}/token`,
        userinfo_endpoint: `${OIDC_ISSUER}/userinfo`,
        jwks_uri: `${OIDC_ISSUER}/jwks.json`,
      }
    default:
      return assertNever(provider, 'LabIdpProviderConfig')
  }
}

export function labIdpDiscovery(
  provider: LabIdpProviderConfig,
  at: Extract<LabIdpEndpoint, { kind: 'discovery' }>,
): Record<string, unknown> {
  return {
    issuer: at.issuer,
    ...endpointUrls(provider, at.tenant),
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: [provider.kind === 'microsoft' ? 'pairwise' : 'public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
    code_challenge_methods_supported: ['plain', 'S256'],
    scopes_supported: ['openid', 'email', 'profile', 'offline_access'],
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
