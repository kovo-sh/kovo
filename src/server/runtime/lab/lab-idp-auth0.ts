/**
 * The Auth0 shape of Kovo's fake sign-in provider: its addresses, what a sign-in request may ask, and what its tokens say.
 * Data and pure functions only; `lab-idp.ts` serves them over `MockOidcProvider`, which owns every credential check.
 *
 * Where an Auth0 tenant differs from the plain issuer (https://auth0.com/docs, read on 2026-12-30):
 *   - the access token is for the API that `audience` names, and holds only rights of that API: with role-based access
 *     control only those the account has, and then all of these as `permissions` too;
 *   - without an API it is a text only the tenant can read, good for its own `/userinfo`;
 *   - the ID token holds what `profile` and `email` ask for, and no role unless the tenant's own code adds one;
 *   - a refresh token comes only with `offline_access`, and a renewal answers without a new one;
 *   - an account may sign in to an organization it is a member of (`lab-idp-auth0-organizations.ts`).
 * What no public source settles is refused.
 */
import { createHash } from 'node:crypto'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import type { OidcClaims } from './ext-mock-oidc.ts'
import { grantedScope, hasScope, OPENID_SCOPES } from './ext-oidc-tokens.ts'
import type { OidcRequestCheck, OidcRules } from './ext-oidc-tokens.ts'
import {
  admitToOrganization,
  askedOrganization,
  organizationClaims,
} from './lab-idp-auth0-organizations.ts'
import type { LabIdpAccount, LabIdpAuth0Config } from './lab-idp-config.ts'

/** Every address the tenant has in the lab. */
export const AUTH0_PATHS = Object.freeze({
  discovery: '/.well-known/openid-configuration',
  jwks: '/.well-known/jwks.json',
  authorize: '/authorize',
  token: '/oauth/token',
  userinfo: '/userinfo',
})

// kovo-cap: physical:AUTH0_ACCESS_TOKEN_LIFETIME (Auth0's own default, an OAuth 2.0 token wire field)
const AUTH0_ACCESS_TOKEN_LIFETIME_SEC = 86_400
// kovo-cap: physical:AUTH0_ID_TOKEN_LIFETIME (Auth0's own default, the `exp` of its ID tokens)
const AUTH0_ID_TOKEN_LIFETIME_SEC = 36_000

/** With the slash: Auth0's libraries compare the text of `iss`. */
export const auth0Issuer = ({ domain }: LabIdpAuth0Config): string => `https://${domain}/`

/** `path`: one of {@link AUTH0_PATHS}. */
export const auth0Url = ({ domain }: LabIdpAuth0Config, path: string): string =>
  `https://${domain}${path}`

const digest = (...parts: string[]): string =>
  createHash('sha256').update(parts.join('\0')).digest('hex')

const settingsOf = ({ accounts }: LabIdpAuth0Config, email: string) => {
  const own = accounts.find(a => a.email === email)
  if (own === undefined) throw new Error('lab Auth0: an account has no settings of its own')
  return own
}

/** The user id: the one the lab file gives, else one that follows from the address. */
const subjectOf = (provider: LabIdpAuth0Config, email: string): string =>
  settingsOf(provider, email).id ?? `auth0|${digest('auth0', email).slice(0, 24)}`

/** The account's user id and every claim it can have; {@link auth0Rules} picks what a token holds. */
export function auth0Subject(
  provider: LabIdpAuth0Config,
  account: LabIdpAccount,
): { sub: string; claims: OidcClaims } {
  const { email, name, roles, groups } = account
  const { claimNames } = provider
  const custom = [
    [claimNames.roles, roles],
    [claimNames.groups, groups],
  ] as const
  const [nickname = email] = email.split('@')
  // Auth0 gives an account without a picture one of Gravatar's, which falls back to its first two letters.
  // kovo-cap: render:the picture shows two letters
  const letters = encodeURIComponent(`https://cdn.auth0.com/avatars/${nickname.slice(0, 2)}.png`)
  const avatar = `https://s.gravatar.com/avatar/${digest(email).slice(0, 32)}`
  return {
    sub: subjectOf(provider, email),
    claims: {
      name,
      nickname,
      picture: `${avatar}?s=480&r=pg&d=${letters}`,
      email,
      email_verified: settingsOf(provider, email).emailVerified,
      ...Object.fromEntries(
        custom.flatMap(([claim, values]) =>
          claim === null || values.length === 0 ? [] : [[claim, [...values]]],
        ),
      ),
    },
  }
}

type Claims = Readonly<Record<string, unknown>>

/**
 * What the tenant's own code adds to the account's claims: Auth0's example puts the role claim in the ID token and in the
 * access token.
 */
function customClaims(subject: Claims): Claims {
  const { name: _n, nickname: _k, picture: _p, email: _e, email_verified: _v, ...custom } = subject
  return custom
}

/** The account as the rights of `scope` show it. `iat`: Auth0 updates the profile at every sign-in. */
function shownClaims(subject: Claims, scope: string, iat: number): Claims {
  const { name, nickname, picture, email, email_verified } = subject
  const updated_at = new Date(iat * 1000).toISOString()
  return {
    ...(hasScope(scope, 'profile') ? { name, nickname, picture, updated_at } : {}),
    ...(hasScope(scope, 'email') ? { email, email_verified } : {}),
    ...customClaims(subject),
  }
}

/** Parameters that would change who signs in or how the request is read, and that the lab's tenant does not have. */
type AbsentParameter =
  | 'invitation'
  | 'request'
  | 'request_uri'
  | 'resource'
  | 'acr_values'
  | 'authorization_details'
  | 'dpop_jkt'
const NOT_IN_THE_LAB: readonly AbsentParameter[] = [
  'invitation',
  'request',
  'request_uri',
  'resource',
  'acr_values',
  'authorization_details',
  'dpop_jkt',
]

/** `connection`, `screen_hint` and `ui_locales` choose what the hosted page shows, so they change nothing here. */
function checkAuth0Request(
  provider: LabIdpAuth0Config,
  asked: URLSearchParams,
  isPublic: boolean,
): OidcRequestCheck {
  const { apis, defaultAudience } = provider
  const refused = (error: string, description: string): OidcRequestCheck => {
    return { kind: 'refused', error, description }
  }
  const names = [...asked.keys()]
  if (new Set(names).size !== names.length)
    return refused('invalid_request', 'a parameter is there twice')
  const lacking = NOT_IN_THE_LAB.find(name => asked.has(name))
  if (lacking !== undefined)
    return refused('invalid_request', `the lab's Auth0 does not have ${lacking}`)
  if (asked.has('organization') && provider.organizations.length === 0)
    return refused('invalid_request', 'signIn.auth0 in .kovo/lab.json turns no organizations on')
  const challenge = asked.get('code_challenge')
  const method = asked.get('code_challenge_method')
  if ((challenge !== null || method !== null) && (!challenge || method !== 'S256'))
    return refused('invalid_request', 'code_challenge needs code_challenge_method S256')
  if (challenge === null && isPublic)
    return refused('invalid_request', 'a public client needs a code_challenge')
  // An empty one counts as none, as Auth0's documents say.
  const audience = asked.get('audience') || defaultAudience
  if (audience !== null && !apis.some(api => api.audience === audience))
    return refused('access_denied', 'the audience is no API of signIn.auth0.apis in .kovo/lab.json')
  const organization = askedOrganization(provider, asked)
  if (organization.kind === 'not_taken')
    return refused('invalid_request', 'this client does not take the parameter organization')
  return { kind: 'asks', audience, organization, scope: asked.get('scope') ?? '' }
}

export function auth0Rules(provider: LabIdpAuth0Config): OidcRules {
  const { apis, accounts } = provider
  const userinfo = auth0Url(provider, AUTH0_PATHS.userinfo)
  const permissionsOf = new Map(
    accounts.map(({ email, permissions }) => [subjectOf(provider, email), permissions]),
  )
  const memberOf = new Map(
    accounts.map(({ email, organizations }) => [subjectOf(provider, email), organizations]),
  )
  return {
    scopes: OPENID_SCOPES,
    checkRequest: (asked, isPublic) => checkAuth0Request(provider, asked, isPublic),
    admission: (sub, asked) => admitToOrganization(provider, memberOf.get(sub) ?? [], asked),
    renewedScope: (given, form) => {
      const audience = form.get('audience')
      if (audience && audience !== given.audience) return null
      const asked = form.get('scope')
      return asked ? grantedScope(asked, { scopes: given.scope.split(' ') }) : given.scope
    },
    plan: ({ clientId, sub, audience, organization, scope: asked }, { iat, subject }) => {
      const api = apis.find(a => a.audience === audience)
      if (audience !== null && api === undefined) return null
      const has = permissionsOf.get(sub) ?? []
      const assigned = api?.permissions.filter(right => has.includes(right)) ?? []
      const rights = api?.rbac === true ? assigned : (api?.permissions ?? [])
      const scope = grantedScope(asked, { scopes: [...OPENID_SCOPES, ...rights] })
      const signsIn = hasScope(scope, 'openid')
      const lifetimeSec = AUTH0_ACCESS_TOKEN_LIFETIME_SEC
      const ofOrganization = organizationClaims(provider, organization)
      const claims = { scope, azp: clientId, ...ofOrganization }
      return {
        scope,
        accessToken:
          api === undefined
            ? { kind: 'sealed', lifetimeSec, claims }
            : {
                kind: 'signed',
                lifetimeSec,
                claims: {
                  ...customClaims(subject),
                  aud: signsIn ? [api.audience, userinfo] : api.audience,
                  ...claims,
                  ...(api.rbac ? { permissions: assigned } : {}),
                },
              },
        idToken: signsIn
          ? {
              lifetimeSec: AUTH0_ID_TOKEN_LIFETIME_SEC,
              claims: { ...shownClaims(subject, scope, iat), ...ofOrganization },
            }
          : null,
        refreshToken: hasScope(scope, 'offline_access') ? 'once' : 'never',
      }
    },
    profile: (subject, { scope, iat }) =>
      typeof scope === 'string' && typeof iat === 'number' && hasScope(scope, 'openid')
        ? shownClaims(subject, scope, iat)
        : null,
  }
}

const isJson = ({ headers }: ExtHttpRequest): boolean => {
  const type = headers.find(([name]) => name.toLowerCase() === 'content-type')?.[1] ?? ''
  return type.split(';')[0]?.trim().toLowerCase() === 'application/json'
}

/** Auth0's token address takes JSON too: the same request as a form; null when the JSON is not one of plain texts. */
export function auth0TokenRequest(req: ExtHttpRequest): ExtHttpRequest | null {
  if (!isJson(req)) return req
  let body: unknown
  try {
    body = JSON.parse(req.body.toString('utf8'))
  } catch {
    // The caller answers 400: nothing in the body can be read.
    return null
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return null
  const fields = Object.entries(body)
  if (!fields.every((field): field is [string, string] => typeof field[1] === 'string')) return null
  return { ...req, body: Buffer.from(new URLSearchParams(fields).toString()) }
}

/**
 * The log line of a request the tenant did not do: its method, path and OAuth error code, never its query, headers or body.
 * Null when it did.
 */
export function auth0Refusal(
  { method, path }: { method: string; path: string },
  { status, headers, body }: ExtHttpReply,
): string | null {
  const at = `Auth0 stand-in: ${method} ${path}`
  if (status === 404) return `${at} is not in the lab (404)`
  const header = (name: string) => headers.find(([key]) => key === name)?.[1]
  const location = header('location')
  const error =
    location !== undefined
      ? new URL(location, 'https://lab.invalid').searchParams.get('error')
      : status >= 400 && header('content-type') === 'application/json'
        ? String((JSON.parse(body) as { error?: unknown }).error)
        : null
  if (error === null && status < 400) return null
  return `${at} refused (${[status, error].filter(v => v !== null).join(' ')})`
}
