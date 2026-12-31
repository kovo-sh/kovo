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
 *   - an app may ask for the ID token alone, with a nonce and as a form (`ext-oidc-response.ts`);
 *   - it has two addresses for signing out, which lead only where the client's list allows ({@link auth0SignOut});
 *   - the ID token has the number of the sign-in (`sid`), and a renewal the same one;
 *   - an account may sign in to an organization it is a member of or invited to (`lab-idp-auth0-organizations.ts`);
 *   - the app's server gets tokens for itself, and with them reads and changes users, roles and organizations
 *     (`lab-idp-auth0-management.ts`);
 *   - a page of a listed address may read some of its answers ({@link auth0PageHeaders}).
 * What no public source settles is refused.
 */
import { randomBytes } from 'node:crypto'
import { z } from 'zod'
import { crossOriginHeaders } from '../../../../packages/cli/assets/lab-ext/cross-origin.mjs'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import type { OidcClaims } from './ext-mock-oidc.ts'
import { errorAtApp } from './ext-oidc-response.ts'
import { grantedScope, hasScope, OPENID_SCOPES } from './ext-oidc-tokens.ts'
import type { OidcRequestCheck, OidcRules } from './ext-oidc-tokens.ts'
import {
  admitToOrganization,
  askedOrganization,
  organizationClaims,
  organizationsIn,
} from './lab-idp-auth0-organizations.ts'
import type { Auth0Members } from './lab-idp-auth0-organizations.ts'
import { auth0ProfileOf, auth0UserId } from './lab-idp-auth0-directory.ts'
import type { Auth0Directory } from './lab-idp-auth0-directory.ts'
import { AUTH0_NO_CALL, auth0ServerGrant } from './lab-idp-auth0-management.ts'
import type { LabIdpAccount, LabIdpAuth0Config } from './lab-idp-config.ts'

/** Every address the tenant has in the lab. */
export const AUTH0_PATHS = Object.freeze({
  discovery: '/.well-known/openid-configuration',
  jwks: '/.well-known/jwks.json',
  authorize: '/authorize',
  token: '/oauth/token',
  userinfo: '/userinfo',
  revoke: '/oauth/revoke',
  logout: '/v2/logout',
  oidcLogout: '/oidc/logout',
})

// kovo-cap: physical:AUTH0_ACCESS_TOKEN_LIFETIME (Auth0's own default, an OAuth 2.0 token wire field)
const AUTH0_ACCESS_TOKEN_LIFETIME_SEC = 86_400
// kovo-cap: physical:AUTH0_ID_TOKEN_LIFETIME (Auth0's own default, the `exp` of its ID tokens)
const AUTH0_ID_TOKEN_LIFETIME_SEC = 36_000
// kovo-cap: physical:AUTH0_SESSION_ID_BYTES (the `sid` of Auth0's ID tokens: 32 characters)
const AUTH0_SESSION_ID_BYTES = 24

/**
 * What a page may send, from the code of `@auth0/auth0-spa-js` 2.32.0: `src/api.ts` posts to the token and the revocation address with
 * `Content-Type` and `Auth0-Client`. `/userinfo` takes the access token in `Authorization`
 * (https://auth0.com/docs/api/authentication/user-profile/get-user-info). The library never sets `credentials`, and no public document of
 * Auth0 speaks of them at these addresses, so a page gets nothing with them: the stricter reading.
 */
const FROM_A_PAGE = { headers: 'Authorization, Auth0-Client, Content-Type', credentials: false }

/** What a page may ask there; null: no page of another address reads this one. */
function pageMethods(path: string): 'GET' | 'POST' | null {
  if (path === AUTH0_PATHS.token || path === AUTH0_PATHS.revoke) return 'POST'
  return path === AUTH0_PATHS.userinfo || path.startsWith('/.well-known/') ? 'GET' : null
}

/**
 * The headers that let a page read the answer at `path`, when its address is on the list; null where no page reads. The list stands for
 * Auth0's "Allowed Origins (CORS)" and "Allowed Web Origins", and holds the addresses of the client's callbacks too
 * (https://auth0.com/docs/get-started/applications/set-up-cors, read on 2026-12-31): the lab's planning makes it, `planLabIdp` in
 * `packages/cli/src/lab-idp.mjs`. A browser that asks first names no client, so the lists of all clients of the tenant count together.
 */
export function auth0PageHeaders(
  { clients }: LabIdpAuth0Config,
  path: string,
  asked: { method: string; origin: string | undefined },
): Array<[string, string]> | null {
  const methods = pageMethods(path)
  if (methods === null) return null
  const origins = clients.flatMap(({ webOrigins = [] }) => webOrigins)
  return Object.entries(crossOriginHeaders({ ...FROM_A_PAGE, origins, methods }, asked))
}

/** With the slash: Auth0's libraries compare the text of `iss`. */
export const auth0Issuer = ({ domain }: LabIdpAuth0Config): string => `https://${domain}/`

/** `path`: one of {@link AUTH0_PATHS}. */
export const auth0Url = ({ domain }: LabIdpAuth0Config, path: string): string =>
  `https://${domain}${path}`

/** The roles and groups that the tenant's own code puts in a claim. */
function namedClaims(
  { claimNames }: LabIdpAuth0Config,
  { roles, groups }: { roles: readonly string[]; groups: readonly string[] },
): Record<string, string[]> {
  const custom = [
    [claimNames.roles, roles],
    [claimNames.groups, groups],
  ] as const
  return Object.fromEntries(
    custom.flatMap(([claim, values]) =>
      claim === null || values.length === 0 ? [] : [[claim, [...values]]],
    ),
  )
}

/** The account's user id and every claim it can have; {@link auth0Rules} picks what a token holds. */
export function auth0Subject(
  provider: LabIdpAuth0Config,
  account: LabIdpAccount,
): { sub: string; claims: OidcClaims } {
  const { email, name } = account
  return {
    sub: auth0UserId(provider, email),
    claims: {
      name,
      ...auth0ProfileOf(email),
      email,
      email_verified: provider.accounts.find(a => a.email === email)?.emailVerified === true,
      ...namedClaims(provider, account),
    },
  }
}

type Claims = Readonly<Record<string, unknown>>

/**
 * The same claims of a user of the directory, as it is now; null when there is none. In an organization the roles it has there as a
 * member are added to its own (https://auth0.com/docs/manage-users/organizations/configure-organizations/add-member-roles).
 */
function directoryClaims(
  provider: LabIdpAuth0Config,
  directory: Auth0Directory,
  sub: string,
  organization: string | null,
): Claims | null {
  const user = directory.user(sub)
  if (user === null) return null
  const { name, nickname, picture, given_name, family_name, email, email_verified, groups } = user
  const profile = { name, nickname, picture, given_name, family_name }
  const members = organization === null ? [] : directory.organization(organization)?.members
  const member = members?.find(({ user_id }) => user_id === sub)
  const roles = directory
    .rolesOf({ roles: [...user.roles, ...(member?.roles ?? [])] })
    .map(role => role.name)
  return {
    ...Object.fromEntries(Object.entries(profile).filter(([, value]) => value !== null)),
    ...{ email, email_verified },
    ...namedClaims(provider, { roles, groups }),
  }
}

/**
 * What the tenant's own code adds to the account's claims: Auth0's example puts the role claim in the ID token and in the
 * access token.
 */
const customClaims = (subject: Claims): Claims =>
  Object.fromEntries(
    Object.entries(subject).filter(([claim]) => ![...PROFILE, ...EMAIL].includes(claim)),
  )
/** What the scopes `profile` and `email` ask for (https://auth0.com/docs/get-started/apis/scopes/openid-connect-scopes). */
const PROFILE = ['name', 'nickname', 'picture', 'given_name', 'family_name']
const EMAIL = ['email', 'email_verified']

/** The account as the rights of `scope` show it. `iat`: Auth0 updates the profile at every sign-in. */
function shownClaims(subject: Claims, scope: string, iat: number): Claims {
  const updated_at = new Date(iat * 1000).toISOString()
  const only = (claims: string[]): Claims =>
    Object.fromEntries(claims.filter(c => c in subject).map(claim => [claim, subject[claim]]))
  return {
    ...(hasScope(scope, 'profile') ? { ...only(PROFILE), updated_at } : {}),
    ...(hasScope(scope, 'email') ? only(EMAIL) : {}),
    ...customClaims(subject),
  }
}

/** Parameters that would change who signs in or how the request is read, and that the lab's tenant does not have. */
type AbsentParameter =
  | 'request'
  | 'request_uri'
  | 'resource'
  | 'acr_values'
  | 'authorization_details'
  | 'dpop_jkt'
const NOT_IN_THE_LAB: readonly AbsentParameter[] = [
  'request',
  'request_uri',
  'resource',
  'acr_values',
  'authorization_details',
  'dpop_jkt',
]

/** `connection`, `screen_hint` and `ui_locales` choose what the hosted page shows, so they change nothing here. */
function checkAuth0Request(
  members: Auth0Members,
  asked: URLSearchParams,
  needsPkce: boolean,
): OidcRequestCheck {
  const { provider, directory } = members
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
  if (asked.has('invitation') && directory === null)
    return refused(
      'invalid_request',
      'no client of signIn.auth0 has `management`, so there is none',
    )
  if (asked.has('invitation') && !asked.get('organization'))
    return refused('invalid_request', 'invitation needs the organization of its link beside it')
  if (asked.has('organization') && organizationsIn(members).length === 0)
    return refused('invalid_request', 'signIn.auth0 in .kovo/lab.json turns no organizations on')
  const challenge = asked.get('code_challenge')
  const method = asked.get('code_challenge_method')
  if ((challenge !== null || method !== null) && (!challenge || method !== 'S256'))
    return refused('invalid_request', 'code_challenge needs code_challenge_method S256')
  if (challenge === null && needsPkce)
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

/** `directory`: the tenant's users, when an app may change them; null: they are the accounts of the settings. */
export function auth0Rules(
  provider: LabIdpAuth0Config,
  directory: Auth0Directory | null,
  nowMs: () => number,
): OidcRules {
  const { apis, accounts } = provider
  const members: Auth0Members = { provider, directory }
  const userinfo = auth0Url(provider, AUTH0_PATHS.userinfo)
  const permissionsOf = new Map(
    accounts.map(({ email, permissions }) => [auth0UserId(provider, email), permissions]),
  )
  /** The settings have no roles of a member, so there an account is the same in every organization. */
  const claimsIn = (organization: string | null, sub: string, subject: Claims): Claims =>
    (directory === null ? null : directoryClaims(provider, directory, sub, organization)) ?? subject
  return {
    scopes: OPENID_SCOPES,
    takesForms: true,
    checkRequest: (asked, needsPkce) => checkAuth0Request(members, asked, needsPkce),
    account: (sub, registered) =>
      directory === null ? registered : directoryClaims(provider, directory, sub, null),
    serverGrant: (clientId, form) => auth0ServerGrant(provider, clientId, form),
    admission: (sub, asked) =>
      directory?.user(sub)?.blocked === true
        ? { kind: 'blocked' }
        : admitToOrganization(members, sub, asked, nowMs()),
    newSession: () => randomBytes(AUTH0_SESSION_ID_BYTES).toString('base64url'),
    renewedScope: (given, form) => {
      const audience = form.get('audience')
      if (audience && audience !== given.audience) return null
      const asked = form.get('scope')
      return asked ? grantedScope(asked, { scopes: given.scope.split(' ') }) : given.scope
    },
    plan: (grant, { iat, subject: account }) => {
      const { clientId, sub, audience, organization, session, scope: asked } = grant
      const api = apis.find(a => a.audience === audience)
      if (audience !== null && api === undefined) return null
      const has = permissionsOf.get(sub) ?? []
      const assigned = api?.permissions.filter(right => has.includes(right)) ?? []
      const rights = api?.rbac === true ? assigned : (api?.permissions ?? [])
      const scope = grantedScope(asked, { scopes: [...OPENID_SCOPES, ...rights] })
      const signsIn = hasScope(scope, 'openid')
      const lifetimeSec = AUTH0_ACCESS_TOKEN_LIFETIME_SEC
      const subject = claimsIn(organization, sub, account)
      const ofOrganization = organizationClaims(members, organization)
      // "The session ID (sid) is provided as a registered claim within the ID token that Auth0 issued to the user after they
      // authenticated": https://auth0.com/docs/authenticate/login/logout/log-users-out-of-auth0, read on 2026-12-31.
      const ofSession = session === null ? {} : { sid: session }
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
              claims: { ...shownClaims(subject, scope, iat), ...ofOrganization, ...ofSession },
            }
          : null,
        refreshToken: hasScope(scope, 'offline_access') ? 'once' : 'never',
      }
    },
    profile: (account, { scope, iat, sub, org_id: organization }) => {
      if (typeof scope !== 'string' || typeof iat !== 'number' || !hasScope(scope, 'openid'))
        return null
      const signedInTo = typeof organization === 'string' ? organization : null
      return shownClaims(claimsIn(signedInTo, String(sub), account), scope, iat)
    },
  }
}

/** Auth0's two addresses for signing out: its older one, and OpenID Connect's (RP-Initiated Logout 1.0). */
export type Auth0SignOutWay = 'v2' | 'oidc'

/** Where the browser goes after signing out. `why`: for the page, so it holds nothing of the request. */
export type Auth0SignOut =
  | { readonly kind: 'leads_to'; readonly href: string }
  /** The app asked for no address and lists none. */
  | { readonly kind: 'stays' }
  | { readonly kind: 'refused'; readonly why: string }

/**
 * `asked` as an address, when it is one of `listed`. Scheme and host have no case, the path has. Auth0 leaves the query and
 * the part after `#` out at `/v2/logout`, but wants the exact address at `/oidc/logout`
 * (https://auth0.com/docs/authenticate/login/logout, "Limitations" and "Add query string parameters").
 */
function listedAddress(asked: string, listed: readonly string[], way: Auth0SignOutWay): URL | null {
  if (!URL.canParse(asked)) return null
  const compared = (address: string): string => {
    const url = new URL(address)
    if (way === 'v2') url.search = url.hash = ''
    return url.href
  }
  return listed.some(one => compared(one) === compared(asked)) ? new URL(asked) : null
}

/**
 * Reads a request to sign out. The tenant keeps no session, so nothing ends here: it only says where the browser may go.
 * `clientOf`: the client an ID token of this tenant was given to, an expired one's too; null for any other text.
 */
export function auth0SignOut(
  { clients }: LabIdpAuth0Config,
  way: Auth0SignOutWay,
  asked: URLSearchParams,
  clientOf: (idToken: string) => string | null,
): Auth0SignOut {
  const refused = (why: string): Auth0SignOut => ({ kind: 'refused', why })
  // An empty parameter counts as none.
  const hint = (way === 'oidc' && asked.get('id_token_hint')) || null
  const hinted = hint === null ? null : clientOf(hint)
  if (hint !== null && hinted === null)
    return refused('id_token_hint is no ID token of this tenant.')
  const named = asked.get('client_id') || hinted
  if (hinted !== null && hinted !== named)
    return refused('id_token_hint was given to another app than client_id.')
  const client = clients.find(c => c.clientId === named)
  if (named !== null && client === undefined)
    return refused('The tenant has no app with this client_id.')
  const listed = client?.logoutUris ?? []
  const wanted = asked.get(way === 'v2' ? 'returnTo' : 'post_logout_redirect_uri') || listed[0]
  if (wanted === undefined) return { kind: 'stays' }
  if (client === undefined)
    return refused(
      'Without client_id Auth0 looks in a list of the whole tenant, which the lab does not have.',
    )
  const to = listedAddress(wanted, listed, way)
  if (to === null)
    return refused('The address to return to is not in logoutUris of this app in .kovo/lab.json.')
  const state = way === 'oidc' ? asked.get('state') : null
  if (state !== null) to.searchParams.set('state', state)
  return { kind: 'leads_to', href: to.href }
}

const isJson = ({ headers }: ExtHttpRequest): boolean => {
  const type = headers.find(([name]) => name.toLowerCase() === 'content-type')?.[1] ?? ''
  return type.split(';')[0]?.trim().toLowerCase() === 'application/json'
}

/** Auth0's token and revocation addresses take JSON too: the same request as a form; null when the JSON is not one of plain texts. */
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
 * The log line of a request the tenant did not do: its method, path and error code, never its query, headers or body.
 * Null when it did.
 */
export function auth0Refusal(
  { method, path }: { method: string; path: string },
  answer: ExtHttpReply,
): string | null {
  const { status, headers, body } = answer
  const at = `Auth0 stand-in: ${method} ${path}`
  const header = (name: string) => headers.find(([key]) => key === name)?.[1]
  const isJsonReply = header('content-type') === 'application/json'
  const said = z
    .looseObject({
      error: z.string(),
      errorCode: z.string().optional(),
      message: z.string().optional(),
    })
    .safeParse(status >= 400 && isJsonReply ? JSON.parse(body) : null).data
  // The Management API also says 404 of a user, role or organization that is not there.
  if (status === 404 && (said?.message === undefined || said.message === AUTH0_NO_CALL))
    return `${at} is not in the lab (404)`
  // What a browser asks before a page sends: its page then says no more than that the request failed.
  if (method === 'OPTIONS' && status === 204 && header('access-control-allow-origin') === undefined)
    return `${at} refused (204 origin_not_listed)`
  // After signing out the browser goes to the app's own address, whose query is no answer of the tenant.
  const signsOut = path === AUTH0_PATHS.logout || path === AUTH0_PATHS.oidcLogout
  const error = said?.errorCode ?? said?.error ?? (signsOut ? null : errorAtApp(answer))
  if (error === null && status < 400) return null
  return `${at} refused (${[status, error].filter(v => v !== null).join(' ')})`
}
