// `signIn.auth0` of `.kovo/lab.json`: one Auth0 tenant that Kovo's fake sign-in provider plays (`lab-idp.mjs`). The app stays as it is
// and goes on calling its tenant's host, which leads to the fake as Google's hosts do:
//
//   { "signIn": { "auth0": { "domain": "app-a.eu.auth0.com",
//                            "clients": [{ "name": "web", "redirectUris": ["/auth/callback"], "logoutUris": ["/"] }],
//                            "apis": [{ "audience": "https://api.app-a.test", "permissions": ["read:reports"], "rbac": true }] },
//                 "claimNames": { "roles": "https://app-a.test/roles" },
//                 "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "permissions": ["read:reports"] }] } }
//
// What the fake says and refuses is `src/server/runtime/lab/lab-idp-auth0.ts`. Leaf module: no I/O.
import { isHostName } from './lab-repo-config.mjs'

/**
 * @typedef {{ name: string, redirectUris: string[], logoutUris: string[], public: boolean, clientId: string | null }} Auth0Client
 *   `logoutUris`: where a browser may go after signing out; `clientId`: the one in the app's code; null: Kovo makes one up
 * @typedef {{ audience: string, permissions: string[], rbac: boolean }} Auth0Api
 * @typedef {{ kind: 'auth0', domain: string, clients: Auth0Client[], apis: Auth0Api[], defaultAudience: string | null,
 *   claimNames: { roles: string | null, groups: string | null } }} Auth0Provider
 * @typedef {{ id: string | null, permissions: string[], emailVerified: boolean }} Auth0Account what only Auth0 knows of an account
 * @typedef {{ kind: 'wrong', why: string }} Wrong `why`: goes on after `.kovo/lab.json signIn`
 */

/** The label of its host (`LAB_IDP_AUTH0_LABEL` in `src/server/core/auth/lab-idp-challenge.ts`). */
export const AUTH0_LABEL = 'Auth0 sign-in'
/** What the lab's tenant does not have, for the ready message. */
export const AUTH0_UNTESTED = Object.freeze([
  'organizations', 'the Management API', 'tokens for a server of its own (client_credentials)',
  'sign-in inside the app\'s own form', 'sign-up, password reset and second factors',
])

const KEYS = ['domain', 'clients', 'apis', 'defaultAudience']
const CLIENT_KEYS = ['name', 'redirectUris', 'logoutUris', 'public', 'clientId']
const API_KEYS = ['audience', 'permissions', 'rbac']
export const AUTH0_ACCOUNT_KEYS = Object.freeze(['id', 'permissions', 'emailVerified'])

/**
 * Names Auth0 keeps to itself: a claim that the tenant's own code gives one of them does not arrive
 * (https://auth0.com/docs/secure/tokens/json-web-tokens/create-custom-claims), and those its tokens have already.
 */
const RESERVED_CLAIMS = new Set([
  'acr', 'act', 'active', 'amr', 'at_hash', 'ath', 'attest', 'aud', 'auth_time', 'authorization_details', 'azp', 'c_hash', 'client_id',
  'cnf', 'cty', 'dest', 'entitlements', 'events', 'exp', 'groups', 'gty', 'htm', 'htu', 'iat', 'internalService', 'iss', 'jcard', 'jku',
  'jti', 'jwe', 'jwk', 'kid', 'may_act', 'mky', 'nbf', 'nonce', 'object_id', 'org_id', 'org_name', 'orig', 'origid', 'permissions',
  'roles', 'rph', 's_hash', 'sid', 'sip_callid', 'sip_cseq_num', 'sip_date', 'sip_from_tag', 'sip_via_branch', 'sub', 'sub_jwk', 'toe',
  'txn', 'typ', 'uuid', 'vot', 'vtm', 'x5t#S256',
  'scope', 'name', 'nickname', 'picture', 'updated_at', 'email', 'email_verified',
])
/** Nor does a claim whose name is an address of Auth0's own. */
const RESERVED_HOSTS = ['auth0.com', 'webtask.io', 'webtask.run']

const isText = v => typeof v === 'string' && v.trim() !== ''
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const unknownKey = (value, keys) => Object.keys(value).find(k => !keys.includes(k))
/** @param {string} why @returns {Wrong} */
const wrong = why => ({ kind: 'wrong', why })
const isTwice = (value, i, all) => all.indexOf(value) !== i

/** @param {string} name */
function isReservedClaim(name) {
  if (RESERVED_CLAIMS.has(name) || name.startsWith('urn:auth0')) return true
  const host = URL.canParse(name) ? new URL(name).hostname : ''
  return RESERVED_HOSTS.some(own => host === own || host.endsWith(`.${own}`))
}

/** The middle of a client's variables in `.kovo/.env`. @param {string} name */
const envPart = name => name.toUpperCase().replaceAll('-', '_')

/** @param {string} name a client's @returns {{ clientId: string, clientSecret: string }} its variables in `.kovo/.env` */
export const auth0EnvNames = name =>
  ({ clientId: `KOVO_AUTH0_${envPart(name)}_CLIENT_ID`, clientSecret: `KOVO_AUTH0_${envPart(name)}_CLIENT_SECRET` })

/**
 * @param {any} raw `signIn.auth0`, not checked yet @param {any} claimNames `signIn.claimNames` as the file has it
 * @param {{ isRedirect: (v: unknown) => boolean, isScope: (v: unknown) => boolean, takenHosts: string[] }} checks `takenHosts`: those of
 *   the other providers
 * @returns {{ kind: 'provider', provider: Auth0Provider } | Wrong}
 */
export function parseAuth0(raw, claimNames, { isRedirect, isScope, takenHosts }) {
  if (!isObject(raw)) return wrong('.auth0 must be an object')
  const extra = unknownKey(raw, KEYS)
  if (extra !== undefined) return wrong(`.auth0 has "${extra}"; it takes ${KEYS.join(', ')}`)
  const { domain, clients, apis = [], defaultAudience = null } = raw
  if (!isHostName(domain) || domain !== domain.toLowerCase() || !/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*$/.test(domain))
    return wrong('.auth0.domain must be the bare host the app uses, in lower case and without https:// (such as app-a.eu.auth0.com)')
  if (takenHosts.includes(domain)) return wrong(`.auth0.domain is ${domain}, which another provider of signIn has already`)

  if (!Array.isArray(clients) || clients.length === 0)
    return wrong('.auth0.clients must list the apps of the tenant, each with a `name` and its `redirectUris`')
  /** @type {Auth0Client[]} */
  const parsed = []
  for (const [i, client] of clients.entries()) {
    const at = `.auth0.clients[${i}]`
    if (!isObject(client) || typeof client.name !== 'string' || !/^[a-z][a-z0-9]*(-[a-z0-9]+)*$/.test(client.name))
      return wrong(`${at} needs a \`name\` of lower-case letters, digits and "-", which starts with a letter (such as web)`)
    const unknown = unknownKey(client, CLIENT_KEYS)
    if (unknown !== undefined) return wrong(`${at} has "${unknown}"; a client takes ${CLIENT_KEYS.join(', ')}`)
    const { name, redirectUris, logoutUris = [], public: isPublic = false, clientId = null } = client
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || !redirectUris.every(isRedirect))
      return wrong(`${at}.redirectUris must list the app's callback paths (such as /auth/callback) or full URLs`)
    if (!Array.isArray(logoutUris) || !logoutUris.every(uri => isRedirect(uri) && !uri.includes('*')))
      return wrong(`${at}.logoutUris must list where the app sends a browser after signing out: paths (such as /) or full URLs, without *`)
    if (typeof isPublic !== 'boolean') return wrong(`${at}.public must be true or false`)
    if (clientId !== null && (!isText(clientId) || clientId.trim() !== clientId))
      return wrong(`${at}.clientId must be the client id in the app's code; leave it out and Kovo makes one up`)
    parsed.push({ name, redirectUris, logoutUris, public: isPublic, clientId })
  }
  const twice = parsed.map(c => c.name).find(isTwice)
  if (twice !== undefined) return wrong(`.auth0.clients has two named "${twice}"`)
  if (parsed.flatMap(c => c.clientId ?? []).some(isTwice)) return wrong('.auth0.clients has one clientId twice')

  if (!Array.isArray(apis)) return wrong('.auth0.apis must list the APIs of the tenant')
  for (const [i, api] of apis.entries()) {
    const at = `.auth0.apis[${i}]`
    if (!isObject(api) || !isText(api.audience)) return wrong(`${at} needs the \`audience\` the API checks`)
    const unknown = unknownKey(api, API_KEYS)
    if (unknown !== undefined) return wrong(`${at} has "${unknown}"; an API takes ${API_KEYS.join(', ')}`)
    if (api.audience.startsWith(`https://${domain}/`))
      return wrong(`${at}.audience is an address of the tenant itself: its Management API is not in the lab, and /userinfo needs no entry`)
    if (api.permissions !== undefined && !(Array.isArray(api.permissions) && api.permissions.every(isScope)))
      return wrong(`${at}.permissions must list the rights the API has, one name each (such as "read:reports")`)
    if (api.rbac !== undefined && typeof api.rbac !== 'boolean') return wrong(`${at}.rbac must be true or false`)
  }
  const audiences = apis.map(api => api.audience)
  if (audiences.some(isTwice)) return wrong('.auth0.apis has one audience twice')
  if (defaultAudience !== null && !audiences.includes(defaultAudience))
    return wrong('.auth0.defaultAudience must be the audience of one of its apis')

  const named = isObject(claimNames) ? claimNames : {}
  const reserved = [named.roles, named.groups].find(name => typeof name === 'string' && isReservedClaim(name))
  if (reserved !== undefined) {
    return wrong(`.claimNames has "${reserved}", which Auth0 keeps to itself: such a claim never arrives. Take the name that the tenant's ` +
      'Action sets, such as https://app-a.test/roles')
  }
  return {
    kind: 'provider',
    provider: {
      kind: 'auth0', domain, clients: parsed, defaultAudience,
      apis: apis.map(({ audience, permissions = [], rbac = false }) => ({ audience, permissions, rbac })),
      claimNames: { roles: named.roles ?? null, groups: named.groups ?? null },
    },
  }
}

/**
 * What only Auth0 knows of an account. @param {any} raw an entry of `signIn.accounts` @param {string} at its place in the file
 * @param {Auth0Provider | null} provider null: the lab has no Auth0 @returns {{ kind: 'account', account: Auth0Account } | Wrong}
 */
export function parseAuth0Account(raw, at, provider) {
  const set = AUTH0_ACCOUNT_KEYS.find(key => raw[key] !== undefined)
  if (provider === null && set !== undefined) return wrong(`${at} has "${set}"; only signIn.auth0 takes it`)
  const { id = null, permissions = [], emailVerified = true } = raw
  if (id !== null && !(isText(id) && /^[^|\s]+\|\S+$/.test(id)))
    return wrong(`${at}.id must be the whole user id, with the part before the "|" (such as auth0|ada)`)
  if (typeof emailVerified !== 'boolean') return wrong(`${at}.emailVerified must be true or false`)
  if (!Array.isArray(permissions)) return wrong(`${at}.permissions must be a list of rights`)
  const rights = provider?.apis.flatMap(api => api.permissions) ?? []
  const lacking = permissions.find(right => !rights.includes(right))
  if (lacking !== undefined) return wrong(`${at}.permissions has ${JSON.stringify(lacking)}, which no API of signIn.auth0.apis lists`)
  return { kind: 'account', account: { id, permissions, emailVerified } }
}

/** The tenant as `SIGN_IN_PROVIDERS` in `lab-idp.mjs` describes a provider. @param {string} domain */
export const auth0Spec = domain => ({
  label: AUTH0_LABEL,
  hosts: [domain],
  issuer: `https://${domain}/`,
  authorize: [`https://${domain}/authorize`],
  token: [`https://${domain}/oauth/token`],
  userinfo: [`https://${domain}/userinfo`],
  tokeninfo: [],
})

/** Requests to sign out that ask for a `foreign` address. @param {string} domain @param {string} clientId @param {string} foreign */
export const auth0ForeignSignOuts = (domain, clientId, foreign) =>
  [['/v2/logout', 'returnTo'], ['/oidc/logout', 'post_logout_redirect_uri']].map(([path, name]) =>
    new URL(`https://${domain}${path}?${new URLSearchParams({ client_id: clientId, [name]: foreign })}`))

/** Whether Auth0 leaves out roles or groups that the lab file gives the account. @param {Auth0Provider} provider */
export const losesRoles = ({ claimNames }) => (/** @type {{ roles: string[], groups: string[] }} */ { roles, groups }) =>
  (roles.length > 0 && claimNames.roles === null) || (groups.length > 0 && claimNames.groups === null)

/** @param {Auth0Provider} provider @returns {string} the ready message's sentence */
export function auth0Note({ domain, clients }) {
  const variables = clients.flatMap(({ name, clientId, public: isPublic }) => {
    const names = auth0EnvNames(name)
    return [...(clientId === null ? [names.clientId] : []), ...(isPublic ? [] : [names.clientSecret])]
  })
  const where = variables.length === 0 ? '' : `; its clients' made-up values are ${variables.join(', ')} in .kovo/.env`
  return `${AUTH0_LABEL}: using Kovo fake for ${domain}${where}. Not in the lab, so untested: ${AUTH0_UNTESTED.join(', ')}`
}
