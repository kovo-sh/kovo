// `signIn.auth0` of `.kovo/lab.json`: one Auth0 tenant that Kovo's fake sign-in provider plays (`lab-idp.mjs`). The app stays as it is
// and goes on calling its tenant's host, which leads to the fake as Google's hosts do:
//
//   { "signIn": { "auth0": { "domain": "app-a.eu.auth0.com",
//                            "clients": [{ "name": "web", "redirectUris": ["/auth/callback"], "logoutUris": ["/"] }],
//                            "apis": [{ "audience": "https://api.app-a.test", "permissions": ["read:reports"], "rbac": true }] },
//                 "claimNames": { "roles": "https://app-a.test/roles" },
//                 "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "permissions": ["read:reports"] }] } }
//
// A client with `"management": ["read:users"]` has these rights at the tenant's Management API (`lab-idp-auth0-management.ts`), and
// `"loginUri": "/auth/login"` is where the link of an invitation to an organization leads.
// What the fake says and refuses is `src/server/runtime/lab/lab-idp-auth0.ts`. Leaf module: no I/O.
import { createHash } from 'node:crypto'
import { isHostName, isWebOrigin, WEB_ORIGINS_RULE, wrongVariable } from './lab-repo-config.mjs'

/**
 * @typedef {{ name: string, redirectUris: string[], logoutUris: string[], webOrigins: string[], loginUri: string | null, public: boolean,
 *   clientId: string | null, organizationUsage: 'allow' | 'require' | 'deny', management: string[] | null }} Auth0Client `redirectUris`:
 *   empty for a server that signs nobody in; `logoutUris`: where a browser may go after signing out; `webOrigins`: whose pages may read
 *   the tenant's answers (Auth0's "Allowed Origins (CORS)" and "Allowed Web Origins"), beside those at the address of a callback, which
 *   need no line; `/` for the app's own address; `loginUri`: where the link of an invitation leads; null: nobody can be invited to it; `clientId`: the one in the app's code; null: Kovo makes one up; `management`:
 *   its rights at the Management API; null: it gets no token for it
 * @typedef {{ audience: string, permissions: string[], rbac: boolean }} Auth0Api
 * @typedef {{ id: string, name: string, tenant: string }} Auth0Organization `tenant`: its members are the accounts with this
 *   `persona.tenant`
 * @typedef {{ id: string, name: string }} Auth0Role
 * @typedef {{ kind: 'auth0', domain: string, clients: Auth0Client[], apis: Auth0Api[], defaultAudience: string | null,
 *   organizations: Auth0Organization[], organizationNames: boolean, roles: Auth0Role[],
 *   claimNames: { roles: string | null, groups: string | null } }} Auth0Provider `organizations`: empty when the lab file turns none on;
 *   `roles`: those of the accounts, as the Management API lists them; empty when no client has `management`
 * @typedef {{ id: string | null, permissions: string[], emailVerified: boolean, organizations: string[] }} Auth0Account what only
 *   Auth0 knows of an account; `organizations`: the ids of those it is a member of
 * @typedef {{ kind: 'wrong', why: string }} Wrong `why`: goes on after `.kovo/lab.json signIn`
 */

/** The label of its host (`LAB_IDP_AUTH0_LABEL` in `src/server/core/auth/lab-idp-challenge.ts`). */
export const AUTH0_LABEL = 'Auth0 sign-in'
/** What the lab's tenant does not have, for the ready message. */
export const AUTH0_UNTESTED = Object.freeze([
  'sign-in inside the app\'s own form', 'sign-up, password reset and second factors',
])

const KEYS = ['domain', 'clients', 'apis', 'defaultAudience', 'organizations', 'organizationNames']
const CLIENT_KEYS = [
  'name', 'redirectUris', 'logoutUris', 'webOrigins', 'loginUri', 'public', 'clientId', 'organizationUsage', 'management',
]
const ORGANIZATION_USAGES = ['allow', 'require', 'deny']
const ORGANIZATION_KEYS = ['tenant', 'id', 'name']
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

/** An id that follows from the name, so every boot has the same. @param {string} kind @param {string} name */
const madeId = (kind, name) => createHash('sha256').update(`auth0 ${kind}\0${name}`).digest('hex').slice(0, 16)
/** The id of an organization the lab file gives none. @param {string} name */
const organizationId = name => `org_${madeId('organization', name)}`
/** A name as Auth0 takes it, and none that its libraries would take for an id. @param {unknown} v */
const isOrganizationName = v => typeof v === 'string' && /^[a-z0-9][a-z0-9_-]*$/.test(v) && !v.startsWith('org_')
const NAME_RULE = 'lower-case letters, digits, "-" and "_", not starting with org_'

/**
 * @param {unknown} raw `signIn.auth0.organizations`, not checked yet @param {string[]} tenants every `persona.tenant` of the accounts
 * @returns {{ kind: 'organizations', organizations: Auth0Organization[] } | Wrong}
 */
function parseOrganizations(raw, tenants) {
  if (raw === undefined || raw === false) return { kind: 'organizations', organizations: [] }
  if (raw === true) {
    if (tenants.length === 0)
      return wrong('.auth0.organizations is true, but no account has a `persona.tenant` to make an organization of')
    const unfit = tenants.find(tenant => !isOrganizationName(tenant))
    if (unfit !== undefined) {
      return wrong(`.auth0.organizations is true, but the tenant ${JSON.stringify(unfit)} is no name for an organization (${NAME_RULE}): ` +
        'give a list with a `name` for each `tenant`')
    }
    return { kind: 'organizations', organizations: tenants.map(tenant => ({ id: organizationId(tenant), name: tenant, tenant })) }
  }
  if (!Array.isArray(raw) || raw.length === 0)
    return wrong('.auth0.organizations must be true, or a list with the `tenant`, `id` and `name` of each')
  /** @type {Auth0Organization[]} */
  const organizations = []
  for (const [i, entry] of raw.entries()) {
    const at = `.auth0.organizations[${i}]`
    if (!isObject(entry) || !tenants.includes(entry.tenant))
      return wrong(`${at} needs the \`tenant\` that an account has in its \`persona\``)
    const unknown = unknownKey(entry, ORGANIZATION_KEYS)
    if (unknown !== undefined) return wrong(`${at} has "${unknown}"; an organization takes ${ORGANIZATION_KEYS.join(', ')}`)
    const { tenant, name = tenant } = entry
    if (!isOrganizationName(name)) return wrong(`${at} needs a \`name\` of ${NAME_RULE}`)
    const { id = organizationId(name) } = entry
    if (typeof id !== 'string' || !/^org_[A-Za-z0-9]+$/.test(id))
      return wrong(`${at}.id must be the whole id, such as org_ and 16 letters and digits; leave it out and Kovo makes one up`)
    if (organizations.some(o => o.id === id || o.name === name)) return wrong(`${at} has the id or the name of another one`)
    organizations.push({ id, name, tenant })
  }
  return { kind: 'organizations', organizations }
}

/** The addresses of a client by their place, for `wrongVariable`. @param {Record<string, any>} client @param {number} i */
const clientAddresses = (client, i) =>
  Object.fromEntries(['redirectUris', 'logoutUris', 'webOrigins', 'loginUri'].map(key => [`.auth0.clients[${i}].${key}`, client[key]]))
/** Those of every client. @param {Auth0Provider} provider @returns {Record<string, unknown>} */
export const auth0Addresses = ({ clients }) => Object.assign({}, ...clients.map(clientAddresses))

/**
 * @param {any} raw `signIn.auth0`, not checked yet @param {any} claimNames `signIn.claimNames` as the file has it
 * @param {{ isRedirect: (v: unknown) => boolean, isScope: (v: unknown) => boolean, takenHosts: string[], tenants: string[],
 *   roles: string[] }} checks `takenHosts`: those of the other providers; `tenants`, `roles`: every `persona.tenant` and every role of
 *   the accounts, once
 * @returns {{ kind: 'provider', provider: Auth0Provider } | Wrong}
 */
export function parseAuth0(raw, claimNames, { isRedirect, isScope, takenHosts, tenants, roles }) {
  if (!isObject(raw)) return wrong('.auth0 must be an object')
  const extra = unknownKey(raw, KEYS)
  if (extra !== undefined) return wrong(`.auth0 has "${extra}"; it takes ${KEYS.join(', ')}`)
  const { domain, clients, apis = [], defaultAudience = null } = raw
  if (!isHostName(domain) || domain !== domain.toLowerCase() || !/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*$/.test(domain))
    return wrong('.auth0.domain must be the bare host the app uses, in lower case and without https:// (such as app-a.eu.auth0.com)')
  if (takenHosts.includes(domain)) return wrong(`.auth0.domain is ${domain}, which another provider of signIn has already`)

  const settled = parseOrganizations(raw.organizations, tenants)
  if (settled.kind === 'wrong') return settled
  const { organizations } = settled
  const { organizationNames = false } = raw
  if (typeof organizationNames !== 'boolean') return wrong('.auth0.organizationNames must be true or false')
  if (organizationNames && organizations.length === 0) return wrong('.auth0.organizationNames needs `organizations` beside it')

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
    const variable = wrongVariable(clientAddresses(client, i), null)
    if (variable !== null) return wrong(variable)
    const { name, logoutUris = [], loginUri = null, public: isPublic = false, clientId = null } = client
    const { webOrigins = ['/'], organizationUsage = 'allow', management = null } = client
    if (management !== null && !(Array.isArray(management) && management.length > 0 && management.every(isScope)))
      return wrong(`${at}.management must list the client's rights at the Management API, one name each (such as "read:users")`)
    if (management !== null && isPublic === true)
      return wrong(`${at} is public, so it gets no token for the Management API: \`management\` is for a client with a secret`)
    // Only a client that says what else it does may leave them out.
    const { redirectUris = management === null ? null : [] } = client
    if (!Array.isArray(redirectUris) || (redirectUris.length === 0 && isPublic === true) || !redirectUris.every(isRedirect)) {
      return wrong(`${at}.redirectUris must list the app's callback paths (such as /auth/callback) or full URLs; [] is for a server that ` +
        'signs nobody in')
    }
    if (!Array.isArray(logoutUris) || !logoutUris.every(uri => isRedirect(uri) && !uri.includes('*')))
      return wrong(`${at}.logoutUris must list where the app sends a browser after signing out: paths (such as /) or full URLs, without *`)
    if (!Array.isArray(webOrigins) || !webOrigins.every(isWebOrigin)) return wrong(`${at}.webOrigins ${WEB_ORIGINS_RULE}`)
    if (loginUri !== null && (!isRedirect(loginUri) || loginUri.includes('*')))
      return wrong(`${at}.loginUri must be where the app starts a sign-in: a path (such as /auth/login) or a full URL, without *`)
    if (typeof isPublic !== 'boolean') return wrong(`${at}.public must be true or false`)
    if (clientId !== null && (!isText(clientId) || clientId.trim() !== clientId))
      return wrong(`${at}.clientId must be the client id in the app's code; leave it out and Kovo makes one up`)
    if (!ORGANIZATION_USAGES.includes(organizationUsage))
      return wrong(`${at}.organizationUsage must be one of ${ORGANIZATION_USAGES.join(', ')}`)
    if (client.organizationUsage !== undefined && organizations.length === 0)
      return wrong(`${at}.organizationUsage needs \`organizations\` in signIn.auth0`)
    parsed.push({ name, redirectUris, logoutUris, webOrigins, loginUri, public: isPublic, clientId, organizationUsage, management })
  }
  if (parsed.every(c => c.redirectUris.length === 0))
    return wrong('.auth0.clients has none that signs anybody in: one needs `redirectUris`')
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
      return wrong(`${at}.audience is an address of the tenant itself: a client's rights at the Management API are its ` +
        '`management`, and /userinfo needs no entry')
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
      kind: 'auth0', domain, clients: parsed, defaultAudience, organizations, organizationNames,
      roles: parsed.some(c => c.management !== null) ? roles.map(name => ({ id: `rol_${madeId('role', name)}`, name })) : [],
      apis: apis.map(({ audience, permissions = [], rbac = false }) => ({ audience, permissions, rbac })),
      claimNames: { roles: named.roles ?? null, groups: named.groups ?? null },
    },
  }
}

/**
 * What only Auth0 knows of an account. @param {any} raw an entry of `signIn.accounts`, its `persona` checked
 * @param {string} at its place in the file @param {Auth0Provider | null} provider null: the lab has no Auth0 @returns {{ kind: 'account', account: Auth0Account } | Wrong}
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
  const organizations = provider?.organizations.filter(o => o.tenant === raw.persona?.tenant).map(o => o.id) ?? []
  return { kind: 'account', account: { id, permissions, emailVerified, organizations } }
}

/**
 * The tenant as `labIdpConfigSchema` on the server side takes it. A lab file that turns no organizations on says nothing of them, nor
 * of roles without `management`: a service from before them refuses a setting it does not know.
 * @template C
 * @param {Auth0Provider} provider @param {(Auth0Account & { email: string })[]} accounts
 * @param {(client: Auth0Client) => C} clientOf the client with its made-up values and whole addresses
 */
export function planAuth0({ organizations, organizationNames, clients, roles, ...rest }, accounts, clientOf) {
  const tenant = { ...rest, ...(roles.length > 0 && { roles }) }
  if (organizations.length === 0)
    return { ...tenant, clients: clients.map(clientOf), accounts: accounts.map(({ organizations: _none, ...account }) => account) }
  return {
    ...tenant,
    clients: clients.map(client => ({ ...clientOf(client), organizationUsage: client.organizationUsage })),
    accounts,
    organizations: organizations.map(({ id, name }) => ({ id, name })),
    organizationNames,
  }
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

/**
 * Whether Auth0 leaves out roles or groups that the lab file gives the account. The app can ask the Management API for roles, never for
 * groups. @param {Auth0Provider} provider
 */
export const losesRoles = ({ claimNames, clients }) => (/** @type {{ roles: string[], groups: string[] }} */ { roles, groups }) =>
  (roles.length > 0 && claimNames.roles === null && clients.every(c => c.management === null))
  || (groups.length > 0 && claimNames.groups === null)

/**
 * What a boot asks about the Management API: a good token of the app's server reads the users, and the same request is refused with an
 * altered token (401), one for another API (401) and one without the right (403). Nothing is changed. Empty when no client has it.
 * @param {{ domain: string, clients: { clientId: string, clientSecret: string | null, management?: string[] }[],
 *   apis: { audience: string }[] }} tenant as `planAuth0` makes it
 * @returns {{ name: string, url: URL, token: Record<string, string>, alter: boolean, expects: 200 | 401 | 403 }[]} `token`: the form
 *   that gets the token at `/oauth/token`
 */
export function auth0ManagementChecks({ domain, clients, apis }) {
  const reads = 'read:users'
  const client = clients.find(c => c.management?.includes(reads)) ?? clients.find(c => c.management !== undefined)
  if (client === undefined || client.clientSecret === null) return []
  const api = `https://${domain}/api/v2/`
  const own = { grant_type: 'client_credentials', client_id: client.clientId, client_secret: client.clientSecret }
  const url = new URL('users?per_page=1', api)
  const ask = (name, form, expects, alter = false) => ({ name, url, token: { ...own, ...form }, alter, expects })
  return [
    ...(client.management?.includes(reads) ? [ask('a good server token', { audience: api }, /** @type {const} */ (200))] : []),
    ask('an altered server token', { audience: api }, /** @type {const} */ (401), true),
    ...apis.slice(0, 1).map(({ audience }) => ask('a server token for another API', { audience }, /** @type {const} */ (401))),
    // A right that no client has is left out, so this token has none.
    ask('a server token without the right', { audience: api, scope: 'kovo:none' }, /** @type {const} */ (403)),
  ]
}

/** @param {Auth0Provider} provider @returns {string} the ready message's sentence */
export function auth0Note({ domain, clients, organizations, roles }) {
  const variables = clients.flatMap(({ name, clientId, public: isPublic }) => {
    const names = auth0EnvNames(name)
    return [...(clientId === null ? [names.clientId] : []), ...(isPublic ? [] : [names.clientSecret])]
  })
  const where = variables.length === 0 ? '' : `; its clients' made-up values are ${variables.join(', ')} in .kovo/.env`
  const listed = organizations.map(({ id, name, tenant }) => `${name} is ${id}${tenant === name ? '' : ` (tenant ${tenant})`}`)
  const numbers = listed.length === 0 ? '' : `; its organizations: ${listed.join(', ')}`
  const ids = roles.length === 0 ? '' : `; its roles: ${roles.map(({ id, name }) => `${name} is ${id}`).join(', ')}`
  return `${AUTH0_LABEL}: using Kovo fake for ${domain}${where}${numbers}${ids}. Not in the lab, so untested: ${AUTH0_UNTESTED.join(', ')}. ` +
    'An app with auth0-react or auth0-spa-js needs `"secureAddress": true` in .kovo/lab.json; Kovo\'s own browser then signs in, a ' +
    "person's own browser cannot yet"
}
