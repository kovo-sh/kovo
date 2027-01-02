// The settings of one lab, from one JSON file. A name that is not known, or a value of the wrong kind, stops the start; the
// message says where, and never shows the value.
//   { "clientId": "client_01...", "apiKey": "sk_test_...", "host": "api.workos.com", "dataDir": "/data",
//     "listen": { "host": "0.0.0.0", "port": 443, "certFile": "/tls/cert.pem", "keyFile": "/tls/key.pem" },
//     "smtp": { "host": "mock-smtp", "port": 2525 },
//     "redirectUris": ["http://localhost:3000/callback"], "signOutUris": ["http://localhost:3000"],
//     "webOrigins": ["http://localhost:3000"],
//     "passwordResetUrl": "http://localhost:3000/reset-password",
//     "events": { "url": "http://web:3000/api/webhooks/workos", "types": ["user.created"], "secret": "..." },
//     "roles": [{ "slug": "admin", "permissions": ["posts:write"] }], "organizations": [{ "name": "Alpha" }],
//     "accounts": [{ "email": "ada@app-a.test", "password": "...", "firstName": "Ada",
//       "memberships": [{ "organization": "Alpha", "role": "admin" }] }] }
// `host`: the name the app calls the service by, which stands in every token. The first of `signOutUris` is where a sign-out
// leads that names no address. `webOrigins`: whose pages may read the answers; without it none. An organization or an account may bring its own `id`; without one it follows from the name or the
// address. A membership names an organization of the list by name or id; without a role it gets `member`, which every lab has, as
// in WorkOS. With `"status": "inactive"` it is a deactivated one. An account with `"emailVerified": false` has an address that nobody
// confirmed. `smtp`: where the mail goes. `passwordResetUrl`: the app's page that a mail to reset a password leads to; without it that is
// one of the service. `events`: where the app takes WorkOS's events, which of them, and the secret that signs them; without it none is
// sent. `roles`, `organizations` and `accounts` may be left out too.
import { readJsonFile } from '../lab-sign-in/files.mjs'
import { isObject } from '../lab-sign-in/jwt.mjs'
import { numberFrom } from './store.mjs'

/** The events the service has. */
export const EVENT_TYPES = Object.freeze([
  ...['user.created', 'user.updated', 'user.deleted'],
  ...['organization.created', 'organization.updated', 'organization.deleted'],
  'organization_membership.created',
  'organization_membership.updated',
  'organization_membership.deleted',
  ...['session.created', 'session.revoked'],
])

/**
 * @typedef {{ slug: string, permissions: string[] }} Role
 * @typedef {{ url: string, types: string[], secret: string }} Receiver
 * @typedef {{ organizationId: string, role: string, status: import('./store.mjs').MembershipStatus }} FirstMembership
 * @typedef {{ id: string, email: string, emailVerified: boolean, password: string, firstName: string | null,
 *   lastName: string | null, memberships: FirstMembership[] }} FirstAccount
 * @typedef {{ clientId: string, apiKey: string, host: string, dataDir: string,
 *   listen: { host: string, port: number, certFile: string, keyFile: string }, smtp: { host: string, port: number },
 *   redirectUris: string[], signOutUris: string[], webOrigins: string[], passwordResetUrl: string | null, events: Receiver | null,
 *   roles: Role[], organizations: import('./store.mjs').Organization[], accounts: FirstAccount[] }} Settings
 * @typedef {(value: any, at: string) => void} Check throws when `value` is wrong; `at`: where it stands
 */

/** @param {string} at @param {string} should */
const wrong = (at, should) => new Error(`the setting ${at} ${should}`)
/** @param {(value: any) => boolean} isRight @param {string} should @returns {Check} */
const be = (isRight, should) => (value, at) => {
  if (!isRight(value)) throw wrong(at, should)
}
/** @param {RegExp} form @param {string} should */
const like = (form, should) => be(value => typeof value === 'string' && form.test(value), should)
const text = like(/./, 'must be a text')
const port = be(value => Number.isInteger(value) && value >= 0 && value < 65536, 'must be a port')
/** @param {Check} check @returns {Check} */
const listOf = check => (value, at) => {
  if (!Array.isArray(value)) throw wrong(at, 'must be a list')
  value.forEach((item, index) => check(item, `${at}[${index}]`))
}
/** An object with these names only; those that end in `?` may be left out. @param {Record<string, Check>} names @returns {Check} */
const shape = names => (value, at) => {
  const inside = name => (at === '' ? name : `${at}.${name}`)
  if (!isObject(value)) throw new Error(at === '' ? 'the settings are not a JSON object' : `the setting ${at} must be an object`)
  for (const name of Object.keys(value))
    if (!Object.hasOwn(names, name) && !Object.hasOwn(names, `${name}?`))
      throw new Error(`the settings have no ${JSON.stringify(inside(name))}`)
  for (const [key, check] of Object.entries(names)) {
    const name = key.replace(/\?$/, '')
    if (value[name] !== undefined) check(value[name], inside(name))
    else if (name === key) throw wrong(inside(name), 'is missing')
  }
}

/**
 * An address a browser may be sent to: it names a host, runs nothing by itself, and is written as it goes into the answer. It is
 * compared by its exact text, so one with a `*` would never be met.
 */
const address = be(value => {
  if (typeof value !== 'string' || !/^[\x21-\x7e]+$/.test(value) || !URL.canParse(value)) return false
  const { protocol, hostname, hash } = new URL(value)
  return (
    hostname !== '' && !hostname.includes('*') && hash === '' && !['javascript:', 'data:', 'vbscript:', 'blob:', 'file:'].includes(protocol)
  )
}, 'must be a full address of a page, such as http://localhost:3000/callback, without "*" or "#"')

/** An address as a browser names a page's: it is compared by its exact text. */
const webOrigin = be(
  value => typeof value === 'string' && /^https?:[^*]+$/.test(value) && URL.canParse(value) && new URL(value).origin === value,
  'must be scheme, host and port of a page, such as http://localhost:3000, without a path or "*"',
)

const checkSettings = shape({
  clientId: like(/^client_[\w-]+$/, 'must begin with client_'),
  apiKey: like(/^[\x21-\x7e]+$/, 'must be a text without spaces'),
  host: like(/^[a-z0-9.-]+$/, 'must be the name of a host, in small letters'),
  dataDir: text,
  listen: shape({
    host: text,
    port,
    certFile: text,
    keyFile: text,
  }),
  smtp: shape({ host: text, port }),
  redirectUris: listOf(address),
  signOutUris: listOf(address),
  'webOrigins?': listOf(webOrigin),
  'passwordResetUrl?': address,
  'events?': shape({
    url: be(value => URL.canParse(value) && /^https?:$/.test(new URL(value).protocol), 'must be an http(s) address'),
    types: listOf(be(value => EVENT_TYPES.includes(value), `must be one of ${EVENT_TYPES.join(', ')}`)),
    secret: text,
  }),
  'roles?': listOf(shape({ slug: text, 'permissions?': listOf(text) })),
  'organizations?': listOf(shape({ 'id?': like(/^org_\w+$/, 'must begin with org_'), name: text })),
  'accounts?': listOf(
    shape({
      'id?': like(/^user_\w+$/, 'must begin with user_'),
      email: like(/^[^\s@]+@[^\s@]+$/, 'must be an email address'),
      'emailVerified?': be(value => typeof value === 'boolean', 'must be true or false'),
      password: text,
      'firstName?': text,
      'lastName?': text,
      'memberships?': listOf(
        shape({
          organization: text,
          'role?': text,
          'status?': be(value => ['active', 'inactive'].includes(value), 'must be active or inactive'),
        }),
      ),
    }),
  ),
})

/** @param {string[]} names @param {string} what */
function assertNoneTwice(names, what) {
  const at = names.findIndex((name, index) => names.indexOf(name) !== index)
  if (at !== -1) throw wrong(`${what}[${at}]`, 'is there twice')
}

/** @param {unknown} given @returns {Settings} */
export function parseSettings(given) {
  checkSettings(given, '')
  const { roles: ownRoles = [], organizations: named = [], accounts: people = [], ...others } = /** @type {any} */ (given)
  const rest = { webOrigins: [], passwordResetUrl: null, events: null, ...others }
  /** @type {Role[]} */
  const roles = ownRoles.map(({ slug, permissions = [] }) => ({ slug, permissions }))
  if (!roles.some(({ slug }) => slug === 'member')) roles.push({ slug: 'member', permissions: [] })
  /** @type {Settings['organizations']} */
  const organizations = named.map(({ name, id = numberFrom('org', name) }) => ({ id, name }))
  assertNoneTwice(
    roles.map(({ slug }) => slug),
    'roles',
  )
  assertNoneTwice(
    organizations.map(({ id }) => id),
    'organizations',
  )
  /** @param {any} membership @param {string} at @returns {FirstMembership} */
  const membershipOf = ({ organization, role = 'member', status = 'active' }, at) => {
    const found = organizations.filter(({ id, name }) => id === organization || name === organization)
    if (found.length !== 1) throw wrong(`${at}.organization`, 'must name one of "organizations"')
    if (!roles.some(({ slug }) => slug === role)) throw wrong(`${at}.role`, 'must name one of "roles"')
    return { organizationId: found[0].id, role, status }
  }
  /** @type {FirstAccount[]} */
  const accounts = people.map((person, index) => {
    const { email, emailVerified = true, password, firstName = null, lastName = null, memberships = [], ...own } = person
    const at = `accounts[${index}].memberships`
    const places = memberships.map((membership, place) => membershipOf(membership, `${at}[${place}]`))
    assertNoneTwice(
      places.map(({ organizationId }) => organizationId),
      at,
    )
    const id = own.id ?? numberFrom('user', email.toLowerCase())
    return { id, email, emailVerified, password, firstName, lastName, memberships: places }
  })
  assertNoneTwice(
    accounts.map(({ id }) => id),
    'accounts',
  )
  assertNoneTwice(
    accounts.map(({ email }) => email.toLowerCase()),
    'accounts',
  )
  return { ...rest, roles, organizations, accounts }
}

/** @param {string} path */
export function readSettings(path) {
  const given = readJsonFile(path)
  if (given === undefined) throw new Error(`there is no settings file ${path}`)
  return parseSettings(given)
}
