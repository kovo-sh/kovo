// The settings of the lab's Neon, from one JSON file. A name that is not known, or a value of the wrong kind, stops the start.
//   { "origin": "https://ep-app-a.neonauth.app-a.test",
//     "listen": { "host": "0.0.0.0", "port": 443, "certFile": "/tls/cert.pem", "keyFile": "/tls/key.pem" },
//     "postgresPort": 5432,
//     "database": { "host": "kovo-neon-db", "port": 5432, "database": "neondb", "user": "neondb_owner", "password": "..." },
//     "smtp": { "host": "mock-smtp", "port": 2525 },
//     "appOrigins": ["https://app-a.test"], "trustedOrigins": ["https://*.preview.app-a.test"], "confirmAddress": false,
//     "accounts": [{ "email": "ada@app-a.test", "name": "Ada", "password": "...", "emailVerified": true, "role": "admin" }],
//     "organizations": [{ "name": "North", "slug": "north", "members": [{ "email": "ada@app-a.test", "role": "owner" }] }] }
// `postgresPort`: where ordinary Postgres clients are led on to `database` (`postgres-port.mjs`), on the host of `listen`.
// `origin`: the address the app calls, without its path, which is always `/neondb/auth`. `appOrigins`: where the lab opens the app;
// `trustedOrigins`: the domains the app's owner added at Neon. Both may be empty, and so may the last two. An account and an
// organization may have an `id`; without one it follows from the address or the name, so every lab has the same ones. An organization
// needs no owner: at Neon too it stays when the owner's account goes.
// `confirmAddress`: a password signs in only with a confirmed address. The accounts here then have one, but for those with
// `"emailVerified": false`; without it none has one that does not say so, as after a sign-up at Neon.
// Without Neon Auth, for an app that has Neon's database driver alone, `origin` is null and only `listen`, `postgresPort` and
// `database` stand beside it.
// The key that signs cookies is no setting: it comes from a variable (`server.mjs`).
// This file needs no package, so the CLI can check settings before it has fetched any.
import { createHash } from 'node:crypto'
import { readJsonFile } from '../lab-sign-in/files.mjs'
import { isObject } from '../lab-sign-in/jwt.mjs'

/**
 * @typedef {{ host: string, port: number }} Address
 * @typedef {{ id: string, email: string, name: string, password: string, emailVerified: boolean, role: 'user' | 'admin' }} Account
 * @typedef {{ email: string, role: 'owner' | 'admin' | 'member' }} Member
 * @typedef {{ id: string, name: string, slug: string, members: Member[] }} Organization
 * @typedef {Address & { database: string, user: string, password: string }} Database
 * @typedef {{ listen: Address & { certFile: string, keyFile: string }, postgresPort: number, database: Database }} Common
 * @typedef {Common & { origin: null }} DriverSettings
 * @typedef {Common & { origin: string, smtp: Address, appOrigins: string[], trustedOrigins: string[],
 *   confirmAddress: boolean, accounts: Account[], organizations: Organization[] }} AuthSettings
 * @typedef {DriverSettings | AuthSettings} Settings
 */

/** The host in the app's `DATABASE_URL`, in the form of Neon's own, where the driver opens its WebSocket. */
export const DATABASE_HOST = 'ep-kovo-lab.us-east-1.aws.neon.tech'
/** Where the driver sends single queries: it puts `api` for the first word of that host (DR `src/shims/net/index.ts`). */
export const SQL_HOST = 'api.us-east-1.aws.neon.tech'

/** The port in an address that names none, as Neon's do. */
export const POSTGRES_PORT = 5432

/** What Kovo makes for its check at every boot (`check.mjs`, a program, which the CLI must not load); no lab file may name it. */
export const CHECK_ACCOUNTS = Object.freeze(['check@kovo-lab.invalid', 'other-check@kovo-lab.invalid'])
export const CHECK_ORGANIZATION = 'kovo-lab-check'

const text = value => typeof value === 'string' && value !== ''
const flag = value => typeof value === 'boolean'
const port = value => Number.isInteger(value) && value >= 0 && value < 65536
const oneOf = (...values) => value => values.includes(value)
// Better Auth keeps a number that is given to it only in this form (`core/src/db/adapter/get-id-field.ts`): it would replace
// any other by one of its own.
const uuid = value => text(value) && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value)
const origin = value => text(value) && /^https?:[^*]+$/.test(value) && URL.canParse(value) && new URL(value).origin === value
/** Neon: `*` only as the whole first label (docs/auth/guides/configure-domains, "Wildcard domains"). */
const trusted = value => origin(value) || (text(value) && /^https?:\/\/\*\./.test(value) && origin(value.replace('*.', '')))

/** @typedef {(value: any, at: string) => void} Check throws with the name of the setting, never with its value */

/** @param {(value: any) => boolean} test @returns {Check} */
const is = test => (value, at) => {
  if (!test(value)) throw new Error(`the setting "${at}" is missing or not valid`)
}
/** @param {Check} check @returns {Check} */
const listOf = check => (value, at) => {
  is(Array.isArray)(value, at)
  value.forEach((/** @type {unknown} */ item, /** @type {number} */ index) => check(item, `${at}[${index}]`))
}
/** An object with these names only; those that end in `?` may be left out. @param {Record<string, Check>} names @returns {Check} */
const shape = names => (value, at) => {
  is(isObject)(value, at)
  const path = (/** @type {string} */ name) => (at === '' ? name : `${at}.${name}`)
  for (const name of Object.keys(value))
    if (!Object.hasOwn(names, name) && !Object.hasOwn(names, `${name}?`)) throw new Error(`the settings have no "${path(name)}"`)
  for (const [key, check] of Object.entries(names)) {
    const name = key.replace(/\?$/, '')
    if (value[name] !== undefined || name === key) check(value[name], path(name))
  }
}

const COMMON = {
  listen: shape({ host: is(text), port: is(port), certFile: is(text), keyFile: is(text) }),
  postgresPort: is(port),
  database: shape({ host: is(text), port: is(port), database: is(text), user: is(text), password: is(text) }),
}
const checkDriverSettings = shape({ origin: is(value => value === null), ...COMMON })
const checkAuthSettings = shape({
  origin: is(value => origin(value) && value.startsWith('https:')),
  ...COMMON,
  smtp: shape({ host: is(text), port: is(port) }),
  appOrigins: listOf(is(origin)),
  trustedOrigins: listOf(is(trusted)),
  confirmAddress: is(flag),
  accounts: listOf(
    shape({
      'id?': is(uuid),
      email: is(text),
      name: is(text),
      password: is(text),
      'emailVerified?': is(flag),
      'role?': is(oneOf('user', 'admin')),
    }),
  ),
  organizations: listOf(
    shape({
      'id?': is(uuid),
      name: is(text),
      slug: is(text),
      members: listOf(shape({ email: is(text), role: is(oneOf('owner', 'admin', 'member')) })),
    }),
  ),
})

/** The number of what has none in the settings: the same in every lab. @param {'user' | 'organization'} kind @param {string} name */
export function numberOf(kind, name) {
  const hex = createHash('sha256').update(`kovo-lab-neon ${kind} ${name}`).digest('hex')
  // The form of a number made from a name (RFC 9562, version 5).
  const variant = ((parseInt(hex[16], 16) & 0x3) | 0x8).toString(16)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`
}

/** The address of a Postgres with all that a login needs, null for any other. @param {unknown} address @returns {Database | null} */
export function readAddress(address) {
  if (typeof address !== 'string' || !URL.canParse(address)) return null
  const { protocol, hostname, port: given, pathname, username, password } = new URL(address)
  const name = pathname.slice(1)
  if (!['postgres:', 'postgresql:'].includes(protocol) || name.includes('/')) return null
  if ([hostname, name, username, password].includes('')) return null
  try {
    const [database, user, secret] = [name, username, password].map(decodeURIComponent)
    return { host: hostname, port: Number(given || POSTGRES_PORT), database, user, password: secret }
  } catch {
    return null // a `%` that starts no escape
  }
}

/** @param {string} what @param {string[]} values */
function eachOnce(what, values) {
  const twice = values.find((value, index) => values.indexOf(value) !== index)
  if (twice !== undefined) throw new Error(`the settings have ${what} ${JSON.stringify(twice)} twice`)
}

/** @param {unknown} given @returns {Settings} */
export function parseSettings(given) {
  if (!isObject(given)) throw new Error('the settings are not a JSON object')
  const settings = /** @type {any} */ (given)
  if (settings.origin === null) {
    checkDriverSettings(settings, '')
    return settings
  }
  checkAuthSettings(settings, '')
  // Better Auth keeps addresses in small letters.
  const accounts = settings.accounts.map((/** @type {any} */ account) => {
    const email = account.email.toLowerCase()
    return { id: numberOf('user', email), emailVerified: settings.confirmAddress, role: 'user', ...account, email }
  })
  const organizations = settings.organizations.map((/** @type {any} */ organization) => ({
    id: numberOf('organization', organization.name),
    ...organization,
    members: organization.members.map((/** @type {Member} */ member) => ({ ...member, email: member.email.toLowerCase() })),
  }))
  const each = (/** @type {any[]} */ list, /** @type {string} */ name) => list.map(item => item[name])
  eachOnce('the account', each(accounts, 'email'))
  eachOnce('the account number', each(accounts, 'id'))
  eachOnce('the organization', each(organizations, 'slug'))
  eachOnce('the organization number (give one of the two an `id`)', each(organizations, 'id'))
  for (const { slug, members } of organizations) {
    const emails = each(members, 'email')
    eachOnce(`in the organization ${JSON.stringify(slug)} the member`, emails)
    const stranger = emails.find(email => !each(accounts, 'email').includes(email))
    if (stranger !== undefined) throw new Error(`the organization ${JSON.stringify(slug)} has the member ${stranger}, who has no account`)
  }
  return { ...settings, accounts, organizations }
}

/** @param {string} path */
export function readSettings(path) {
  const given = readJsonFile(path)
  if (given === undefined) throw new Error(`there is no settings file ${path}`)
  return parseSettings(given)
}
