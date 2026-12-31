// The Neon Kovo runs in a lab (`neon` in `.kovo/lab.json`), for an app whose database is at Neon, and with `auth` for one that signs
// its users in with Neon Auth: the entry of `lab-sign-in-services.mjs`, which says how such a service runs.
//
//   { "secureAddress": true,
//     "neon": { "database": "postgres://app:lab@db:5432/app",
//               "auth": { "organizations": true,
//                         "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada-1",
//                                        "persona": { "tenant": "org-a", "privilege": "admin" } }] } } }
//
//   service    `kovo-neon`, with `assets/lab-neon/`. It passes the queries of Neon's own driver and the connections of every other client
//              on to the lab's own Postgres, all at the one address an app has at Neon. Neon Auth is Better Auth, which is what Neon
//              runs, with Neon's settings. Its data is in that Postgres too, in the schema `neon_auth` as at Neon, so it has no volume
//   packages   from npm by the lockfile in `assets/lab-neon-install/`, into a volume that all labs share, in a folder that has the
//              lockfile's hash as its name (`lab-shared-downloads.mjs`)
//   order      it starts after the database, and every other service after it, but for the database and what that waits for
//   accounts   with `organizations` each `tenant` of a `persona` is an organization, and `privilege` the role in it
//   address    the app's cookies begin with `__Secure-`: without `secureAddress` the lab runs, but no browser can sign in, and Kovo says so
//   secrets    with `auth`, of `.kovo/.env`: the one that signs its cookies, and one for the app's own cookie (`NEON_AUTH_COOKIE_SECRET`)
//
// No message repeats a password or the address of the database.
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import {
  CHECK_ACCOUNTS, CHECK_ORGANIZATION, DATABASE_HOST, parseSettings, POSTGRES_PORT, readAddress, SQL_HOST,
} from '../assets/lab-neon/settings.mjs'
import { readOverride } from './lab-egress.mjs'
import { LAB_EXT_PIPES, LAB_EXT_SERVICE } from './lab-ext.mjs'
import { accountsAsWritten, parsePersonaLabels } from './lab-persona-labels.mjs'
import { anyHost, hostIn, readLabSecrets, readManifestObject, withHosts, wrongVariable } from './lab-repo-config.mjs'
import { getSharedDownload, SHARED_FOLDER } from './lab-shared-downloads.mjs'
import { ref } from './lab-supabase-names.mjs'
import { saveLabSecret } from './lab-vendor-keys.mjs'

/**
 * @typedef {import('../assets/lab-neon/settings.mjs').Settings} Settings
 * @typedef {{ email: string, name: string, password: string, id?: string, role?: 'user' | 'admin', emailVerified?: boolean }} NeonAccount
 * @typedef {{ name: string, slug: string, members: import('../assets/lab-neon/settings.mjs').Member[] }} NeonOrganization
 * @typedef {{ database: Settings['database'], accounts: NeonAccount[], organizations: NeonOrganization[], trustedOrigins: string[],
 *   confirmAddress: boolean }} NeonAuthBlock
 * @typedef {{ database: Settings['database'], accounts: null }} NeonDriverBlock the app has its database at Neon and no Neon Auth
 * @typedef {NeonAuthBlock | NeonDriverBlock} NeonBlock what the service is started from
 * @typedef {{ kind: 'on', block: NeonBlock, written: object }} NeonOn `written`: the block as the lab file has it
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string } | NeonOn} LabNeon
 * @typedef {import('./lab-engine.mjs').AddressForm} AddressForm
 */

const LABEL = 'Neon'
const AUTH_LABEL = 'Neon Auth'
const SERVICE = 'kovo-neon'
/** The form of Neon's own addresses (https://neon.com/docs/auth/guides/manage-auth-api). */
const HOST = 'ep-kovo-lab.neonauth.us-east-1.aws.neon.tech'
const ORIGIN = `https://${HOST}`
const BASE_URL = `${ORIGIN}/neondb/auth`
const URL_VARIABLE = 'NEON_AUTH_BASE_URL'
const COOKIE_SECRET = 'KOVO_NEON_COOKIE_SECRET'
const AUTH_SECRET = 'KOVO_NEON_AUTH_SECRET'
const HOSTS = [HOST, SQL_HOST, DATABASE_HOST]
const NOT_COVERED = Object.freeze(['the Data API', '`authToken` of the driver', 'a second database at Neon'])
const AUTH_NOT_COVERED = Object.freeze([
  'sign-in with Google, GitHub and others', 'mailed links that sign in or confirm an address', "pages that call Neon Auth themselves",
  "Neon Auth's webhooks and limits on tries",
])

const KEYS = ['database', 'auth']
const AUTH_KEYS = ['accounts', 'organizations', 'signUp', 'confirmAddress', 'trustedOrigins']
/** Where the block has addresses. */
const TRUSTED_AT = '.auth.trustedOrigins'
const ACCOUNT_KEYS = ['email', 'password', 'id', 'name', 'role', 'emailVerified', 'persona']
/** The addresses Better Auth takes (`z.email()` of its `zod`). */
const EMAIL = /^(?:[A-Za-z0-9_'+-]+\.)*[A-Za-z0-9_'+-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,}$/

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = v => typeof v === 'string' && v.trim() !== ''

/** Neon has these three roles alone. @param {string | null} privilege */
const roleOf = privilege => (privilege === 'owner' || privilege === 'admin' ? privilege : 'member')

/** `neon` of `.kovo/lab.json`, checked. @param {string} repo host path @returns {LabNeon} */
export function readLabNeon(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const { neon, externalServices } = read.value
  if (neon === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), reason: `.kovo/lab.json neon${why}. Fix it, then retry.` })
  /** @param {string} at @param {object} given @param {string[]} keys */
  const unknown = (at, given, keys) => {
    const extra = Object.keys(given).find(key => !keys.includes(key))
    return extra === undefined ? null : invalid(`${at} has "${extra}"; it takes ${keys.join(', ')}`)
  }
  if (!isObject(neon)) return invalid(' must be an object')
  const extra = unknown('', neon, KEYS)
  if (extra !== null) return extra
  const database = /[?#]/.test(String(neon.database)) ? null : readAddress(neon.database)
  if (database === null)
    return invalid('.database must be the address of the Postgres in the lab file, such as postgres://app:lab@db:5432/app: the name of ' +
      'its service as the host, with user, password and database, and nothing after them')
  const outside = (Array.isArray(externalServices) ? externalServices : []).map(s => String(s?.host).toLowerCase())
  const both = HOSTS.find(host => outside.includes(host))
  if (both !== undefined)
    return invalid(` answers for ${both}, which externalServices also lists; Kovo never forwards such a host. Remove it there`)
  const { auth } = neon
  if (auth === undefined) return { kind: 'on', block: { database, accounts: null }, written: neon }
  if (!isObject(auth)) return invalid('.auth must be an object')
  const extraInAuth = unknown('.auth', auth, AUTH_KEYS)
  if (extraInAuth !== null) return extraInAuth
  const { accounts: listed = [], organizations: hasOrganizations = false, trustedOrigins = [] } = auth
  const { signUp = true, confirmAddress = false } = auth
  if (typeof hasOrganizations !== 'boolean') return invalid('.auth.organizations must be true or false')
  if (typeof confirmAddress !== 'boolean') return invalid('.auth.confirmAddress must be true or false')
  if (signUp !== true)
    return invalid('.auth.signUp can only be true yet. Leave it out and tell the user that this is not as in production')
  if (!Array.isArray(listed)) return invalid('.auth.accounts must be a list of test accounts')
  if (!Array.isArray(trustedOrigins) || !trustedOrigins.every(isText)) return invalid('.auth.trustedOrigins must be a list of addresses')
  const variable = wrongVariable({ [TRUSTED_AT]: trustedOrigins }, null)
  if (variable !== null) return invalid(variable)

  /** @type {NeonAccount[]} */
  const accounts = []
  /** @type {Map<string, NeonOrganization>} */
  const organizations = new Map()
  for (const [i, account] of listed.entries()) {
    const at = `.auth.accounts[${i}]`
    if (!isObject(account) || !isText(account.email) || !isText(account.password))
      return invalid(`${at} needs an \`email\` and a made-up lab \`password\``)
    const extraInAccount = unknown(at, account, ACCOUNT_KEYS)
    if (extraInAccount !== null) return extraInAccount
    const { persona, ...own } = account
    const email = own.email.toLowerCase()
    if (!EMAIL.test(email)) return invalid(`${at}.email is no address that Neon Auth takes`)
    if (CHECK_ACCOUNTS.includes(email)) return invalid(`${at} is an account Kovo keeps for its own check`)
    const labels = parsePersonaLabels(persona)
    if (labels.kind === 'wrong') return invalid(`${at}${labels.why}`)
    accounts.push({ name: email.split('@')[0], ...own, email })
    const { tenant, privilege } = labels.labels
    if (!hasOrganizations || tenant === null) continue
    const slug = tenant.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean).join('-')
    if (slug === '' || slug === CHECK_ORGANIZATION)
      return invalid(`${at}.persona.tenant cannot be the name of an organization: it needs a letter or digit, ` +
        `and not be ${CHECK_ORGANIZATION}`)
    const organization = organizations.get(tenant) ?? { name: tenant, slug, members: [] }
    organization.members.push({ email, role: roleOf(privilege) })
    organizations.set(tenant, organization)
  }
  const block = { database, accounts, organizations: [...organizations.values()], trustedOrigins, confirmAddress }
  try {
    // The service's own rules, so that it never stops at its start over the block.
    parseSettings(written(block, { host: '0.0.0.0', port: 443, certFile: 'cert', keyFile: 'key' }, [], anyHost))
  } catch (error) {
    return invalid(`.auth is not valid: ${error?.message}. An \`id\` is a UUID in small letters, \`role\` is user or admin, and a ` +
      'trusted origin is an address without a path, such as https://app-a.test or https://*.app-a.test')
  }
  const asWritten = auth.accounts === undefined ? auth : { ...auth, accounts: accountsAsWritten(listed) }
  return { kind: 'on', block, written: { ...neon, auth: asWritten } }
}

/**
 * The settings file of the service. @param {NeonBlock} block @param {Settings['listen']} listen @param {string[]} appOrigins
 * @param {(variable: string) => string} hostOf
 */
const written = (block, listen, appOrigins, hostOf) =>
  block.accounts === null ? { origin: null, listen, postgresPort: POSTGRES_PORT, database: block.database } : {
    origin: ORIGIN,
    listen,
    postgresPort: POSTGRES_PORT,
    smtp: { host: LAB_EXT_SERVICE, port: LAB_EXT_PIPES.find(({ socket }) => socket === 'smtp.sock')?.port },
    appOrigins,
    ...block,
    trustedOrigins: block.trustedOrigins.map(uri => withHosts(uri, hostOf)),
  }

/**
 * The accounts for `kovo persona add --all-lab-accounts`, without those whose password signs nobody in: `confirmAddress` refuses it.
 * @param {string} repo @returns {import('./lab-sign-in-services.mjs').ServiceAccounts}
 */
function accountsOf(repo) {
  const neon = readLabNeon(repo)
  if (neon.kind === 'invalid') return neon
  if (neon.kind === 'off') return { kind: 'accounts', accounts: [] }
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const { accounts = [], confirmAddress = false } = read.value.neon.auth ?? {}
  const canSignIn = ({ emailVerified }) => !(confirmAddress && emailVerified === false)
  return { kind: 'accounts', accounts: accounts.filter(canSignIn) }
}

/**
 * The database and every service it waits for, itself or through another.
 * @param {any} model @param {string} database @returns {string[]}
 */
function startsBefore(model, database) {
  const before = new Set([database])
  // A set goes on with what is added to it meanwhile. Compose has refused a lab file whose services wait for each other.
  for (const name of before) for (const next of Object.keys(model.services[name]?.depends_on ?? {})) before.add(next)
  return [...before]
}

/** Whether Docker can tell when a service is ready. @param {any} service */
const saysWhenReady = ({ healthcheck }) =>
  healthcheck != null && healthcheck.disable !== true && ![healthcheck.test].flat().includes('NONE')

/** @param {NeonOn} neon @param {any} model the lab file's @returns {import('./lab-sign-in-services.mjs').LabFit} */
function refuses({ block }, model) {
  const { database: { host }, accounts } = block
  /** @param {string[]} names @param {string} hint */
  const refused = (names, hint) =>
    ({ kind: /** @type {const} */ ('refused'), services: names.map(name => ({ name, healthy: false, logTail: [] })), hint })
  const variable = block.accounts === null ? null
    : wrongVariable({ [TRUSTED_AT]: block.trustedOrigins }, Object.keys(model.services).sort())
  if (variable !== null) return refused([], `.kovo/lab.json neon${variable}. Fix it, then retry.`)
  const elsewhere = accounts === null ? [] : Object.keys(model.services).filter(name => {
    const { environment, build } = model.services[name]
    return [environment, build?.args].some(given => given?.[URL_VARIABLE] != null && given[URL_VARIABLE] !== BASE_URL)
  }).sort()
  if (elsewhere.length > 0)
    return refused(elsewhere,
      `${elsewhere.join(', ')}: ${URL_VARIABLE} is not the address of the lab's ${AUTH_LABEL}. It may be the user's real one, which ` +
        `a lab must never use. Set it to ${BASE_URL} in the lab file, also where an env file or a build argument sets it, then retry.`)
  if (model.services[host] === undefined)
    return refused([],
      '`neon.database` in .kovo/lab.json names a host that is no service of the lab file. It has to be the Postgres of the lab, by the ' +
        `name of its service (the lab file has ${Object.keys(model.services).sort().join(', ')}), never a database outside of it. ` +
        'Correct it, then retry.')
  if (!saysWhenReady(model.services[host]))
    return refused([host],
      `${host} has no \`healthcheck\`, so Docker cannot tell when the lab's ${LABEL} may start on it. Give it one in the lab file ` +
        '(`kovo guide lab-file` has an example), then retry.')
  if (model.services[host].environment?.POSTGRES_HOST_AUTH_METHOD === 'trust')
    return refused([host],
      `${host} takes every password (\`POSTGRES_HOST_AUTH_METHOD: trust\`), and Neon does not. Take that setting out in the lab file, ` +
        'then retry.')
  return { kind: 'fine' }
}

/** What a Postgres says when the address in the block is wrong: password, user, database, rights in it. */
const DATABASE_REFUSED = /lab-neon did not start: (?:28P01|28000|3D000|42501) (.+)$/
const DATABASE_SILENT = /lab-neon waits for (the database at \S+, which takes no connection)$/

/** @type {import('./lab-sign-in-services.mjs').OwnContainer['mistake']} */
function databaseMistake(logTail, { again, retry }) {
  const said = logTail.map(line => DATABASE_REFUSED.exec(line)?.[1]).findLast(Boolean)
  const silent = DATABASE_SILENT.exec(logTail.at(-1) ?? '')?.[1]
  if (said === undefined && silent === undefined) return null
  const why = said === undefined ? `it waited for ${silent}` : `the lab's database refused it: ${said}`
  return `The lab's ${LABEL} did not start${again}: ${why}. Compare \`neon.database\` in .kovo/lab.json with that service in the ` +
    `lab file (user, password, port, database), ${retry}.`
}

const INSTALL = new URL('../assets/lab-neon-install/', import.meta.url)
const fileOf = (/** @type {string} */ name) => readFileSync(new URL(name, INSTALL), 'utf8')
const PACKAGES_VOLUME = 'kovo-neon-packages'
const PACKAGES = "the packages of the lab's Neon"
/** The folder of the packages in their volume. */
const packagesFolder = () => createHash('sha256').update(fileOf('package-lock.json')).digest('hex')
/** Where Node looks for the packages of a program that has none in a folder above its own. */
const AT = '/node_modules'
const packagesPath = () => `${packagesFolder()}${AT}`

/**
 * The packages, for a start with an override.
 * @type {import('./lab-sign-in-services.mjs').ServiceDownload['get']}
 */
async function getPackages(engine, override, onDownload) {
  const mount = readOverride(override).services?.[SERVICE]?.volumes?.find(({ source }) => source === PACKAGES_VOLUME)
  // A restart runs the program that its boot recorded, and those are not its packages.
  if (mount?.volume.subpath !== packagesPath())
    return {
      kind: 'failed', fixBy: 'kovo',
      reason: `Another version of Kovo booted this lab, with other packages for its ${LABEL}. Run \`kovo lab boot --json\` to boot it ` +
        'again.',
    }
  const files = Object.fromEntries(['package.json', 'package-lock.json'].map(name => [name, fileOf(name)]))
  const packages = { name: packagesFolder(), files }
  return getSharedDownload(engine, {
    volume: PACKAGES_VOLUME,
    shared: 'neon-packages',
    container: 'kovo-neon-packages-download',
    what: PACKAGES,
    label: `${PACKAGES} (22 MB)`,
    thing: 'what',
    publisher: 'npm',
    host: 'registry.npmjs.org',
    bytes: null,
    env: [],
    program: `${fileOf('fetch-packages.mjs')}\nawait fetchAsContainer(${JSON.stringify(packages)}, '${SHARED_FOLDER}')\n`,
  }, onDownload)
}

/** @type {import('./lab-sign-in-services.mjs').SignInService<NeonOn>['container']} */
const container = ({ block: { database: { host }, accounts } }, model) => ({
  before: startsBefore(model, host),
  service: {
    environment: accounts === null ? {} : { [AUTH_SECRET]: ref(AUTH_SECRET) },
    depends_on: { [host]: { condition: 'service_healthy' } },
    volumes: [{
      type: 'volume', source: PACKAGES_VOLUME, target: AT, read_only: true, volume: { subpath: packagesPath(), nocopy: true },
    }],
  },
  volumes: { [PACKAGES_VOLUME]: { external: true, name: PACKAGES_VOLUME } },
})

/** @param {NeonOn} neon @param {string} repo host path */
function makeKeys({ block }, repo) {
  if (block.accounts === null) return
  const have = new Set(readLabSecrets(repo).map(({ name }) => name))
  for (const name of [COOKIE_SECRET, AUTH_SECRET]) if (!have.has(name)) saveLabSecret(repo, name, randomBytes(32).toString('hex'))
}

/**
 * Why nobody can sign in to the app at the lab's address, or null when a browser takes the app's cookies there.
 * @param {NeonOn} neon @param {AddressForm} form
 */
const noSignIn = ({ block }, form) =>
  block.accounts === null || form === 'secure' ? null :
    `Kovo cannot sign in to this app yet: the names of its ${AUTH_LABEL} cookies begin with \`__Secure-\`, and a browser takes those only ` +
    'at a secure address. Add `"secureAddress": true` to .kovo/lab.json, beside `neon`, then run `kovo lab boot --json` again.'

/** @type {import('./lab-sign-in-services.mjs').SignInService<NeonOn>['warnings']} */
function warnings(neon, form) {
  const message = noSignIn(neon, form)
  return message === null ? [] : [{ code: 'neon_needs_secure_address', message }]
}

/** @param {NeonOn} neon @param {AddressForm} form */
function report(neon, form) {
  const { block } = neon
  const blocked = noSignIn(neon, form)
  const hasAuth = block.accounts !== null
  const untested = [...(hasAuth ? AUTH_NOT_COVERED : []), ...NOT_COVERED]
  const auth =
    `${AUTH_LABEL}: Kovo runs Better Auth, which is what Neon runs, with Neon's settings on the lab's own database. Answers with ` +
    '`x-neon-ret-request-id: kovo-lab-...` come from it and not from the app. The app needs ' +
    `${URL_VARIABLE}=${BASE_URL} and NEON_AUTH_COOKIE_SECRET=${ref(COOKIE_SECRET)}. Mailed codes and links are in ` +
    '`kovo lab mail --json`. '
  const note =
    `${blocked === null ? '' : `${blocked} `}${hasAuth ? auth : ''}Neon's database: Neon's own driver and every other client of Postgres ` +
    `reach the lab's own database at postgresql://<user>:<password>@${DATABASE_HOST}/<database>?sslmode=require, with what ` +
    `\`neon.database\` in .kovo/lab.json has. Not in the lab, so untested: ${untested.join(', ')}`
  return { untested, note }
}

/** @type {import('./lab-sign-in-services.mjs').SignInService<NeonOn>} */
export const NEON = Object.freeze({
  name: 'neon',
  label: LABEL,
  product: 'Neon Auth or has its database at Neon',
  read: readLabNeon,
  alsoReads: () => [],
  makeKeys,
  service: SERVICE,
  ports: [POSTGRES_PORT],
  volume: null,
  download: () => ({ what: PACKAGES, get: getPackages }),
  container,
  mistake: databaseMistake,
  program: ['lab-neon', 'lab-sign-in', 'emulate-compat/resend/smtp.mjs'],
  settings: ({ block }, { appOrigins, listen, names }) => written(block, listen, appOrigins, hostIn(names)),
  // The server tells a run about Neon Auth by the vendor `neon` (`src/server/boundary/custody/lab-vendor-routes.ts`).
  routes: ({ block }) => [
    ...(block.accounts === null ? [] : [{ vendor: 'neon', label: AUTH_LABEL, host: HOST, composeService: SERVICE }]),
    ...[SQL_HOST, DATABASE_HOST].map(host => ({ vendor: 'neon-database', label: LABEL, host, composeService: SERVICE })),
  ],
  appFolders: [],
  beside: () => [],
  more: { containers: [], volumes: [{ name: PACKAGES_VOLUME, what: PACKAGES }] },
  signInVia: () => 'form',
  accountsAt: 'neon.auth.accounts',
  accounts: accountsOf,
  refuses,
  events: () => null,
  report,
  warnings,
})
