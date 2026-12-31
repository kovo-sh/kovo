// The WorkOS sign-in service Kovo runs in a lab whose app signs its users in with AuthKit (`workos` in `.kovo/lab.json`): the block,
// and the entry of `lab-sign-in-services.mjs`, which says how such a service runs.
//
//   { "workos": { "redirectUris": ["/callback"], "signOutUris": ["/"], "clientId": "client_...", "apiHostname": "auth.app-a.test",
//                 "roles": [{ "slug": "admin", "permissions": ["posts:write"] }, { "slug": "member" }],
//                 "organizations": [{ "id": "org_a", "name": "org-a" }],
//                 "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada", "id": "user_ada", "firstName": "Ada",
//                                "persona": { "tenant": "org-a", "privilege": "admin" } }],
//                 "signInPage": "app", "passwordResetUrl": "/reset-password" } }
//
//   service    `kovo-workos`, with `assets/lab-workos/`. Its keys, accounts and sessions are in its volume
//   addresses  a path is one on the app's own address in the lab, which differs from folder to folder; a whole address stays as it is.
//              The service compares them by their exact text
//   key        made once into `.kovo/.env`, and never shown. The user's own key has no part in the lab, so no service may have one.
//              So is the client id, unless the block has it: that one is public, and stands in the app's code
//   accounts   `persona.tenant` is the organization of an account, by its name or id; one that is not listed is made. `persona.privilege`
//              `owner` and `admin` are the role `admin` there and all others `member`, as in the lab's Clerk, unless `role` names another
//   forms      an app with sign-in forms of its own says `"signInPage": "app"`: Kovo then signs the accounts in there. The service does
//              the same either way. Its mail goes to the lab's mail catcher, and `passwordResetUrl` is the app's page for a new password.
//              With `"emailVerified": false` nobody confirmed the address of an account yet, so only the app's form can sign it in
//
// No message repeats a password or a key.
import { CHECK_EMAIL, CHECK_ID } from '../assets/lab-workos/users.mjs'
import { newNumber } from '../assets/lab-workos/store.mjs'
import { parseSettings } from '../assets/lab-workos/settings.mjs'
import { randomBytes } from 'node:crypto'
import { parsePersonaLabels } from './lab-persona-labels.mjs'
import { LAB_EXT_PIPES, LAB_EXT_SERVICE } from './lab-ext.mjs'
import { isHostName, readLabSecrets, readManifestObject } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { saveLabSecret } from './lab-vendor-keys.mjs'

/**
 * @typedef {{ slug: string, permissions?: string[] }} Role
 * @typedef {{ id?: string, name: string }} Organization
 * @typedef {{ email: string, password: string, id?: string, firstName?: string, lastName?: string,
 *   emailVerified?: boolean, memberships: { organization: string, role: string }[] }} Account as the service gets it
 * @typedef {{ clientId: string | null, apiHostname: string, redirectUris: string[], signOutUris: string[],
 *   passwordResetUrl?: string, roles: Role[], organizations: Organization[], accounts: Account[] }} Block what the service is started
 *   from; `clientId`: null when Kovo makes one
 * @typedef {'app' | 'workos'} SignInPage
 * @typedef {{ kind: 'on', repo: string, block: Block, signInPage: SignInPage }} WorkosOn `repo`: its folder on this computer, where
 *   the lab's key is; `signInPage`: whose page the accounts sign in on, which only Kovo's own browser has to know
 */

const LABEL = 'WorkOS sign-in'
const SERVICE = 'kovo-workos'
const API_HOST = 'api.workos.com'
/** The variables of `.kovo/.env`. */
const API_KEY = 'KOVO_WORKOS_API_KEY'
const CLIENT_ID = 'KOVO_WORKOS_CLIENT_ID'

/** What of WorkOS the lab leaves out. */
const NOT_COVERED = Object.freeze([
  'apps that sign in from the browser alone (authkit-react, authkit-js)',
  'sign-up on the hosted page',
  'second factor, passkeys and Radar',
  "calls of the app's server other than those of its own sign-in forms and for users, organizations, memberships, roles and sessions",
  'widgets and the Admin Portal',
  'Directory Sync and single sign-on connections',
  'AuthKit for MCP clients',
  'fine-grained authorization, Vault, Pipes and feature flags',
  'JWT templates',
  'device sign-in',
  'limits on tries, other than three for a mailed code',
  'how easily a password is guessed, and every rule for one from a reset link',
])

const KEYS = [
  'redirectUris',
  'signOutUris',
  'clientId',
  'apiHostname',
  'roles',
  'organizations',
  'accounts',
  'signInPage',
  'passwordResetUrl',
]
const ACCOUNT_KEYS = [
  'email',
  'password',
  'id',
  'firstName',
  'lastName',
  'role',
  'persona',
  'emailVerified',
]
const ROLE_KEYS = ['slug', 'permissions']
const ORGANIZATION_KEYS = ['id', 'name']

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = v => typeof v === 'string' && v.trim() !== ''
const isPath = uri => /^\/(?!\/)/.test(uri)
const isUri = uri => isText(uri) && (uri.startsWith('/') ? isPath(uri) : URL.canParse(uri))

/**
 * The addresses for the service. The front page has two texts, with its last slash and without: apps write both.
 * @param {string[]} uris @param {string[]} origins the app's own
 */
const atOrigins = (uris, origins) => [
  ...new Set(
    uris.flatMap(uri =>
      isPath(uri) ? origins.flatMap(at => (uri === '/' ? [`${at}/`, at] : [`${at}${uri}`])) : [uri],
    ),
  ),
]

/** Why the block is wrong, as the end of a sentence that begins with its place. */
class Wrong extends Error {}

/** @param {unknown} value @param {string} at @param {string} what @returns {any[]} */
function listOf(value, at, what) {
  if (!Array.isArray(value)) throw new Wrong(`${at} must be a list of ${what}`)
  return value
}
/** @param {unknown} value @param {string} at @param {string[]} keys @returns {Record<string, any>} */
function objectWith(value, at, keys) {
  if (!isObject(value)) throw new Wrong(`${at} must be an object with ${keys.join(', ')}`)
  const extra = Object.keys(value).find(key => !keys.includes(key))
  if (extra !== undefined) throw new Wrong(`${at} has "${extra}"; it takes ${keys.join(', ')}`)
  return /** @type {Record<string, any>} */ (value)
}

/** @param {unknown} value @param {string} at @returns {string[]} */
function readUris(value, at) {
  const uris = listOf(value, at, 'addresses')
  const wrong = uris.findIndex(uri => !isUri(uri))
  if (wrong !== -1 || uris.length === 0)
    throw new Wrong(
      `${at}${wrong === -1 ? '' : `[${wrong}]`} must have a path of the app, such as /callback, or a whole address`,
    )
  return uris
}

/**
 * The account as the service gets it. A tenant that `organizations` lacks is added there.
 * @param {unknown} listed @param {string} at @param {Role[]} roles @param {Organization[]} organizations
 * @param {SignInPage} signInPage @returns {Account}
 */
function readAccount(listed, at, roles, organizations, signInPage) {
  const { email, password, id, firstName, lastName, role, persona, emailVerified } = objectWith(
    listed,
    at,
    ACCOUNT_KEYS,
  )
  if (!isText(email) || !isText(password))
    throw new Wrong(`${at} needs an \`email\` and a made-up lab \`password\``)
  if (email.toLowerCase() === CHECK_EMAIL || id === CHECK_ID)
    throw new Wrong(`${at} is an account Kovo keeps for its own check`)
  if (emailVerified === false && signInPage !== 'app')
    throw new Wrong(
      `${at}.emailVerified is false, and the lab's own sign-in page cannot confirm an address. Only an app with a form of its own ` +
        '(`"signInPage": "app"`) can',
    )
  const parsed = parsePersonaLabels(persona)
  if (parsed.kind === 'wrong') throw new Wrong(`${at}${parsed.why}`)
  const { tenant, privilege } = parsed.labels
  const own = {
    email,
    password,
    ...(id !== undefined && { id }),
    ...(firstName !== undefined && { firstName }),
  }
  const account = {
    ...own,
    ...(lastName !== undefined && { lastName }),
    ...(emailVerified !== undefined && { emailVerified }),
  }
  if (tenant === null) {
    if (role === undefined) return { ...account, memberships: [] }
    throw new Wrong(
      `${at}.role is a role in an organization, and the account has none: name it in \`persona.tenant\``,
    )
  }
  const wanted = role ?? (privilege === 'owner' || privilege === 'admin' ? 'admin' : 'member')
  const slugs = roles.map(({ slug }) => slug)
  if (!slugs.includes(wanted)) {
    const from =
      role === undefined
        ? ` gets the role "${wanted}" from its \`persona.privilege\``
        : `.role is ${JSON.stringify(role)}`
    throw new Wrong(
      `${at}${from}, which \`roles\` does not list. It has ${slugs.join(', ')}: add the role there, or name one of these in \`role\``,
    )
  }
  if (!organizations.some(({ id: own, name }) => own === tenant || name === tenant))
    organizations.push({ name: tenant })
  return { ...account, memberships: [{ organization: tenant, role: wanted }] }
}

/** @param {unknown} given @param {unknown} externalServices @returns {Pick<WorkosOn, 'block' | 'signInPage'>} */
function readBlock(given, externalServices) {
  const block = objectWith(given, '', KEYS)
  const redirectUris = readUris(block.redirectUris, '.redirectUris')
  const signOutUris = readUris(block.signOutUris ?? ['/'], '.signOutUris')
  const { clientId = null, apiHostname = API_HOST, signInPage = 'workos', passwordResetUrl } = block
  if (signInPage !== 'app' && signInPage !== 'workos')
    throw new Wrong(
      '.signInPage must be "app" when the app has a sign-in form of its own, and "workos" or left out when it leads to WorkOS\'s page',
    )
  if (passwordResetUrl !== undefined && !isUri(passwordResetUrl))
    throw new Wrong(
      '.passwordResetUrl must be the path of the app\'s page for a new password, such as /reset-password, or its whole address',
    )
  if (clientId !== null && !(isText(clientId) && /^client_[\w-]+$/.test(clientId)))
    throw new Wrong(
      ".clientId must be the client id in the app's code, which begins with client_. Leave it out if the code has none",
    )
  if (!isHostName(apiHostname) || !/\.[^.]*[a-z][^.]*$/i.test(apiHostname))
    throw new Wrong(
      `.apiHostname must be the bare host name that the app calls WorkOS by. Without it that is ${API_HOST}`,
    )
  const host = apiHostname.toLowerCase()
  if (
    (Array.isArray(externalServices) ? externalServices : []).some(
      service => String(service?.host).toLowerCase() === host,
    )
  )
    throw new Wrong(
      ` answers for ${host}, which externalServices also lists; Kovo never forwards such a host. Remove it there`,
    )

  const roles = listOf(block.roles ?? [{ slug: 'admin' }], '.roles', 'roles').map(
    (/** @type {unknown} */ listed, /** @type {number} */ i) => {
      const role = objectWith(listed, `.roles[${i}]`, ROLE_KEYS)
      if (!isText(role.slug)) throw new Wrong(`.roles[${i}].slug must be a text`)
      return /** @type {Role} */ (role)
    },
  )
  // Every environment of WorkOS has it.
  if (!roles.some(({ slug }) => slug === 'member')) roles.push({ slug: 'member' })
  const organizations = listOf(block.organizations ?? [], '.organizations', 'organizations').map(
    (listed, i) => {
      const organization = objectWith(listed, `.organizations[${i}]`, ORGANIZATION_KEYS)
      if (!isText(organization.name)) throw new Wrong(`.organizations[${i}].name must be a text`)
      return /** @type {Organization} */ (organization)
    },
  )
  const accounts = listOf(block.accounts ?? [], '.accounts', 'test accounts').map((listed, i) =>
    readAccount(listed, `.accounts[${i}]`, roles, organizations, signInPage),
  )
  return {
    signInPage,
    block: {
      ...{ clientId, apiHostname: host, redirectUris, signOutUris },
      ...(passwordResetUrl !== undefined && { passwordResetUrl }),
      ...{ roles, organizations, accounts },
    },
  }
}

/** The settings of the service. @param {Block} block @param {{ clientId: string, apiKey: string, origins: string[], dataDir: string,
 *   listen: import('./lab-sign-in-services.mjs').ServicePlace['listen'] }} lab */
const settingsOf = (
  { apiHostname, redirectUris, signOutUris, passwordResetUrl, clientId: _, ...rest },
  { origins, ...lab },
) => ({
  ...lab,
  ...rest,
  host: apiHostname,
  redirectUris: atOrigins(redirectUris, origins),
  signOutUris: atOrigins(signOutUris, origins),
  // A mail has one link, so the app's first address counts.
  ...(passwordResetUrl !== undefined && {
    passwordResetUrl: atOrigins([passwordResetUrl], origins)[0],
  }),
  smtp: { host: LAB_EXT_SERVICE, port: LAB_EXT_PIPES.find(({ socket }) => socket === 'smtp.sock')?.port },
})

/**
 * `workos` of `.kovo/lab.json`, checked.
 * @param {string} repo @returns {{ kind: 'off' } | { kind: 'invalid', reason: string } | WorkosOn}
 */
function readLabWorkos(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const { workos, externalServices } = read.value
  if (workos === undefined) return { kind: 'off' }
  try {
    const { block, signInPage } = readBlock(workos, externalServices)
    try {
      // The service's own rules, so that it never stops at its start over the block. What the lab adds stands in here.
      const listen = { host: '0.0.0.0', port: 443, certFile: '/cert', keyFile: '/key' }
      parseSettings(
        settingsOf(block, {
          clientId: 'client_x',
          apiKey: 'x',
          origins: ['http://app-a:3000'],
          dataDir: '/data',
          listen,
        }),
      )
    } catch (error) {
      throw new Wrong(` is not right: ${String(/** @type {Error} */ (error).message)}`)
    }
    return { kind: 'on', repo, block, signInPage }
  } catch (error) {
    if (!(error instanceof Wrong)) throw error
    return { kind: 'invalid', reason: `.kovo/lab.json workos${error.message}. Fix it, then retry.` }
  }
}

/** The key and the client id of the lab; undefined for one that Kovo has not made yet. @param {WorkosOn} workos */
function labKeys({ repo, block }) {
  const kept = new Map(readLabSecrets(repo).map(({ name, value }) => [name, value]))
  return { apiKey: kept.get(API_KEY), clientId: block.clientId ?? kept.get(CLIENT_ID) }
}

/** @param {WorkosOn} workos */
function makeKeys(workos) {
  const { apiKey, clientId } = labKeys(workos)
  if (apiKey === undefined)
    saveLabSecret(workos.repo, API_KEY, `sk_test_${randomBytes(24).toString('hex')}`)
  if (clientId === undefined) saveLabSecret(workos.repo, CLIENT_ID, `client_${newNumber()}`)
}

/** @param {WorkosOn} workos @param {import('./lab-sign-in-services.mjs').ServicePlace} place */
function settings(workos, { appOrigins, home, listen }) {
  const { apiKey, clientId } = labKeys(workos)
  if (apiKey === undefined || clientId === undefined)
    throw new Error(`${LAB_ENV_FILE} has no ${apiKey === undefined ? API_KEY : CLIENT_ID}`)
  const written = settingsOf(workos.block, {
    clientId,
    apiKey,
    origins: appOrigins,
    dataDir: `${home}/data`,
    listen,
  })
  parseSettings(written)
  return written
}

/**
 * The services of the lab file with a key or a client id that is not the lab's. An empty one is none.
 * @param {WorkosOn} workos @param {any} model the lab file's normalized model @returns {import('./lab-sign-in-services.mjs').LabFit}
 */
function refuses(workos, model) {
  const { apiKey, clientId } = labKeys(workos)
  /** @param {string} variable @param {string | undefined} right */
  const others = (variable, right) =>
    Object.keys(model.services)
      .filter(
        name =>
          ![undefined, null, '', right].includes(model.services[name]?.environment?.[variable]),
      )
      .sort()
  /** @param {string[]} names @param {string} hint */
  const refused = (names, hint) => ({
    kind: /** @type {const} */ ('refused'),
    services: names.map(name => ({ name, healthy: false, logTail: [] })),
    hint,
  })
  /** @param {string[]} names @param {string} variable */
  const subject = (names, variable) =>
    `${names.join(', ')} ${names.length === 1 ? 'sets' : 'set'} ${variable}`
  const keys = others('WORKOS_API_KEY', apiKey)
  if (keys.length > 0)
    return refused(
      keys,
      `${subject(keys, 'WORKOS_API_KEY')} to another key than the lab's. It may be the user's real one, which must not be in a lab. ` +
        `Write \`WORKOS_API_KEY: \${${API_KEY}}\` in the lab file: Kovo made that key for this lab. Then retry.`,
    )
  const clients = others('WORKOS_CLIENT_ID', clientId)
  if (clients.length === 0) return { kind: 'fine' }
  const right =
    workos.block.clientId === null
      ? `\`WORKOS_CLIENT_ID: \${${CLIENT_ID}}\``
      : 'the `workos.clientId` of .kovo/lab.json'
  return refused(
    clients,
    `${subject(clients, 'WORKOS_CLIENT_ID')} to another client than the lab's, so nobody could sign in. Write ${right} there, then retry.`,
  )
}

/** @param {WorkosOn} workos */
function report({ block }) {
  const client =
    block.clientId === null
      ? `, WORKOS_CLIENT_ID to \${${CLIENT_ID}}`
      : ', and WORKOS_CLIENT_ID to `workos.clientId`'
  const note =
    `${LABEL}: Kovo runs a strict copy of WorkOS's sign-in, which answers at ${block.apiHostname} in the lab. For the app's server set ` +
    `WORKOS_API_KEY to \${${API_KEY}}${client} in the lab file: Kovo keeps what it made in ${LAB_ENV_FILE}. ` +
    'New `accounts` of .kovo/lab.json are made at the next boot, those there stay as they are, and `kovo persona add --all-lab-accounts` ' +
    `adds them as test accounts. An access token stays good for up to 5 minutes after the sign-out, as at WorkOS. Not in the lab, so ` +
    `untested: ${NOT_COVERED.join('; ')}. Mail with a code or a link to reset a password is in \`kovo lab mail --json\``
  return { untested: [...NOT_COVERED], note }
}

/**
 * Those of the block, for `kovo persona add --all-lab-accounts`. One with an address that nobody confirmed is there for the app's own
 * step: its password alone signs nobody in.
 * @param {string} repo
 */
function accounts(repo) {
  const workos = readLabWorkos(repo)
  if (workos.kind === 'invalid') return workos
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const listed = read.value.workos?.accounts ?? []
  return {
    kind: /** @type {const} */ ('accounts'),
    accounts: listed.filter((/** @type {any} */ { emailVerified }) => emailVerified !== false),
  }
}

/** @param {string} repo */
function signInVia(repo) {
  const workos = readLabWorkos(repo)
  return workos.kind === 'on' && workos.signInPage === 'app' ? 'form' : 'sso'
}

/** @type {import('./lab-sign-in-services.mjs').SignInService<WorkosOn>} */
export const WORKOS = Object.freeze({
  name: 'workos',
  label: LABEL,
  product: 'WorkOS',
  read: readLabWorkos,
  // The recorded lab has the key it was booted with, and a restart gives the app the one that is there now.
  alsoReads: workos => [
    { what: `its keys in ${LAB_ENV_FILE}`, text: JSON.stringify(labKeys(workos)) },
  ],
  makeKeys,
  service: SERVICE,
  volume: 'kovo-workos-data',
  download: () => null,
  container: () => ({ before: [], service: {}, volumes: {} }),
  mistake: null,
  program: ['lab-workos', 'lab-sign-in', 'emulate-compat/resend/smtp.mjs'],
  settings,
  routes: ({ block }) => [
    { vendor: 'workos', label: LABEL, host: block.apiHostname, composeService: SERVICE },
  ],
  appFolders: [],
  beside: () => [],
  more: { containers: [], volumes: [] },
  signInVia,
  accountsAt: 'workos.accounts',
  accounts,
  refuses,
  report,
  warnings: () => [],
})
