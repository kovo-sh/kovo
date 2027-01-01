// Clerk in a lab with no Clerk account. Emulate's Clerk fake has no Frontend API, so a lab app's Clerk widgets cannot
// sign anyone in through it; `vendors.clerk` `use: 'test'` runs the app against a real Clerk development instance
// instead, on the first keys there are:
//
//   1. the user's, typed at the hidden prompt of `kovo lab vendor clerk --use test` (`CLERK_SECRET_KEY` in `.kovo/.env`)
//   2. the app's own development keys in its local env files (`lab-clerk-local-keys.mjs`), read at every boot, restore
//      and persona command and never copied: Kovo keeps only the folder they came from (`local-keys.json`, below)
//   3. ONE unclaimed ("accountless") Clerk development app per lab project, created at boot and reused on later boots
//
// The call is the one the official Clerk CLI makes for `clerk init --accountless`, read from its source at the pinned
// version (npm `clerk@4.7.1`, integrity sha512-6HnguKbfBLay0QikZZJRJh1VXKlIlTR/9e8UV+MslUJtJZY4r8K+qaeTyRPK0WRgtQpCpqldhqb9xiZE++reZQ==;
// `packages/cli-core/src/lib/keyless.ts` `createAccountlessApp`): an unauthenticated form POST to
// `https://api.clerk.com/v1/accountless_applications` answering `{ publishable_key, secret_key, claim_url }`. Kovo makes
// that one call itself, so no third-party code runs, nothing is scaffolded, and no Clerk account is ever signed in to.
//
//   keys      (Kovo's app) `<kovoHome>/labs/<project>.clerk/app.json`, mode 600: never printed, never on argv, never in the repo or
//             its `.env*` files. They reach the lab as compose process env, so `${NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}`
//             and `${CLERK_SECRET_KEY}` in the lab file (service `environment` and `build.args`) resolve to them, and
//             every boot result is scrubbed of them. `kovo lab down --purge` deletes them.
//   settings  organizations through `PATCH /v1/instance/organization_settings` when `uses` lists them; sign-in methods
//             have no Backend API route on an unclaimed app, so Kovo reads the Frontend API environment and says when
//             email + password sign-in needs the app claimed. At boot Clerk also learns the lab's address
//             (`development_origin`), so its hosted sign-in page can send the browser back. Only in the app Kovo created.
//   library   an app whose lockfiles, else its `package.json` files, name only an `@clerk/nextjs` that new Clerk apps refuse gets
//             no app of Kovo's: the boot asks for the user's own development keys instead (`lab-clerk-library.mjs`)
//   egress    `api.clerk.com` and the Frontend API host the publishable key encodes, for the lab app at runtime.
//   sign-in   `kovo lab boot` (and `kovo persona add` in the lab's repo) registers the Frontend API with the Kovo server
//             as the lab project's sign-in provider (`registerLabSignIn`): the server derives its origin from the
//             publishable key, and Kovo's sign-in browser may navigate and submit there, never scan it.
//   personas  `kovo persona add --create-in-clerk` registers the persona, then creates the user through the Backend API
//             with the lab's secret key, as a Clerk test address (`alice+clerk_test@example.com`) whose email-code
//             step Kovo's sign-in answers with Clerk's fixed development code. When `uses` lists `organizations`, the user
//             also joins the organization of its tenant (`lab-clerk-organizations.mjs`).
//   events    Clerk cannot reach the lab, so Kovo itself tells the app about each user it made, its organization and its membership
//             (`lab-clerk-events.mjs`).
import { randomBytes, randomUUID } from 'node:crypto'
import { existsSync, readFileSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { vendor as clerkVendor } from '../assets/emulate-compat/services/clerk.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { oldClerkLibrary, oldLibraryRefusal } from './lab-clerk-library.mjs'
import {
  checkedKeys, clerkKeysInFolder, findLocalClerkKeys, isTestSecretKey, KEYS_FROM_KOVO, keysFromProblem,
} from './lab-clerk-local-keys.mjs'
import { clerkFrontendHost, liveKeysText, liveLabKeys, readLabSecrets, readManifestObject } from './lab-repo-config.mjs'

/**
 * @typedef {import('./lab-clerk-local-keys.mjs').ClerkKeys} ClerkKeys
 * @typedef {{ keys: ClerkKeys, claimUrl: string, createdAt: string, organizations: boolean }} StoredClerkApp
 *   `claimUrl` hands the app to whoever opens it, so it is kept like the keys; `organizations`: Kovo turned them on
 * @typedef {(url: string, init: RequestInit) => Promise<Response>} ClerkFetch the standard `fetch`
 * @typedef {{ home: string, project: string, repo: string, vendors: import('./lab-vendors.mjs').VendorReport[] }} ClerkLab
 * @typedef {{ kind: 'off' }
 *   | { kind: 'user_keys', frontendHost: string | null, publishableKey: string | null, notes: string[] }
 *   | { kind: 'local_keys', keys: ClerkKeys, frontendHost: string, dir: string, files: string[], notes: string[] }
 *   | { kind: 'kovo_app', keys: ClerkKeys, frontendHost: string, created: boolean, dir: string, notes: string[] }
 *   | { kind: 'failed', reason: string }} LabClerk `off`: the lab does not run Clerk in test mode; `user_keys`: the
 *   user's keys in `.kovo/.env` (compose already reads them); `local_keys`: the app's own keys in `files`; `kovo_app`: the app Kovo created
 * @typedef {{ kind: 'old_library', reason: string }} OldClerkLibrary a new Clerk app refuses the app's Clerk library
 * @typedef {import('./lab-news.mjs').FoundAgain<'clerk_origin_not_set'>} ClerkWarning
 * @typedef {{ kind: 'failed', status: number | null, detail: string }} ClerkFailure `status`: null when Clerk did not answer
 * @typedef {{ kind: 'answer', body: any } | ClerkFailure} ClerkAnswer
 * @typedef {{ kind: 'failed', reason: string, check: string | null }} ClerkNotDone `reason` has no full stop; `check`: what to check on
 *   this computer when Clerk did not answer it, null when Clerk refused
 * @typedef {{ publishableKey: string, devApp: 'kovo' | 'user' }} ClerkSignIn what the server derives the lab's
 *   sign-in provider from (`registerLabSignInProvider`): the public key and who owns the development app
 * @typedef {{ kind: 'none' } | { kind: 'clerk', secretKey: string, devApp: ClerkSignIn['devApp'],
 *   organizations: boolean, signIn: ClerkSignIn | null }} PersonaClerk `devApp`: who owns the instance users are created in;
 *   `organizations`: the app uses Clerk's; `signIn` is null when `.kovo/.env` holds the user's secret key without the publishable key
 * @typedef {(name: string, data: unknown) => Promise<any>} ClerkRpc a Kovo server function call (`rpcCall`)
 */

/** The variables the lab reads the keys from (the Next.js names; a lab file maps them to any other name). */
export const CLERK_ENV = Object.freeze({ publishable: 'NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY', secret: 'CLERK_SECRET_KEY' })
/** Where the keys of the app Kovo created live, as a scrubbed boot result names them (`[CLERK_SECRET_KEY from …]`). */
export const KOVO_CLERK_KEYS = "Kovo's Clerk app keys"
const CLERK_API = 'https://api.clerk.com'
const CLERK_API_HOST = 'api.clerk.com'
/** What the user runs to type their own development keys. */
export const TYPE_CLERK_KEYS = 'kovo lab vendor clerk --use test'
/** `applications.from_source` of the apps Kovo creates (the pinned CLI accepts `^[a-z0-9._-]{1,36}$`). */
const ACCOUNTLESS_SOURCE = 'kovo-lab'
/** The pinned CLI's own `CREATE_TIMEOUT_MS` for the same call, used for every Clerk request. */
const CLERK_REQUEST_TIMEOUT_MS = 15_000
const OWN_KEYS = 'To use your own Clerk development keys instead, run `' + TYPE_CLERK_KEYS + '` in your own terminal'

/** Where Kovo keeps the lab's Clerk app. @param {string} home @param {string} project */
export const clerkAppDir = (home, project) => join(home, 'labs', `${project}.clerk`)
const appFile = (home, project) => join(clerkAppDir(home, project), 'app.json')

/**
 * Which folder of the repo the lab's keys are from, when they are the app's own (never the keys). It changes only with the lab
 * ({@link noteClerkStart}): a boot that ends before it has started anything leaves it as it is.
 */
const localKeysFile = (home, project) => join(clerkAppDir(home, project), 'local-keys.json')

/** `vendors.clerk` of `.kovo/lab.json` (`settleLabVendors` checks it at every boot), or null. @param {string} repo */
export function labFileClerk(repo) {
  const manifest = readManifestObject(repo)
  const entry = manifest.kind === 'object' ? manifest.value.vendors?.clerk : undefined
  return entry !== undefined && entry !== null && typeof entry === 'object' ? entry : null
}

/** The Clerk features the lab file lists (`vendors.clerk.uses`). @param {string} repo @returns {string[]} */
export function clerkUses(repo) {
  const uses = labFileClerk(repo)?.uses
  return Array.isArray(uses) ? uses.filter(u => typeof u === 'string') : []
}

/** @param {string} home @param {string} project @returns {{ kind: 'none' } | { kind: 'stored', app: StoredClerkApp } | { kind: 'invalid', reason: string }} */
function readStoredApp(home, project) {
  const file = appFile(home, project)
  if (!existsSync(file) || !statSync(file).isFile()) return { kind: 'none' }
  const invalid = { kind: 'invalid', reason: `${file} is not a Clerk app Kovo wrote. Run \`kovo lab down --purge\`, then boot again.` }
  let raw
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return invalid
  }
  const keys = checkedKeys(raw?.publishableKey, raw?.secretKey)
  if (keys === null || typeof raw.claimUrl !== 'string' || typeof raw.createdAt !== 'string' || typeof raw.organizations !== 'boolean')
    return invalid
  return { kind: 'stored', app: { keys, claimUrl: raw.claimUrl, createdAt: raw.createdAt, organizations: raw.organizations } }
}

/** @param {string} home @param {string} project @param {StoredClerkApp} app */
function storeApp(home, project, app) {
  const { keys, claimUrl, createdAt, organizations } = app
  const text = JSON.stringify({ ...keys, claimUrl, createdAt, organizations }, null, 2)
  writeFileDurable(appFile(home, project), `${text}\n`, 0o600)
}

/** Whether the lab runs Clerk in test mode. @param {ClerkLab['vendors']} vendors */
const clerkInTestMode = vendors => vendors.some(v => v.vendor === 'clerk' && v.use === 'test')

/** The user's own keys in `.kovo/.env`, which always win over an app Kovo created. @param {string} repo */
function userKeys(repo) {
  const secrets = readLabSecrets(repo)
  const secret = secrets.find(s => s.name === CLERK_ENV.secret)
  if (secret === undefined) return null
  const publishable = secrets.find(s => s.name === CLERK_ENV.publishable)
  const frontendHost = publishable === undefined ? null : clerkFrontendHost(publishable.value)
  return { secretKey: secret.value, frontendHost, publishableKey: frontendHost === null ? null : publishable.value }
}

/**
 * @typedef {{ from: { kind: 'none' } | { kind: 'folder', dir: string } | { kind: 'invalid' }, tried: string[] }} KeysNote `from`: where the
 *   keys of the lab's last whole start were from, `none` when they were not the app's own; `tried`: the folders of starts since then that
 *   did not get that far, so a part of the lab can run on those
 */

/** @param {string} home @param {string} project @returns {KeysNote} */
function readKeysNote(home, project) {
  const file = localKeysFile(home, project)
  if (!existsSync(file)) return { from: { kind: 'none' }, tried: [] }
  let note
  try {
    note = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return { from: { kind: 'invalid' }, tried: [] }
  }
  const isFolder = (/** @type {unknown} */ dir) => keysFromProblem(dir) === null
  const from = note?.dir === null ? { kind: /** @type {const} */ ('none') }
    : isFolder(note?.dir) ? { kind: /** @type {const} */ ('folder'), dir: note.dir } : { kind: /** @type {const} */ ('invalid') }
  return { from, tried: Array.isArray(note?.tried) ? note.tried.filter(isFolder) : [] }
}

/** @param {string} home @param {string} project @param {string | null} dir @param {string[]} tried */
function writeKeysNote(home, project, dir, tried) {
  const file = localKeysFile(home, project)
  if (dir === null && tried.length === 0) return rmSync(file, { force: true })
  writeFileDurable(file, `${JSON.stringify({ dir, ...(tried.length === 0 ? {} : { tried }) })}\n`, 0o600)
}

/**
 * A boot is about to change the containers of the lab to these keys. Until all of it has started ({@link noteClerkStarted}), a part of it
 * can still run on those of before, so both are noted. A restore takes the keys that are noted already.
 * @param {string} home @param {string} project @param {LabClerk} clerk
 */
export function noteClerkStart(home, project, clerk) {
  if (clerk.kind !== 'local_keys') return
  const { from, tried } = readKeysNote(home, project)
  if (from.kind === 'folder' && from.dir === clerk.dir) return
  writeKeysNote(home, project, from.kind === 'folder' ? from.dir : null, [...new Set([...tried, clerk.dir])])
}

/** All of the lab runs on these keys. @param {string} home @param {string} project @param {LabClerk} clerk */
export const noteClerkStarted = (home, project, clerk) =>
  writeKeysNote(home, project, clerk.kind === 'local_keys' ? clerk.dir : null, [])

/**
 * Every Clerk key that the lab can run on now, whatever its lab file says by now: also those of a start that did not get to its end, and
 * those before it. Keys in `.kovo/.env` are hidden with the rest of that file.
 * @param {string} home @param {string} project @param {string} repo @returns {import('./lab-secret-scrub.mjs').NamedSecret[]}
 */
export function labClerkSecrets(home, project, repo) {
  const { from, tried } = readKeysNote(home, project)
  const local = [...(from.kind === 'folder' ? [from.dir] : []), ...tried].flatMap(dir => {
    const found = clerkKeysInFolder(repo, dir)
    return found.kind === 'pair' ? namedKeys(found.keys, found.files.join(' and ')) : []
  })
  const stored = readStoredApp(home, project)
  return [...local, ...(stored.kind === 'stored' ? namedKeys(stored.app.keys, KOVO_CLERK_KEYS) : [])]
}

/** @param {ClerkKeys} keys @param {string} from @returns {import('./lab-secret-scrub.mjs').NamedSecret[]} */
const namedKeys = ({ publishableKey, secretKey }, from) => [
  { name: CLERK_ENV.secret, value: secretKey, from },
  { name: CLERK_ENV.publishable, value: publishableKey, from },
]

/** One Clerk request with the pinned CLI's timeout. @param {ClerkFetch} fetch @param {string} url @param {RequestInit} init */
const clerkRequest = (fetch, url, init) =>
  fetch(url, { ...init, headers: { Accept: 'application/json', ...init.headers }, signal: AbortSignal.timeout(CLERK_REQUEST_TIMEOUT_MS) })

/** Clerk's own error code and message from an error answer (never a key: error bodies carry none). @param {Response} res */
async function clerkError(res) {
  const text = await res.text().catch(error => `unreadable body: ${String(error?.message ?? error)}`)
  let detail = text.slice(0, 200)
  try {
    const first = JSON.parse(text)?.errors?.[0]
    if (typeof first?.code === 'string') detail = `${first.code}: ${String(first.long_message ?? first.message ?? '')}`
  } catch {
    // Not JSON: the trimmed text is the detail.
  }
  return `HTTP ${res.status}${detail ? ` (${detail.trim()})` : ''}`
}

/** A failed Clerk call as a readable reason. @param {unknown} error */
const unreachable = error => `Clerk did not answer (${String(/** @type {any} */ (error)?.message ?? error)})`

/**
 * What Kovo says when an address of Clerk's does not answer this computer, whichever command asked it.
 * @param {string} address @param {string} why
 */
export const silentClerk = (address, why) => ({
  reason: `Clerk at ${address} does not answer this computer (${why})`,
  check: `Check this computer's internet connection (also its VPN, proxy and firewall) until ${address} answers`,
})

/**
 * A call to Clerk's Backend API that did not do `what`: refused by Clerk, or never answered.
 * @param {string} what @param {Pick<ClerkFailure, 'status' | 'detail'>} failure @returns {ClerkNotDone}
 */
export const clerkNotDone = (what, { status, detail }) =>
  ({ kind: 'failed', check: null, ...(status === null ? silentClerk(CLERK_API, detail) : { reason: `Clerk refused ${what}: ${detail}` }) })

/** The value of a JSON text, undefined when it is none (a network's own sign-in page, say). @param {string} text @returns {any} */
function readJson(text) {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

/**
 * Clerk's Backend API with the instance's secret key: one call, and its answer or what was wrong with it.
 * @param {ClerkFetch} fetch @param {string} secretKey
 * @param {string | null} [version] the API version to ask for, null for the one Clerk takes by itself
 */
export const clerkBackend = (fetch, secretKey, version = null) =>
  /** @param {'GET' | 'POST' | 'PATCH'} method @param {string} path @param {object} [body] @returns {Promise<ClerkAnswer>} */
  async (method, path, body) => {
    try {
      const res = await clerkRequest(fetch, `${CLERK_API}${path}`, {
        method,
        headers: {
          Authorization: `Bearer ${secretKey}`, ...(version === null ? {} : { 'Clerk-API-Version': version }),
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      })
      if (!res.ok) return { kind: 'failed', status: res.status, detail: await clerkError(res) }
      const text = await res.text()
      const said = text === '' ? null : readJson(text)
      return said === undefined ? { kind: 'failed', status: res.status, detail: `HTTP ${res.status}, but no JSON` } : { kind: 'answer', body: said }
    } catch (error) {
      return { kind: 'failed', status: null, detail: unreachable(error) }
    }
  }

/**
 * Create one accountless Clerk development app: the pinned CLI's `createAccountlessApp` call.
 * @param {ClerkFetch} fetch @param {() => number} now
 * @returns {Promise<{ kind: 'created', app: StoredClerkApp } | { kind: 'failed', reason: string }>}
 */
async function createAccountlessApp(fetch, now) {
  const why = 'Kovo could not create a Clerk development app for this lab'
  const choices = `Boot again later, or ${OWN_KEYS[0].toLowerCase()}${OWN_KEYS.slice(1)}, or pick \`--use fake\` or \`--use off\` for Clerk.`
  let res
  try {
    res = await clerkRequest(fetch, `${CLERK_API}/v1/accountless_applications`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ source: ACCOUNTLESS_SOURCE }).toString(),
    })
  } catch (error) {
    return { kind: 'failed', reason: `${why}: ${unreachable(error)}. ${choices}` }
  }
  if (!res.ok) return { kind: 'failed', reason: `${why}: Clerk answered ${await clerkError(res)}. ${choices}` }
  let body
  try {
    body = await res.json()
  } catch {
    body = null
  }
  const keys = checkedKeys(body?.publishable_key, body?.secret_key)
  if (keys === null || typeof body?.claim_url !== 'string')
    return { kind: 'failed', reason: `${why}: Clerk's answer holds no development key pair. ${choices}` }
  return { kind: 'created', app: { keys, claimUrl: body.claim_url, createdAt: new Date(now()).toISOString(), organizations: false } }
}

/**
 * Turn organizations on in the app (a Backend API setting an unclaimed app accepts).
 * @param {ClerkFetch} fetch @param {ClerkKeys} keys @returns {Promise<{ kind: 'on' } | { kind: 'failed', reason: string }>}
 */
async function enableOrganizations(fetch, keys) {
  const res = await clerkBackend(fetch, keys.secretKey)('PATCH', '/v1/instance/organization_settings', { enabled: true })
  return res.kind === 'answer' ? { kind: 'on' } : { kind: 'failed', reason: res.detail }
}

/**
 * Tell the Clerk app Kovo created where the lab is, so that Clerk's hosted sign-in page can send the browser back. Never the
 * user's own instance, whose settings are theirs.
 * @param {ClerkFetch} fetch @param {LabClerk} clerk @param {string} origin the lab's @returns {Promise<ClerkWarning[]>}
 */
export async function tellClerkOrigin(fetch, clerk, origin) {
  if (clerk.kind !== 'kovo_app') return []
  const told = await clerkBackend(fetch, clerk.keys.secretKey)('PATCH', '/v1/instance', { development_origin: origin })
  if (told.kind === 'answer') return []
  const message = `Kovo could not tell Clerk the lab's address (${told.detail}), so a sign-in on Clerk's hosted page cannot come back to `
    + 'the app. A sign-in on a page of the app itself is not affected. The next boot tries again.'
  return [{ code: 'clerk_origin_not_set', message }]
}

/**
 * Whether this computer reaches the lab's Clerk: without it nobody signs in to the app.
 * @param {ClerkFetch} fetch @param {ClerkSignIn} signIn
 * @returns {Promise<{ kind: 'answers' } | { kind: 'silent', address: string, reason: string }>} any HTTP answer is one
 */
export async function reachClerk(fetch, { publishableKey }) {
  const address = `https://${clerkFrontendHost(publishableKey)}`
  try {
    await clerkRequest(fetch, `${address}/v1/environment`, { method: 'GET', headers: {} })
    return { kind: 'answers' }
  } catch (error) {
    return { kind: 'silent', address, reason: unreachable(error) }
  }
}

/**
 * Whether the app lets users sign in with email + password, from its public Frontend API environment
 * (`user_settings.attributes`); an unclaimed app cannot change it through any Backend API route.
 * @param {ClerkFetch} fetch @param {string} frontendHost
 * @returns {Promise<{ kind: 'on' } | { kind: 'off', missing: string[] } | { kind: 'unknown', reason: string } | { kind: 'silent', reason: string }>}
 */
async function emailPasswordSignIn(fetch, frontendHost) {
  let body
  try {
    const res = await clerkRequest(fetch, `https://${frontendHost}/v1/environment`, { method: 'GET', headers: {} })
    if (!res.ok) return { kind: 'unknown', reason: `Clerk answered ${await clerkError(res)}` }
    body = readJson(await res.text())
  } catch (error) {
    return { kind: 'silent', reason: unreachable(error) }
  }
  const attributes = body?.user_settings?.attributes
  const email = attributes?.email_address
  const password = attributes?.password
  if (typeof email?.enabled !== 'boolean' || typeof password?.enabled !== 'boolean')
    return { kind: 'unknown', reason: 'its environment lists no email or password setting' }
  const missing = [
    ...(email.enabled && email.used_for_first_factor !== false ? [] : ['email address sign-in']),
    ...(password.enabled ? [] : ['password']),
  ]
  return missing.length === 0 ? { kind: 'on' } : { kind: 'off', missing }
}

/** What the boot cannot do for a Clerk app, whoever's keys it runs on. @param {string} repo */
function webhookNotes(repo) {
  const gap = clerkVendor.testGaps.find(({ id }) => id === 'webhooks' && clerkUses(repo).includes(id))
  if (gap === undefined) return []
  if ((labFileClerk(repo)?.webhookUrl ?? null) !== null) return [`${gap.withAddress.gap}: ${gap.withAddress.id} are not tested`]
  return [`${gap.gap} (the lab is not reachable from the internet), so the app's Clerk webhook handler is not tested; with `
    + '`webhookUrl` in vendors.clerk, Kovo tells it about the accounts it adds']
}

/**
 * The lab's Clerk keys at a restore or a persona command: the user's keys, else the app's own when the boot used them,
 * else the app Kovo stored. Never calls Clerk.
 * @param {ClerkLab} lab @returns {LabClerk}
 */
export function storedLabClerk(lab) {
  return clerkInTestMode(lab.vendors) ? storedClerk(lab.home, lab.project, lab.repo) : { kind: 'off' }
}

/** @param {string} home @param {string} project @param {string} repo @returns {LabClerk} */
function storedClerk(home, project, repo) {
  const lab = { home, project, repo }
  const notes = webhookNotes(lab.repo)
  const user = userKeys(lab.repo)
  if (user !== null) return { kind: 'user_keys', frontendHost: user.frontendHost, publishableKey: user.publishableKey, notes }
  const folder = readKeysNote(home, project).from
  if (folder.kind !== 'none') {
    const local = folder.kind === 'folder' ? clerkKeysInFolder(repo, folder.dir) : null
    if (local?.kind === 'pair') return localKeys(local, notes)
    const where = folder.kind === 'folder' ? `the env files of ${folder.dir === '.' ? 'the repo root' : folder.dir}` : "the app's env files"
    return { kind: 'failed', reason: `The Clerk development keys this lab booted with are no longer in ${where}. Run \`kovo lab boot --json\`.` }
  }
  const stored = readStoredApp(lab.home, lab.project)
  if (stored.kind === 'invalid') return { kind: 'failed', reason: stored.reason }
  if (stored.kind === 'none')
    return { kind: 'failed', reason: 'Kovo has no Clerk development app for this lab any more. Run `kovo lab boot --json` to create one.' }
  const { keys } = stored.app
  const frontendHost = /** @type {string} */ (clerkFrontendHost(keys.publishableKey))
  return { kind: 'kovo_app', keys, frontendHost, created: false, dir: clerkAppDir(lab.home, lab.project), notes }
}

/** @param {{ dir: string, keys: ClerkKeys, files: string[] }} local @param {string[]} notes @returns {LabClerk} */
function localKeys({ dir, keys, files }, notes) {
  const frontendHost = /** @type {string} */ (clerkFrontendHost(keys.publishableKey))
  return { kind: 'local_keys', keys, frontendHost, dir, files, notes }
}

/**
 * Before a boot: the user's keys, else the app's own development keys, else the app Kovo created for this lab, created now when there is none, with
 * organizations turned on when the lab uses them and a report on email + password sign-in. What Kovo knows of the running lab's keys stays.
 * @param {{ fetch: ClerkFetch, now: () => number, git: import('./lab-repo-copy.mjs').GitRunner }} port
 * @param {ClerkLab} lab @returns {Promise<LabClerk | OldClerkLibrary>}
 */
export async function prepareLabClerk(port, lab) {
  if (!clerkInTestMode(lab.vendors)) return { kind: 'off' }
  const uses = clerkUses(lab.repo)
  const notes = webhookNotes(lab.repo)
  const user = userKeys(lab.repo)
  if (user !== null) {
    const pk = user.frontendHost === null
      ? [`${CLERK_ENV.publishable} is missing from .kovo/.env, so the lab cannot reach Clerk's Frontend API. ${OWN_KEYS} and type both keys`]
      : []
    return { kind: 'user_keys', frontendHost: user.frontendHost, publishableKey: user.publishableKey, notes: [...pk, ...notes] }
  }
  const local = await findLocalClerkKeys(lab.repo, labFileClerk(lab.repo)?.keysFrom ?? null, port.git)
  if (local.kind === 'failed') return local
  const stored = readStoredApp(lab.home, lab.project)
  if (local.kind === 'found') {
    const switched = stored.kind === 'stored' && readKeysNote(lab.home, lab.project).from.kind === 'none'
      ? ['Earlier boots used a Clerk app Kovo created: remove the test accounts made there and add them again with `kovo persona add --create-in-clerk`']
      : []
    return localKeys(local, [...switched, ...notes])
  }
  if (stored.kind === 'invalid') return { kind: 'failed', reason: stored.reason }
  const old = await oldClerkLibrary(lab.repo, port.git)
  if (old !== null) return { kind: 'old_library', reason: [`${oldLibraryRefusal(old)}.`, ...local.notes.map(note => `${note}.`)].join(' ') }
  let app
  if (stored.kind === 'stored') app = stored.app
  else {
    const created = await createAccountlessApp(port.fetch, port.now)
    if (created.kind === 'failed') return { kind: 'failed', reason: [created.reason, ...local.notes].join(' ') }
    app = created.app
    storeApp(lab.home, lab.project, app)
  }
  const dir = clerkAppDir(lab.home, lab.project)
  const frontendHost = /** @type {string} */ (clerkFrontendHost(app.keys.publishableKey))
  const settings = []
  if (uses.includes('organizations') && !app.organizations) {
    const orgs = await enableOrganizations(port.fetch, app.keys)
    if (orgs.kind === 'on') storeApp(lab.home, lab.project, { ...app, organizations: true })
    else settings.push(`Kovo could not turn on organizations in the Clerk app (${orgs.reason}); the next boot tries again`)
  }
  const signIn = await emailPasswordSignIn(port.fetch, frontendHost)
  const claim = `the user opens the claim link in ${join(dir, 'app.json')} (\`claimUrl\`), signs in to Clerk and turns it on`
  if (signIn.kind === 'off')
    settings.push(`The Clerk app has ${signIn.missing.join(' and ')} off, and Clerk changes sign-in methods only on a claimed app: ${claim}`)
  if (signIn.kind === 'unknown') settings.push(`Kovo could not read the Clerk app's sign-in methods (${signIn.reason})`)
  if (signIn.kind === 'silent') {
    const { reason, check } = silentClerk(`https://${frontendHost}`, signIn.reason)
    settings.push(`Nobody can sign in to the app now: ${reason}. ${check}`)
  }
  return { kind: 'kovo_app', keys: app.keys, frontendHost, created: stored.kind === 'none', dir, notes: [...local.notes, ...settings, ...notes] }
}

/**
 * The ready message's line on whose Clerk keys the lab runs, and how to choose otherwise.
 * @param {Extract<LabClerk, { notes: string[] }>} clerk
 */
function clerkLine(clerk) {
  const reach = `reach the lab as \${${CLERK_ENV.publishable}} and \${${CLERK_ENV.secret}}; pass both to the app in the lab file ` +
    '(environment, and the publishable key as a build arg too)'
  switch (clerk.kind) {
    case 'user_keys':
      return 'Clerk: using your Clerk development keys from .kovo/.env'
    case 'local_keys':
      return `Clerk: using your Clerk development keys from ${clerk.files.join(' and ')}. They are never copied or printed and ${reach}. ` +
        'To use other keys, run `kovo lab vendor clerk --use test` in your own terminal; to always use an app Kovo creates, set ' +
        `"keysFrom": "${KEYS_FROM_KOVO}" in vendors.clerk of .kovo/lab.json`
    case 'kovo_app':
      return `Clerk: ${clerk.created ? 'Kovo created a Clerk development app for this lab' : 'using the Clerk development app Kovo created for this lab'} ` +
        `(no Clerk account needed). Its keys are in ${clerk.dir} (never printed) and ${reach}. ${OWN_KEYS}`
    default:
      throw new Error(`unexpected Clerk keys ${JSON.stringify(/** @type {any} */ (clerk).kind)}`)
  }
}

/**
 * How a boot or restore applies the lab's Clerk keys: compose process env (empty for keys in `.kovo/.env`), the values to
 * scrub from every result, the outside hosts the lab may reach, and the Clerk vendor line for the ready envelope.
 * @param {LabClerk} clerk @param {import('./lab-vendors.mjs').VendorReport[]} vendors
 * @param {import('./lab-repo-config.mjs').ExternalService[]} externalServices
 */
export function labClerkWiring(clerk, vendors, externalServices) {
  if (clerk.kind === 'off' || clerk.kind === 'failed') return { env: {}, secrets: [], externalServices, vendors }
  const hosts = [CLERK_API_HOST, ...(clerk.frontendHost === null ? [] : [clerk.frontendHost])]
  const known = new Set(externalServices.map(s => s.host))
  const added = hosts.filter(host => !known.has(host)).map(host => ({
    name: host === CLERK_API_HOST ? 'Clerk' : 'Clerk Frontend API', host, mode: /** @type {const} */ ('test'),
  }))
  const note = [clerkLine(clerk), ...clerk.notes].join('. ')
  const reported = vendors.map(v => (v.vendor === 'clerk' && v.use === 'test' ? { ...v, note } : v))
  if (clerk.kind === 'user_keys')
    return { env: {}, secrets: [], externalServices: [...externalServices, ...added], vendors: reported }
  const { publishableKey, secretKey } = clerk.keys
  return {
    env: { [CLERK_ENV.publishable]: publishableKey, [CLERK_ENV.secret]: secretKey },
    secrets: namedKeys(clerk.keys, clerk.kind === 'local_keys' ? clerk.files.join(' and ') : KOVO_CLERK_KEYS),
    externalServices: [...externalServices, ...added],
    vendors: reported,
  }
}

/**
 * `kovo lab down --purge`: delete the keys of the Clerk app Kovo created for the lab (the unclaimed app itself stays
 * at Clerk, unused). @param {string} home @param {string} project @returns {boolean} whether there were keys of such an app
 */
export function purgeLabClerk(home, project) {
  const had = existsSync(appFile(home, project))
  rmSync(clerkAppDir(home, project), { recursive: true, force: true })
  return had
}

/**
 * What the lab registers as its sign-in provider: the publishable key and who owns the app, or null (no Clerk in test
 * mode, or the user's keys without a publishable key). @param {LabClerk} clerk @returns {ClerkSignIn | null}
 */
export function clerkSignIn(clerk) {
  if (clerk.kind === 'kovo_app') return { publishableKey: clerk.keys.publishableKey, devApp: 'kovo' }
  if (clerk.kind === 'local_keys') return { publishableKey: clerk.keys.publishableKey, devApp: 'user' }
  if (clerk.kind === 'user_keys' && clerk.publishableKey !== null) return { publishableKey: clerk.publishableKey, devApp: 'user' }
  return null
}

/**
 * Register the lab's Clerk Frontend API as the project's sign-in provider (idempotent: one per vendor, replaced), with
 * the asset hosts Clerk's service file declares. The server derives the origin from the key and refuses anything but
 * a Clerk development Frontend API.
 * @param {ClerkRpc} rpc @param {string} projectId @param {ClerkSignIn} signIn
 * @returns {Promise<{ kind: 'registered', origin: string } | { kind: 'failed', reason: string }>}
 */
export async function registerLabSignIn(rpc, projectId, signIn) {
  try {
    // The hosts Clerk's sign-in widget loads from come from the one declaration lab egress reads (`vendor`).
    const res = await rpc('registerLabSignInProvider', {
      requestId: randomUUID(), projectId, vendor: 'clerk', ...signIn, assetHosts: [...clerkVendor.assetHosts],
    })
    if (typeof res?.origin === 'string') return { kind: 'registered', origin: res.origin }
    return { kind: 'failed', reason: 'The Kovo server registered no sign-in provider for the lab\'s Clerk app.' }
  } catch (error) {
    return { kind: 'failed', reason: `The Kovo server refused the lab's Clerk sign-in provider: ${String(error?.message ?? error)}` }
  }
}

/**
 * The secret key a persona command creates users with, and the sign-in provider the lab registers, for a lab whose
 * `.kovo/lab.json` runs Clerk in test mode (read as recorded: a persona command settles nothing). `none` too when the
 * secret key typed into `.kovo/.env` is not a development key: Kovo never creates users in a live instance.
 * @param {string} home @param {string} project the lab's compose project @param {string} repo host path
 * @returns {PersonaClerk}
 */
export function personaClerk(home, project, repo) {
  if (labFileClerk(repo)?.use !== 'test') return { kind: 'none' }
  const clerk = storedClerk(home, project, repo)
  const organizations = clerkUses(repo).includes('organizations')
  if (clerk.kind === 'kovo_app' || clerk.kind === 'local_keys')
    return { kind: 'clerk', secretKey: clerk.keys.secretKey, devApp: clerk.kind === 'kovo_app' ? 'kovo' : 'user', organizations, signIn: clerkSignIn(clerk) }
  if (clerk.kind !== 'user_keys') return { kind: 'none' }
  const secretKey = userKeys(repo)?.secretKey
  if (!isTestSecretKey(secretKey)) return { kind: 'none' }
  return { kind: 'clerk', secretKey, devApp: 'user', organizations, signIn: clerkSignIn(clerk) }
}

/**
 * Why Kovo creates no user in the Clerk of a lab in test mode: `.kovo/.env` holds a live key of it, as a boot says it. Null when it holds
 * none. @param {string} repo host path @returns {string | null}
 */
export function liveClerkProblem(repo) {
  if (labFileClerk(repo)?.use !== 'test') return null
  return liveKeysText(liveLabKeys(repo).filter(({ variable }) => Object.values(CLERK_ENV).includes(variable)))
}

/**
 * The Clerk test address for an email: the user's local part tagged `+clerk_test` (kept when already tagged), so a
 * Clerk development instance accepts its fixed email code. @param {string} email @returns {string}
 */
export function clerkTestAddress(email) {
  const at = email.lastIndexOf('@')
  if (at <= 0) return email
  const local = email.slice(0, at)
  return local.toLowerCase().endsWith('+clerk_test') ? email : `${local}+clerk_test${email.slice(at)}`
}

/** A fresh password for a Clerk user Kovo creates (never shown). @returns {string} */
export const newClerkPassword = () => randomBytes(24).toString('base64url')

/**
 * The user of an instance with this email. @param {ClerkFetch} fetch @param {string} secretKey @param {string} email
 * @returns {Promise<{ kind: 'user', id: string } | { kind: 'none' } | ClerkFailure>}
 */
export async function findClerkUser(fetch, secretKey, email) {
  const found = await clerkBackend(fetch, secretKey)('GET', `/v1/users?${new URLSearchParams({ email_address: email })}`)
  if (found.kind === 'failed') return found
  const [user, ...others] = Array.isArray(found.body) ? found.body : []
  return typeof user?.id === 'string' && others.length === 0 ? { kind: 'user', id: user.id } : { kind: 'none' }
}

/**
 * Create (or, when the email exists, re-key) a Clerk user with the persona's password ({@link newClerkPassword})
 * through the Backend API, so a persona needs no secret from anyone. The password goes only into the request bodies.
 * @param {ClerkFetch} fetch @param {string} secretKey @param {string} email @param {string} password
 * @returns {Promise<{ kind: 'ready', created: boolean, id: string } | ClerkNotDone>} `id`: the user's in Clerk
 */
export async function createClerkUser(fetch, secretKey, email, password) {
  const clerk = clerkBackend(fetch, secretKey)
  /** @param {string} what @param {Pick<ClerkFailure, 'status' | 'detail'>} failure */
  const failed = (what, { status, detail }) =>
    clerkNotDone(`${what} ${email}`, { status, detail: detail.split(password).join('[password]') })
  const wrongAnswer = (/** @type {string} */ detail) => ({ status: 200, detail })
  const created = await clerk('POST', '/v1/users', { email_address: [email], password, skip_password_checks: true })
  if (created.kind === 'answer') {
    const id = created.body?.id
    return typeof id === 'string' ? { kind: 'ready', created: true, id } : failed('to create', wrongAnswer('its answer has no user id'))
  }
  if (created.status !== 422 || !created.detail.includes('form_identifier_exists')) return failed('to create', created)
  const found = await findClerkUser(fetch, secretKey, email)
  if (found.kind === 'failed') return failed('to look up', found)
  if (found.kind === 'none') return failed('to look up', wrongAnswer('no single user has that email'))
  const updated = await clerk('PATCH', `/v1/users/${encodeURIComponent(found.id)}`, { password, skip_password_checks: true })
  return updated.kind === 'answer' ? { kind: 'ready', created: false, id: found.id } : failed('a new password for', updated)
}
