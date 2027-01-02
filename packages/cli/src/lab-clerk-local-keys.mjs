// The app's own Clerk development keys, read from the env files its framework loads for local development, so a lab
// runs on the instance the developer already uses with nothing typed. Only a `pk_test_` + `sk_test_` pair of a Clerk
// development instance counts; live keys are never used. Values are returned to the boot and nowhere else: results
// and notes carry file names only.
//
//   where    the lab repo's root and every folder git would commit something from (a monorepo's app folders), never
//            `.kovo/`; or only the folder `vendors.clerk.keysFrom` of `.kovo/lab.json` names
//   which    folders holding different pairs are ambiguous: Kovo uses none and says how to pick one
import { existsSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { parseDotenv } from './dotenv-read.mjs'
import { clerkFrontendHost } from './lab-repo-config.mjs'
import { listCommittable } from './lab-repo-copy.mjs'
import { containment } from './path-containment.mjs'

/**
 * @typedef {{ publishableKey: string, secretKey: string }} ClerkKeys
 * @typedef {{ kind: 'pair', dir: string, keys: ClerkKeys, files: string[], unread: string[] }
 *   | { kind: 'live_only', files: string[], unread: string[] } | { kind: 'none', unread: string[] }} FolderKeys `dir`
 *   and `files` are repo-relative POSIX paths ('.' for the root); `unread`: env files Kovo could not or would not read
 * @typedef {{ kind: 'found', dir: string, keys: ClerkKeys, files: string[] } | { kind: 'none', notes: string[] }
 *   | { kind: 'failed', reason: string }} LocalClerkKeys `notes`: why keys that are there were not used
 */

/** `vendors.clerk.keysFrom` for "never the app's own keys, always an app Kovo creates". */
export const KEYS_FROM_KOVO = 'kovo'
/** The env files frameworks load for local development, the one that wins first. */
const LOCAL_ENV_FILES = Object.freeze(['.env.development.local', '.env.local', '.env.development', '.env'])
const SECRET_NAMES = Object.freeze(['CLERK_SECRET_KEY', 'NUXT_CLERK_SECRET_KEY'])
/** Clerk's publishable key as its SDKs read it: bare, or with the prefix a framework exposes to the browser. */
const PUBLISHABLE_NAMES = Object.freeze(
  ['NEXT_PUBLIC_', 'VITE_', 'PUBLIC_', 'NUXT_PUBLIC_', 'EXPO_PUBLIC_', 'REACT_APP_', 'GATSBY_', ''].map(p => `${p}CLERK_PUBLISHABLE_KEY`),
)
const SECRET_KEY = /^sk_test_[A-Za-z0-9]+$/
/** Every Clerk development instance's Frontend API (the only one the Kovo server registers as a sign-in provider). */
const DEV_FRONTEND_SUFFIX = '.clerk.accounts.dev'

/** Whether a value is a development instance's secret key, never a live one. @param {unknown} value @returns {value is string} */
export const isTestSecretKey = value => typeof value === 'string' && SECRET_KEY.test(value)

/** A publishable key and the secret key, as Clerk issues development keys. @returns {ClerkKeys | null} */
export function checkedKeys(publishableKey, secretKey) {
  if (typeof publishableKey !== 'string' || !publishableKey.startsWith('pk_test_')) return null
  if (clerkFrontendHost(publishableKey) === null || !isTestSecretKey(secretKey)) return null
  return { publishableKey, secretKey }
}

/** Why a `keysFrom` value is not one, or null. @param {unknown} value @returns {string | null} */
export function keysFromProblem(value) {
  const relative = typeof value === 'string' && value !== '' && !/^[A-Za-z]:|\\/.test(value) && !posix.isAbsolute(value)
  if (relative && !value.split('/').includes('..')) return null
  return `must be "${KEYS_FROM_KOVO}" (always an app Kovo creates) or the app's folder in this repo, such as "apps/web" or "."`
}

/**
 * The development keys one folder's env files give the app: per key, the first test-mode value in load order.
 * @param {string} repo host path @param {string} dir repo-relative POSIX folder @returns {FolderKeys}
 */
export function clerkKeysInFolder(repo, dir) {
  /** @type {{ file: string, values: Map<string, string> }[]} */
  const read = []
  /** @type {string[]} */
  const unread = []
  for (const name of LOCAL_ENV_FILES) {
    const file = posix.join(dir, name)
    const path = join(repo, ...file.split('/'))
    if (!existsSync(path)) continue
    if (containment(repo, path, process.platform).kind !== 'inside') {
      unread.push(`${file} (it links outside the repo)`)
      continue
    }
    try {
      read.push({ file, values: new Map(parseDotenv(readFileSync(path, 'utf8')).map(e => [e.name, e.value])) })
    } catch (error) {
      unread.push(`${file} (${String(error?.code ?? 'read failed')})`)
    }
  }
  const first = (names, accept) => {
    for (const { file, values } of read)
      for (const name of names) {
        const value = values.get(name)
        if (value !== undefined && accept(value)) return { file, value }
      }
    return null
  }
  const secret = first(SECRET_NAMES, isTestSecretKey)
  const publishable = first(
    PUBLISHABLE_NAMES,
    v => v.startsWith('pk_test_') && clerkFrontendHost(v)?.toLowerCase().endsWith(DEV_FRONTEND_SUFFIX) === true,
  )
  const keys = checkedKeys(publishable?.value, secret?.value)
  if (keys !== null && publishable !== null && secret !== null)
    return { kind: 'pair', dir, keys, files: [...new Set([secret.file, publishable.file])], unread }
  const live = [first(SECRET_NAMES, v => v.startsWith('sk_live_')), first(PUBLISHABLE_NAMES, v => v.startsWith('pk_live_'))]
  const files = [...new Set(live.flatMap(l => l?.file ?? []))]
  return files.length > 0 ? { kind: 'live_only', files, unread } : { kind: 'none', unread }
}

/** The repo's root and every folder holding a committable file, or above one; never `.kovo/`. @param {string[]} files */
function appFolders(files) {
  const dirs = new Set(['.'])
  for (const file of files)
    for (let dir = posix.dirname(file); !dirs.has(dir); dir = posix.dirname(dir)) dirs.add(dir)
  return [...dirs].filter(dir => dir.split('/')[0] !== '.kovo').sort()
}

/**
 * The app's own Clerk development keys for a lab, or why there are none.
 * @param {string} repo host path @param {string | null} keysFrom the checked `vendors.clerk.keysFrom`, null when unset
 * @param {import('./lab-repo-copy.mjs').GitRunner} git @returns {Promise<LocalClerkKeys>}
 */
export async function findLocalClerkKeys(repo, keysFrom, git) {
  if (keysFrom === KEYS_FROM_KOVO) return { kind: 'none', notes: [] }
  let dirs
  if (keysFrom === null) {
    const listed = await listCommittable(repo, git, '')
    if (listed.kind === 'failed') return listed
    dirs = appFolders(listed.files)
  } else dirs = [posix.join(keysFrom, '.').replace(/(.)\/$/, '$1')]
  const folders = dirs.map(dir => clerkKeysInFolder(repo, dir))
  const pairs = folders.flatMap(f => (f.kind === 'pair' ? [f] : []))
  const distinct = new Set(pairs.map(p => `${p.keys.publishableKey} ${p.keys.secretKey}`))
  if (distinct.size === 1) return { kind: 'found', dir: pairs[0].dir, keys: pairs[0].keys, files: pairs[0].files }
  const unread = folders.flatMap(f => f.unread)
  const skipped = unread.length ? [`Kovo did not read ${unread.join(', ')} for Clerk keys`] : []
  if (distinct.size > 1) {
    const files = pairs.flatMap(p => p.files).join(', ')
    const pick = `set "keysFrom" in vendors.clerk of .kovo/lab.json to the app's folder, such as "${pairs[pairs.length - 1].dir}"`
    return { kind: 'none', notes: [`The app's env files hold different Clerk development keys (${files}), so Kovo used none of them; to use one, ${pick}`, ...skipped] }
  }
  const live = folders.flatMap(f => (f.kind === 'live_only' ? f.files : []))
  const refused = live.length ? [`Only live Clerk keys are in ${live.join(', ')}, and a lab never uses live keys`] : []
  const named = keysFrom !== null && live.length === 0 ? [`"keysFrom" names ${keysFrom}, but its env files hold no Clerk development key pair`] : []
  return { kind: 'none', notes: [...refused, ...named, ...skipped] }
}
