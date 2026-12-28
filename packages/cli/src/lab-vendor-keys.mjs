// The keys and secrets a vendor choice puts in `.kovo/.env`: telling a typed test key from a live one, minting the webhook
// signing secret and access keys Kovo's fakes check, and saving one variable there (mode 0600, git-ignored). No key is
// printed or returned here.
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { dotenvEntries } from './dotenv-read.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { ensureLabGitignore, liveVendor, readLabSecrets } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'

/**
 * @typedef {import('./lab-vendor-catalog.mjs').LabVendor} LabVendor
 * @typedef {import('./lab-vendor-catalog.mjs').VendorSpec} VendorSpec
 */

/** A test key after its prefix, as the live-key check in `lab-repo-config.mjs` reads key bodies. */
const KEY_BODY = /^[A-Za-z0-9]{16,}$/

/**
 * Whether a typed key is a test key of the vendor: a live-shaped key is refused first, then anything without a
 * documented test prefix.
 * @param {VendorSpec} spec @param {string} key
 * @returns {{ kind: 'test' } | { kind: 'live', vendor: string } | { kind: 'not_test' }}
 */
export function classifyVendorKey(spec, key) {
  const live = liveVendor(key)
  if (live !== null) return { kind: 'live', vendor: live }
  const prefix = spec.testKey?.prefixes.find(p => key.startsWith(p))
  return prefix !== undefined && KEY_BODY.test(key.slice(prefix.length)) ? { kind: 'test' } : { kind: 'not_test' }
}

/**
 * A faked vendor whose app verifies webhooks (`vendors.<name>.webhookSecretEnv`): make sure `.kovo/.env` holds a
 * signing secret under that name, minting a random one the first time. The app and the fake (seed `webhooks[]`
 * `secret_env`) both read it from there, so it never sits in a committed file and Kovo never prints it; a value
 * already there (also one the user set) is kept.
 * @param {string} repo @param {LabVendor} v
 */
export function mintWebhookSecret(repo, v) {
  if (v.webhookSecretEnv === null || v.spec.webhookSecret === null) return
  if (readLabSecrets(repo).some(s => s.name === v.webhookSecretEnv)) return
  saveLabSecret(repo, v.webhookSecretEnv, `${v.spec.webhookSecret.prefix}${randomBytes(24).toString('hex')}`)
}

/**
 * Make sure `.kovo/.env` holds every key the vendor's fake checks requests against (`fakeKeys`), minting a random one
 * the first time. The app and the `emulate` service read the same variables, so no key sits in a committed file.
 * @param {string} repo @param {LabVendor} v
 */
export function mintFakeKeys(repo, v) {
  const held = new Set(readLabSecrets(repo).map(s => s.name))
  for (const { env, prefix } of v.spec.fakeKeys) if (!held.has(env)) saveLabSecret(repo, env, `${prefix}${randomBytes(20).toString('hex')}`)
}

/** Set `NAME=value` in `.kovo/.env` (replacing an earlier value, all its lines), mode 0600, with `.kovo/.env` git-ignored. */
export function saveLabSecret(repo, name, value) {
  ensureLabGitignore(repo)
  const file = join(repo, ...LAB_ENV_FILE.split('/'))
  let text = existsSync(file) ? readFileSync(file, 'utf8') : ''
  // From the last one up, so the places of the others stay right.
  for (const { start, end } of dotenvEntries(text).filter(entry => entry.name === name).reverse()) {
    const next = text.indexOf('\n', end)
    text = text.slice(0, start) + (next === -1 ? '' : text.slice(next + 1))
  }
  writeFileDurable(file, `${text}${text === '' || text.endsWith('\n') ? '' : '\n'}${name}=${value}\n`, 0o600)
}
