// The keys and secrets a vendor choice puts in `.kovo/.env`: telling a typed test key from a live one, minting the webhook
// signing secret and access keys Kovo's fakes check, and saving one variable there (mode 0600, git-ignored). No key is
// printed or returned here.
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { dotenvProblemText, withDotenvValue } from './dotenv-read.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { ensureLabGitignore, liveVendor, readLabSecrets } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { CliError } from './util.mjs'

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
 * A vendor whose app verifies webhooks (`vendors.<name>.webhookSecretEnv`): make sure `.kovo/.env` holds a
 * signing secret under that name, minting a random one the first time. The app and the sender (the fake, seed `webhooks[]`
 * `secret_env`, or Kovo itself) both read it from there, so it never sits in a committed file and Kovo never prints it; a value
 * already there (also one the user set) is kept.
 * @param {string} repo @param {LabVendor} v
 */
export function mintWebhookSecret(repo, v) {
  if (v.webhookSecretEnv === null || v.spec.webhookSecret === null) return
  if (readLabSecrets(repo).some(s => s.name === v.webhookSecretEnv)) return
  const { prefix, encoding } = v.spec.webhookSecret
  saveLabSecret(repo, v.webhookSecretEnv, `${prefix}${randomBytes(24).toString(encoding)}`)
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

/**
 * Set variables in `.kovo/.env`, mode 0600 and git-ignored: the one way Kovo writes that file. Every other line stays as it is
 * (`withDotenvValue` checks that before the file is replaced), and the file is replaced once, with all of them or none. When
 * compose would refuse the file, or an earlier value may have taken in other lines, nothing is written.
 * @param {string} repo @param {import('./lab-repo-config.mjs').LabSecret[]} values
 * @returns {{ kind: 'saved' } | { kind: 'refused', reason: string }} `reason`: names lines, never a value
 */
export function saveLabSecrets(repo, values) {
  if (values.length === 0) return { kind: 'saved' }
  const file = join(repo, ...LAB_ENV_FILE.split('/'))
  try {
    const bytes = existsSync(file) ? readFileSync(file) : Buffer.alloc(0)
    let text = bytes.toString('utf8')
    if (!Buffer.from(text).equals(bytes)) return { kind: 'refused', reason: `${LAB_ENV_FILE} is not UTF-8 text. Save it as UTF-8, then retry.` }
    for (const { name, value } of values) {
      const next = withDotenvValue(text, name, value)
      if (next.kind === 'refused') {
        const { problem } = next
        if (problem.why === 'reads_back_differently')
          return { kind: 'refused', reason: `Kovo cannot set ${name} in ${LAB_ENV_FILE} without changing what else the file says. Set it there yourself, then retry.` }
        return { kind: 'refused', reason: `${dotenvProblemText(problem, LAB_ENV_FILE)}, then retry.` }
      }
      text = next.text
    }
    ensureLabGitignore(repo)
    writeFileDurable(file, text, 0o600)
    return { kind: 'saved' }
  } catch (error) {
    if (typeof error?.code !== 'string') throw error
    return { kind: 'refused', reason: `Kovo could not write ${LAB_ENV_FILE} (${error.code}). Make the file and its folder writable, then retry.` }
  }
}

/** {@link saveLabSecrets} for a value Kovo makes up itself, which the lab cannot start without. */
export function saveLabSecret(repo, name, value) {
  const saved = saveLabSecrets(repo, [{ name, value }])
  if (saved.kind === 'refused') throw new CliError(`Kovo did not save ${name}: ${saved.reason}`)
}
