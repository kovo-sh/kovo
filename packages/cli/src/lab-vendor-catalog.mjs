// The vendors a lab can fake and what `.kovo/lab.json` `vendors` says about them: the catalog read from the Emulate
// compatibility layer's service files (`assets/emulate-compat/services/<vendor>.mjs` `vendor`) and the checked parse of
// the lab file against it. `lab-vendors.mjs` settles and records the decisions.
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { keysFromProblem } from './lab-clerk-local-keys.mjs'
import { readSeed } from './lab-emulate.mjs'

/**
 * @typedef {'fake' | 'test' | 'off'} VendorUse
 * @typedef {{ id: string, gap: string }} UntestedPart what is not tested, and why
 * @typedef {UntestedPart & { withAddress: UntestedPart }} VendorTestGap a feature the vendor's test mode cannot exercise in the lab;
 *   `withAddress`: what is left of it when the lab file has a `webhookUrl`, where Kovo sends events itself
 * @typedef {{ prefix: string, encoding: 'hex' | 'base64', signedIn: 'fake' | 'test' }} VendorWebhookSecret `encoding`: how the random
 *   bytes after the prefix are written; `signedIn`: `fake` when Kovo's fake sends the events, `test` when Kovo sends them itself
 * @typedef {{ id: string, fake: 'works' } | { id: string, fake: 'lacks', gap: string, signIn: boolean }} VendorFeature
 *   `signIn`: the feature is part of the app's browser sign-in, which Kovo's persona sign-in needs (a vendor question
 *   recommends test mode when the app uses such a feature the fake lacks)
 * @typedef {{ env: string, prefixes: string[] }} VendorTestKey the `.kovo/.env` variable and the documented test-key
 *   prefixes
 * @typedef {{ label: string, hosts: string[], runtimeOnlyHosts: string[], seedHosts: (seed: Record<string, any>) => string[],
 *   assetHosts: string[], testKey: VendorTestKey | null, accountless: boolean,
 *   webhookSecret: VendorWebhookSecret | null, fakeKeys: { env: string, prefix: string }[],
 *   dataPages: string | null, features: VendorFeature[],
 *   testGaps: VendorTestGap[] }} VendorSpec a layer
 *   service file's `vendor` export; `hosts`: the vendor's API host names (faked: routed to the fake; test: allowed out);
 *   `runtimeOnlyHosts`: the `hosts` faked only while the lab runs, because image builds download from them too;
 *   `seedHosts`: more of them that depend on the vendor's seed entry (an S3 bucket's own host);
 *   `assetHosts`: hosts the vendor's sign-in widget loads subresources from in test mode (the sign-in browser loads
 *   them, never a credential); `testGaps`: used features test mode cannot exercise in the lab; `testKey` is null for a
 *   vendor without test-mode keys; `accountless`: test mode needs no key from the user (`lab-clerk.mjs`);
 *   `webhookSecret`: the webhook signing secret Kovo mints for the lab (null: nothing signs webhooks
 *   there); `fakeKeys`: the variables and prefixes of the keys Kovo mints for the fake; `dataPages`: the pages of an app
 *   that fail when the fake lost its data (null: an app reads nothing back from it)
 * @typedef {{ kind: 'undecided' } | { kind: 'decided', use: VendorUse, decidedBy: 'kovo' }
 *   | { kind: 'decided', use: VendorUse, decidedBy: 'user', accepted: string[] }} VendorDecision `accepted`: the used
 *   features the fake lacked when the user picked it (empty for test and off)
 * @typedef {{ name: string, spec: VendorSpec, uses: string[], decision: VendorDecision, webhookSecretEnv: string | null,
 *   webhookUrl: string | null }}
 *   LabVendor `webhookSecretEnv`: the `.kovo/.env` variable holding the webhook signing secret the app and the sender
 *   share (`vendors.<name>.webhookSecretEnv`), null when the lab names none; `webhookUrl`: where Kovo itself sends the events
 */

const SERVICES_DIR = fileURLToPath(new URL('../assets/emulate-compat/services/', import.meta.url))
export const USES = /** @type {const} */ (['fake', 'test', 'off'])
/** An environment variable name, as `vendors.<name>.webhookSecretEnv` must give one. */
export const ENV_NAME = /^[A-Z_][A-Z0-9_]*$/

/** @type {Promise<{ file: string, mod: any }[]> | null} */
let services = null
/**
 * Load the service files. What works for minutes calls it before it starts: an upgrade can replace the files meanwhile.
 * @returns {Promise<{ file: string, mod: any }[]>}
 */
export const loadVendorServices = () => (services ??= Promise.all(readdirSync(SERVICES_DIR).filter(f => f.endsWith('.mjs')).sort()
  .map(async file => ({ file, mod: await import(pathToFileURL(join(SERVICES_DIR, file)).href) }))))

/**
 * Every vendor the layer fakes, by service name, from the service files' `vendor` exports.
 * @returns {Promise<Map<string, VendorSpec>>}
 */
export async function vendorCatalog() {
  /** @type {Map<string, VendorSpec>} */
  const out = new Map()
  for (const { file, mod } of await loadVendorServices()) {
    const spec = mod.vendor
    const hosts = spec?.hosts
    const lowercase = list => Array.isArray(list) && list.every(h => typeof h === 'string' && h === h.toLowerCase())
    const hostsOk = lowercase(hosts) && hosts.length > 0 && lowercase(spec.assetHosts)
      && lowercase(spec.runtimeOnlyHosts) && spec.runtimeOnlyHosts.every(h => hosts.includes(h))
    const testGapsOk = Array.isArray(spec?.testGaps)
      && spec.testGaps.every(g => [g, g?.withAddress].every(part => typeof part?.id === 'string' && typeof part.gap === 'string'))
    const keysOk = Array.isArray(spec?.fakeKeys)
      && spec.fakeKeys.every(k => ENV_NAME.test(k?.env ?? '') && typeof k.prefix === 'string')
    const pagesOk = spec?.dataPages === null || typeof spec?.dataPages === 'string'
    const signs = spec?.webhookSecret
    const webhookOk = signs === null || (typeof signs?.prefix === 'string' && ['hex', 'base64'].includes(signs.encoding)
      && ['fake', 'test'].includes(signs.signedIn))
    const accountlessOk = typeof spec?.accountless === 'boolean' && (!spec.accountless || spec.testKey !== null)
    const featuresOk = Array.isArray(spec?.features) && spec.features.every(featureOk)
    if (typeof mod.service !== 'string' || typeof spec?.label !== 'string' || !featuresOk || !hostsOk || !webhookOk || !accountlessOk
      || !testGapsOk || !keysOk || !pagesOk || typeof spec.seedHosts !== 'function')
      throw new Error(
        `the Kovo compatibility layer's services/${file} does not export service and vendor (label, hosts, ` +
          'runtimeOnlyHosts (some of hosts), seedHosts, assetHosts, accountless, webhookSecret, fakeKeys, dataPages, ' +
          'features: { id, fake: works } or { id, fake: lacks, gap, signIn }, testGaps: { id, gap, withAddress: { id, gap } })',
      )
    out.set(mod.service, spec)
  }
  return out
}

/**
 * {@link vendorCatalog} for one lab: each vendor's `hosts` also name the ones its seed entry adds. An absent or broken
 * seed adds none here; `checkEmulateLab` refuses the lab for it.
 * @param {string} repo host path @returns {Promise<Map<string, VendorSpec>>}
 */
export async function labVendorCatalog(repo) {
  const read = readSeed(repo)
  const seed = read.kind === 'seed' ? read.seed : {}
  const catalog = await vendorCatalog()
  return new Map([...catalog].map(([name, spec]) => [name, { ...spec, hosts: [...spec.hosts, ...spec.seedHosts(seed[name] ?? {})] }]))
}

/**
 * The address of the app's webhook handler (`vendors.<name>.webhookUrl`), read as the lab's containers reach it: `service` is the
 * compose service it names. Whether the lab has that service only its compose file says. @param {unknown} url
 * @returns {{ kind: 'service', service: string } | { kind: 'invalid', why: string }}
 */
export function webhookAddress(url) {
  const parsed = typeof url === 'string' && URL.canParse(url) ? new URL(url) : null
  if (parsed !== null && ['http:', 'https:'].includes(parsed.protocol) && parsed.username === '' && parsed.password === '')
    return { kind: 'service', service: parsed.hostname }
  return { kind: 'invalid', why: "must be the address of the app's webhook handler inside the lab, such as http://<service>:3000/api/hook" }
}

/** One `vendor.features` entry as {@link VendorFeature} types it. @param {any} f */
function featureOk(f) {
  if (typeof f?.id !== 'string') return false
  if (f.fake === 'works') return true
  return f.fake === 'lacks' && typeof f.gap === 'string' && typeof f.signIn === 'boolean'
}

/**
 * The `vendors` of `.kovo/lab.json`, checked against the catalog. An unknown vendor or feature id is refused with the
 * ids Kovo knows, so the agent fixes the file instead of the user answering a question about a typo.
 * @param {Record<string, any>} manifest @param {Map<string, VendorSpec>} catalog
 * @returns {{ kind: 'vendors', vendors: LabVendor[] } | { kind: 'invalid', reason: string }}
 */
export function parseLabVendors(manifest, catalog) {
  const raw = manifest.vendors ?? {}
  const invalid = why => ({ kind: 'invalid', reason: `.kovo/lab.json ${why}. Fix it, then retry.` })
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return invalid('needs `vendors` to be an object')
  /** @type {LabVendor[]} */
  const vendors = []
  for (const [name, entry] of Object.entries(raw)) {
    const at = `vendors.${name}`
    const spec = catalog.get(name)
    if (spec === undefined)
      return invalid(
        `${at}: Kovo has no fake for "${name}" (it fakes ${[...catalog.keys()].join(', ')}); list a real host it calls ` +
          'under externalServices instead; sign-in with Google, Microsoft or OpenID Connect goes under signIn',
      )
    const known = spec.features.map(f => f.id)
    const uses = entry?.uses
    if (!Array.isArray(uses) || uses.length === 0 || !uses.every(id => typeof id === 'string'))
      return invalid(`${at}.uses must list the ${spec.label} features the app calls, from: ${known.join(', ')}`)
    const unknown = uses.find(id => !known.includes(id))
    if (unknown !== undefined)
      return invalid(`${at}.uses has "${unknown}"; ${spec.label} feature ids are ${known.join(', ')} (other: anything else)`)
    const webhookSecretEnv = entry.webhookSecretEnv ?? null
    if (webhookSecretEnv !== null) {
      if (spec.webhookSecret === null) return invalid(`${at}.webhookSecretEnv: Kovo's ${spec.label} fake sends no webhooks`)
      if (typeof webhookSecretEnv !== 'string' || !ENV_NAME.test(webhookSecretEnv))
        return invalid(
          `${at}.webhookSecretEnv must be the name of the variable the app reads its webhook secret from, ` +
            'such as STRIPE_WEBHOOK_SECRET',
        )
    }
    const webhookUrl = entry.webhookUrl ?? null
    if (webhookUrl !== null) {
      const address = webhookAddress(webhookUrl)
      if (spec.webhookSecret?.signedIn !== 'test') return invalid(`${at}.webhookUrl does not apply to ${spec.label}`)
      if (address.kind === 'invalid') return invalid(`${at}.webhookUrl ${address.why}`)
      if (webhookSecretEnv === null)
        return invalid(`${at}.webhookUrl needs webhookSecretEnv beside it, the name of the variable the app reads its webhook secret from`)
      if (!uses.includes('webhooks')) return invalid(`${at}.webhookUrl needs "webhooks" in ${at}.uses`)
    }
    if (entry.keysFrom !== undefined) {
      const problem = spec.accountless ? keysFromProblem(entry.keysFrom) : `does not apply to ${spec.label}`
      if (problem !== null) return invalid(`${at}.keysFrom ${problem}`)
    }
    const { use, decidedBy } = entry
    if (use === undefined && decidedBy === undefined) {
      vendors.push({ name, spec, uses, decision: { kind: 'undecided' }, webhookSecretEnv, webhookUrl })
      continue
    }
    if (!USES.includes(use) || (decidedBy !== 'kovo' && decidedBy !== 'user'))
      return invalid(`${at} needs both \`use\` (fake, test or off) and \`decidedBy\` (kovo or user), or neither`)
    if (decidedBy === 'kovo') {
      vendors.push({ name, spec, uses, decision: { kind: 'decided', use, decidedBy }, webhookSecretEnv, webhookUrl })
      continue
    }
    const accepted = entry.accepted ?? []
    if (!Array.isArray(accepted) || !accepted.every(id => typeof id === 'string'))
      return invalid(`${at}.accepted must list the ${spec.label} feature ids the user accepted untested`)
    vendors.push({ name, spec, uses, decision: { kind: 'decided', use, decidedBy, accepted }, webhookSecretEnv, webhookUrl })
  }
  return { kind: 'vendors', vendors }
}
