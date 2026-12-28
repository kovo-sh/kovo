// Vendor choice for a lab: fake by default, ask only when needed. `.kovo/lab.json` `vendors` lists each vendor API the
// lab app calls that Kovo can fake (one per Emulate compatibility layer service file), the features the app uses, and
// the decision:
//
//   { "vendors": { "stripe": { "uses": ["checkout_sessions"], "use": "fake", "decidedBy": "kovo" } } }
//
// A faked vendor whose app verifies webhooks also names the variable the app reads the signing secret from
// (`"webhookSecretEnv": "STRIPE_WEBHOOK_SECRET"`): Kovo mints that secret into `.kovo/.env` once, never printing it,
// and the fake signs its webhooks with the same value (seed `webhooks[].secret_env`). Access keys a fake checks requests
// against (`fakeKeys`: S3, Resend) are minted there the same way.
//
// The agent fills `uses` from the app code. Feature ids and whether each works through the fake are data in the layer's
// service files (`assets/emulate-compat/services/<vendor>.mjs` `vendor`), never a list here. At every boot
// `settleLabVendors` re-evaluates every decision Kovo made against the current `uses`: it records `use: 'fake',
// decidedBy: 'kovo'` while the fake covers every used feature, and otherwise asks one question per vendor (fake with
// what it lacks, the vendor's test mode, or off), which the user answers with `kovo lab vendor <name> --use
// fake|test|off`. A user decision is never overridden: a user-picked fake records the gaps the user accepted
// (`accepted`), and a used feature the fake lacks beyond those asks again. `--use test` takes a test key at a hidden
// prompt (refusing live keys), saves it to `.kovo/.env` and lists the vendor hosts in `externalServices`; an
// `accountless` vendor (Clerk) needs no key typed: the lab runs on the app's own development keys from its local env files,
// else on a development app Kovo creates at boot (`lab-clerk.mjs`), unless the user types keys at that prompt;
// `"keysFrom"` names the app folder to read them from, or `"kovo"` for always Kovo's app. Once compose
// has normalized the lab file, `checkVendorFakes` holds every faked vendor against the Emulate services the lab runs,
// and `fakeVendorRoutes` names the vendor hosts the lab routes to those fakes (transparent mode, `lab-ca.mjs`).
import { randomBytes } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gitTopLevel } from './app-pick.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { CLERK_ENV } from './lab-clerk.mjs'
import { keysFromProblem } from './lab-clerk-local-keys.mjs'
import { readSeed } from './lab-emulate.mjs'
import {
  clerkFrontendHost, ensureLabGitignore, liveVendor, readLabSecrets, readManifestObject, writeLabManifest,
} from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { labCommand, labScopedEmit, resolveLabRepo } from './lab-repo.mjs'
import { readHiddenLine } from './openrouter-auth.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./lab-repo-config.mjs').LabSecret} LabSecret
 * @typedef {'fake' | 'test' | 'off'} VendorUse
 * @typedef {{ id: string, gap: string }} VendorTestGap a feature the vendor's test mode cannot exercise in the lab
 * @typedef {{ id: string, fake: 'works' } | { id: string, fake: 'lacks', gap: string, signIn: boolean }} VendorFeature
 *   `signIn`: the feature is part of the app's browser sign-in, which Kovo's persona sign-in needs (a vendor question
 *   recommends test mode when the app uses such a feature the fake lacks)
 * @typedef {{ env: string, prefixes: string[] }} VendorTestKey the `.kovo/.env` variable and the documented test-key
 *   prefixes
 * @typedef {{ label: string, hosts: string[], runtimeOnlyHosts: string[], seedHosts: (seed: Record<string, any>) => string[],
 *   assetHosts: string[], testKey: VendorTestKey | null, accountless: boolean,
 *   webhookSecret: { prefix: string } | null, fakeKeys: { env: string, prefix: string }[], features: VendorFeature[],
 *   testGaps: VendorTestGap[] }} VendorSpec a layer
 *   service file's `vendor` export; `hosts`: the vendor's API host names (faked: routed to the fake; test: allowed out);
 *   `runtimeOnlyHosts`: the `hosts` faked only while the lab runs, because image builds download from them too;
 *   `seedHosts`: more of them that depend on the vendor's seed entry (an S3 bucket's own host);
 *   `assetHosts`: hosts the vendor's sign-in widget loads subresources from in test mode (the sign-in browser loads
 *   them, never a credential); `testGaps`: used features test mode cannot exercise in the lab; `testKey` is null for a
 *   vendor without test-mode keys; `accountless`: test mode needs no key from the user (`lab-clerk.mjs`);
 *   `webhookSecret`: the prefix of the webhook signing secret Kovo mints for the fake (null: the fake signs no
 *   webhooks); `fakeKeys`: the variables and prefixes of the keys Kovo mints for the fake
 * @typedef {{ kind: 'undecided' } | { kind: 'decided', use: VendorUse, decidedBy: 'kovo' }
 *   | { kind: 'decided', use: VendorUse, decidedBy: 'user', accepted: string[] }} VendorDecision `accepted`: the used
 *   features the fake lacked when the user picked it (empty for test and off)
 * @typedef {{ name: string, spec: VendorSpec, uses: string[], decision: VendorDecision, webhookSecretEnv: string | null }}
 *   LabVendor `webhookSecretEnv`: the `.kovo/.env` variable holding the webhook signing secret the app and the fake
 *   share (`vendors.<name>.webhookSecretEnv`), null when the lab names none
 * @typedef {{ vendor: string, use: VendorUse, decidedBy: 'kovo' | 'user', untested: string[], note: string,
 *   routes: string[] }} VendorReport one decided vendor as the ready envelope reports it (`note`: the one line for the
 *   user; `routes`: each vendor host the lab routes to Kovo's fake, as `api.stripe.com -> Kovo fake Stripe`)
 * @typedef {{ host: string, vendor: string, label: string, composeService: string }} FakeRoute one faked vendor host
 *   and the Emulate sidecar (compose service) whose compatibility layer serves it over HTTPS
 * @typedef {{ use: VendorUse, text: string, command: string }} VendorOption
 * @typedef {{ vendor: string, question: string, lacks: string[], recommended: VendorUse, options: VendorOption[] }}
 *   VendorQuestion `recommended`: `test` when the fake lacks a used sign-in feature and the vendor has a test mode; when
 *   every use is `other`, `test` if the vendor has a test mode, else `off`
 * @typedef {{ kind: 'settled', vendors: VendorReport[] } | { kind: 'ask', reason: string, questions: VendorQuestion[] }
 *   | { kind: 'invalid', reason: string }} VendorSettlement
 * @typedef {{ kind: 'recorded', message: string } | { kind: 'needs_human', reason: string } | { kind: 'refused',
 *   reason: string }} VendorChoice
 * @typedef {(prompt: string) => Promise<{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' }
 *   | { kind: 'no_tty' }>} VendorKeyPrompt reads a test key at a hidden prompt (`prompt`: the text shown before it)
 */

const SERVICES_DIR = fileURLToPath(new URL('../assets/emulate-compat/services/', import.meta.url))
const USES = /** @type {const} */ (['fake', 'test', 'off'])
/** The feature id every vendor has for calls no other id names. */
const OTHER = 'other'
const UNNAMED_CALLS = 'calls Kovo has no feature id for'
/** A test key after its prefix, as the live-key check in `lab-repo-config.mjs` reads key bodies. */
const KEY_BODY = /^[A-Za-z0-9]{16,}$/
/** An environment variable name, as `vendors.<name>.webhookSecretEnv` must give one. */
const ENV_NAME = /^[A-Z_][A-Z0-9_]*$/

/**
 * Every vendor the layer fakes, by service name, from the service files' `vendor` exports.
 * @returns {Promise<Map<string, VendorSpec>>}
 */
export async function vendorCatalog() {
  /** @type {Map<string, VendorSpec>} */
  const out = new Map()
  for (const file of readdirSync(SERVICES_DIR).filter(f => f.endsWith('.mjs')).sort()) {
    const mod = await import(pathToFileURL(join(SERVICES_DIR, file)).href)
    const spec = mod.vendor
    const hosts = spec?.hosts
    const lowercase = list => Array.isArray(list) && list.every(h => typeof h === 'string' && h === h.toLowerCase())
    const hostsOk = lowercase(hosts) && hosts.length > 0 && lowercase(spec.assetHosts)
      && lowercase(spec.runtimeOnlyHosts) && spec.runtimeOnlyHosts.every(h => hosts.includes(h))
    const testGapsOk = Array.isArray(spec?.testGaps)
      && spec.testGaps.every(g => typeof g?.id === 'string' && typeof g.gap === 'string')
    const keysOk = Array.isArray(spec?.fakeKeys)
      && spec.fakeKeys.every(k => ENV_NAME.test(k?.env ?? '') && typeof k.prefix === 'string')
    const webhookOk = spec?.webhookSecret === null || typeof spec?.webhookSecret?.prefix === 'string'
    const accountlessOk = typeof spec?.accountless === 'boolean' && (!spec.accountless || spec.testKey !== null)
    const featuresOk = Array.isArray(spec?.features) && spec.features.every(featureOk)
    if (typeof mod.service !== 'string' || typeof spec?.label !== 'string' || !featuresOk || !hostsOk || !webhookOk || !accountlessOk
      || !testGapsOk || !keysOk || typeof spec.seedHosts !== 'function')
      throw new Error(
        `the Kovo compatibility layer's services/${file} does not export service and vendor (label, hosts, ` +
          'runtimeOnlyHosts (some of hosts), seedHosts, assetHosts, accountless, webhookSecret, fakeKeys, ' +
          'features: { id, fake: works } or { id, fake: lacks, gap, signIn }, testGaps: { id, gap })',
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
async function labVendorCatalog(repo) {
  const read = readSeed(repo)
  const seed = read.kind === 'seed' ? read.seed : {}
  const catalog = await vendorCatalog()
  return new Map([...catalog].map(([name, spec]) => [name, { ...spec, hosts: [...spec.hosts, ...spec.seedHosts(seed[name] ?? {})] }]))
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
function parseLabVendors(manifest, catalog) {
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
    if (entry.keysFrom !== undefined) {
      const problem = spec.accountless ? keysFromProblem(entry.keysFrom) : `does not apply to ${spec.label}`
      if (problem !== null) return invalid(`${at}.keysFrom ${problem}`)
    }
    const { use, decidedBy } = entry
    if (use === undefined && decidedBy === undefined) {
      vendors.push({ name, spec, uses, decision: { kind: 'undecided' }, webhookSecretEnv })
      continue
    }
    if (!USES.includes(use) || (decidedBy !== 'kovo' && decidedBy !== 'user'))
      return invalid(`${at} needs both \`use\` (fake, test or off) and \`decidedBy\` (kovo or user), or neither`)
    if (decidedBy === 'kovo') {
      vendors.push({ name, spec, uses, decision: { kind: 'decided', use, decidedBy }, webhookSecretEnv })
      continue
    }
    const accepted = entry.accepted ?? []
    if (!Array.isArray(accepted) || !accepted.every(id => typeof id === 'string'))
      return invalid(`${at}.accepted must list the ${spec.label} feature ids the user accepted untested`)
    vendors.push({ name, spec, uses, decision: { kind: 'decided', use, decidedBy, accepted }, webhookSecretEnv })
  }
  return { kind: 'vendors', vendors }
}

/** The used features the fake lacks. @param {VendorSpec} spec @param {string[]} uses */
const lacking = (spec, uses) => uses.filter(id => spec.features.find(f => f.id === id)?.fake !== 'works')

/** Used feature ids in words the user can read. @param {string[]} uses */
const usesText = uses => uses.map(id => (id === OTHER ? UNNAMED_CALLS : id)).join(', ')

/** What the scan misses on Kovo's fake. @param {string[]} lacks used features the fake lacks (at least one) */
function fakeGapText(lacks) {
  const named = lacks.filter(id => id !== OTHER)
  return [
    ...(named.length ? [`${named.join(', ')} not tested`] : []),
    ...(lacks.includes(OTHER) ? [`${UNNAMED_CALLS} may get wrong answers`] : []),
  ].join('; ')
}

/** No used feature is one the fake is known to answer or lack. @param {LabVendor} v */
const onlyUnnamedCalls = v => v.uses.every(id => id === OTHER)

/**
 * The option a vendor question recommends, from the fake's declared features alone: the vendor's test mode when the
 * fake lacks a used feature of the app's browser sign-in (Kovo's personas could not sign in through it), else the fake.
 * An app whose every use is `other` gets nothing checked from the fake: test mode when the vendor has one, else off.
 * @param {LabVendor} v @returns {VendorUse}
 */
function recommendedUse(v) {
  if (onlyUnnamedCalls(v)) return v.spec.testKey === null ? 'off' : 'test'
  if (v.spec.testKey === null) return 'fake'
  const lacks = lacking(v.spec, v.uses)
  return v.spec.features.some(f => f.fake === 'lacks' && f.signIn && lacks.includes(f.id)) ? 'test' : 'fake'
}

/** The question's closing recommendation. @param {LabVendor} v @param {VendorUse} use */
function recommendation(v, use) {
  const { label } = v.spec
  if (use === 'fake') return `Recommended: the fake, which makes no real ${label} calls.`
  const setup = v.spec.accountless ? ` (no ${label} account or user setup needed now: the app's own development keys, else an app Kovo creates)` : ''
  if (onlyUnnamedCalls(v)) {
    const why = `because the app makes only ${label} ${UNNAMED_CALLS}, so the fake checks nothing the app uses`
    return use === 'test' ? `Recommended: ${label} test mode${setup}, ${why}.` : `Recommended: off, ${why}, and ${label} has no test mode.`
  }
  return `Recommended: ${label} test mode${setup}, because Kovo's test accounts sign in through ${label} and the fake ` +
    'has no browser sign-in.'
}

/** @param {string} name @param {VendorSpec} spec @param {string[]} uses @param {VendorUse} use @param {'kovo' | 'user'} by
 * @returns {VendorReport} */
function vendorReport(name, spec, uses, use, by) {
  const { label } = spec
  switch (use) {
    case 'fake': {
      const untested = lacking(spec, uses)
      const testMode = spec.accountless ? `${label} test mode` : 'your test account'
      const offer = by === 'kovo' && spec.testKey !== null ? `; ask to use ${testMode} instead` : ''
      const note = untested.length ? `${label} faked; ${fakeGapText(untested)}` : `${label}: using Kovo fake${offer}`
      const routes = spec.hosts.map(host => `${host} -> Kovo fake ${label}`)
      return { vendor: name, use, decidedBy: by, untested, note, routes }
    }
    case 'test': {
      // Test mode runs against the real vendor, which still cannot reach into the lab for some used features.
      const gaps = spec.testGaps.filter(g => uses.includes(g.id))
      const mode = spec.accountless ? `${label} test mode (a development app, no ${label} account needed)` : `your ${label} test account`
      const untested = gaps.length ? `; ${gaps.map(g => `${g.id} not tested (${g.gap})`).join('; ')}` : ''
      return { vendor: name, use, decidedBy: by, untested: gaps.map(g => g.id), note: `${label}: using ${mode}${untested}`, routes: [] }
    }
    case 'off':
      return { vendor: name, use, decidedBy: by, untested: uses, note: `${label} off; not tested: ${usesText(uses)}`, routes: [] }
    default:
      throw new Error(`unexpected vendor use ${JSON.stringify(use)}`)
  }
}

/** The command that picks a vendor's test mode. @param {string} name */
const useTest = name => kovoCommand(['lab', 'vendor', name, '--use', 'test'])

/**
 * The fake / test / off options for a vendor question. @param {LabVendor} v @param {string} fakeText the fake's option
 * @returns {VendorOption[]}
 */
function vendorOptions(v, fakeText) {
  const { label, testKey } = v.spec
  const command = use => kovoCommand(['lab', 'vendor', v.name, '--use', use, '--json'])
  /** @type {VendorOption[]} */
  const options = [{ use: 'fake', text: fakeText, command: command('fake') }]
  if (testKey !== null)
    options.push({
      use: 'test',
      text: v.spec.accountless
        ? `${label} test mode: your app's own ${label} development keys when its local env files (such as .env.local) hold ` +
          `them, and Kovo's test accounts are created in that instance; else Kovo creates a ${label} development app for ` +
          `this lab with no ${label} account. Real calls to ${v.spec.hosts.join(', ')} and the app's Frontend API; the ` +
          'user may type other development keys in their own terminal instead'
        : `Your ${label} test account: real test-mode calls to ${v.spec.hosts.join(', ')}; the user types a ${testKey.prefixes[0]}... ` +
          'key in their own terminal',
      command: command('test'),
    })
  options.push({ use: 'off', text: `No ${label}. Not tested: ${usesText(v.uses)}`, command: command('off') })
  return options
}

/** What each choice means for the scan, one short sentence each. @param {LabVendor} v */
function choiceMeanings(v) {
  const { label, testKey } = v.spec
  const test = testKey === null ? '' : ` Test mode: the scan also covers real ${label} test-mode answers, over the internet.`
  return `Fake: the scan runs offline, and app paths that need an answer the fake gets wrong may fail or be missed.${test} ` +
    `Off: ${label} calls fail, so the scan skips the app features that need them.`
}

/**
 * One question for a vendor whose fake lacks a used feature nobody accepted.
 * @param {LabVendor} v @param {string} why what changed since an earlier decision ('' for a first question)
 * @returns {VendorQuestion}
 */
function vendorQuestion(v, why) {
  const { label, testKey } = v.spec
  const lacks = lacking(v.spec, v.uses)
  const gaps = lacks.map(id => {
    if (id === OTHER) return `${UNNAMED_CALLS}, which the fake may not answer correctly`
    const feature = v.spec.features.find(f => f.id === id)
    return feature?.fake === 'lacks' ? `${id} (${feature.gap})` : id
  })
  const options = vendorOptions(v, `Kovo's ${label} fake: ${fakeGapText(lacks)}`)
  const test = testKey === null
    ? ''
    : v.spec.accountless
      ? ` ${label} test mode (the app's own ${label} development keys, else a development app Kovo creates),`
      : ` your ${label} test account,`
  const recommended = recommendedUse(v)
  const question =
    `${why}The app uses ${label} (${usesText(v.uses)}), and Kovo's ${label} fake does not cover ${gaps.join('; ')}. Use ` +
    `the fake,${test} or turn ${label} off? ${choiceMeanings(v)} ${recommendation(v, recommended)}`
  return { vendor: v.name, question, lacks, recommended, options }
}

/**
 * Where one vendor stands at this boot: a decision to report, Kovo's fake to record, or a question for the user. A
 * Kovo decision holds only while the fake covers every used feature; a user decision holds unless the user picked the
 * fake and the app now uses a feature it lacks that the user did not accept.
 * @param {LabVendor} v
 * @returns {{ kind: 'report', report: VendorReport } | { kind: 'record_fake', report: VendorReport }
 *   | { kind: 'ask', question: VendorQuestion }}
 */
function settleVendor(v) {
  const lacks = lacking(v.spec, v.uses)
  const { decision } = v
  const { label } = v.spec
  if (decision.kind === 'decided' && decision.decidedBy === 'user') {
    const unaccepted = decision.use === 'fake' ? lacks.filter(id => !decision.accepted.includes(id)) : []
    if (unaccepted.length === 0)
      return { kind: 'report', report: vendorReport(v.name, v.spec, v.uses, decision.use, 'user') }
    const why = `The user picked Kovo's ${label} fake, but the app now also uses ${usesText(unaccepted)}. `
    return { kind: 'ask', question: vendorQuestion(v, why) }
  }
  if (lacks.length > 0) {
    const why = decision.kind === 'decided' ? `Kovo had picked "${decision.use}" for ${label} before the app's uses changed. ` : ''
    return { kind: 'ask', question: vendorQuestion(v, why) }
  }
  const report = vendorReport(v.name, v.spec, v.uses, 'fake', 'kovo')
  return decision.kind === 'decided' && decision.use === 'fake' ? { kind: 'report', report } : { kind: 'record_fake', report }
}

/** @param {VendorQuestion[]} questions @returns {{ kind: 'ask', reason: string, questions: VendorQuestion[] }} */
function askVendors(questions) {
  const reason =
    `Kovo needs the user's choice for ${questions.map(q => q.vendor).join(', ')}. Ask the user each question in ` +
    'data.vendorQuestions as written, then run the command of the option they pick; never pick test mode for them. ' +
    questions.map(q => q.question).join(' ')
  return { kind: 'ask', reason, questions }
}

/** `.kovo/lab.json` vendors, checked. @param {string} repo */
async function readLabVendors(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const parsed = parseLabVendors(read.value, await labVendorCatalog(repo))
  return parsed.kind === 'invalid' ? parsed : { kind: 'vendors', manifest: read.value, vendors: parsed.vendors }
}

/**
 * What `.kovo/lab.json` records for one vendor right now, without settling or writing anything.
 * @param {string} repo host path @param {string} name
 * @returns {Promise<{ kind: 'invalid', reason: string } | { kind: 'unlisted' } | VendorDecision>}
 */
export async function labVendorDecision(repo, name) {
  const read = await readLabVendors(repo)
  if (read.kind === 'invalid') return read
  return read.vendors.find(v => v.name === name)?.decision ?? { kind: 'unlisted' }
}

/**
 * Settle the lab's vendors before a boot: re-evaluate every Kovo decision and record the fake for each vendor it fully
 * covers, keep every user decision that still covers `uses`, and turn the rest into questions for the user.
 * @param {string} repo host path @returns {Promise<VendorSettlement>}
 */
export async function settleLabVendors(repo) {
  const read = await readLabVendors(repo)
  if (read.kind === 'invalid') return read
  /** @type {VendorQuestion[]} */
  const questions = []
  /** @type {VendorReport[]} */
  const vendors = []
  /** @type {LabVendor[]} */
  const record = []
  for (const v of read.vendors) {
    const settled = settleVendor(v)
    switch (settled.kind) {
      case 'record_fake':
        record.push(v)
        vendors.push(settled.report)
        break
      case 'report':
        vendors.push(settled.report)
        break
      case 'ask':
        questions.push(settled.question)
        break
      default:
        throw new Error(`unexpected vendor settlement ${JSON.stringify(settled)}`)
    }
  }
  const faked = read.vendors.filter(v => vendors.some(r => r.vendor === v.name && r.use === 'fake'))
  const listed = fakedButListed(read.manifest, faked)
  if (listed.kind === 'contradiction') return { kind: 'invalid', reason: listed.reason }
  if (record.length) {
    const written = writeDecisions(repo, record.map(v => ({ vendor: v, use: 'fake', by: 'kovo' })))
    if (written.kind === 'invalid') return written
  }
  for (const v of faked) {
    mintWebhookSecret(repo, v)
    mintFakeKeys(repo, v)
  }
  return questions.length === 0 ? { kind: 'settled', vendors } : askVendors(questions)
}

/**
 * A faked vendor host is never forwarded to the real vendor, so `.kovo/lab.json` cannot also list it in
 * `externalServices`: the lab file contradicts itself, and the agent fixes it.
 * @param {Record<string, any>} manifest @param {LabVendor[]} faked vendors settled to Kovo's fake
 * @returns {{ kind: 'consistent' } | { kind: 'contradiction', reason: string }}
 */
function fakedButListed(manifest, faked) {
  const services = Array.isArray(manifest.externalServices) ? manifest.externalServices : []
  const listed = new Set(services.map(s => (typeof s?.host === 'string' ? s.host.toLowerCase() : null)))
  for (const v of faked) {
    const hosts = v.spec.hosts.filter(h => listed.has(h))
    if (hosts.length === 0) continue
    const { label } = v.spec
    const shown = hosts.join(', ')
    const test = v.spec.testKey === null ? '' : `; to call the real ${label} test mode instead, the user runs \`${useTest(v.name)}\``
    const builds = hosts.filter(h => v.spec.runtimeOnlyHosts.includes(h))
    const build = builds.length === 0 ? '' : ` (when an image build downloads from ${builds.join(', ')}, list it in buildHosts instead)`
    const reason =
      `.kovo/lab.json lists ${shown} under externalServices, but the lab fakes ${label} (vendors.${v.name} use "fake"), ` +
      `and Kovo never forwards a faked host to the real vendor. Remove ${shown} from externalServices${build}${test}. Then retry.`
    return { kind: 'contradiction', reason }
  }
  return { kind: 'consistent' }
}

/**
 * Every host of every faked vendor that an image build may not reach (the build gate blocks them all, and a blocked one
 * names its vendor). A runtime-only host is left out: a build that needs it lists it in `buildHosts`, like any download host.
 * @param {string} repo host path @param {VendorReport[]} reports
 * @returns {Promise<{ host: string, vendor: string, label: string }[]>}
 */
export async function fakedVendorHosts(repo, reports) {
  const catalog = await labVendorCatalog(repo)
  return reports
    .filter(r => r.use === 'fake')
    .flatMap(r => {
      const spec = catalog.get(r.vendor)
      if (spec === undefined) throw new Error(`no vendor spec for the faked vendor ${r.vendor}`)
      return spec.hosts
        .filter(host => !spec.runtimeOnlyHosts.includes(host))
        .map(host => ({ host, vendor: r.vendor, label: spec.label }))
    })
}

/**
 * Vendor questions whose option commands act on the same lab as the call that asked them (`--repo` when needed).
 * @param {import('./lab-repo.mjs').LabRepo} lab @param {VendorQuestion[]} questions @returns {VendorQuestion[]}
 */
export function scopeVendorQuestions(lab, questions) {
  return questions.map(q => ({ ...q, options: q.options.map(o => ({ ...o, command: labCommand(lab, o.command) })) }))
}

/**
 * After compose normalized the lab file: every vendor `settleLabVendors` faked must be an Emulate service the lab runs
 * (`lab-emulate.mjs` `checkEmulateLab` `services`). A fake the lab does not run is no fake, so the vendor becomes a
 * question again whose fake option carries the fix for the lab file.
 * @param {string} repo host path @param {VendorReport[]} reports the settled vendors
 * @param {string[]} emulated Emulate service names the lab runs
 * @returns {Promise<{ kind: 'emulated' } | { kind: 'ask', reason: string, questions: VendorQuestion[] }
 *   | { kind: 'invalid', reason: string }>}
 */
export async function checkVendorFakes(repo, reports, emulated) {
  const missing = new Set(reports.filter(r => r.use === 'fake' && !emulated.includes(r.vendor)).map(r => r.vendor))
  if (missing.size === 0) return { kind: 'emulated' }
  const read = await readLabVendors(repo)
  if (read.kind === 'invalid') return read
  const questions = read.vendors.filter(v => missing.has(v.name)).map(v => {
    const { label, testKey } = v.spec
    const fix =
      `add ${v.name} to the \`--service\` list of the lab's \`emulate\` service and seed it in .kovo/emulate.config.json ` +
      '(the Emulate layout in the install guide), then run `kovo lab boot` again'
    const test = testKey === null
    ? ''
    : v.spec.accountless
      ? ` ${label} test mode (the app's own ${label} development keys, else a development app Kovo creates),`
      : ` your ${label} test account,`
    const recommended = recommendedUse(v)
    const question =
      `The lab runs no Emulate ${v.name} service, so Kovo's ${label} fake is not there for the app's ${label} calls ` +
      `(${usesText(v.uses)}). Keep the fake (the agent will ${fix}),${test} or turn ${label} off? ` +
      `${choiceMeanings(v)} ${recommendation(v, recommended)}`
    const options = vendorOptions(v, `Kovo's ${label} fake: the agent will ${fix}`)
    return { vendor: v.name, question, lacks: lacking(v.spec, v.uses), recommended, options }
  })
  return askVendors(questions)
}

/**
 * Transparent mode: every host of every faked vendor, with the Emulate sidecar that serves it. Call after
 * `checkVendorFakes`, so each faked vendor runs in a sidecar; `sidecars` are the lab's Emulate probes
 * (`lab-emulate.mjs`), complete once the lab file passed its checks (the first sidecar running a vendor serves it).
 * @param {string} repo host path @param {VendorReport[]} reports
 * @param {{ service: string, composeService: string }[]} sidecars
 * @returns {Promise<FakeRoute[]>}
 */
export async function fakeVendorRoutes(repo, reports, sidecars) {
  const catalog = await labVendorCatalog(repo)
  /** @type {FakeRoute[]} */
  const out = []
  for (const r of reports.filter(r => r.use === 'fake')) {
    const spec = catalog.get(r.vendor)
    const sidecar = [...sidecars].sort((a, b) => a.composeService.localeCompare(b.composeService)).find(s => s.service === r.vendor)
    if (spec === undefined || sidecar === undefined) throw new Error(`no Emulate sidecar serves the faked vendor ${r.vendor}`)
    for (const host of spec.hosts) out.push({ host, vendor: r.vendor, label: spec.label, composeService: sidecar.composeService })
  }
  return out
}

/**
 * Write decisions into `.kovo/lab.json`, keeping every other field. `test` lists the vendor hosts in `externalServices`
 * (the egress gate lets the lab reach it); `fake` and `off` remove that entry. A user-picked fake records the used
 * features it lacks as `accepted`, so a feature added to `uses` later asks the user again. Everything else stays as the
 * file has it at the write; a vendor or list the user removed or broke meanwhile is theirs to settle, so nothing is written.
 * @param {string} repo @param {{ vendor: LabVendor, use: VendorUse, by: 'kovo' | 'user' }[]} decisions
 * @returns {ReturnType<typeof writeLabManifest>}
 */
function writeDecisions(repo, decisions) {
  return writeLabManifest(repo, current => withDecisions(current, decisions))
}

/**
 * @param {Record<string, any>} manifest `.kovo/lab.json` as it is now
 * @param {{ vendor: LabVendor, use: VendorUse, by: 'kovo' | 'user' }[]} decisions
 * @returns {{ kind: 'next', manifest: Record<string, any> } | { kind: 'invalid', reason: string }}
 */
function withDecisions(manifest, decisions) {
  const listed = manifest.externalServices ?? []
  if (!Array.isArray(listed))
    return { kind: 'invalid', reason: '.kovo/lab.json needs `externalServices` to be an array. Fix it, then retry.' }
  const vendors = { ...manifest.vendors }
  let services = [...listed]
  for (const { vendor, use, by } of decisions) {
    const held = vendors[vendor.name]
    if (held === null || typeof held !== 'object')
      return { kind: 'invalid', reason: `.kovo/lab.json no longer lists vendors.${vendor.name}. Add it with its \`uses\`, then retry.` }
    const { accepted: _stale, ...entry } = held
    const lacks = by === 'user' && use === 'fake' ? lacking(vendor.spec, vendor.uses) : []
    vendors[vendor.name] = lacks.length ? { ...entry, use, decidedBy: by, accepted: lacks } : { ...entry, use, decidedBy: by }
    services = services.filter(s => !vendor.spec.hosts.includes(s?.host))
    if (use === 'test') services.push(...vendor.spec.hosts.map(host => ({ name: vendor.spec.label, host, mode: 'test' })))
  }
  const next = { ...manifest, vendors }
  if (services.length || Array.isArray(manifest.externalServices)) next.externalServices = services
  return { kind: 'next', manifest: next }
}

/**
 * Whether a typed key is a test key of the vendor: a live-shaped key is refused first, then anything without a
 * documented test prefix.
 * @param {VendorSpec} spec @param {string} key
 * @returns {{ kind: 'test' } | { kind: 'live', vendor: string } | { kind: 'not_test' }}
 */
function classifyVendorKey(spec, key) {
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
function mintWebhookSecret(repo, v) {
  if (v.webhookSecretEnv === null || v.spec.webhookSecret === null) return
  if (readLabSecrets(repo).some(s => s.name === v.webhookSecretEnv)) return
  saveLabSecret(repo, v.webhookSecretEnv, `${v.spec.webhookSecret.prefix}${randomBytes(24).toString('hex')}`)
}

/**
 * Make sure `.kovo/.env` holds every key the vendor's fake checks requests against (`fakeKeys`), minting a random one
 * the first time. The app and the `emulate` service read the same variables, so no key sits in a committed file.
 * @param {string} repo @param {LabVendor} v
 */
function mintFakeKeys(repo, v) {
  const held = new Set(readLabSecrets(repo).map(s => s.name))
  for (const { env, prefix } of v.spec.fakeKeys) if (!held.has(env)) saveLabSecret(repo, env, `${prefix}${randomBytes(20).toString('hex')}`)
}

/** Set `NAME=value` in `.kovo/.env` (replacing an earlier line), mode 0600, with `.kovo/.env` git-ignored. */
export function saveLabSecret(repo, name, value) {
  ensureLabGitignore(repo)
  const file = join(repo, ...LAB_ENV_FILE.split('/'))
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split(/\r?\n/).filter(l => l !== '') : []
  const kept = lines.filter(line => line.trim().replace(/^export\s+/, '').split('=')[0].trim() !== name)
  writeFileDurable(file, `${[...kept, `${name}=${value}`].join('\n')}\n`, 0o600)
}

/**
 * Record the user's choice for one vendor. `test` first reads a test key at the hidden prompt; nothing is recorded when no
 * test key arrives, and no key is saved when the choice cannot be recorded.
 * @param {string} repo @param {string} name @param {VendorUse} use @param {VendorKeyPrompt} promptKey
 * @returns {Promise<VendorChoice>}
 */
export async function chooseVendor(repo, name, use, promptKey) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return { kind: 'refused', reason: read.reason }
  const catalog = await labVendorCatalog(repo)
  const parsed = parseLabVendors(read.value, catalog)
  if (parsed.kind === 'invalid') return { kind: 'refused', reason: parsed.reason }
  const vendor = parsed.vendors.find(v => v.name === name)
  if (vendor === undefined) {
    const known = catalog.has(name) ? '' : ` (Kovo fakes ${[...catalog.keys()].join(', ')})`
    return { kind: 'refused', reason: `.kovo/lab.json lists no vendors.${name}${known}: add it with its \`uses\` first.` }
  }
  const { label, testKey } = vendor.spec
  /** @param {LabSecret[]} keys the keys typed for this choice @returns {{ kind: 'recorded' } | { kind: 'refused', reason: string }} */
  const record = keys => {
    const written = writeDecisions(repo, [{ vendor, use, by: 'user' }])
    if (written.kind === 'invalid') {
      const unsaved = keys.length === 0 ? '' : ', and the key you typed was not saved'
      return { kind: 'refused', reason: `Kovo did not record "${use}" for ${label}${unsaved}: ${written.reason}` }
    }
    for (const key of keys) saveLabSecret(repo, key.name, key.value)
    return { kind: 'recorded' }
  }
  if (use === 'test' && vendor.spec.accountless) {
    const keyed = await chooseOwnKeys(repo, name, vendor.spec, promptKey)
    if (keyed.kind === 'needs_human') return keyed
    const recorded = record(keyed.keys)
    return recorded.kind === 'refused' ? recorded : { kind: 'recorded', message: `${label}: recorded "test". ${keyed.message}` }
  }
  /** @type {LabSecret[]} */
  const keys = []
  if (use === 'test') {
    if (testKey === null) return { kind: 'refused', reason: `${label} has no test-mode keys: choose fake or off.` }
    const typed = await promptKey(`${label} test key: `)
    const relay = `Run \`${useTest(name)}\` in your own terminal and type the ${label} test key there.`
    if (typed.kind === 'no_tty')
      return {
        kind: 'needs_human',
        reason: `The ${label} test key is typed at a hidden prompt, so the user runs this in their own terminal (agents: ` +
          `relay it, never ask for the key in chat): ${useTest(name)}`,
      }
    if (typed.kind === 'cancelled') return { kind: 'needs_human', reason: `Cancelled: no ${label} key was entered. ${relay}` }
    const key = typed.kind === 'line' ? typed.text.trim() : ''
    const shape = classifyVendorKey(vendor.spec, key)
    if (shape.kind === 'live')
      return { kind: 'needs_human', reason: `That is a live ${shape.vendor} key; a lab only takes test-mode keys. ${relay}` }
    if (shape.kind === 'not_test')
      return {
        kind: 'needs_human',
        reason: `That is not a ${label} test key (it starts with ${testKey.prefixes.join(' or ')}). ${relay}`,
      }
    keys.push({ name: testKey.env, value: key })
  }
  const recorded = record(keys)
  if (recorded.kind === 'refused') return recorded
  const reach = vendor.spec.hosts.join(', ')
  const saved = use === 'test' ? ` The key is in ${LAB_ENV_FILE} as ${testKey?.env}, and the lab may reach ${reach}.` : ''
  return { kind: 'recorded', message: `${label}: recorded "${use}".${saved}` }
}

/**
 * `--use test` for an accountless vendor (Clerk): in the user's own terminal they may type their own development keys
 * (secret, then publishable; `keys`, for the caller to save), which `.kovo/.env` keeps and which win over Kovo's app; Enter, or no terminal (an agent
 * relaying the user's pick), leaves the keys to the next boot: the app's own from its local env files, else an app Kovo
 * creates.
 * @param {string} repo @param {string} name the vendor @param {VendorSpec} spec @param {VendorKeyPrompt} promptKey
 * @returns {Promise<{ kind: 'chosen', keys: LabSecret[], message: string } | { kind: 'needs_human', reason: string }>}
 */
async function chooseOwnKeys(repo, name, spec, promptKey) {
  const { label } = spec
  const relay = `Run \`${useTest(name)}\` in your own terminal and type both ${label} development keys there.`
  const own = readLabSecrets(repo).some(s => s.name === CLERK_ENV.secret)
  const kovo = own
    ? `The lab uses the ${label} keys already in ${LAB_ENV_FILE}; delete ${CLERK_ENV.secret} there to use the app's own keys or a ${label} development app Kovo creates instead.`
    : `The next boot uses the ${label} development keys in the app's local env files (such as .env.local); without any, Kovo creates ` +
      `a ${label} development app for this lab (no ${label} account needed). To use other ${label} development keys, run \`${useTest(name)}\` in your own terminal.`
  const secret = await promptKey(`${label} secret key (sk_test_...; press Enter to use the app's own development keys, or an app Kovo creates): `)
  if (secret.kind === 'no_tty' || (secret.kind === 'line' && secret.text.trim() === '')) return { kind: 'chosen', keys: [], message: kovo }
  if (secret.kind !== 'line') return { kind: 'needs_human', reason: `Cancelled: no ${label} key was entered. ${relay}` }
  const secretKey = secret.text.trim()
  const shape = classifyVendorKey(spec, secretKey)
  if (shape.kind === 'live')
    return { kind: 'needs_human', reason: `That is a live ${shape.vendor} key; a lab only takes development keys. ${relay}` }
  if (shape.kind === 'not_test') return { kind: 'needs_human', reason: `That is not a ${label} secret key (it starts with sk_test_). ${relay}` }
  const publishable = await promptKey(`${label} publishable key (pk_test_...): `)
  const publishableKey = publishable.kind === 'line' ? publishable.text.trim() : ''
  if (!publishableKey.startsWith('pk_test_') || clerkFrontendHost(publishableKey) === null)
    return { kind: 'needs_human', reason: `That is not a ${label} development publishable key (it starts with pk_test_). ${relay}` }
  return {
    kind: 'chosen',
    keys: [{ name: CLERK_ENV.secret, value: secretKey }, { name: CLERK_ENV.publishable, value: publishableKey }],
    message: `Your keys are in ${LAB_ENV_FILE} as ${CLERK_ENV.secret} and ${CLERK_ENV.publishable}, and the lab may reach ` +
      `${spec.hosts.join(', ')} and the Frontend API host the publishable key names.`,
  }
}

/** The hidden test-key prompt on this terminal. @type {VendorKeyPrompt} */
const terminalKeyPrompt = async prompt => {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') return { kind: 'no_tty' }
  return readHiddenLine({ input: process.stdin, output: process.stderr, prompt })
}

/**
 * `kovo lab vendor <name> --use fake|test|off`: record the user's choice for a vendor of the lab.
 * @param {any} ctx @param {{ json?: boolean, repo?: string, use?: string }} flags
 * @param {{ gitTopLevel?: typeof gitTopLevel, promptVendorKey?: VendorKeyPrompt }} overrides @param {string[]} positionals
 */
export async function cmdLabVendor(ctx, flags, overrides = {}, positionals = []) {
  return onboardingCommand(ctx, flags, 'lab vendor', async plainEmit => {
    const [name] = positionals
    if (name === undefined || !USES.includes(/** @type {any} */ (flags.use)))
      throw new CliError('Usage: kovo lab vendor <name> --use fake|test|off', { exitCode: 8 })
    const deps = { gitTopLevel, ...overrides }
    const home = resolveHome(ctx)
    const lab = await resolveLabRepo(ctx, flags, deps, loadSetupState(home, ctx.now()))
    const emit = labScopedEmit(plainEmit, lab)
    const promptKey = deps.promptVendorKey ?? terminalKeyPrompt
    const chosen = await chooseVendor(lab.repo, name, /** @type {VendorUse} */ (flags.use), promptKey)
    switch (chosen.kind) {
      case 'recorded':
        return emit('ok', chosen.message, {}, [remediation('Boot the lab again', 'kovo lab boot')])
      case 'needs_human':
        return emit('needs_human', chosen.reason, {}, [remediation('The user runs this in their own terminal',
          kovoCommand(['lab', 'vendor', name, '--use', flags.use]))])
      case 'refused':
        return emit('error', chosen.reason, {}, [])
      default:
        throw new CliError('Unexpected vendor choice.')
    }
  })
}

/**
 * Plain `kovo lab boot` in a terminal: ask each vendor question here before the boot, and record the answers.
 * @param {string} repo @param {{ write: (text: string) => unknown }} output
 */
export async function askLabVendors(repo, output) {
  const settled = await settleLabVendors(repo)
  if (settled.kind !== 'ask') return
  for (const q of settled.questions) {
    output.write(`${q.question}\n`)
    const rl = createInterface({ input: process.stdin, output: process.stderr })
    const picks = q.options.map(o => o.use).join('/')
    const answer = (await rl.question(`${picks} [${q.recommended}]: `)).trim().toLowerCase() || q.recommended
    rl.close()
    const option = q.options.find(o => o.use === answer)
    if (option === undefined) {
      output.write(`Nothing recorded for ${q.vendor}: answer one of ${picks}.\n`)
      continue
    }
    const chosen = await chooseVendor(repo, q.vendor, option.use, terminalKeyPrompt)
    output.write(`${chosen.kind === 'recorded' ? chosen.message : chosen.reason}\n`)
  }
}
