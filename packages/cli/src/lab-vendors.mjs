// Vendor choice for a lab: fake by default, ask only when needed. `.kovo/lab.json` `vendors` lists each vendor API the
// lab app calls that Kovo can fake (one per Emulate compatibility layer service file), the features the app uses, and
// the decision:
//
//   { "vendors": { "stripe": { "uses": ["checkout_sessions"], "use": "fake", "decidedBy": "kovo" } } }
//
// A faked vendor whose app verifies webhooks also names the variable the app reads the signing secret from
// (`"webhookSecretEnv": "STRIPE_WEBHOOK_SECRET"`): Kovo mints that secret into `.kovo/.env` once, never printing it,
// and the fake signs its webhooks with the same value (seed `webhooks[].secret_env`). Clerk has the same setting in test mode, where
// Kovo itself sends the app events about the accounts it adds, to `webhookUrl` (`lab-clerk-events.mjs`). Access keys a fake checks requests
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
//
// The catalog and the lab file's `vendors` are read in `lab-vendor-catalog.mjs`, the reports and questions are worded in
// `lab-vendor-advice.mjs`, and `.kovo/.env` keys are checked, minted and saved in `lab-vendor-keys.mjs`.
import { createInterface } from 'node:readline/promises'
import { AGENT_GOES_ON, agentWaits, WAIT_COMMAND } from './agent-wait.mjs'
import { gitTopLevel } from './app-pick.mjs'
import { CLERK_ENV } from './lab-clerk.mjs'
import { oldClerkLibrary } from './lab-clerk-library.mjs'
import { clerkFrontendHost, readLabSecrets, readManifestObject, writeLabManifest } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { labCommandEmit, resolveLabRepo } from './lab-repo.mjs'
import {
  askVendors, choiceMeanings, lacking, recommendation, recommendedUse, settleVendor, testModeOffer, usesText, useTest, vendorOptions,
} from './lab-vendor-advice.mjs'
import { labVendorCatalog, parseLabVendors, USES } from './lab-vendor-catalog.mjs'
import { classifyVendorKey, mintFakeKeys, mintWebhookSecret, saveLabSecrets } from './lab-vendor-keys.mjs'
import { readHiddenLine } from './openrouter-auth.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { personText } from './setup-person.mjs'
import { AFTER_TYPED_KEY, remediation, waitForKey } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { askVendorKey, vendorKeyCame } from './user-steps.mjs'
import { CliError } from './util.mjs'

export { vendorCatalog } from './lab-vendor-catalog.mjs'
export { saveLabSecret } from './lab-vendor-keys.mjs'

/**
 * @typedef {import('./lab-repo-config.mjs').LabSecret} LabSecret
 * @typedef {import('./lab-vendor-catalog.mjs').VendorUse} VendorUse
 * @typedef {import('./lab-vendor-catalog.mjs').VendorTestGap} VendorTestGap
 * @typedef {import('./lab-vendor-catalog.mjs').VendorFeature} VendorFeature
 * @typedef {import('./lab-vendor-catalog.mjs').VendorTestKey} VendorTestKey
 * @typedef {import('./lab-vendor-catalog.mjs').VendorSpec} VendorSpec
 * @typedef {import('./lab-vendor-catalog.mjs').VendorDecision} VendorDecision
 * @typedef {import('./lab-vendor-catalog.mjs').LabVendor} LabVendor
 * @typedef {import('./lab-vendor-advice.mjs').VendorReport} VendorReport
 * @typedef {import('./lab-repo-copy.mjs').GitRunner} GitRunner
 * @typedef {import('./lab-vendor-advice.mjs').VendorOption} VendorOption
 * @typedef {import('./lab-vendor-advice.mjs').VendorQuestion} VendorQuestion
 * @typedef {{ host: string, vendor: string, label: string, composeService: string }} FakeRoute one faked vendor host
 *   and the Emulate sidecar (compose service) whose compatibility layer serves it over HTTPS
 * @typedef {{ kind: 'settled', vendors: VendorReport[] } | { kind: 'ask', reason: string, questions: VendorQuestion[] }
 *   | { kind: 'invalid', reason: string }} VendorSettlement
 * @typedef {{ kind: 'recorded', message: string } | { kind: 'needs_human', reason: string, inTerminal?: string } | { kind: 'refused',
 *   reason: string }} VendorChoice `inTerminal`: the name of the vendor whose key the user has to type in a terminal of
 *   their own
 * @typedef {(prompt: string) => Promise<{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' }
 *   | { kind: 'no_tty' }>} VendorKeyPrompt reads a test key at a hidden prompt (`prompt`: the text shown before it)
 */

/** `.kovo/lab.json` vendors, checked. @param {string} repo */
async function readLabVendors(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const parsed = parseLabVendors(read.value, await labVendorCatalog(repo))
  return parsed.kind === 'invalid' ? parsed : { kind: 'vendors', manifest: read.value, vendors: parsed.vendors }
}

/**
 * The vendor with what a question about it has to know of the app's library. Clerk is the one `accountless` vendor.
 * @param {string} repo @param {GitRunner} git @param {LabVendor} v
 */
const withLibrary = async (repo, git, v) => ({ ...v, oldLibrary: v.spec.accountless ? await oldClerkLibrary(repo, git) : null })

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
 * @param {string} repo host path @param {GitRunner} git @returns {Promise<VendorSettlement>}
 */
export async function settleLabVendors(repo, git) {
  const read = await readLabVendors(repo)
  if (read.kind === 'invalid') return read
  /** @type {VendorQuestion[]} */
  const questions = []
  /** @type {VendorReport[]} */
  const vendors = []
  /** @type {LabVendor[]} */
  const record = []
  for (const v of read.vendors) {
    const first = settleVendor({ ...v, oldLibrary: null })
    // Only a question has to know the app's library.
    const settled = first.kind === 'ask' ? settleVendor(await withLibrary(repo, git, v)) : first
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
  for (const v of read.vendors) {
    if (vendors.some(r => r.vendor === v.name && r.use === v.spec.webhookSecret?.signedIn)) mintWebhookSecret(repo, v)
    if (faked.includes(v)) mintFakeKeys(repo, v)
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
 * After compose normalized the lab file: every vendor `settleLabVendors` faked must be an Emulate service the lab runs
 * (`lab-emulate.mjs` `checkEmulateLab` `services`). A fake the lab does not run is no fake, so the vendor becomes a
 * question again whose fake option carries the fix for the lab file.
 * @param {string} repo host path @param {VendorReport[]} reports the settled vendors
 * @param {string[]} emulated Emulate service names the lab runs @param {GitRunner} git
 * @returns {Promise<{ kind: 'emulated' } | { kind: 'ask', reason: string, questions: VendorQuestion[] }
 *   | { kind: 'invalid', reason: string }>}
 */
export async function checkVendorFakes(repo, reports, emulated, git) {
  const missing = new Set(reports.filter(r => r.use === 'fake' && !emulated.includes(r.vendor)).map(r => r.vendor))
  if (missing.size === 0) return { kind: 'emulated' }
  const read = await readLabVendors(repo)
  if (read.kind === 'invalid') return read
  const unserved = await Promise.all(read.vendors.filter(v => missing.has(v.name)).map(v => withLibrary(repo, git, v)))
  const questions = unserved.map(v => {
    const { label } = v.spec
    const fix =
      `add ${v.name} to the \`--service\` list of the lab's \`emulate\` service and seed it in .kovo/emulate.config.json ` +
      '(the Emulate layout in the install guide), then run `kovo lab boot` again'
    const recommended = recommendedUse(v)
    const question =
      `The lab runs no Emulate ${v.name} service, so Kovo's ${label} fake is not there for the app's ${label} calls ` +
      `(${usesText(v.uses)}). Keep the fake (the agent will ${fix}),${testModeOffer(v)} or turn ${label} off? ` +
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
 * Record the user's choice for one vendor. `test` first reads a test key at the hidden prompt; nothing is recorded when no
 * test key arrives, and no key is saved when the choice cannot be recorded.
 * @param {string} repo @param {string} name @param {VendorUse} use @param {VendorKeyPrompt} promptKey @param {GitRunner} git
 * @returns {Promise<VendorChoice>}
 */
export async function chooseVendor(repo, name, use, promptKey, git) {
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
    // The keys are saved once the choice is known to fit and before it is written, so a key that cannot be saved records nothing.
    const written = writeLabManifest(repo, current => {
      const next = withDecisions(current, [{ vendor, use, by: 'user' }])
      if (next.kind === 'invalid') return next
      const saved = saveLabSecrets(repo, keys)
      return saved.kind === 'refused' ? { kind: 'invalid', reason: saved.reason } : next
    })
    if (written.kind === 'invalid') {
      const unsaved = keys.length === 0 ? '' : ', and the key you typed was not saved'
      return { kind: 'refused', reason: `Kovo did not record "${use}" for ${label}${unsaved}: ${written.reason}` }
    }
    return { kind: 'recorded' }
  }
  if (use === 'test' && vendor.spec.accountless) {
    const keyed = await chooseOwnKeys(repo, vendor, promptKey, git)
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
        inTerminal: label,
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
 * creates, unless the app's library is too old for that one.
 * @param {string} repo @param {LabVendor} vendor @param {VendorKeyPrompt} promptKey @param {GitRunner} git
 * @returns {Promise<{ kind: 'chosen', keys: LabSecret[], message: string } | { kind: 'needs_human', reason: string }>}
 */
async function chooseOwnKeys(repo, vendor, promptKey, git) {
  const { name, spec } = vendor
  const { label } = spec
  const { oldLibrary } = await withLibrary(repo, git, vendor)
  const relay = `Run \`${useTest(name)}\` in your own terminal and type both ${label} development keys there.`
  const own = readLabSecrets(repo).some(s => s.name === CLERK_ENV.secret)
  const kovo = own
    ? `The lab uses the ${label} keys already in ${LAB_ENV_FILE}; delete ${CLERK_ENV.secret} there to use the app's own keys`
      + `${oldLibrary === null ? ` or a ${label} development app Kovo creates` : ''} instead.`
    : oldLibrary !== null
    ? `The next boot needs the user's own ${label} development keys, because the app's ${label} library is old (${oldLibrary}): it `
      + "reads them in the app's local env files (such as .env.local). When they are not there, the user runs "
      + `\`${useTest(name)}\` in their own terminal and types them.`
    : `The next boot uses the ${label} development keys in the app's local env files (such as .env.local); without any, Kovo creates ` +
      `a ${label} development app for this lab (no ${label} account needed). To use other ${label} development keys, run \`${useTest(name)}\` in your own terminal.`
  const orKovo = oldLibrary === null ? ', or an app Kovo creates' : ' from its local env files'
  const secret = await promptKey(`${label} secret key (sk_test_...; press Enter to use the app's own development keys${orKovo}): `)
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
    const lab = await resolveLabRepo(ctx, home, flags, deps, loadSetupState(home, ctx.now()))
    const emit = labCommandEmit(plainEmit, lab, { command: 'vendor', flags, positionals: positionals, folderFlag: '--repo' })
    const promptKey = deps.promptVendorKey ?? terminalKeyPrompt
    const chosen = await chooseVendor(lab.repo, name, /** @type {VendorUse} */ (flags.use), promptKey, args => ctx.runner('git', args, {}))
    switch (chosen.kind) {
      case 'recorded': {
        vendorKeyCame(home, lab.repo, name, chosen.message)
        const goesOn = !flags.json && agentWaits(home, 'vendor_key')
        if (goesOn) return emit('ok', `${chosen.message} ${AGENT_GOES_ON}`)
        return emit('ok', chosen.message, {}, [remediation('Boot the lab again', 'kovo lab boot')])
      }
      case 'needs_human': {
        const line = remediation('The user runs this in their own terminal', kovoCommand(['lab', 'vendor', name, '--use', flags.use]))
        if (chosen.inTerminal === undefined || !flags.json) return emit('needs_human', chosen.reason, {}, [line])
        askVendorKey(home, { repo: lab.repo, vendor: name, label: chosen.inTerminal })
        const next = { kind: 'needs_human', step: 'lab_boot', command: WAIT_COMMAND }
        return emit('needs_human', chosen.reason, { next }, [line, waitForKey('kovo lab boot --json', AFTER_TYPED_KEY)])
      }
      case 'refused':
        return emit('error', chosen.reason, {}, [])
      default:
        throw new CliError('Unexpected vendor choice.')
    }
  })
}

/**
 * Plain `kovo lab boot` in a terminal: ask each vendor question here before the boot, and record the answers.
 * @param {string} repo @param {{ write: (text: string) => unknown }} output @param {GitRunner} git
 */
export async function askLabVendors(repo, output, git) {
  const settled = await settleLabVendors(repo, git)
  if (settled.kind !== 'ask') return
  for (const q of settled.questions) {
    output.write(`${personText(q.question)}\n`)
    const rl = createInterface({ input: process.stdin, output: process.stderr })
    const picks = q.options.map(o => o.use).join('/')
    const answer = (await rl.question(`${picks} [${q.recommended}]: `)).trim().toLowerCase() || q.recommended
    rl.close()
    const option = q.options.find(o => o.use === answer)
    if (option === undefined) {
      output.write(`Nothing recorded for ${q.vendor}: answer one of ${picks}.\n`)
      continue
    }
    const chosen = await chooseVendor(repo, q.vendor, option.use, terminalKeyPrompt, git)
    output.write(`${personText(chosen.kind === 'recorded' ? chosen.message : chosen.reason)}\n`)
  }
}
