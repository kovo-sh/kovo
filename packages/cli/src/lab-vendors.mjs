// Vendor choice for a lab: fake by default, ask only when needed. `.kovo/lab.json` `vendors` lists each vendor API the
// lab app calls that Kovo can fake (one per Emulate compatibility layer service file), the features the app uses, and
// the decision:
//
//   { "vendors": { "stripe": { "uses": ["checkout_sessions"], "use": "fake", "decidedBy": "kovo" } } }
//
// The agent fills `uses` from the app code. Feature ids and whether each works through the fake are data in the layer's
// service files (`assets/emulate-compat/services/<vendor>.mjs` `vendor`), never a list here. At every boot
// `settleLabVendors` records `use: 'fake', decidedBy: 'kovo'` for an undecided vendor whose features all work through
// the fake, and otherwise asks one question per vendor (fake with what it lacks, the vendor's test mode, or off), which
// the user answers with `kovo lab vendor <name> --use fake|test|off`. `--use test` takes a test key at a hidden prompt
// (refusing live keys), saves it to `.kovo/.env` and lists the vendor host in `externalServices`.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gitTopLevel } from './app-pick.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { ensureLabGitignore, liveVendor } from './lab-repo-config.mjs'
import { LAB_ENV_FILE } from './lab-repo-copy.mjs'
import { labScopedEmit, resolveLabRepo } from './lab-repo.mjs'
import { readHiddenLine } from './openrouter-auth.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {'fake' | 'test' | 'off'} VendorUse
 * @typedef {{ id: string, fake: 'works' } | { id: string, fake: 'lacks', gap: string }} VendorFeature
 * @typedef {{ env: string, prefixes: string[] }} VendorTestKey the `.kovo/.env` variable and the documented test-key
 *   prefixes
 * @typedef {{ label: string, host: string, testKey: VendorTestKey | null, features: VendorFeature[] }} VendorSpec a
 *   layer service file's `vendor` export; `testKey` is null for a vendor without test-mode keys
 * @typedef {{ kind: 'undecided' } | { kind: 'decided', use: VendorUse, decidedBy: 'kovo' | 'user' }} VendorDecision
 * @typedef {{ name: string, spec: VendorSpec, uses: string[], decision: VendorDecision }} LabVendor
 * @typedef {{ vendor: string, use: VendorUse, decidedBy: 'kovo' | 'user', untested: string[], note: string }}
 *   VendorReport one decided vendor as the ready envelope reports it (`note`: the one line for the user)
 * @typedef {{ use: VendorUse, text: string, command: string }} VendorOption
 * @typedef {{ vendor: string, question: string, lacks: string[], recommended: 'fake', options: VendorOption[] }}
 *   VendorQuestion
 * @typedef {{ kind: 'settled', vendors: VendorReport[] } | { kind: 'ask', reason: string, questions: VendorQuestion[] }
 *   | { kind: 'invalid', reason: string }} VendorSettlement
 * @typedef {{ kind: 'recorded', message: string } | { kind: 'needs_human', reason: string } | { kind: 'refused',
 *   reason: string }} VendorChoice
 * @typedef {(label: string) => Promise<{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' }
 *   | { kind: 'no_tty' }>} VendorKeyPrompt reads a test key at a hidden prompt labelled with the vendor
 */

const SERVICES_DIR = fileURLToPath(new URL('../assets/emulate-compat/services/', import.meta.url))
const LAB_MANIFEST = join('.kovo', 'lab.json')
const USES = /** @type {const} */ (['fake', 'test', 'off'])
/** A test key after its prefix, as the live-key check in `lab-repo-config.mjs` reads key bodies. */
const KEY_BODY = /^[A-Za-z0-9]{16,}$/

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
    if (typeof mod.service !== 'string' || typeof spec?.label !== 'string' || !Array.isArray(spec.features))
      throw new Error(`the Kovo compatibility layer's services/${file} does not export service and vendor`)
    out.set(mod.service, spec)
  }
  return out
}

/** @param {string} repo */
const manifestPath = repo => join(repo, LAB_MANIFEST)

/** `.kovo/lab.json` as an object ({} when absent). @param {string} repo */
function readManifestObject(repo) {
  const file = manifestPath(repo)
  if (!existsSync(file) || !statSync(file).isFile()) return { kind: 'object', value: {} }
  try {
    const value = JSON.parse(readFileSync(file, 'utf8'))
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) return { kind: 'object', value }
    return { kind: 'invalid', reason: '.kovo/lab.json must be a JSON object. Fix it, then retry.' }
  } catch (error) {
    return { kind: 'invalid', reason: `.kovo/lab.json is not valid JSON (${String(error?.message ?? error)}). Fix it, then retry.` }
  }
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
          'under externalServices instead',
      )
    const known = spec.features.map(f => f.id)
    const uses = entry?.uses
    if (!Array.isArray(uses) || uses.length === 0 || !uses.every(id => typeof id === 'string'))
      return invalid(`${at}.uses must list the ${spec.label} features the app calls, from: ${known.join(', ')}`)
    const unknown = uses.find(id => !known.includes(id))
    if (unknown !== undefined)
      return invalid(`${at}.uses has "${unknown}"; ${spec.label} feature ids are ${known.join(', ')} (other: anything else)`)
    const { use, decidedBy } = entry
    if (use === undefined && decidedBy === undefined) {
      vendors.push({ name, spec, uses, decision: { kind: 'undecided' } })
      continue
    }
    if (!USES.includes(use) || (decidedBy !== 'kovo' && decidedBy !== 'user'))
      return invalid(`${at} needs both \`use\` (fake, test or off) and \`decidedBy\` (kovo or user), or neither`)
    vendors.push({ name, spec, uses, decision: { kind: 'decided', use, decidedBy } })
  }
  return { kind: 'vendors', vendors }
}

/** The used features the fake lacks. @param {VendorSpec} spec @param {string[]} uses */
const lacking = (spec, uses) => uses.filter(id => spec.features.find(f => f.id === id)?.fake !== 'works')

/** @param {string} name @param {VendorSpec} spec @param {string[]} uses @param {VendorUse} use @param {'kovo' | 'user'} by
 * @returns {VendorReport} */
function vendorReport(name, spec, uses, use, by) {
  const { label } = spec
  switch (use) {
    case 'fake': {
      const untested = lacking(spec, uses)
      const offer = by === 'kovo' && spec.testKey !== null ? '; ask to use your test account instead' : ''
      const note = untested.length ? `${label} faked; ${untested.join(', ')} not tested` : `${label}: using Kovo fake${offer}`
      return { vendor: name, use, decidedBy: by, untested, note }
    }
    case 'test':
      return { vendor: name, use, decidedBy: by, untested: [], note: `${label}: using your ${label} test account` }
    case 'off':
      return { vendor: name, use, decidedBy: by, untested: uses, note: `${label} off; ${uses.join(', ')} not tested` }
    default:
      throw new Error(`unexpected vendor use ${JSON.stringify(use)}`)
  }
}

/** One question for an undecided vendor whose fake lacks a used feature. @param {LabVendor} v @returns {VendorQuestion} */
function vendorQuestion(v) {
  const { label, testKey } = v.spec
  const lacks = lacking(v.spec, v.uses)
  const gaps = lacks.map(id => {
    const feature = v.spec.features.find(f => f.id === id)
    return feature?.fake === 'lacks' ? `${id} (${feature.gap})` : id
  })
  const command = use => `kovo lab vendor ${v.name} --use ${use}`
  /** @type {VendorOption[]} */
  const options = [{ use: 'fake', text: `Kovo's ${label} fake: ${lacks.join(', ')} not tested`, command: command('fake') }]
  if (testKey !== null)
    options.push({
      use: 'test',
      text:
        `Your ${label} test account: real test-mode calls to ${v.spec.host}; the user types a ${testKey.prefixes[0]}... ` +
        'key in their own terminal',
      command: command('test'),
    })
  options.push({ use: 'off', text: `No ${label}: ${v.uses.join(', ')} not tested`, command: command('off') })
  const test = testKey === null ? '' : ` your ${label} test account,`
  const question =
    `The app uses ${label} (${v.uses.join(', ')}), and Kovo's ${label} fake lacks ${gaps.join('; ')}. Use the fake ` +
    `(${lacks.join(', ')} not tested),${test} or turn ${label} off? Recommended: the fake, which makes no real ${label} calls.`
  return { vendor: v.name, question, lacks, recommended: 'fake', options }
}

/**
 * Settle the lab's vendors before a boot: record the fake for each undecided vendor the fake fully covers, and report
 * every decided vendor; an undecided vendor the fake does not cover becomes a question for the user.
 * @param {string} repo host path @returns {Promise<VendorSettlement>}
 */
export async function settleLabVendors(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const parsed = parseLabVendors(read.value, await vendorCatalog())
  if (parsed.kind === 'invalid') return parsed
  const covered = parsed.vendors.filter(v => v.decision.kind === 'undecided' && lacking(v.spec, v.uses).length === 0)
  if (covered.length) writeDecisions(repo, read.value, covered.map(v => ({ vendor: v, use: 'fake', by: 'kovo' })))
  /** @type {VendorQuestion[]} */
  const questions = []
  /** @type {VendorReport[]} */
  const vendors = []
  for (const v of parsed.vendors) {
    if (v.decision.kind === 'decided') vendors.push(vendorReport(v.name, v.spec, v.uses, v.decision.use, v.decision.decidedBy))
    else if (covered.includes(v)) vendors.push(vendorReport(v.name, v.spec, v.uses, 'fake', 'kovo'))
    else questions.push(vendorQuestion(v))
  }
  if (questions.length === 0) return { kind: 'settled', vendors }
  const reason =
    `Kovo needs the user's choice for ${questions.map(q => q.vendor).join(', ')}. Ask the user each question in ` +
    'data.vendorQuestions as written, then run the command of the option they pick; never pick test mode for them. ' +
    questions.map(q => q.question).join(' ')
  return { kind: 'ask', reason, questions }
}

/**
 * Write decisions into `.kovo/lab.json`, keeping every other field. `test` lists the vendor host in `externalServices`
 * (the egress gate lets the lab reach it); `fake` and `off` remove that entry.
 * @param {string} repo @param {Record<string, any>} manifest
 * @param {{ vendor: LabVendor, use: VendorUse, by: 'kovo' | 'user' }[]} decisions
 */
function writeDecisions(repo, manifest, decisions) {
  const vendors = { ...manifest.vendors }
  let services = Array.isArray(manifest.externalServices) ? [...manifest.externalServices] : []
  for (const { vendor, use, by } of decisions) {
    vendors[vendor.name] = { ...vendors[vendor.name], use, decidedBy: by }
    services = services.filter(s => s?.host !== vendor.spec.host)
    if (use === 'test') services.push({ name: vendor.spec.label, host: vendor.spec.host, mode: 'test' })
  }
  const next = { ...manifest, vendors }
  if (services.length || Array.isArray(manifest.externalServices)) next.externalServices = services
  writeFileDurable(manifestPath(repo), `${JSON.stringify(next, null, 2)}\n`, 0o644)
}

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

/** Set `NAME=value` in `.kovo/.env` (replacing an earlier line), mode 0600, with `.kovo/.env` git-ignored. */
function saveLabSecret(repo, name, value) {
  ensureLabGitignore(repo)
  const file = join(repo, ...LAB_ENV_FILE.split('/'))
  const lines = existsSync(file) ? readFileSync(file, 'utf8').split(/\r?\n/).filter(l => l !== '') : []
  const kept = lines.filter(line => line.trim().replace(/^export\s+/, '').split('=')[0].trim() !== name)
  writeFileDurable(file, `${[...kept, `${name}=${value}`].join('\n')}\n`, 0o600)
}

/**
 * Record the user's choice for one vendor. `test` first reads a test key at the hidden prompt and saves it; nothing is
 * recorded when no test key arrives.
 * @param {string} repo @param {string} name @param {VendorUse} use @param {VendorKeyPrompt} promptKey
 * @returns {Promise<VendorChoice>}
 */
export async function chooseVendor(repo, name, use, promptKey) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return { kind: 'refused', reason: read.reason }
  const catalog = await vendorCatalog()
  const parsed = parseLabVendors(read.value, catalog)
  if (parsed.kind === 'invalid') return { kind: 'refused', reason: parsed.reason }
  const vendor = parsed.vendors.find(v => v.name === name)
  if (vendor === undefined) {
    const known = catalog.has(name) ? '' : ` (Kovo fakes ${[...catalog.keys()].join(', ')})`
    return { kind: 'refused', reason: `.kovo/lab.json lists no vendors.${name}${known}: add it with its \`uses\` first.` }
  }
  const { label, testKey } = vendor.spec
  if (use === 'test') {
    if (testKey === null) return { kind: 'refused', reason: `${label} has no test-mode keys: choose fake or off.` }
    const typed = await promptKey(label)
    const relay = `Run \`kovo lab vendor ${name} --use test\` in your own terminal and type the ${label} test key there.`
    if (typed.kind === 'no_tty')
      return {
        kind: 'needs_human',
        reason: `The ${label} test key is typed at a hidden prompt, so the user runs this in their own terminal (agents: ` +
          `relay it, never ask for the key in chat): kovo lab vendor ${name} --use test`,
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
    saveLabSecret(repo, testKey.env, key)
  }
  writeDecisions(repo, read.value, [{ vendor, use, by: 'user' }])
  const saved = use === 'test' ? ` The key is in ${LAB_ENV_FILE} as ${testKey?.env}, and ${vendor.spec.host} is allowed.` : ''
  return { kind: 'recorded', message: `${label}: recorded "${use}".${saved}` }
}

/** The hidden test-key prompt on this terminal. @type {VendorKeyPrompt} */
const terminalKeyPrompt = async label => {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') return { kind: 'no_tty' }
  return readHiddenLine({ input: process.stdin, output: process.stderr, prompt: `${label} test key: ` })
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
          `kovo lab vendor ${name} --use ${flags.use}`)])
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
