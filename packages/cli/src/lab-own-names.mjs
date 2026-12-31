// @ts-check
// The addresses that a lab has only in the folder it runs in, for the lab file that is the same in every folder. `labHosts` makes each
// name from the path of the app's folder; Kovo gives them to Compose as variables at every reading of the lab file:
//
//   KOVO_APP_URL          where Kovo opens the app: `data.origin` of a boot and of `--plan`
//   KOVO_HOST_<SERVICE>   the name of each service's container in this lab, as its addresses have it
//   KOVO_SUPABASE_URL     where the lab's Supabase answers, when `.kovo/lab.json` turns it on
//
// They are process variables of Compose, which win over the user's env files, and nothing of them is written into the repo.
// An address of another folder's lab in a setting leads nowhere here, so a boot stops and names it (`foreignAddresses`).
import { readFileSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { parseDotenv } from './dotenv-read.mjs'
import { labDnsNames, locateLine } from './lab-compose-policy.mjs'
import { readOverride } from './lab-egress.mjs'
import {
  addressFormOf, isOwnLabHost, LAB_PROJECT_PREFIX, labHost, labHosts, labProjectName, secureLabOf,
} from './lab-engine.mjs'
import { entryOrigin } from './lab-entry.mjs'
import { readLabFile } from './lab-file-reads.mjs'
import { blankKovoVariables } from './lab-model.mjs'
import { LAB_ENV_FILES } from './lab-repo-config.mjs'
import { supabaseOrigin } from './lab-supabase-config.mjs'
import { KONG, ref, SUPABASE_NAME } from './lab-supabase-names.mjs'

/**
 * @typedef {import('./lab-compose-policy.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {import('./lab-compose-policy.mjs').LabEntryChoice} LabEntryChoice
 * @typedef {import('./lab-engine.mjs').AddressForm} AddressForm
 * @typedef {import('./lab-engine.mjs').LabNaming} LabNaming
 * @typedef {Parameters<typeof readLabFile>[1]} LabRead
 * @typedef {Awaited<ReturnType<typeof readLabFile>>} LabReading
 * @typedef {Extract<LabReading, { kind: 'read' }>} ReadLab
 * @typedef {ReadLab | Exclude<LabReading, { kind: 'read' }>
 *   | { kind: 'which_app', reason: string, candidates: LabEntryCandidate[] }
 *   | { kind: 'no_name', hint: string }} NamedReading `which_app`: the lab file needs the app's address, and nobody said yet which
 *   service and port that is; `no_name`: it uses a variable of a service that is not there, or that two services would have
 * @typedef {{ kind: 'app', origin: string } | { kind: 'unknown', reason: string, candidates: LabEntryCandidate[] }} AppAddress
 * @typedef {{ service: string, setting: string, shown: string, write: string, where: string, of: 'other_folder' | 'this_lab' }}
 *   ForeignAddress `shown`: the address without a user name or password; `write`: what to put there; `where`: the file and line,
 *   '' when the text is in none as it is; `of`: whose it is, `this_lab` for one from while it had `secureAddress`
 * @typedef {{ code: 'kovo_variable_not_used', message: string }} OwnNameWarning
 */

const APP_URL = 'KOVO_APP_URL'
const SUPABASE_URL = 'KOVO_SUPABASE_URL'
const HOST = 'KOVO_HOST_'
const MENTIONED = /\bKOVO_(?:APP_URL|HOST_\w+)/g
/** Stands in for the app's address while the lab file is read to learn its services and ports. Nothing starts with it. */
const NOT_KNOWN_YET = 'http://kovo-app-url.invalid'

/** The variable with the name of a service's container. @param {string} service */
export const hostVariable = service => `${HOST}${service.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`

/** Where Kovo opens a service of a lab. @param {LabNaming} naming @param {{ service: string, port: number }} entry */
export const labOrigin = (naming, { service, port }) => entryOrigin(labHost(naming, service), port)

/** Where the Supabase of a lab answers, when it has one. @param {LabNaming} naming */
export const labSupabaseUrl = naming => supabaseOrigin(labHost(naming, SUPABASE_NAME))

/**
 * The variables of a lab. One that two services would have is left out.
 * @param {LabNaming} naming @param {{ origin: string | null, services: string[], supabase: boolean }} lab `origin`: null while unknown
 * @returns {Record<string, string>}
 */
export function ownNames(naming, { origin, services, supabase }) {
  const isAlone = (/** @type {string} */ service) => services.filter(other => hostVariable(other) === hostVariable(service)).length === 1
  return {
    ...(origin === null ? {} : { [APP_URL]: origin }),
    ...(supabase ? { [SUPABASE_URL]: labSupabaseUrl(naming) } : {}),
    ...Object.fromEntries(services.filter(isAlone).map(service => [hostVariable(service), labHost(naming, service)])),
  }
}

/**
 * A lab that was started, for Compose to read again as it was. @param {string} repo
 * @param {{ origin: string, restore: import('./lab-record.mjs').LabRestoreSpec }} record
 * @returns {import('./lab-repo-config.mjs').BoundLab}
 */
export function recordedLab(repo, { origin, restore }) {
  const project = labProjectName(repo)
  const services = Object.keys(readOverride(restore.override).services ?? {})
  const naming = { project, form: addressFormOf(origin) }
  return { repo, project, args: restore.args, env: ownNames(naming, { origin, services, supabase: services.includes(KONG) }) }
}

/** @param {import('./lab-network.mjs').RunResult} normalized @returns {any} null when Compose printed none */
function modelOf({ code, stdout }) {
  try {
    return code === 0 ? JSON.parse(stdout) : null
  } catch {
    return null // `readLabModel` says so
  }
}

/**
 * The lab file as Compose reads it with this lab's own names. Which services and ports it has shows only once Compose has read it, so
 * the first reading works with what the variables' own names say. That is right for nearly every lab; else the file is read once more.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {Omit<LabRead, 'namesFor'>} read
 * @param {{ form: AddressForm, origin: string | null, supabase: boolean, appOf: (model: any) => AppAddress }} lab `origin`: the app's
 *   address as far as it is known before; `appOf`: as the lab file has it
 * @returns {Promise<NamedReading>}
 */
export async function readNamedLab(engine, read, { form, origin, supabase, appOf }) {
  const naming = { project: read.bound.project, form }
  const guess = (/** @type {Set<string>} */ mentioned) => ({
    ...(mentioned.has(APP_URL) ? { [APP_URL]: NOT_KNOWN_YET } : {}),
    ...ownNames(naming, { origin, services: [], supabase }),
    ...Object.fromEntries([...mentioned].filter(name => name !== APP_URL).map(name => [name, labHost(naming, name.slice(HOST.length))])),
  })
  const mentionedIn = (/** @type {string[]} */ texts) => new Set(texts.flatMap(text => text.match(MENTIONED) ?? []))
  const first = await readLabFile(engine, { ...read, namesFor: texts => guess(mentionedIn(texts)) })
  if (first.kind !== 'read') return first
  const model = modelOf(first.normalized)
  if (model === null) return first
  const known = (/** @type {any} */ of) => {
    const [services, app] = [Object.keys(of?.services ?? {}), appOf(of)]
    return { services, app, names: ownNames(naming, { origin: app.kind === 'app' ? app.origin : null, services, supabase }) }
  }
  const { services, app, names } = known(model)
  const isGiven = (/** @type {Record<string, string>} */ own) => (/** @type {string} */ name) => own[name] === first.names[name]
  const mentioned = Object.keys(first.names)
  if (mentioned.every(isGiven(names))) return { ...first, names }

  const again = await readLabFile(engine, { ...read, namesFor: () => names })
  if (again.kind !== 'read') return again
  const next = modelOf(again.normalized)
  const blank = blankKovoVariables({ stderr: again.normalized.stderr, text: '', empty: new Set(), model: next })
  if (blank.includes(APP_URL) && app.kind === 'unknown') {
    const reason = `The lab file uses ${ref(APP_URL)}, the address of the app, so Kovo has to know it before the lab starts. ${app.reason}`
    return { kind: 'which_app', reason, candidates: app.candidates }
  }
  const unnamed = blank.filter(name => name.startsWith(HOST))
  if (unnamed.length > 0) return { kind: 'no_name', hint: unnamed.map(name => whyNoName(name, services)).join(' ') }
  const now = next === null ? names : known(next).names
  if (mentioned.some(name => now[name] !== names[name])) {
    const hint = 'The services or ports of the lab file changed while Kovo read it, so Kovo did not start the lab. ' +
      'Run `kovo lab boot --json` again.'
    return { kind: 'still_changing', hint }
  }
  return { ...again, names, leftMs: Math.min(first.leftMs, again.leftMs) }
}

/** @param {string} name a variable without a value @param {string[]} services */
function whyNoName(name, services) {
  const both = services.filter(service => hostVariable(service) === name)
  if (both.length > 1)
    return `The services ${both.join(' and ')} would both be ${ref(name)}. Rename one of them in the lab file, then retry.`
  return `The lab file uses ${ref(name)}, and the lab starts no service of that name (one behind \`profiles\` does not start). ` +
    `Its services have ${services.map(service => ref(hostVariable(service))).join(', ')}. Correct the name, then retry.`
}

/**
 * Says once which lines of the user's env files Kovo's own values stand in place of.
 * @param {string} repo @param {Record<string, string>} names {@link ownNames} @returns {OwnNameWarning[]}
 */
export function unusedOwnNames(repo, names) {
  const found = LAB_ENV_FILES.flatMap(file => {
    const path = join(repo, ...file.split('/'))
    if (statSync(path, { throwIfNoEntry: false })?.isFile() !== true) return []
    const set = new Set(parseDotenv(readFileSync(path, 'utf8')).map(({ name }) => name).filter(name => Object.hasOwn(names, name)))
    return [...set].map(name => `${name} in ${file}`)
  })
  if (found.length === 0) return []
  const message = 'Kovo gives the lab file its own value for these variables, so what the env files say is not used: ' +
    `${found.join(', ')}. Remove them there, or use another name.`
  return [{ code: 'kovo_variable_not_used', message }]
}

const EDGE = '\\s,;"\'()[\\]{}<>=|'
/** A host where a setting has one: in a URL, or as a word of its own. A path or a file name that looks like one is none. */
const HOSTS = new RegExp(
  `(?:(?<![a-z0-9+.-])([a-z][a-z0-9+.-]*://)([^\\s/@]*@)?|(?<=^|[${EDGE}@]))([a-z0-9][a-z0-9-]*(?:\\.[a-z0-9-]+\\.localhost)?)(:\\d+)?` +
    `(?=$|[${EDGE}/?#&:])`, 'gi',
)

/**
 * The service whose name in some lab this host is, and whether this lab has that name; null for any other host.
 * @param {LabNaming} naming @param {string} host @param {string[]} services
 */
function serviceNamed(naming, host, services) {
  const name = host.toLowerCase()
  const own = services.find(service => labHosts(naming, service).includes(name))
  if (own !== undefined) return { service: own, isOwn: true }
  const secure = secureLabOf(name)
  const slugs = secure !== null ? [secure]
    : [...name.matchAll(/-(?=[0-9a-f]{8}-)/g)].flatMap(({ index }) => (index > 0 ? [name.slice(0, index + 9)] : []))
  for (const slug of slugs) {
    const other = /** @type {const} */ ({ project: `${LAB_PROJECT_PREFIX}${slug}`, form: 'secure' })
    const service = services.find(one => labHosts(other, one).includes(name))
    if (service !== undefined) return { service, isOwn: false }
  }
  return null
}

/**
 * Whether a host has the form of a lab's names and is not of the lab `project`: where only the address is known, not the lab file.
 * @param {string} project @param {string} host
 */
export const isOtherLabs = (project, host) =>
  (secureLabOf(host) !== null || /^[a-z0-9-]+-[0-9a-f]{8}-[a-z0-9-]+$/.test(host)) && !isOwnLabHost(project, host)

/** Every setting and build argument of a service. @param {any} service @returns {[string, string][]} */
const settingsOf = service =>
  [['environment', service?.environment], ['build.args', service?.build?.args]].flatMap(([section, values]) =>
    Object.entries(values ?? {}).flatMap(([name, value]) =>
      (typeof value === 'string' ? [/** @type {[string, string]} */ ([`${section}.${name}`, value])] : [])))

/**
 * The addresses in the lab's settings that this lab does not have: those of a lab in another folder, or its own of before.
 * @param {any} model @param {{ repo: string, naming: LabNaming, composeFile: string, read: ReadLab }} lab `composeFile`: relative to `repo`
 * @returns {ForeignAddress[]}
 */
export function foreignAddresses(model, { repo, naming, composeFile, read }) {
  const services = Object.entries(model.services ?? {})
  const names = services.map(([name]) => name)
  /** Names the lab file itself gives, whatever they look like. */
  const given = new Set(services.flatMap(([name, service]) => labDnsNames(name, service).map(({ dns }) => dns.toLowerCase())))
  const files = [...read.opened].flatMap(([path, bytes]) =>
    (bytes === null ? [] : [{ file: relative(repo, path).split(sep).join('/'), text: bytes.toString('utf8') }]))
  /** @param {string} service @param {string} setting @param {string} host */
  const whereIs = (service, setting, host) => {
    const key = setting.slice(setting.lastIndexOf('.') + 1)
    const lab = files.find(({ file }) => file === composeFile)?.text ?? ''
    const line = locateLine(lab, ['services', service], [host])
    if (line !== null && lab.split(/\r?\n/)[line - 1]?.includes(host)) return `${composeFile} line ${line}`
    const lines = files.flatMap(({ file, text }) => text.split(/\r?\n/).map((said, i) => ({ said, at: `${file} line ${i + 1}` })))
      .filter(({ said }) => said.includes(host) && !said.trim().startsWith('#'))
    return (lines.find(({ said }) => said.includes(key)) ?? lines[0])?.at ?? ''
  }
  return services.flatMap(([service, config]) => settingsOf(config).flatMap(([setting, value]) =>
    [...value.matchAll(HOSTS)].flatMap(([, before = '', user, host, port = '']) => {
      const found = given.has(host.toLowerCase()) ? null : serviceNamed(naming, host, [...names, SUPABASE_NAME])
      if (found === null || found.isOwn) return []
      // Beside a user name or password only the host changes, and nothing else is shown.
      const scheme = user === undefined ? before : ''
      const here = `${scheme}${labHost(naming, found.service)}${port}`
      const whole = Object.entries({ [APP_URL]: read.names[APP_URL], [SUPABASE_URL]: labSupabaseUrl(naming) })
        .find(([, url]) => url !== undefined && URL.canParse(here) && scheme !== '' && new URL(here).origin === url)
      const write = whole !== undefined ? ref(whole[0])
        : found.service === SUPABASE_NAME ? ref(SUPABASE_URL) : `${scheme}${ref(hostVariable(found.service))}${port}`
      const isOurs = isOwnLabHost(naming.project, host.toLowerCase())
      /** @type {ForeignAddress['of']} */
      const of = isOurs ? 'this_lab' : 'other_folder'
      return [{ service, setting, shown: `${scheme}${host}${port}`, write, where: whereIs(service, setting, host), of }]
    })))
}

/**
 * Why a lab with such addresses is not started, and what to write in their place.
 * @param {ForeignAddress[]} addresses at least one
 * @returns {{ hint: string, services: import('./lab-boot-result.mjs').FailedLabService[] }}
 */
export function foreignRefusal(addresses) {
  const line = (/** @type {ForeignAddress} */ { service, setting, shown, write, where }) =>
    `services.${service}.${setting}${where === '' ? '' : ` (${where})`} has \`${shown}\`: write \`${write}\` in its place`
  const whose = [
    ...(addresses.some(({ of }) => of === 'other_folder') ? ['those of the lab in another folder: every folder has its own'] : []),
    ...(addresses.some(({ of }) => of === 'this_lab') ? ['those this lab had while `secureAddress` was on in .kovo/lab.json'] : []),
  ].join(', or ')
  const hint = 'Kovo started nothing, because the lab file names addresses that this lab does not have. They are ' +
    `${whose}. ${addresses.map(line).join('; ')}. ` +
    'Kovo fills in these variables itself, in every folder. Then retry.'
  const services = [...new Set(addresses.map(({ service }) => service))].map(name =>
    ({ name, healthy: false, logTail: addresses.filter(({ service }) => service === name).map(line) }))
  return { hint, services }
}
