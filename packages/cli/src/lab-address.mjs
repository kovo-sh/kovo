// The addresses of an app beside the one Kovo opens it at: an API or a sign-in service in another container of its lab, or a
// second port of its own. A project tests only the addresses it has, so `kovo lab boot` adds those that the lab file names
// and the app's own code serves, and `kovo lab address <url>` adds one of any other container.
//
// Neither asks the user, so both take only what provably is this lab's: the lab file gives a container that name, and inside
// Kovo the name leads to that very container. Any other address needs what it always did.
//
// Two labs may both have an `api`, so a boot adds the container under its lab-unique name (`labHost`), as it does the app.
// The command takes the plain name too, for an app whose own code calls it: `lab-shared-names.mjs` then keeps a lab with the
// same name, and any scan beside it, from running.
import { randomUUID } from 'node:crypto'
import { gitTopLevel } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { isInsideRoot, isPublicDnsShape, labDnsNames } from './lab-compose-policy.mjs'
import { emulateServices } from './lab-emulate.mjs'
import { addressFormOf, isOwnLabHost, labEngine, labHost, labHosts, labProjectName } from './lab-engine.mjs'
import { entryNetwork } from './lab-entry.mjs'
import { diagnoseReach, kovoContainer, lastLine, probeOrigin } from './lab-network.mjs'
import { recordedLab } from './lab-own-names.mjs'
import { readLabRecord } from './lab-record.mjs'
import { labCompose } from './lab-repo-config.mjs'
import { labCommandEmit, resolveLabRepo } from './lab-repo.mjs'
import { isPlainName, sharedNameOf, sharedNameReason } from './lab-shared-names.mjs'
import { offAnswer, resolveConnection, resolveHome, rpcCall } from './rpc.mjs'
import { normalizeOrigin } from './scan-target.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever, CliError, isLoopbackHostname } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {{ service: string, network: string, alias: string, origin: string }} Entry the address Kovo opens the app at
 * @typedef {import('./lab-engine.mjs').LabNaming & { model: any, root: string, entry: Entry }} Lab `model`: the lab file as compose
 *   reads it, without what Kovo adds; `root`: the repo as the engine sees it
 * @typedef {{ origin: string, service: string }} LabAddress
 * @typedef {LabAddress & { named: string }} NamedAddress `named`: the origin as the lab file has it
 * @typedef {{ kind: 'container', address: LabAddress } | { kind: 'app' } | { kind: 'same_app' } | { kind: 'fake', service: string }
 *   | { kind: 'outside' }} Owner whose address it is; `same_app`: the app's own under another name
 * @typedef {{ kind: 'answers' } | { kind: 'silent', reason: string }} Reach
 * @typedef {import('./lab-news.mjs').Happened<'lab_address_added'>
 *   | import('./lab-news.mjs').FoundAgain<'lab_address_not_added'>} AddressWarning
 */

const portOf = (/** @type {URL} */ url) => url.port || (url.protocol === 'https:' ? '443' : '80')

/** @param {Lab} lab @param {string} origin @returns {Owner} */
function ownerOf({ model, root, project, form, entry }, origin) {
  if (origin === entry.origin) return { kind: 'app' }
  const url = new URL(origin)
  const services = model.services ?? {}
  const isNamed = name =>
    labHosts({ project, form }, name).includes(url.hostname) ||
    labDnsNames(name, services[name] ?? {}).some(({ dns }) => dns.toLowerCase() === url.hostname)
  const service = url.hostname === entry.alias ? entry.service : Object.keys(services).find(isNamed)
  if (service === undefined) return { kind: 'outside' }
  if (emulateServices(model, root).includes(service)) return { kind: 'fake', service }
  if (service === entry.service && portOf(url) === portOf(new URL(entry.origin))) return { kind: 'same_app' }
  // Of the lab's own names only one is that of its addresses.
  const named = isOwnLabHost(project, url.hostname) ? uniqueOrigin({ project, form }, { origin, service }) : origin
  return { kind: 'container', address: { origin: named, service } }
}

/**
 * The address under the name that only this lab has.
 * @param {import('./lab-engine.mjs').LabNaming} naming @param {LabAddress} address
 */
function uniqueOrigin(naming, { origin, service }) {
  const { protocol, port } = new URL(origin)
  return new URL(`${protocol}//${labHost(naming, service)}${port === '' ? '' : `:${port}`}`).origin
}

/** Whether an origin of the project is this very address, whichever of its names it has. @param {Lab} lab @param {LabAddress} address */
const isSameAddress = (lab, address) => (/** @type {string} */ origin) => {
  const owner = URL.canParse(origin) ? ownerOf(lab, origin) : null
  return owner?.kind === 'container' && uniqueOrigin(lab, owner.address) === uniqueOrigin(lab, address)
}

/** The web addresses in a setting: one URL, or a list of them. @param {unknown} value @returns {string[]} */
const originsIn = value =>
  String(value ?? '')
    .split(/[\s,]+/)
    .filter(word => /^https?:\/\//i.test(word) && URL.canParse(word))
    .map(word => new URL(word).origin)

/** The Dockerfile of a build as an engine path, null for one written in the lab file. @param {any} build @returns {string | null} */
function dockerfileOf({ context, dockerfile = 'Dockerfile', dockerfile_inline: inline }) {
  if (inline !== undefined) return null
  return /^(?:\/|[A-Za-z]:[\\/])/.test(dockerfile) ? dockerfile : `${context}/${dockerfile}`
}

/**
 * Whether a service runs the app's code: built in the app's folder, with a Dockerfile of the app or the one its main container has.
 * Any other Dockerfile in `.kovo/` was written for the lab, such as a vendor's emulator, whose flaws are not the app's.
 * @param {Lab} lab @param {string} service
 */
function runsAppCode({ model, root, entry }, service) {
  const isLabs = path => isInsideRoot(`${root}/.kovo`, path)
  const build = model.services[service]?.build
  if (!isInsideRoot(root, build?.context) || isLabs(build.context)) return false
  const dockerfile = dockerfileOf(build)
  if (dockerfile === null) return false
  const main = model.services[entry.service]?.build
  return !isLabs(dockerfile) || (main !== undefined && dockerfile === dockerfileOf(main))
}

/** The second addresses that the lab file's own settings name and the app's code serves. @param {Lab} lab @returns {NamedAddress[]} */
function namedAddresses(lab) {
  const settings = Object.values(lab.model.services ?? {}).flatMap(service => [service?.environment, service?.build?.args])
  const origins = new Set(settings.flatMap(values => Object.values(values ?? {})).flatMap(originsIn))
  /** @type {Map<string, NamedAddress>} */
  const found = new Map()
  for (const named of origins) {
    const owner = ownerOf(lab, named)
    if (owner.kind !== 'container' || !runsAppCode(lab, owner.address.service)) continue
    const origin = uniqueOrigin(lab, owner.address)
    if (!found.has(origin)) found.set(origin, { origin, service: owner.address.service, named })
  }
  return [...found.values()]
}

/** Their origins, as {@link addNamedAddresses} adds them. @param {Lab} lab @returns {string[]} */
export const namedOrigins = lab => namedAddresses(lab).map(({ origin }) => origin)

/**
 * Whether Kovo reaches that container under that name, and gets an HTTP answer. A name that leads anywhere else is never asked.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} ctx @param {string} home
 * @param {LabEngine} engine @param {string} kovoId @param {Lab} lab @param {LabAddress} address @returns {Promise<Reach>}
 */
async function reach(ctx, home, engine, kovoId, { model, project, entry }, { origin, service }) {
  const alias = new URL(origin).hostname
  const joined = Object.keys(model.services[service]?.networks ?? {}).map(key => model.networks?.[key]?.name)
  const network = joined.includes(entry.network) ? entry.network : entryNetwork(model, service)?.name
  if (network === undefined) return { kind: 'silent', reason: `${service} is on no lab network` }
  const found = await diagnoseReach(engine, { kovoId, project, service, network, alias })
  switch (found.kind) {
    case 'resolves_to_app':
      break
    case 'resolves_elsewhere': {
      if (found.resolved.length === 0 && !isPlainName(project, origin)) {
        const again = kovoCommand(['lab', 'boot', '--force', '--json'], ctx)
        return { kind: 'silent', reason: `the ${service} container does not have that name yet: \`${again}\` gives it` }
      }
      const leads = found.resolved.length === 0 ? 'nowhere' : `to ${found.resolved.join(', ')}`
      const reason = `inside Kovo the name ${alias} leads ${leads}, and the ${service} container is at ` +
        `${found.expected ?? 'no address'}: put it on the app's network, under a name that no other lab uses (a network alias)`
      return { kind: 'silent', reason }
    }
    case 'unknown':
      return { kind: 'silent', reason: found.detail }
    default:
      return assertNever(found, 'reach diagnosis')
  }
  // The lookup gives one address also when a second lab has the name.
  const shared = await sharedNameOf(engine, kovoId, project, [origin])
  if (shared.kind === 'failed') return { kind: 'silent', reason: shared.reason }
  if (shared.kind === 'shared') return { kind: 'silent', reason: `${sharedNameReason(ctx, home, shared.name)}; stop that lab first` }
  const probe = await probeOrigin(ctx, engine, kovoId, origin, ctx.now(), { kind: 'none' })
  return probe.kind === 'answered' ? { kind: 'answers' } : { kind: 'silent', reason: probe.reason }
}

/** The project's own origins. @param {any} detail `projectData()` @returns {string[]} */
const ownOrigins = detail => (detail?.assets ?? []).filter(a => !a?.thirdParty).map(a => String(a?.origin))

/** @param {LabRpc} rpc @param {string} projectId @param {(origin: string) => boolean} isIt whether an origin is the address asked about */
const isInProject = async (rpc, projectId, isIt) =>
  ((await rpc('projectData', { projectId }))?.assets ?? []).some(a => isIt(String(a?.origin)))

/**
 * Add an address the project does not have. One it has stays as it is, third-party too: `addProjectAsset` would overwrite
 * what the user chose for it and approve it for scans.
 * @param {LabRpc} rpc @param {string} projectId @param {string} origin @param {string} source
 * @param {(origin: string) => boolean} isIt whether an origin of the project is this address @returns {Promise<'added' | 'already'>}
 */
async function addToProject(rpc, projectId, origin, source, isIt) {
  if (await isInProject(rpc, projectId, isIt)) return 'already'
  await rpc('addProjectAsset', { requestId: randomUUID(), projectId, origin, source, thirdParty: false })
  return 'added'
}

/** The command that adds these addresses to the project of the lab in `repo`. */
const addressCommand = (ctx, repo, origins) => kovoCommand(['lab', 'address', ...origins, '--repo', repo, '--json'], ctx)

/**
 * Add the second addresses that the file of a lab names, once it has started. One that does not work out never fails the start: the app
 * itself is up. One that the project has already is not asked: it may just be slower to start than the app.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} ctx @param {LabEngine} engine
 * @param {LabRpc} rpc @param {{ home: string, kovoId: string, projectId: string, repo: string }} to `repo`: host path @param {Lab} lab
 * @returns {Promise<AddressWarning[]>}
 */
export async function addNamedAddresses(ctx, engine, rpc, { home, kovoId, projectId, repo }, lab) {
  /** @type {AddressWarning[]} */
  const warnings = []
  for (const address of namedAddresses(lab)) {
    const { origin, service, named } = address
    const notAdded = reason => warnings.push({
      code: 'lab_address_not_added',
      message: `The lab file names ${named} (service ${service}), but Kovo did not add it to the project, so no scan tests it: ` +
        `${redactText(reason)}. Once it answers, run \`${addressCommand(ctx, repo, [origin])}\`.`,
    })
    try {
      if (await isInProject(rpc, projectId, isSameAddress(lab, address))) continue
      const at = await reach(ctx, home, engine, kovoId, lab, address)
      if (at.kind === 'silent') {
        notAdded(at.reason)
        continue
      }
      if ((await addToProject(rpc, projectId, origin, 'kovo lab boot', isSameAddress(lab, address))) === 'already') continue
      const renamed = named === origin ? '' :
        ` The lab file names it ${named}${isPlainName(lab.project, named) ? ', but another lab can have that name too' : ''}. ` +
        `If a page of the app calls it from the browser, write ${origin} in the lab file instead, or that call fails in a scan.`
      const message = `Kovo also added ${origin} (service ${service}) to the project, because the lab file names it and the ` +
        `app's own code runs there: scans test it too.${renamed}`
      const byName = named === origin ? '' :
        ` The lab file named it ${named} then. A page of the app that calls it by that name from the browser fails in a scan.`
      const past = `Kovo added ${origin} (service ${service}) to the project, because the lab file named it.${byName}`
      warnings.push({ code: 'lab_address_added', message, past })
    } catch (error) {
      notAdded(String(error?.message ?? error))
    }
  }
  return warnings
}

/**
 * Refuse a persona on an address that the project does not have, when only `kovo lab address` can tell whether it is one of
 * the lab's. A public name, an IP address or this computer never is: the server judges those, as it does without a lab.
 * @param {{ platform: string }} ctx @param {{ detail: any, origins: string[], loginUrl: string | undefined }} asked `origins`: `--origin`
 * @param {{ repo: string, service: string | null }} lab `service`: the app's own
 */
export function checkLabAddresses(ctx, { detail, origins, loginUrl }, { repo, service }) {
  const known = [...ownOrigins(detail), ...(detail?.project?.seeds ?? []), ...(detail?.project?.defaultScope ?? [])]
  // `--login-url` with the app's service name is a slip that has its own answer.
  const login = loginUrl !== undefined && URL.canParse(loginUrl) ? new URL(loginUrl) : null
  const signIn = login === null || service === null || login.hostname === service.toLowerCase() ? [] : [login.origin]
  const missing = [...new Set([...origins, ...signIn])]
    .filter(origin => !known.includes(origin))
    .filter(origin => !isPublicDnsShape(new URL(origin).hostname) && !isLoopbackHostname(new URL(origin).hostname))
  if (known.length === 0 || missing.length === 0) return
  // A boot adds a container under the name only this lab has.
  const renamed = missing.flatMap(origin => {
    const project = labProjectName(repo)
    const added = /** @type {const} */ (['plain', 'secure'])
      .map(form => uniqueOrigin({ project, form }, { origin, service: new URL(origin).hostname }))
      .find(name => known.includes(name))
    return added === undefined ? [] : [`${origin} is ${added} in the project`]
  })
  if (renamed.length > 0) throw new CliError(`${renamed.join(', ')}: use that address.`, { exitCode: 8 })
  throw new CliError(
    `${missing.join(', ')} is not in the project, so Kovo signs no account in there. When it is a container of this app's lab, add it ` +
      'with the command below, then run this one again.',
    { exitCode: 8, hint: addressCommand(ctx, repo, missing) },
  )
}

/** Why an address is not taken. @param {string} origin @param {Exclude<Owner, { kind: 'container' | 'app' }>} owner @param {Lab} lab */
function refusal(origin, owner, { model, entry }) {
  switch (owner.kind) {
    case 'outside':
      return `${origin} is not an address of a container in this app's lab file (its services: ` +
        `${Object.keys(model.services ?? {}).sort().join(', ')}). Use the service's name and the port it listens on, such as ` +
        'http://api:3001.'
    case 'fake':
      return `${origin} is the lab's fake of other companies' services (${owner.service}), not a part of the app.`
    case 'same_app':
      return `${origin} is the app itself, which the project has as ${entry.origin}: use that address.`
    default:
      return assertNever(owner, 'owner of an address')
  }
}

/**
 * `kovo lab address <url>...`: add addresses of the booted lab's own containers to its project. All of them or none.
 * @param {any} ctx @param {{ json?: boolean, repo?: string }} flags
 * @param {{ gitTopLevel?: typeof gitTopLevel, labEngine?: typeof labEngine }} overrides @param {string[]} positionals
 */
export function cmdLabAddress(ctx, flags, overrides = {}, positionals = []) {
  return onboardingCommand(ctx, flags, 'lab address', async plainEmit => {
    if (positionals.length === 0)
      throw new CliError('Name the address, such as `kovo lab address http://api:3001 --json`.', { exitCode: 8 })
    const origins = [...new Set(positionals.map(url => normalizeOrigin(url, '<url>')))]
    const deps = { gitTopLevel, labEngine, ...overrides }
    const home = resolveHome(ctx)
    const labRepo = await resolveLabRepo(ctx, home, flags, deps, loadSetupState(home, ctx.now()))
    const { repo } = labRepo
    const emit = labCommandEmit(plainEmit, labRepo, { command: 'address', flags, positionals: positionals, folderFlag: '--repo' })
    const project = labProjectName(repo)
    const record = readLabRecord(home, project)
    const boot = [remediation('Boot the lab', 'kovo lab boot --json')]
    if (record === null || record.restore === null || record.origin === '')
      return emit('error', 'Kovo has booted no lab for this app, so it has no project to add an address to.', {}, boot)
    const { restore, projectId } = record
    const conn = resolveConnection(ctx, { home })
    // The engine would start Kovo's machine, only to find no server.
    const off = await offAnswer(ctx, conn)
    if (off !== null) throw new CliError(off.message, { hint: off.hint })
    const engine = deps.labEngine(ctx, home)
    // Before the lab file, which the same engine reads: an engine that is down is no fault of that file.
    const kovo = await kovoContainer(engine)
    if (kovo.kind === 'failed') return emit('error', kovo.reason, {}, kovo.fixes)
    const config = await labCompose(engine, recordedLab(repo, { origin: record.origin, restore }))(['config', '--format', 'json'])
    if (config.code !== 0) return emit('error', `Kovo could not read the lab file: ${lastLine(config)}.`, {}, boot)
    /** @type {Lab} */
    const lab = {
      ...{ model: JSON.parse(config.stdout), root: restore.root, project, form: addressFormOf(record.origin) },
      entry: { ...restore, origin: record.origin },
    }

    const refused = origins.flatMap(origin => {
      const owner = ownerOf(lab, origin)
      return owner.kind === 'container' || owner.kind === 'app' ? [] : [refusal(origin, owner, lab)]
    })
    if (refused.length > 0) return emit('usage', `${refused.join(' ')} Nothing was added.`)
    const addresses = origins.flatMap(origin => {
      const owner = ownerOf(lab, origin)
      return owner.kind === 'container' ? [owner.address] : []
    })
    for (const address of addresses) {
      const at = await reach(ctx, home, engine, kovo.id, lab, address)
      if (at.kind === 'silent') {
        const message = `Kovo gets no answer from ${address.service} at ${address.origin}: ${redactText(at.reason)}. Nothing was added.`
        return emit('error', message, {}, [remediation("Read the lab's logs", 'kovo lab logs --json')])
      }
    }
    const rpc = (name, data) => rpcCall(ctx, conn, name, data)
    const detail = await rpc('projectData', { projectId })
    const marked = (detail?.assets ?? []).filter(a => a?.thirdParty).map(a => String(a.origin))
    const thirdParty = marked.filter(origin => addresses.some(address => isSameAddress(lab, address)(origin)))
    if (thirdParty.length > 0) {
      const message = `The project has ${thirdParty.join(', ')} as a third-party service, and Kovo does not change that by itself. ` +
        'Nothing was added. If it is a part of the app, the user can turn off "Third-party service" for it (Edit host) ' +
        "and approve it in the project's inventory."
      return emit('usage', message)
    }
    const done = origins.includes(record.origin) ? [{ origin: record.origin, service: restore.service, state: 'already' }] : []
    for (const address of addresses) {
      const state = await addToProject(rpc, projectId, address.origin, 'kovo lab address', origin => origin === address.origin)
      done.push({ ...address, state })
    }
    const said = done.map(({ origin, service, state }) =>
      state === 'added' ? `Added ${origin} (service ${service}) to the project.` : `The project already has ${origin}.`)
    const plain = addresses.filter(address => isPlainName(project, address.origin)).map(address =>
      ` Another lab can have the name in ${address.origin} too, and Kovo then runs only one of the two: ` +
      `${uniqueOrigin(lab, address)} is always this lab's.`)
    const message = `${said.join(' ')} Scans of the lab test it too, and no scan was started.${plain.join('')}`
    return emit('ok', message, { projectId, addresses: done })
  })
}
