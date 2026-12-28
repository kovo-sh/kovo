// The addresses of an app beside the one Kovo opens it at: an API or a sign-in service in another container of its lab, or a
// second port of its own. A project tests only the addresses it has, so `kovo lab boot` adds those that the lab file names
// and the app's own code serves, and `kovo lab address <url>` adds one of any other container.
//
// Neither asks the user, so both take only what provably is this lab's: the lab file gives a container that name, and inside
// Kovo the name leads to that very container (two labs may both have an `api`). Any other address needs what it always did.
import { randomUUID } from 'node:crypto'
import { gitTopLevel } from './app-pick.mjs'
import { redactText } from './fix-prompt.mjs'
import { isInsideRoot, isPublicDnsShape, labDnsNames } from './lab-compose-policy.mjs'
import { emulateServices } from './lab-emulate.mjs'
import { labEngine, labProjectName } from './lab-engine.mjs'
import { entryNetwork } from './lab-entry.mjs'
import { diagnoseReach, kovoContainer, lastLine, probeOrigin } from './lab-network.mjs'
import { readLabRecord } from './lab-record.mjs'
import { labScopedEmit, resolveLabRepo } from './lab-repo.mjs'
import { normalizeOrigin } from './live-target.mjs'
import { resolveConnection, resolveHome, rpcCall } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { remediation } from './setup-recovery.mjs'
import { loadSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { assertNever, CliError, isLoopbackHostname } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {(name: string, data: unknown) => Promise<any>} LabRpc
 * @typedef {{ service: string, network: string, alias: string, origin: string }} Entry the address Kovo opens the app at
 * @typedef {{ model: any, root: string, project: string, entry: Entry }} Lab `model`: the lab file as compose reads it, without
 *   what Kovo adds; `root`: the repo as the engine sees it
 * @typedef {{ origin: string, service: string }} LabAddress
 * @typedef {{ kind: 'container', address: LabAddress } | { kind: 'app' } | { kind: 'same_app' } | { kind: 'fake', service: string }
 *   | { kind: 'outside' }} Owner whose address it is; `same_app`: the app's own under another name
 * @typedef {{ kind: 'answers' } | { kind: 'silent', reason: string }} Reach
 * @typedef {{ code: 'lab_address_added' | 'lab_address_not_added', message: string }} AddressWarning
 */

const portOf = (/** @type {URL} */ url) => url.port || (url.protocol === 'https:' ? '443' : '80')

/** @param {Lab} lab @param {string} origin @returns {Owner} */
function ownerOf({ model, root, entry }, origin) {
  if (origin === entry.origin) return { kind: 'app' }
  const url = new URL(origin)
  const services = model.services ?? {}
  const isNamed = name => labDnsNames(name, services[name] ?? {}).some(({ dns }) => dns.toLowerCase() === url.hostname)
  const service = url.hostname === entry.alias ? entry.service : Object.keys(services).find(isNamed)
  if (service === undefined) return { kind: 'outside' }
  if (emulateServices(model, root).includes(service)) return { kind: 'fake', service }
  if (service === entry.service && portOf(url) === portOf(new URL(entry.origin))) return { kind: 'same_app' }
  return { kind: 'container', address: { origin, service } }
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

/** The second addresses that the lab file's own settings name and the app's code serves. @param {Lab} lab @returns {LabAddress[]} */
function namedAddresses(lab) {
  const settings = Object.values(lab.model.services ?? {}).flatMap(service => [service?.environment, service?.build?.args])
  const origins = new Set(settings.flatMap(values => Object.values(values ?? {})).flatMap(originsIn))
  return [...origins].flatMap(origin => {
    const owner = ownerOf(lab, origin)
    return owner.kind === 'container' && runsAppCode(lab, owner.address.service) ? [owner.address] : []
  })
}

/**
 * Whether Kovo reaches that container under that name, and gets an HTTP answer. A name that leads anywhere else is never asked.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine @param {string} kovoId
 * @param {Lab} lab @param {LabAddress} address @returns {Promise<Reach>}
 */
async function reach(ctx, engine, kovoId, { model, project, entry }, { origin, service }) {
  const alias = new URL(origin).hostname
  const joined = Object.keys(model.services[service]?.networks ?? {}).map(key => model.networks?.[key]?.name)
  const network = joined.includes(entry.network) ? entry.network : entryNetwork(model, service)?.name
  if (network === undefined) return { kind: 'silent', reason: `${service} is on no lab network` }
  const found = await diagnoseReach(engine, { kovoId, project, service, network, alias })
  switch (found.kind) {
    case 'resolves_to_app':
      break
    case 'resolves_elsewhere': {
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
  const probe = await probeOrigin(ctx, engine, kovoId, origin, ctx.now(), { kind: 'none' })
  return probe.kind === 'answered' ? { kind: 'answers' } : { kind: 'silent', reason: probe.reason }
}

/** The project's own origins. @param {any} detail `projectData()` @returns {string[]} */
const ownOrigins = detail => (detail?.assets ?? []).filter(a => !a?.thirdParty).map(a => String(a?.origin))

/**
 * Add an address the project does not have. One it has stays as it is, third-party too: `addProjectAsset` would overwrite
 * what the user chose for it and approve it for scans.
 * @param {LabRpc} rpc @param {string} projectId @param {string} origin @param {string} source @returns {Promise<'added' | 'already'>}
 */
async function addToProject(rpc, projectId, origin, source) {
  const detail = await rpc('projectData', { projectId })
  if ((detail?.assets ?? []).some(a => a?.origin === origin)) return 'already'
  await rpc('addProjectAsset', { requestId: randomUUID(), projectId, origin, source, thirdParty: false })
  return 'added'
}

/** The command that adds these addresses to the project of the lab in `repo`. */
const addressCommand = (ctx, repo, origins) => kovoCommand(['lab', 'address', ...origins, '--repo', repo, '--json'], ctx)

/**
 * Add the second addresses a booted lab's file names. One that does not work out never fails the boot: the app itself is up.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} ctx @param {LabEngine} engine
 * @param {LabRpc} rpc @param {{ kovoId: string, projectId: string, repo: string }} to `repo`: host path @param {Lab} lab
 * @returns {Promise<AddressWarning[]>}
 */
export async function addNamedAddresses(ctx, engine, rpc, { kovoId, projectId, repo }, lab) {
  /** @type {AddressWarning[]} */
  const warnings = []
  for (const address of namedAddresses(lab)) {
    const { origin, service } = address
    const notAdded = reason => warnings.push({
      code: 'lab_address_not_added',
      message: `The lab file names ${origin} (service ${service}), but Kovo did not add it to the project, so no scan tests it: ` +
        `${redactText(reason)}. Once it answers, run \`${addressCommand(ctx, repo, [origin])}\`.`,
    })
    const at = await reach(ctx, engine, kovoId, lab, address)
    if (at.kind === 'silent') {
      notAdded(at.reason)
      continue
    }
    try {
      if ((await addToProject(rpc, projectId, origin, 'kovo lab boot')) === 'already') continue
      const message = `Kovo also added ${origin} (service ${service}) to the project, because the lab file names it and the ` +
        "app's own code runs there: scans test it too."
      warnings.push({ code: 'lab_address_added', message })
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
    const deps = { gitTopLevel, labEngine, ...overrides }
    const home = resolveHome(ctx)
    const { repo, ...found } = await resolveLabRepo(ctx, home, flags, deps, loadSetupState(home, ctx.now()))
    const emit = labScopedEmit(plainEmit, { repo, ...found })
    if (positionals.length === 0)
      throw new CliError('Name the address, such as `kovo lab address http://api:3001 --json`.', { exitCode: 8 })
    const origins = [...new Set(positionals.map(url => normalizeOrigin(url, '<url>')))]
    const project = labProjectName(repo)
    const record = readLabRecord(home, project)
    const boot = [remediation('Boot the lab', 'kovo lab boot --json')]
    if (record === null || record.restore === null || record.origin === '')
      return emit('error', 'Kovo has booted no lab for this app, so it has no project to add an address to.', {}, boot)
    const { restore, projectId } = record
    const engine = deps.labEngine(ctx, home)
    const config = await engine.compose([...restore.args, 'config', '--format', 'json'])
    if (config.code !== 0) return emit('error', `Kovo could not read the lab file: ${lastLine(config)}`, {}, boot)
    /** @type {Lab} */
    const lab = { model: JSON.parse(config.stdout), root: restore.root, project, entry: { ...restore, origin: record.origin } }

    const refused = origins.flatMap(origin => {
      const owner = ownerOf(lab, origin)
      return owner.kind === 'container' || owner.kind === 'app' ? [] : [refusal(origin, owner, lab)]
    })
    if (refused.length > 0) return emit('usage', `${refused.join(' ')} Nothing was added.`)
    const kovo = await kovoContainer(engine)
    if (kovo.kind === 'failed') return emit('error', kovo.reason, {}, kovo.fixes)
    const addresses = origins.flatMap(origin => {
      const owner = ownerOf(lab, origin)
      return owner.kind === 'container' ? [owner.address] : []
    })
    for (const address of addresses) {
      const at = await reach(ctx, engine, kovo.id, lab, address)
      if (at.kind === 'silent') {
        const message = `Kovo gets no answer from ${address.service} at ${address.origin}: ${redactText(at.reason)}. Nothing was added.`
        return emit('error', message, {}, [remediation("Read the lab's logs", 'kovo lab logs --json')])
      }
    }
    const conn = resolveConnection(ctx, { home })
    const rpc = (name, data) => rpcCall(ctx, conn, name, data)
    const detail = await rpc('projectData', { projectId })
    const thirdParty = addresses.map(a => a.origin).filter(o => (detail?.assets ?? []).some(a => a?.origin === o && a.thirdParty))
    if (thirdParty.length > 0) {
      const message = `The project has ${thirdParty.join(', ')} as a third-party service, and Kovo does not change that by itself. ` +
        'Nothing was added. If it is a part of the app, the user can turn off "Third-party service" for it (Edit host) ' +
        "and approve it in the project's inventory."
      return emit('usage', message)
    }
    const done = origins.includes(record.origin) ? [{ origin: record.origin, service: restore.service, state: 'already' }] : []
    for (const address of addresses) {
      const state = await addToProject(rpc, projectId, address.origin, 'kovo lab address')
      done.push({ ...address, state })
    }
    const said = done.map(({ origin, service, state }) =>
      state === 'added' ? `Added ${origin} (service ${service}) to the project.` : `The project already has ${origin}.`)
    return emit('ok', `${said.join(' ')} Scans of the lab test it too, and no scan was started.`, { projectId, addresses: done })
  })
}
