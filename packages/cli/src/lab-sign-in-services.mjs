// The sign-in services Kovo runs in a lab in place of the vendor an app signs its users in with: one entry per service in
// {@link SIGN_IN_SERVICES}, and what a boot, a restart and the reading of `.kovo/lab.json` do with each of them. The app stays as it
// is: it goes on calling the vendor's host names, and the lab leads them to the service.
//
//   service   a strict copy of the vendor's on Kovo's own Node image, without root and without a port on this computer. Its program is
//             `assets/lab-<name>/` (`server.mjs`, and `check.mjs` for the check). The engine may not see the files of this computer, so
//             program, settings and certificate come read-only over `kovo-trust` (`lab-egress.mjs`). Its data is in a volume of the lab,
//             or in the lab's own database: then it starts after that, and what that waits for does not wait for the service
//   hosts     each leads to one service. An entry takes a host from the lab's own sign-in provider (`lab-idp.mjs`) when both have it.
//             Two entries that share one cannot be in the same lab, and Kovo refuses that before anything is written or started
//   change    a label on the service holds a hash of the block as the user wrote it: a restart runs what the boot recorded, so a changed
//             block needs a boot. What Kovo makes of the block does not count: an update may add a setting with a default
//   check     `lab-sign-in-checks.mjs`, at every boot and restart
//   names     no lab file may use those of an entry's containers and volumes, and Kovo knows its own by them ({@link signInContainers})
//   accounts  of the block (`accountsAt`): `kovo persona add --all-lab-accounts` adds them (`persona-add-lab-accounts.mjs`)
//
// A lab without such a block gets nothing of all this, and Docker is asked nothing more.
import { createHash } from 'node:crypto'
import { FAKE_TLS_PORT, GATE_IMAGE, readOverride, TRUST_DIR } from './lab-egress.mjs'
import { HARDENED, listensOn } from './lab-ext.mjs'
import { FIREBASE } from './lab-firebase.mjs'
import { NEON } from './lab-neon.mjs'
import { programFiles } from './lab-program-files.mjs'
import { WORKOS } from './lab-workos.mjs'

/**
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 * @typedef {import('./lab-ca.mjs').TransparentPlan} TransparentPlan
 * @typedef {{ path: string, content: string }} ServiceFile
 * @typedef {{ kind: 'fine' } | { kind: 'refused', services: import('./lab-boot-result.mjs').FailedLabService[], hint: string }} LabFit
 * @typedef {{ appHosts: string[], appOrigins: string[], signIn: { kind: string },
 *   names: Record<string, string> }} LabAround `appHosts`: the names Kovo opens the app
 *   under, to which a mailed link may lead back; `appOrigins`: where it opens the app itself, one for each it may turn out to be;
 *   `signIn`: whether the lab has a sign-in provider of its own too; `names`: the variables Kovo gives the lab file (`lab-own-names.mjs`)
 * @typedef {LabAround & { home: string, listen: { host: string, port: number, certFile: string, keyFile: string } }} ServicePlace
 *   `home`: where the volume is in the service
 * @typedef {{ networks: string[], aliasOf: (name: string) => string }} LabNames `networks`: the keys of the lab's networks; `aliasOf`: a
 *   name that only this lab has, the one in its addresses (`labHost`)
 * @typedef {'none' | 'supabase' | 'server_too_old'} LabGatewayOf which other service of the lab has the one address beside the app's
 *   that a scan tests (`lab-register.mjs`), if any; `server_too_old`: nobody has it, because Kovo's server cannot guard it yet
 * @typedef {{ service: string, files: (leaf: { cert: string, key: string }) => ServiceFile[],
 *   waitedFor: Record<string, { condition: string }>,
 *   containers: (labels: Record<string, string>, lab: LabNames) => { services: Record<string, object>, volumes: Record<string, object> } }} Beside
 *   another service with a host of its own: its files, what the app waits for, and what compose gets for it
 * @typedef {{ name: string, ports: number[], what: string, turnOn: string, failing: string, endsWith: string | null,
 *   mistake: ((logTail: string[], words: { again: string, retry: string }) => string | null) | null }} OwnContainer
 *   `ports`: those beside HTTPS that the lab's gate leads on to it; `what`: "a name Kovo gives ..."; `turnOn`: "turn on ...", in place of a service of the lab file's own; `failing`: "... did not
 *   start"; `endsWith`: the container it waits for and ends with, which is blamed first; `mistake`: what to say when its log shows that
 *   a file of the app is why it did not start, null when it does not
 * @typedef {import('./lab-engine.mjs').AddressForm} AddressForm
 * @typedef {import('./lab-news.mjs').FoundAgain<'neon_needs_secure_address'>} ServiceWarning
 * @typedef {{ name: string, what: string }} OwnVolume `what`: "which Kovo gives ..."
 * @typedef {{ kind: 'accounts', accounts: { email: string, password: string, persona?: unknown }[] }
 *   | { kind: 'invalid', reason: string }} ServiceAccounts
 * @typedef {{ what: string, get: (engine: import('./lab-network.mjs').LabEngine, override: string,
 *   onDownload: import('./lab-own-images.mjs').OnDownload) => Promise<import('./lab-shared-downloads.mjs').DownloadReady> }}
 *   ServiceDownload `what`: "checking ..."; `override`: what `compose up` gets
 * @typedef {{ before: string[], service: { environment?: Record<string, string>, depends_on?: Record<string, { condition: string }>,
 *   volumes?: object[] }, volumes: Record<string, object> }} ServiceContainer `before`: the services of the lab file that start before
 *   this one and so do not wait for it; `service`: what its container has beside what each has; `volumes`: those it needs for that
 */

/**
 * @template On
 * @typedef {{
 *   name: string,
 *   label: string,
 *   product: string,
 *   read: (repo: string) => { kind: 'off' } | { kind: 'invalid', reason: string } | On,
 *   alsoReads: (on: On) => { what: string, text: string }[],
 *   makeKeys: (on: On, repo: string) => void,
 *   service: string,
 *   ports: number[],
 *   volume: string | null,
 *   download: (on: On) => ServiceDownload | null,
 *   container: (on: On, model: any) => ServiceContainer,
 *   mistake: OwnContainer['mistake'],
 *   program: string[],
 *   settings: (on: On, place: ServicePlace) => object,
 *   routes: (on: On, signInRoutes: FakeRoute[]) => FakeRoute[],
 *   appFolders: { folder: string, at: string }[],
 *   beside: (on: On) => Beside[],
 *   more: { containers: OwnContainer[], volumes: OwnVolume[] },
 *   signInVia: (repo: string) => 'form' | 'sso',
 *   accountsAt: string,
 *   accounts: (repo: string) => ServiceAccounts,
 *   refuses: (on: On, model: any, aliasOf: LabNames['aliasOf']) => LabFit,
 *   events: (on: On) => { url: string, secretEnv: string } | null,
 *   report: (on: On, form: AddressForm, gatewayOf: LabGatewayOf) => { untested: string[], note: string },
 *   warnings: (on: On, form: AddressForm) => ServiceWarning[],
 * }} SignInService
 *   `name`: of the block in `.kovo/lab.json`, and of the vendor in routes and reports;
 *   `label`: what the messages call it, before the word "service";
 *   `product`: "the app signs in with ...";
 *   `read`: the block, checked. `on.written` is the block as the lab file has it, without what it says to Kovo alone; `on.block`: what
 *   an older Kovo made its fingerprint of ({@link olderFingerprint}), the same object when that was the block as written;
 *   `alsoReads`: files of the repo that count as a part of the block;
 *   `makeKeys`: puts what the app and the service share into `.kovo/.env` of the repo, once, before Compose reads that file;
 *   `ports`: {@link OwnContainer};
 *   `volume`: with its data, null when it keeps none itself;
 *   `download`: what it runs on beside Kovo's Node image and gets once for all labs, null for nothing;
 *   `program`: what the service runs and imports, from `assets/`;
 *   `routes`: every host it answers for. It gets those of the lab's sign-in provider, and answers for the ones it takes from them;
 *   `appFolders`: folders of its volume that every service of the lab file finds read-only `at` a path;
 *   `more`: every container and volume that `beside` may add, whatever the block says;
 *   `signInVia`: where the accounts sign in, on the app's own form or on a sign-in page of the lab, as the block says;
 *   `accountsAt`: where `.kovo/lab.json` lists them;
 *   `accounts`: those of the block that can sign in, none without the block;
 *   `refuses`: a lab file that turns on what the vendor does not do, or gives a service the name of one of the entry's;
 *   `events`: where the service sends the app its signed events, and the variable of `.kovo/.env` with their secret, null for a service
 *   that sends none. One that does tells what became of them as `lab-workos/events.mjs` does ({@link eventsCommand});
 *   `report`, `warnings`: what the ready message and its warnings say, for a lab with addresses of that form
 */
/** @typedef {{ entry: SignInService<any>, on: any }} ServiceOn a service that `.kovo/lab.json` turns on, and its block as read */

/**
 * An entry's module leads back to this one, so whoever needs an entry by itself imports this module before it.
 * @type {SignInService<any>[]}
 */
export const SIGN_IN_SERVICES = [FIREBASE, NEON, WORKOS]

/**
 * Every container the services may run in a lab. A function, like {@link signInVolumes}: `lab-egress.mjs` and this module import each other.
 * @returns {OwnContainer[]}
 */
export const signInContainers = () => SIGN_IN_SERVICES.flatMap(({ name, label, product, service, ports, mistake, more }) => [
  {
    name: service, ports, what: `the ${label} service it runs`, turnOn: `\`${name}\` in .kovo/lab.json if the app signs in with ${product}`,
    failing: `Kovo's ${label} service`, endsWith: null, mistake,
  },
  ...more.containers,
])

/** Every volume they may have. @returns {OwnVolume[]} */
export const signInVolumes = () =>
  SIGN_IN_SERVICES.flatMap(({ label, volume, more }) =>
    [...(volume === null ? [] : [{ name: volume, what: `the accounts of its ${label} service` }]), ...more.volumes])

/** In the image this folder belongs to the user `node`, and a new volume there takes that over: the service needs no root. */
const HOME = '/home/node'
const HEALTHY = Object.freeze({ condition: 'service_healthy' })

const sha256 = text => createHash('sha256').update(text).digest('hex')
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)
/** For `JSON.stringify`: the names of an object in one order, however the file has them. */
const inOrder = (_, value) =>
  isObject(value) ? Object.fromEntries(Object.keys(value).sort().map(name => [name, value[name]])) : value
/** @param {ServiceOn} service @returns {string[]} */
const textsOf = ({ entry, on }) => entry.alsoReads(on).map(({ text }) => text)
/** Of what the user wrote: the block and the files that count as a part of it. @param {ServiceOn} service */
const fingerprint = service => sha256(JSON.stringify([service.on.written, ...textsOf(service)], inOrder))
/** What a Kovo before {@link fingerprint} recorded, of what it made of the block. @param {ServiceOn} service */
const olderFingerprint = service => {
  const texts = textsOf(service)
  return sha256(JSON.stringify(texts.length > 0 ? [service.on.block, ...texts] : service.on.block))
}
/** On the service: a hash of the block, and one of its files, so that compose replaces the container when they change. */
const writtenLabel = ({ name }) => `sh.kovo.lab-${name}-written`
const olderLabel = ({ name }) => `sh.kovo.lab-${name}-block`
const filesLabel = ({ name }) => `sh.kovo.lab-${name}-files`
const settingsFile = ({ name }) => `${name}/settings.json`
/** A module of the service's program, with its settings. @param {SignInService<any>} entry @param {string} module */
const run = (entry, module) =>
  ['node', `${TRUST_DIR}/${entry.name}/lab-${entry.name}/${module}`, `${TRUST_DIR}/${settingsFile(entry)}`]
/** The check of the running service, as its container starts it. @param {SignInService<any>} entry */
export const checkCommand = entry => run(entry, 'check.mjs')
/** What has the running service tell the app of the lab's accounts, and says what the app answered. @param {SignInService<any>} entry */
export const eventsCommand = entry => run(entry, 'events.mjs')

/**
 * The services `.kovo/lab.json` turns on, each block checked.
 * @param {string} repo host path @returns {{ kind: 'read', services: ServiceOn[] } | { kind: 'invalid', reason: string }}
 */
export function readSignInServices(repo) {
  /** @type {ServiceOn[]} */
  const services = []
  /** @type {Map<string, string>} */
  const answers = new Map()
  for (const entry of SIGN_IN_SERVICES) {
    const on = entry.read(repo)
    if (on.kind === 'invalid') return on
    if (on.kind === 'off') continue
    const hosts = entry.routes(on, []).map(({ host }) => host)
    const shared = hosts.find(host => answers.has(host))
    if (shared !== undefined) {
      const reason = `.kovo/lab.json has \`${answers.get(shared)}\` and \`${entry.name}\`, which both answer for ${shared}, and in a lab ` +
        'a host leads to one service. Change or remove one of the two, then retry.'
      return { kind: 'invalid', reason }
    }
    for (const host of hosts) answers.set(host, entry.name)
    services.push({ entry, on })
  }
  return { kind: 'read', services }
}

/** Make what the services and the app share, before the lab file is read. @param {string} repo host path @param {ServiceOn[]} services */
export function makeServiceKeys(repo, services) {
  for (const { entry, on } of services) entry.makeKeys(on, repo)
}

/** What the services get once for all labs. @param {ServiceOn[]} services @returns {ServiceDownload[]} */
export const serviceDownloads = services => services.flatMap(({ entry, on }) => entry.download(on) ?? [])

/**
 * Where the lab's sign-in hosts lead: the routes of its sign-in provider, and those of the services, which take a host both have.
 * @param {ServiceOn[]} services @param {FakeRoute[]} signInRoutes @returns {FakeRoute[]}
 */
export function withServiceRoutes(services, signInRoutes) {
  const own = services.flatMap(({ entry, on }) => entry.routes(on, signInRoutes))
  return [...signInRoutes.filter(({ host }) => !own.some(route => route.host === host)), ...own]
}

/**
 * Hand each service its program, settings and certificate, beside the files every service gets.
 * @param {TransparentPlan} transparent @param {ServiceOn[]} services @param {LabAround} lab @returns {TransparentPlan}
 */
export function withServiceFiles(transparent, services, lab) {
  if (services.length === 0) return transparent
  if (transparent.kind !== 'on') throw new Error(`the lab's ${services[0].entry.label} service has no address`)
  /** @type {Map<string, Beside['files']>} */
  const filesOf = new Map(services.flatMap(({ entry, on }) => {
    const { name } = entry
    const [certFile, keyFile] = [`${name}/tls-cert.pem`, `${name}/tls-key.pem`]
    const listen = { host: '0.0.0.0', port: FAKE_TLS_PORT, certFile: `${TRUST_DIR}/${certFile}`, keyFile: `${TRUST_DIR}/${keyFile}` }
    const settings = JSON.stringify(entry.settings(on, { ...lab, home: HOME, listen }))
    const own = ({ cert, key }) => [
      ...programFiles(name, entry.program),
      { path: settingsFile(entry), content: settings },
      { path: certFile, content: cert },
      { path: keyFile, content: key },
    ]
    return [[entry.service, own], ...entry.beside(on).map(({ service, files }) => [service, files])]
  }))
  const leaves = transparent.leaves.map(leaf => {
    const files = filesOf.get(leaf.composeService)
    return files === undefined ? leaf : { ...leaf, files: files(leaf) }
  })
  return { ...transparent, leaves }
}

/**
 * Add the services to the `compose up` override. Every service of the lab file waits for them and finds what they have for the app,
 * but for those that a service itself waits for.
 * `egressOverride` puts them on the lab networks and mounts their files.
 * @param {string} aliases the override's services so far, JSON @param {any} model the lab file's normalized model
 * @param {ServiceOn[]} services @param {TransparentPlan} transparent {@link withServiceFiles} @param {LabNames['aliasOf']} aliasOf
 * @returns {string}
 */
export function withSignInServices(aliases, model, services, transparent, aliasOf) {
  if (services.length === 0) return aliases
  if (transparent.kind !== 'on') throw new Error('the sign-in services of the lab have no files')
  const parsed = JSON.parse(aliases)
  const composed = (parsed.services ??= {})
  parsed.volumes = { ...parsed.volumes }
  for (const service of services) {
    const { entry, on } = service
    const beside = entry.beside(on)
    const waitedFor = Object.assign({ [entry.service]: HEALTHY }, ...beside.map(other => other.waitedFor))
    const container = entry.container(on, model)
    const folders = entry.appFolders.map(({ folder, at }) => ({
      type: 'volume', source: entry.volume, target: at, read_only: true, volume: { subpath: folder, nocopy: true },
    }))
    for (const name of Object.keys(model.services).filter(name => !container.before.includes(name))) {
      const own = (composed[name] ??= {})
      own.depends_on = { ...own.depends_on, ...waitedFor }
      own.volumes = [...(own.volumes ?? []), ...folders]
    }
    /** What a service of Kovo's runs from: its container is made anew when that changes. @param {string} name */
    const labelsOf = name => {
      const files = transparent.leaves.find(leaf => leaf.composeService === name)?.files
      return { [writtenLabel(entry)]: fingerprint(service), [filesLabel(entry)]: sha256(JSON.stringify(files)) }
    }
    composed[entry.service] = {
      ...HARDENED,
      image: GATE_IMAGE,
      user: 'node',
      entrypoint: run(entry, 'server.mjs'),
      labels: labelsOf(entry.service),
      ...container.service,
      volumes: [
        ...(entry.volume === null ? [] : [{ type: 'volume', source: entry.volume, target: HOME }]), ...(container.service.volumes ?? []),
      ],
      healthcheck: listensOn(FAKE_TLS_PORT),
    }
    if (entry.volume !== null) parsed.volumes[entry.volume] = {}
    Object.assign(parsed.volumes, container.volumes)
    for (const other of beside) {
      const more = other.containers(labelsOf(other.service), { networks: Object.keys(model.networks ?? {}), aliasOf })
      Object.assign(composed, more.services)
      Object.assign(parsed.volumes, more.volumes)
    }
  }
  return JSON.stringify(parsed)
}

/**
 * Whether a recorded override runs the services that `.kovo/lab.json` asks for now: a restart runs the recorded ones.
 * @param {string} override the lab record's @param {ServiceOn[]} services
 * @returns {{ kind: 'same' } | { kind: 'changed', what: string } | { kind: 'cannot_tell', what: string }} `what`: a sentence;
 *   `cannot_tell`: an older Kovo recorded what it made of a block, and this one makes something else of it. The user may have changed nothing
 */
export function recordsSignInServices(override, services) {
  const recorded = readOverride(override).services
  /** @type {string[]} */
  const unsure = []
  // Every entry is asked, for a block may have been taken out.
  for (const entry of SIGN_IN_SERVICES) {
    const now = services.find(service => service.entry === entry)
    const booted = recorded?.[entry.service]
    if (booted === undefined && now === undefined) continue
    if (booted !== undefined && now !== undefined) {
      const written = booted.labels?.[writtenLabel(entry)]
      if (written === fingerprint(now)) continue
      if (written === undefined) {
        if (booted.labels?.[olderLabel(entry)] === olderFingerprint(now)) continue
        if (now.on.block !== now.on.written) {
          unsure.push(`\`${entry.name}\``)
          continue
        }
      }
    }
    const orFiles = now === undefined ? '' : entry.alsoReads(now.on).map(({ what }) => `, or ${what},`).join('')
    return { kind: 'changed', what: `\`${entry.name}\` in .kovo/lab.json${orFiles} changed since this lab was booted.` }
  }
  if (unsure.length === 0) return { kind: 'same' }
  const what = `Another version of Kovo booted this lab, so Kovo cannot tell whether it runs what ${unsure.join(' and ')} in .kovo/lab.json ` +
    'says now.'
  return { kind: 'cannot_tell', what }
}

/**
 * The services of the lab file that turn on what a vendor does not do, and why the lab does not start with them.
 * @param {ServiceOn[]} services @param {any} model the lab file's normalized model @param {LabNames['aliasOf']} aliasOf @returns {LabFit}
 */
export function checkServicesLab(services, model, aliasOf) {
  for (const { entry, on } of services) {
    const fit = entry.refuses(on, model, aliasOf)
    if (fit.kind === 'refused') return fit
  }
  return { kind: 'fine' }
}

/**
 * The ready message's entries. A host that the lab's own sign-in provider also answers for stands in the entry of that one.
 * @param {ServiceOn[]} services @param {FakeRoute[]} signInRoutes @param {AddressForm} form of the lab's addresses
 * @param {LabGatewayOf} gatewayOf @returns {import('./lab-vendors.mjs').VendorReport[]}
 */
export function serviceReports(services, signInRoutes, form, gatewayOf) {
  return services.map(({ entry, on }) => {
    const { untested, note } = entry.report(on, form, gatewayOf)
    const own = entry.routes(on, []).filter(({ host }) => !signInRoutes.some(route => route.host === host))
    const routes = own.map(({ host, label }) => `${host} -> Kovo's ${label}`)
    return { vendor: entry.name, use: 'fake', decidedBy: 'kovo', untested, note, routes }
  })
}

/**
 * What keeps Kovo from signing in to the app as the lab stands.
 * @param {ServiceOn[]} services @param {AddressForm} form of the lab's addresses @returns {ServiceWarning[]}
 */
export const serviceWarnings = (services, form) => services.flatMap(({ entry, on }) => entry.warnings(on, form))
