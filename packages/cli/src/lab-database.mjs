// Where a booted lab keeps its data, and whether a scan gives the app a private copy of it. The ready message of `kovo lab boot`
// and the "Not tested" part of a scan's report (`run-export.mjs`) both take their words from here. A boot also
// sends `places` to the server, which admits only their exact form (`isLabDataStore`) and names them in a scan's run facts.
//
//   places   what the engine says, with no list of images or vendors: a running service of the lab file that only runs a ready-made
//            image and keeps a volume (`db (postgres:16)`), or a SQLite file in any other service, found by its file header
//   stores   what a restart empties, or may (`forgetfulStores`): a store with no volume, which the lab's seed fills or which keeps its
//            data folder in memory
//   copies   the server's answer: it asks the function that decides where a scan's proofs run (`neverForkedOrigins`). It is
//            `scan_decides` for a lab once the server has a lab copy gate (`lab-copy-gate.mjs`)
//
// It only informs: whatever the engine or the server does not say leaves the sentence out, and a boot never fails here.
import { redactText } from './fix-prompt.mjs'
import { PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { forgetfulStores } from './lab-oneshot.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {'none' | 'scan_decides' | 'unknown'} DatabaseCopies `none`: a scan of the lab never copies its data; `unknown`: the
 *   server did not say (an older one, or no answer)
 * @typedef {import('./lab-oneshot.mjs').ForgetfulStore} ForgetfulStore
 * @typedef {{ kind: 'none' } | { kind: 'unread' } | { kind: 'found', places: string[], copies: DatabaseCopies }
 *   | { kind: 'forgetful', places: string[], stores: ForgetfulStore[], copies: DatabaseCopies }} LabDatabase
 *   `none`: the lab keeps no data Kovo can see; `unread`: the engine did not say; `forgetful`: a restart empties a store of the lab, or
 *   may (`places` names those that only run a ready-made image too, and may be empty)
 * @typedef {{ service: string, id: string, workdir: string, volumes: string[] }} Container
 */

/** What every SQLite 3 file starts with. */
const SQLITE_HEADER = 'SQLite format 3\0'
const INSPECT =
  `[{{json .Id}},{{json .State.Running}},{{json (index .Config.Labels "${SERVICE_LABEL}")}},{{json .Config.WorkingDir}},{{json .Mounts}}]`

/** The running containers of a lab; null when the engine does not say. @param {LabEngine} engine @param {string} project
 * @returns {Promise<Container[] | null>} */
async function runningContainers(engine, project) {
  const listed = await engine.docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (listed.code !== 0) return null
  const ids = listed.stdout.split(/\s+/).filter(Boolean)
  if (ids.length === 0) return []
  const read = await engine.docker(['inspect', '--type', 'container', '--format', INSPECT, ...ids])
  if (read.code !== 0) return null
  try {
    return read.stdout.split('\n').filter(line => line.trim() !== '').flatMap(line => {
      const [id, running, service, workdir, mounts] = JSON.parse(line)
      if (!running) return [] // a seed that ran and ended may be a database image too
      const volumes = (mounts ?? []).filter(m => m.Type === 'volume' && m.RW).map(m => String(m.Destination))
      return [{ id, service, workdir: String(workdir ?? ''), volumes }]
    })
  } catch {
    return null // not the engine's own answer: it says nothing about the lab
  }
}

/** Whether a SQLite file lies in a container's volumes or its working directory. @param {LabEngine} engine @param {Container} container */
async function holdsSqlite(engine, { id, workdir, volumes }) {
  const roots = [...new Set([...volumes, workdir])].filter(path => path.startsWith('/') && path !== '/')
  if (roots.length === 0) return false
  const headers = ['-type', 'f', '-size', '+15c', '-exec', 'head', '-q', '-c', '16', '{}', '+']
  const found = await engine.docker(['exec', id, 'find', ...roots, '-xdev', '-name', 'node_modules', '-prune', '-o', ...headers])
  // The exit code also tells of a folder the container's user may not read, so only what was read counts.
  return found.stdout.includes(SQLITE_HEADER)
}

/** Whether a scan of `origin` copies the lab's data. @param {(name: string, data: unknown) => Promise<any>} rpc
 * @param {string} projectId @param {string} origin @returns {Promise<DatabaseCopies>} */
async function askCopies(rpc, projectId, origin) {
  try {
    const never = (await rpc('projectData', { projectId }))?.neverForkedOrigins
    if (!Array.isArray(never)) return 'unknown'
    return never.includes(origin) ? 'none' : 'scan_decides'
  } catch {
    return 'unknown' // the lab is up and registered: a server that does not answer this holds nothing up
  }
}

/**
 * The data of a lab that is up. @param {LabEngine} engine @param {(name: string, data: unknown) => Promise<any>} rpc
 * @param {{ project: string, projectId: string, origin: string, entry: string, model: any, notApp: string[], supabaseDb: string | null }} lab
 *   `entry`: the service Kovo opens; `model`: the lab file as compose reads it, without what Kovo adds; `notApp`: its stand-ins for
 *   vendors; `supabaseDb`: the database service of Kovo's Supabase, null when the lab runs none
 * @returns {Promise<LabDatabase>}
 */
export async function labDatabase(engine, rpc, { project, projectId, origin, entry, model, notApp, supabaseDb }) {
  const containers = await runningContainers(engine, project)
  if (containers === null) return { kind: 'unread' }
  const isReadyMade = (/** @type {string} */ name) => {
    const declared = model.services[name]
    return Boolean(declared.image) && !declared.build && name !== entry && !notApp.includes(name)
  }
  const forgetful = await forgetfulStores(engine, project, model, { supabase: supabaseDb !== null, readyMade: isReadyMade })
  /** @type {Set<string>} */
  const places = new Set()
  /** Services with a database file Kovo saw. @type {Set<string>} */
  const seen = new Set()
  for (const container of containers) {
    const { service, volumes } = container
    if (service === supabaseDb) places.add('Supabase (Postgres)')
    const declared = Object.hasOwn(model.services, service) ? model.services[service] : undefined
    if (declared === undefined || notApp.includes(service)) continue
    const keepsData = volumes.length > 0 || forgetful.some(store => store.service === service)
    if (isReadyMade(service) && keepsData) places.add(`${service} (${redactText(String(declared.image).split('@')[0])})`)
    else if (await holdsSqlite(engine, container)) {
      places.add(`a SQLite file in ${service}`)
      seen.add(service)
    }
  }
  // A database file in the container itself is still there after a restart.
  const stores = forgetful.filter(({ service, keeps }) => keeps === 'memory' || !seen.has(service))
  if (places.size === 0 && stores.length === 0) return { kind: 'none' }
  const copies = await askCopies(rpc, projectId, origin)
  const found = { places: [...places].sort(), copies }
  return stores.length === 0 ? { kind: 'found', ...found } : { kind: 'forgetful', ...found, stores }
}

/** What no private copy means for a scan (`docs/llms-install/lab-file.md` says the same). */
const NO_COPY =
  'Kovo makes no private copy of it for a scan: the scan works on this data itself, and proves a change to it only when the app shows ' +
  'that change in its answers.'

/** What runs the lab's seeds again, also in a lab that still runs. */
export const SEED_AGAIN = 'kovo lab boot --force --json'

/** What a restart does to a store. @param {ForgetfulStore} store */
function forgetfulText({ service, keeps, refill }) {
  if (keeps === 'unsure')
    return `${service} has no volume, so Kovo cannot tell whether its data outlives a restart. If the lab's test data is missing after ` +
      `one, run \`${SEED_AGAIN}\`, which runs the lab's seed again.`
  const empties = `${service} keeps its data nowhere on disk, so a restart empties it`
  switch (refill) {
    case 'by_kovo':
      return `${empties}, and Kovo then fills it again with the lab's seed.`
    case 'by_command':
      return `${empties}. The seed that fills it also fills data that stays, so Kovo does not run it again by itself: ` +
        `\`${SEED_AGAIN}\` does.`
    case 'none':
      return `${empties}.`
    default:
      throw new Error(`Unexpected refill: ${JSON.stringify(refill)}`)
  }
}

/** @param {Extract<LabDatabase, { places: string[] }>} database */
function whereText(database) {
  const { places } = database
  const stores = database.kind === 'forgetful' ? database.stores.map(({ service }) => service) : []
  const unnamed = stores.filter(service => !places.some(place => place.startsWith(`${service} (`)))
  return `The lab's data is in ${[...places, ...unnamed].join(' and ')}.`
}

/** Whether Kovo knows where the lab's data is. @param {LabDatabase | undefined} database
 * @returns {database is Extract<LabDatabase, { places: string[] }>} */
const isKnown = database => database?.kind === 'found' || database?.kind === 'forgetful'

/** The places a scan's agent is told of. @param {LabDatabase} database @returns {string[]} */
export const labDataPlaces = database => (isKnown(database) ? database.places : [])

/** The sentences for the ready message, with a leading space; '' when there is nothing to say. A result of an older Kovo has no
 * `database`. @param {LabDatabase | undefined} database */
export function databaseNote(database) {
  if (!isKnown(database)) return ''
  const stores = database.kind === 'forgetful' ? database.stores.map(store => ` ${forgetfulText(store)}`) : []
  return ` ${whereText(database)}${database.copies === 'none' ? ` ${NO_COPY}` : ''}${stores.join('')}`
}

/** What a scan's report says under "Not tested"; null when a scan may copy the data, or Kovo cannot tell.
 * @param {LabDatabase | undefined} database @returns {string | null} */
export const databaseGap = database =>
  isKnown(database) && database.copies === 'none' ? `${whereText(database)} ${NO_COPY}` : null

/** @param {any} store @returns {store is ForgetfulStore} */
const isForgetfulStore = store =>
  typeof store?.service === 'string' && ['memory', 'unsure'].includes(store.keeps)
  && ['by_kovo', 'by_command', 'none'].includes(store.refill)

/** The database of a lab record. @param {any} raw @returns {LabDatabase} `unread` for a record of an older Kovo */
export function parseLabDatabase(raw) {
  if (raw?.kind === 'none') return { kind: 'none' }
  const { places, copies, stores } = raw ?? {}
  const named = Array.isArray(places) && places.every(p => typeof p === 'string') && ['none', 'scan_decides', 'unknown'].includes(copies)
  if (raw?.kind === 'found' && named && places.length > 0) return { kind: 'found', places, copies }
  if (raw?.kind === 'forgetful' && named && Array.isArray(stores) && stores.length > 0 && stores.every(isForgetfulStore))
    return { kind: 'forgetful', places, copies, stores }
  return { kind: 'unread' }
}
