// Where a booted lab keeps its data, and whether a scan gives the app a private copy of it. The ready message of `kovo lab boot`
// and the "Not tested" part of a scan's report (`run-export.mjs`) both take their words from here. A boot also
// sends `places` to the server, which admits only their exact form (`isLabDataStore`) and names them in a scan's run facts.
//
//   places   what the engine says, with no list of images or vendors: a running service of the lab file that only runs a ready-made
//            image and keeps a volume (`db (postgres:16)`), or a SQLite file in any other service, found by its file header
//   copies   the server's answer: it asks the function that decides where a scan's proofs run (`neverForkedOrigins`)
//
// It only informs: whatever the engine or the server does not say leaves the sentence out, and a boot never fails here.
import { redactText } from './fix-prompt.mjs'
import { PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {'none' | 'scan_decides' | 'unknown'} DatabaseCopies `none`: a scan of the lab never copies its data; `unknown`: the
 *   server did not say (an older one, or no answer)
 * @typedef {{ kind: 'none' } | { kind: 'unread' } | { kind: 'found', places: string[], copies: DatabaseCopies }} LabDatabase
 *   `none`: the lab keeps no data Kovo can see; `unread`: the engine did not say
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
  /** @type {Set<string>} */
  const places = new Set()
  for (const container of containers) {
    const { service, volumes } = container
    if (service === supabaseDb) places.add('Supabase (Postgres)')
    const declared = Object.hasOwn(model.services, service) ? model.services[service] : undefined
    if (declared === undefined || notApp.includes(service)) continue
    const readyMade = Boolean(declared.image) && !declared.build && service !== entry
    if (readyMade && volumes.length > 0) places.add(`${service} (${redactText(String(declared.image).split('@')[0])})`)
    else if (await holdsSqlite(engine, container)) places.add(`a SQLite file in ${service}`)
  }
  if (places.size === 0) return { kind: 'none' }
  return { kind: 'found', places: [...places].sort(), copies: await askCopies(rpc, projectId, origin) }
}

/** What no private copy means for a scan (`docs/llms-install/lab-file.md` says the same). */
const NO_COPY =
  'Kovo makes no private copy of it for a scan: the scan works on this data itself, and proves a change to it only when the app shows ' +
  'that change in its answers.'

/** @param {Extract<LabDatabase, { kind: 'found' }>} database */
const whereText = ({ places }) => `The lab's data is in ${places.join(' and ')}.`

/** The sentences for the ready message, with a leading space; '' when there is nothing to say. A result of an older Kovo has no
 * `database`. @param {LabDatabase | undefined} database */
export function databaseNote(database) {
  if (database?.kind !== 'found') return ''
  return ` ${whereText(database)}${database.copies === 'none' ? ` ${NO_COPY}` : ''}`
}

/** What a scan's report says under "Not tested"; null when a scan may copy the data, or Kovo cannot tell.
 * @param {LabDatabase | undefined} database @returns {string | null} */
export const databaseGap = database =>
  database?.kind === 'found' && database.copies === 'none' ? `${whereText(database)} ${NO_COPY}` : null

/** The database of a lab record. @param {any} raw @returns {LabDatabase} `unread` for a record of an older Kovo */
export function parseLabDatabase(raw) {
  if (raw?.kind === 'none') return { kind: 'none' }
  const { places, copies } = raw?.kind === 'found' ? raw : {}
  const whole = Array.isArray(places) && places.length > 0 && places.every(p => typeof p === 'string')
  return whole && ['none', 'scan_decides', 'unknown'].includes(copies) ? { kind: 'found', places, copies } : { kind: 'unread' }
}
