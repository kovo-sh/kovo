// Seeds that run once per lab data. Many seed scripts stop on a database that is filled already, and a boot runs every one-shot
// again. One labelled `sh.kovo.one-shot: once` runs until it has exited 0; from then on Kovo leaves it alone, as it does with
// the seed files of its Supabase, for as long as the lab has the volumes it filled. `<kovoHome>/labs/<project>.seeded` says which
// seeds are done and which volumes they filled. `kovo lab down` deletes those volumes, and that ends it.
//
// Which volumes a seed fills is not for Kovo to guess, not from a name and not from an image ({@link seedData}): it takes those of
// every service the seed can write to, and one such service that may lose its data makes the lab file unclear. The label
// {@link SEED_DATA_LABEL} then says it. Nor does Kovo guess whether a seed has finished: a question the engine does not answer stops
// the start, and nothing that is the only proof is removed.
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { redactText } from './fix-prompt.mjs'
import { existingLabVolumes } from './lab-boot-diagnostics.mjs'
import { labDnsNames } from './lab-compose-policy.mjs'
import { runsKovoEmulate } from './lab-emulate-layer.mjs'
import { lastLine } from './lab-network.mjs'
import { COMPLETED, completedOneShot, keepsDataInMemory, ONE_SHOT_LABEL, onceSeeds, oneShotServices } from './lab-oneshot.mjs'
import { DB_VOLUME, STORAGE_VOLUME } from './lab-supabase.mjs'
import { SERVICES as SUPABASE_SERVICES } from './lab-supabase-names.mjs'

/** On a seed: the volumes it fills, for a lab file that does not show it. */
const SEED_DATA_LABEL = 'sh.kovo.one-shot-data'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ services?: Record<string, any>,
 *   volumes?: Record<string, { name?: string, driver_opts?: { type?: string } } | null> }} SeedModel the lab file's own normalized
 *   compose model, without what Kovo's override adds
 * @typedef {{ kind: 'off' } | { kind: 'on', alias: string }} Supabase whether Kovo's runs in the lab, whose data Kovo keeps
 * @typedef {{ kind: 'known', volumes: string[] } | { kind: 'undecided', reason: string }} SeedData `volumes`: as the engine names them
 * @typedef {Record<string, string[]>} SeedRecord a finished seed, and the volumes it filled
 * @typedef {{ kind: 'known', done: Set<string> } | { kind: 'undecided', fixBy: 'compose_file', reason: string }
 *   | { kind: 'cannot_tell', fixBy: 'kovo', reason: string }} SeedsDone `undecided`: only the lab file or the user can say what holds;
 *   `cannot_tell`: Kovo could not read or write what it needs, and must neither run a seed nor remove a container on that
 */

const recordFile = (/** @type {string} */ home, /** @type {string} */ project) => join(home, 'labs', `${project}.seeded`)

/** Every name `next` leads to from `from`, without it. @param {string} from @param {(name: string) => string[]} next */
function reached(from, next) {
  const seen = new Set(next(from))
  // A set visits what is added to it meanwhile.
  for (const name of seen) for (const other of next(name)) seen.add(other)
  seen.delete(from)
  return seen
}

/** What a service is told in its settings, lower case. @param {any} service @returns {string[]} */
const settings = service =>
  [Object.values(service.environment ?? {}), service.command ?? [], service.entrypoint ?? []].flat()
    .map(value => String(value ?? '').toLowerCase())

/** The hosts in the addresses (`<scheme>://<host>`, `<host>:<port>`) among `texts`. @param {string[]} texts */
const hostsIn = texts =>
  new Set(texts.flatMap(text => text.split(/[\s,]+/)).flatMap(word => {
    const port = /^([a-z0-9._-]+):\d+$/.exec(word)
    return port !== null ? [port[1]] : URL.canParse(word) ? [new URL(word).hostname] : []
  }))

/** Everything in `texts` that could be a host. @param {string[]} texts */
const wordsIn = texts => new Set(texts.flatMap(text => text.split(/[^a-z0-9._-]+/)))

/**
 * The volumes a seed fills: those of every service it can write to. That is each one it waits for or names in its settings, theirs
 * in turn, and one that nothing in the lab file connects to anything. A service that starts after the seed ended is none. One without a
 * named volume is only in between when it leads to one with a volume; else it may hold the data itself, and a start can lose that.
 * To be in between takes a `depends_on` or an address: a mere word (`POSTGRES_USER: web`) may be a service's name by chance.
 * @param {string} project @param {SeedModel} model @param {string} seed @param {Supabase} supabase @returns {SeedData}
 */
function seedData(project, model, seed, supabase) {
  // What an app stores at Kovo's stand-ins is theirs to keep (`lab-stand-in-data.mjs`).
  const services = Object.fromEntries(Object.entries(model.services ?? {}).filter(([, service]) => !runsKovoEmulate(service)))
  const names = Object.keys(services)
  const oneShots = oneShotServices(model)
  const inMemory = source => ['tmpfs', 'ramfs'].includes(model.volumes?.[source]?.driver_opts?.type ?? '')
  const mounts = name => (services[name].volumes ?? []).filter(mount => mount.type === 'volume' && mount.read_only !== true)
  const kept = name => mounts(name).flatMap(mount => (mount.source && !inMemory(mount.source) ? [mount.source] : []))

  const dns = new Map(names.map(name => [name, labDnsNames(name, services[name]).map(known => known.dns.toLowerCase())]))
  const waitsFor = name => Object.keys(services[name].depends_on ?? {}).filter(other => names.includes(other))
  const named = (/** @type {Set<string>} */ hosts) => names.filter(name => dns.get(name)?.some(known => hosts.has(known)))
  /** @type {Map<string, string[]>} */
  const surely = new Map(names.map(name => [name, [...waitsFor(name), ...named(hostsIn(settings(services[name])))]]))
  /** @type {Map<string, string[]>} */
  const maybe = new Map(names.map(name => [name, [...waitsFor(name), ...named(wordsIn(settings(services[name])))]]))
  const waiting = name => names.filter(other => waitsFor(other).includes(name))
  const afterSeed = waiting(seed).filter(name => services[name].depends_on[seed].condition === COMPLETED)
  const late = new Set(afterSeed.flatMap(name => [name, ...reached(name, waiting)]))
  const edges = (/** @type {Map<string, string[]>} */ of) => name => (of.get(name) ?? []).filter(other => !late.has(other))

  const keepers = names.filter(name => !oneShots.has(name))
  const volumes = [...new Set(keepers.flatMap(kept)), ...(supabase.kind === 'on' ? [DB_VOLUME, STORAGE_VOLUME] : [])].sort()
  const known = (/** @type {string[]} */ sources) => ({
    kind: /** @type {const} */ ('known'),
    volumes: [...new Set(sources)].map(source => model.volumes?.[source]?.name ?? `${project}_${source}`).sort(),
  })
  const has = `the lab has: ${volumes.join(', ') || 'none'}`
  const label = services[seed].labels?.[SEED_DATA_LABEL]
  if (label !== undefined) {
    const said = String(label).split(/[\s,]+/).filter(Boolean)
    const wrong = said.filter(source => !volumes.includes(source))
    if (said.length > 0 && wrong.length === 0) return known(said)
    const what = said.length === 0 ? 'names no volume' : `names ${wrong.join(', ')}, in which no running service of the lab keeps data`
    const reason = `The label \`${SEED_DATA_LABEL}\` of ${seed} ${what} (${has}). Name the volumes that ${seed} fills.`
    return { kind: 'undecided', reason }
  }

  const reach = reached(seed, edges(maybe))
  const alone = name => maybe.get(name)?.length === 0 && !names.some(other => other !== name && maybe.get(other)?.includes(name))
  const written = keepers.filter(name => !late.has(name) && (reach.has(name) || alone(name)))
  const supabaseHosts = supabase.kind === 'on' ? [supabase.alias.toLowerCase(), ...SUPABASE_SERVICES.map(service => service.name)] : []
  const toSupabase = name => [...hostsIn(settings(services[name]))].some(host => supabaseHosts.includes(host))
  const between = name => {
    const further = [...reached(name, edges(surely))]
    return [name, ...further].some(toSupabase) || further.some(other => keepers.includes(other) && kept(other).length > 0)
  }
  /** Why a start can lose what this service holds, or null. @param {string} name @returns {string | null} */
  const doubt = name => {
    if (keepsDataInMemory(services[name]) || mounts(name).some(mount => mount.source && inMemory(mount.source)))
      return `${name} keeps a folder in memory`
    if (between(name)) return null
    if (mounts(name).some(mount => !mount.source)) return `${name} has a volume without a name`
    return kept(name).length === 0 ? `${name} keeps nothing in a named volume` : null
  }
  const doubts = written.flatMap(name => doubt(name) ?? [])
  // Its own volume counts when a service of the lab has it too: a database file that the seed writes for the app.
  const shared = kept(seed).filter(source => keepers.some(name => kept(name).includes(source)))
  const sources = [...shared, ...written.flatMap(kept), ...(supabase.kind === 'on' ? [DB_VOLUME, STORAGE_VOLUME] : [])]
  if (doubts.length === 0 && sources.length > 0) return known(sources)
  const none = `no service of the lab that ${seed} is connected to keeps its data in a named volume`
  const example = volumes.length > 0 ? volumes.join(', ') : 'db-data'
  return {
    kind: 'undecided',
    reason: `${seed} is labelled \`${ONE_SHOT_LABEL}: once\`, but ${sources.length === 0 ? none : 'a start could lose what it wrote'}` +
      `${doubts.length === 0 ? '' : `: ${doubts.join('; ')}`}. Give each service that ${seed} fills a named volume for its data folder ` +
      `(\`volumes: ['db-data:<data folder>']\`, and \`db-data:\` under the top-level \`volumes\`). When all that ${seed} fills has ` +
      `one, name those volumes in the \`labels\` of ${seed}: \`${SEED_DATA_LABEL}: '${example}'\` (${has}). Or set the label ` +
      `\`${ONE_SHOT_LABEL}\` to 'true' and make the seed safe to run again.`,
  }
}

/**
 * Why a seed of this lab file cannot run once per lab data, or null.
 * @param {string} project @param {SeedModel} model @param {Supabase} supabase @returns {string | null}
 */
export function onceSeedProblem(project, model, supabase) {
  for (const seed of onceSeeds(model)) {
    const data = seedData(project, model, seed, supabase)
    if (data.kind === 'undecided') return data.reason
  }
  return null
}

/** @param {string} file @returns {{ kind: 'read', record: SeedRecord } | { kind: 'unreadable', why: string }} */
function readRecord(file) {
  try {
    return { kind: 'read', record: existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {} }
  } catch (error) {
    return { kind: 'unreadable', why: redactText(String(error)) }
  }
}

/**
 * The seeds that are done with the data the lab has now, those that finished since the last call included. Call it before anything
 * of the lab starts, as a start makes the volumes that are gone; right after a start, failed or not; and before Kovo removes
 * containers and keeps the volumes. The container of a seed whose data is gone is removed: its exit would pass for proof once a
 * start has made the volumes anew.
 * @param {LabEngine} engine @param {{ home: string, project: string, model: SeedModel, supabase: Supabase,
 *   states: () => Promise<import('./lab-up-failure.mjs').StatesRead> }} lab `states`: `compose ps --all`
 * @returns {Promise<SeedsDone>}
 */
export async function settleOnceSeeds(engine, { home, project, model, supabase, states }) {
  const once = onceSeeds(model)
  const file = recordFile(home, project)
  if (once.size === 0) {
    // Nobody keeps it up to date from here on, so it must not count when the label comes back.
    rmSync(file, { force: true })
    return { kind: 'known', done: new Set() }
  }
  /** @param {string} reason @returns {SeedsDone} */
  const undecided = reason => ({ kind: 'undecided', fixBy: 'compose_file', reason })
  /** @param {string} reason @returns {SeedsDone} */
  const cannotTell = reason => ({ kind: 'cannot_tell', fixBy: 'kovo', reason })
  const tryAgain = 'Kovo never runs such a seed again on a guess, so it stopped here. A second try helps: run `kovo lab boot --json` again.'

  /** @type {Map<string, string[]>} */
  const fills = new Map()
  for (const seed of once) {
    const data = seedData(project, model, seed, supabase)
    if (data.kind === 'undecided') return undecided(data.reason)
    fills.set(seed, data.volumes)
  }
  const listed = await existingLabVolumes(engine, project)
  if (listed.kind === 'unknown') return cannotTell(`Kovo could not list the lab's volumes: ${listed.reason}. ${tryAgain}`)
  const there = (/** @type {string} */ volume) => listed.names.includes(volume)
  const read = readRecord(file)
  if (read.kind === 'unreadable' && [...fills.values()].flat().some(there)) {
    return cannotTell(`Kovo could not read ${file}, which says which seeds of the lab have finished: ${read.why}. Run ` +
      "`kovo lab down --json` (it deletes the lab's data), then `kovo lab boot --json`.")
  }
  const before = read.kind === 'read' ? read.record : {}
  /** @type {SeedRecord} */
  const record = {}
  const open = new Set()
  for (const [seed, volumes] of fills) {
    const left = volumes.filter(volume => there(volume) && before[seed]?.includes(volume))
    if (left.length === volumes.length) record[seed] = before[seed]
    else if (left.length === 0) open.add(seed)
    else return undecided(partly(seed, volumes, left))
  }
  if (open.size > 0) {
    const seen = await states()
    if (seen.kind === 'unknown')
      return cannotTell(`Kovo could not read whether ${[...open].sort().join(', ')} has finished: ${seen.reason}. ${tryAgain}`)
    for (const state of seen.states.filter(state => completedOneShot(state, open))) {
      const seed = state.service
      const volumes = fills.get(seed) ?? []
      const left = volumes.filter(there)
      // A record of other volumes is of this same run, or of a later one.
      if (before[seed] === undefined && left.length === volumes.length) {
        record[seed] = volumes
      } else if (before[seed] === undefined && left.length > 0) {
        return undecided(partly(seed, volumes, left))
      } else {
        const removed = await engine.docker(['rm', '-f', state.id])
        if (removed.code !== 0)
          return cannotTell(`The data of ${seed} is gone, and Kovo could not remove its old container: ${lastLine(removed)}. ${tryAgain}`)
      }
    }
  }
  try {
    if (read.kind === 'unreadable' || JSON.stringify(record) !== JSON.stringify(before))
      writeFileDurable(file, `${JSON.stringify(record)}\n`, 0o600)
  } catch (error) {
    return cannotTell(`Kovo could not write down which seeds have finished: ${redactText(String(error))}. ${tryAgain}`)
  }
  return { kind: 'known', done: new Set(Object.keys(record)) }
}

/** @param {string} seed @param {string[]} volumes it fills @param {string[]} left those that still have what it wrote */
const partly = (seed, volumes, left) =>
  `The seed ${seed} has finished, and what it wrote is still in ${left.join(', ')}, but not in ` +
  `${volumes.filter(volume => !left.includes(volume)).join(', ')}. Kovo cannot fill only a part again. Run \`kovo lab down --json\` (it ` +
  `deletes the lab's data), then \`kovo lab boot --json\`. Or, when ${seed} writes only to what is left, name that in the \`labels\` of ` +
  `${seed}: \`${SEED_DATA_LABEL}: '<volume>'\`, as the lab file names it.`
