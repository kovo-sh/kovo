// Seeds that run once per lab data. Many seed scripts stop on a database that is filled already, and a boot runs every one-shot
// again. One labelled `sh.kovo.one-shot: once` runs until it has exited 0; from then on Kovo leaves it alone, as it does with
// the seed files of its Supabase, for as long as the lab has the volumes it filled. `<kovoHome>/labs/<project>.seeded` says which
// seeds are done and which volumes the lab kept its data in then. `kovo lab down` deletes those volumes, and that ends it.
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { existingLabVolumes } from './lab-boot-diagnostics.mjs'
import { TRUST_SERVICE } from './lab-egress.mjs'
import { STAND_IN_VOLUME_PREFIX } from './lab-emulate-layer.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { completedOneShot, ONE_SHOT_LABEL, onceSeeds } from './lab-oneshot.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-oneshot.mjs').OneShotModel & { volumes?: Record<string, { name?: string } | null> }} SeedModel
 * @typedef {Record<string, string[]>} SeedRecord a finished seed, and the lab's data volumes when it finished
 * @typedef {{ kind: 'known', done: Set<string> } | { kind: 'failed', reason: string }} SeedsDone
 */

const recordFile = (/** @type {string} */ home, /** @type {string} */ project) => join(home, 'labs', `${project}.seeded`)

/** The named volumes the lab's services keep data in, without those of Kovo's own helpers. @param {string} project @param {SeedModel} model */
function dataVolumes(project, model) {
  const services = Object.entries(model.services ?? {}).filter(([name]) => name !== LAB_EXT_SERVICE)
  const sourcesOf = service => (service?.volumes ?? []).flatMap(v => (v.type === 'volume' && v.source ? [v.source] : []))
  const trust = sourcesOf(model.services?.[TRUST_SERVICE])
  const sources = new Set(services.flatMap(([, service]) => sourcesOf(service)))
  return [...sources].filter(source => !trust.includes(source) && !source.startsWith(STAND_IN_VOLUME_PREFIX))
    .map(source => model.volumes?.[source]?.name ?? `${project}_${source}`).sort()
}

/**
 * Why a seed of this lab file cannot run once per lab data, or null. Without a volume, a start can lose what the seed wrote, and
 * nothing would write it again. @param {string} project @param {SeedModel} model of a lab without Kovo's Supabase, which has a volume of its own
 * @returns {string | null}
 */
export function onceSeedProblem(project, model) {
  const [name] = onceSeeds(model)
  if (name === undefined || dataVolumes(project, model).length > 0) return null
  return `${name} is labelled \`${ONE_SHOT_LABEL}: once\`, but no service of the lab keeps its data in a named volume, so a start ` +
    `can lose what ${name} wrote. Give the database a named volume, or set the label to 'true' and make the seed safe to run again.`
}

/**
 * The seeds that are done with the data the lab has now, those that finished since the last call included. Call it before anything
 * of the lab starts, as a start makes the volumes that are gone, and before Kovo removes containers and keeps the volumes.
 * @param {LabEngine} engine @param {{ home: string, project: string, model: SeedModel,
 *   states: () => Promise<import('./lab-oneshot.mjs').ServiceState[]> }} lab `states`: `compose ps --all`
 * @returns {Promise<SeedsDone>}
 */
export async function settleOnceSeeds(engine, { home, project, model, states }) {
  const once = onceSeeds(model)
  if (once.size === 0) return { kind: 'known', done: new Set() }
  const volumes = await existingLabVolumes(engine, project)
  // Never run such a seed again on a guess.
  if (volumes.kind === 'unknown') return { kind: 'failed', reason: `Kovo could not list the lab's volumes: ${volumes.reason}` }
  const file = recordFile(home, project)
  /** @type {SeedRecord} */
  const before = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {}
  const kept = Object.entries(before).filter(([name, had]) => once.has(name) && had.every(volume => volumes.names.includes(volume)))
  const now = dataVolumes(project, model).filter(volume => volumes.names.includes(volume))
  const finished = (await states()).filter(state => once.has(state.service) && completedOneShot(state, once))
  /** @type {SeedRecord} */
  const record = Object.fromEntries([...(now.length === 0 ? [] : finished.map(({ service }) => [service, now])), ...kept])
  if (JSON.stringify(record) !== JSON.stringify(before)) writeFileDurable(file, `${JSON.stringify(record)}\n`, 0o600)
  return { kind: 'known', done: new Set(Object.keys(record)) }
}
