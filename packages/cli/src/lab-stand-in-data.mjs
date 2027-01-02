// What an app stores at the lab's stand-ins for outside services stays while the lab is stopped, as its database does. Each
// Emulate sidecar Kovo builds gets a named volume, where the compatibility layer saves its data (`assets/emulate-compat/keep/`).
// The volume belongs to the lab's compose project, so `kovo lab down` deletes it with the lab's other volumes. The layer
// writes there what each service's data became at its last start; when that was not "restored" after a restart, or "older"
// because the last changes could not be saved, the agent is told which pages of the app may fail.
import { ranThrough } from './lab-boot-diagnostics.mjs'
import { runsKovoEmulate, STAND_IN_DATA_DIR, STAND_IN_VOLUME_PREFIX } from './lab-emulate-layer.mjs'
import { serviceContainer } from './lab-network.mjs'
import { vendorCatalog } from './lab-vendor-catalog.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-emulate.mjs').EmulateProbe} EmulateProbe
 * @typedef {import('./lab-boot-diagnostics.mjs').ContainerStops} ContainerStops
 * @typedef {{ service: string, data: 'restored' | 'older' | 'new' } | { service: string, data: 'lost', why: string }} DataRow as the
 *   layer reports it (`keep/keeper.mjs`)
 * @typedef {import('./lab-news.mjs').Happened<'lab_stand_in_data_lost'>} DataLostWarning
 */

/** The layer's variable for the folder (`STATE_DIR_ENV` there) and the report in it. */
const STATE_DIR_ENV = 'KOVO_COMPAT_STATE'
const REPORT_FILE = `${STAND_IN_DATA_DIR}/report.json`

/** The volumes of a lab file that have a name Kovo gives these. @param {any} model @returns {string[]} */
export const standInVolumeNames = model => Object.keys(model?.volumes ?? {}).filter(key => key.startsWith(STAND_IN_VOLUME_PREFIX))

/**
 * Kovo's compose override with a data volume for each sidecar that runs Kovo's own image. Another image has no layer to
 * save anything.
 * @param {string} override JSON @param {any} model the lab's normalized compose model @param {string[]} sidecars
 * @returns {string}
 */
export function withStandInData(override, model, sidecars) {
  const kept = sidecars.filter(name => runsKovoEmulate(model.services[name]))
  if (kept.length === 0) return override
  const parsed = JSON.parse(override)
  const services = (parsed.services ??= {})
  for (const name of kept) {
    const own = (services[name] ??= {})
    const volume = `${STAND_IN_VOLUME_PREFIX}${name}`
    own.environment = { ...own.environment, [STATE_DIR_ENV]: STAND_IN_DATA_DIR }
    own.volumes = [...(own.volumes ?? []), { type: 'volume', source: volume, target: STAND_IN_DATA_DIR }]
    parsed.volumes = { ...parsed.volumes, [volume]: {} }
  }
  return JSON.stringify(parsed)
}

/**
 * What a sidecar's services' data became at its last start; null when it keeps none.
 * @param {LabEngine} engine @param {string} containerId @returns {Promise<DataRow[] | null>}
 */
async function dataRows(engine, containerId) {
  const read = await engine.docker(['exec', containerId, 'cat', REPORT_FILE])
  if (read.code !== 0) return null
  try {
    const rows = JSON.parse(read.stdout)
    return Array.isArray(rows) ? rows : null
  } catch {
    return null // cut short or not the layer's: it proves nothing was kept
  }
}

const WHY = new Map([
  ['seed_changed', '.kovo/emulate.config.json changed, and the saved data belongs to the old one'],
  ['unreadable', 'the saved data could not be read'],
  ['other_version', 'another version of Kovo saved it'],
  ['other_emulate', 'another version of Emulate saved it'],
  ['not_saved', 'it could not save anything before it stopped'],
])

/**
 * The warnings for stand-ins whose data, or the last of it, is gone. After a `restart` every service that did not get its data
 * back is one, unless its container never stopped; a `boot` starts most labs for the first time, so there only a service that
 * says it lost something is.
 * @param {LabEngine} engine
 * @param {{ project: string, probes: EmulateProbe[], after: { kind: 'boot' } | { kind: 'restart', before: ContainerStops } }} lab
 * @returns {Promise<DataLostWarning[]>}
 */
export async function lostStandInData(engine, { project, probes, after }) {
  const catalog = await vendorCatalog()
  /** @type {DataLostWarning[]} */
  const out = []
  for (const sidecar of new Set(probes.map(p => p.composeService))) {
    // Its credential check just passed, so it runs; one that stopped since is the next command's to tell.
    const container = await serviceContainer(engine, project, sidecar)
    if (container.kind === 'failed' || (after.kind === 'restart' && ranThrough(after.before, container.id))) continue
    const rows = await dataRows(engine, container.id)
    for (const { service } of probes.filter(p => p.composeService === sidecar)) {
      const row = rows?.find(r => r.service === service)
      if (row?.data === 'restored' || (after.kind === 'boot' && (row === undefined || row.data === 'new'))) continue
      const spec = catalog.get(service)
      // Nothing an app reads back is stored there.
      if (spec === undefined || spec.dataPages === null) continue
      const why = row?.data === 'lost' ? WHY.get(row.why) : undefined
      const [lost, is, was] = row?.data === 'older'
        ? ['stand-in could not save the last changes before it stopped, and started with what it had saved before them: what the ' +
          'app stored there last', 'may be', 'may have been']
        : [`stand-in started empty${why === undefined ? '' : ` (${why})`}: what the app stored there`, 'is', 'was']
      out.push({
        code: 'lab_stand_in_data_lost',
        message:
          `Kovo's ${spec.label} ${lost} ${is} gone, and the app's own database may still name it. Pages that may fail: ` +
          `${spec.dataPages}. To start clean, run ` +
          '`kovo lab down --json`, then `kovo lab boot --json`.',
        past: `Kovo's ${spec.label} ${lost} ${was} gone. The app's own database could still name it then (${spec.dataPages}).`,
      })
    }
  }
  return out
}
