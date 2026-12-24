// Where a lab's own fakes (`lab-ext.mjs`) keep their records: the folder `/data/lab-ext/<lab project>` of the Kovo server's
// data volume, so the lab's `kovo-ext` container and the server's scans use the same records. The lab container gets that
// one folder (a volume `subpath`), never the rest of the volume.
//
//   boot, restore   create the folder and read which volume and image to use, before `compose up`
//   register        link `/data/lab-ext/by-project/<project id>` to it: how a scan finds its lab's records
//                   (`src/server/runtime/lab/lab-ext-lease.ts`)
//   down            delete both
import { LAB_EXT_SERVICE, labExtService } from './lab-ext.mjs'
import { kovoContainer, lastLine } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ image: string, volume: string, subpath: string }} LabExtPlace `image`: the Kovo server's own; `volume`: its
 *   data volume; `subpath`: the lab's folder in it
 * @typedef {{ kind: 'done' } | { kind: 'failed', reason: string }} LabExtStep
 */

/** Where the Kovo server mounts its data volume. */
const DATA_DIR = '/data'
const ROOT = `${DATA_DIR}/lab-ext`
/** The override's key for the data volume, which the lab only borrows (`external`). A lab file may not use it. */
export const LAB_EXT_VOLUME = 'kovo-ext-data'
const PLACE_FORMAT = '{"image":{{json .Image}},"mounts":{{json .Mounts}}}'

/** A compose project name (`labProjectName`) or a project id: safe as one path segment. @param {string} name */
function segment(name) {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(name)) throw new Error(`"${name}" cannot name a lab folder`)
  return name
}

/**
 * Make the lab's folder and say where it is. @param {LabEngine} engine @param {string} project
 * @returns {Promise<{ kind: 'ready', place: LabExtPlace } | { kind: 'failed', reason: string }>}
 */
export async function prepareLabExt(engine, project) {
  const failed = why => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not prepare the lab's mail catcher and sign-in provider: ${why}` })
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'failed') return kovo
  const read = await engine.docker(['inspect', '--format', PLACE_FORMAT, kovo.id])
  if (read.code !== 0) return failed(lastLine(read))
  const { image, mounts } = JSON.parse(read.stdout)
  const data = mounts.find(m => m.Destination === DATA_DIR)
  if (data?.Type !== 'volume') return failed(`the Kovo server keeps ${DATA_DIR} on no named volume`)
  const subpath = `lab-ext/${segment(project)}`
  const made = await engine.docker(['exec', kovo.id, 'mkdir', '-p', '-m', '700', `${DATA_DIR}/${subpath}`])
  if (made.code !== 0) return failed(lastLine(made))
  return { kind: 'ready', place: { image, volume: data.Name, subpath } }
}

/**
 * Let the project's scans find the folder. @param {LabEngine} engine @param {string} kovoId @param {string} project
 * @param {string} projectId @returns {Promise<LabExtStep>}
 */
export async function linkLabExt(engine, kovoId, project, projectId) {
  for (const args of [
    ['mkdir', '-p', `${ROOT}/by-project`],
    ['ln', '-sfn', `../${segment(project)}`, `${ROOT}/by-project/${segment(projectId)}`],
  ]) {
    const res = await engine.docker(['exec', kovoId, ...args])
    if (res.code !== 0)
      return { kind: 'failed', reason: `Kovo could not link the lab's mail and sign-in records to its project: ${lastLine(res)}` }
  }
  return { kind: 'done' }
}

/**
 * Delete the lab's records once its containers are gone. @param {LabEngine} engine @param {string} kovoId
 * @param {string} project @param {string | null} projectId @returns {Promise<LabExtStep>}
 */
export async function removeLabExt(engine, kovoId, project, projectId) {
  const link = projectId === null ? [] : [`${ROOT}/by-project/${segment(projectId)}`]
  const res = await engine.docker(['exec', kovoId, 'rm', '-rf', ...link, `${ROOT}/${segment(project)}`])
  if (res.code !== 0) return { kind: 'failed', reason: `Could not delete the lab's mail and sign-in records: ${lastLine(res)}` }
  return { kind: 'done' }
}

/**
 * Add the lab's `kovo-ext` service to the `compose up` override's services (`aliasesOverride` JSON), and make every lab
 * service wait for it: an app may contact its mail server or read the provider's discovery document when it starts.
 * `egressOverride` puts it on the lab networks. @param {string} aliases @param {any} model @param {LabExtPlace} place
 * @param {import('./lab-idp.mjs').LabIdpConfig | null} signIn @returns {string}
 */
export function withLabExt(aliases, model, place, signIn) {
  const parsed = JSON.parse(aliases)
  const services = (parsed.services ??= {})
  for (const name of Object.keys(model.services)) {
    const own = (services[name] ??= {})
    own.depends_on = { ...own.depends_on, [LAB_EXT_SERVICE]: { condition: 'service_healthy' } }
  }
  const { image, volume, subpath } = place
  services[LAB_EXT_SERVICE] = labExtService({ image, volume: LAB_EXT_VOLUME, subpath, signIn })
  parsed.volumes = { ...parsed.volumes, [LAB_EXT_VOLUME]: { external: true, name: volume } }
  return JSON.stringify(parsed)
}

/**
 * A recorded override whose `kovo-ext` runs the Kovo server's current image: an updated Kovo may have removed the one the
 * lab booted with. @param {string} override @param {string} image
 */
export const withCurrentExtImage = (override, image) =>
  override.replace(/("kovo-ext":\{"image":)"[^"]*"/, (_, head) => head + JSON.stringify(image))
