// What keeps the data of the lab's Firestore when the lab stops: Google's emulator holds it in memory alone. `assets/lab-firestore/save.sh`
// runs the emulator in its container and saves on the stop signal that every way of stopping a lab ends in. Kovo saves once more itself,
// when a boot is done. So a crash, a power cut, or a stop that is over before the save is, loses what changed since the last whole save;
// the next start tells of it. The saves are in a volume of the lab that only the emulator's container mounts, in a folder
// for each `projectId`, as the accounts of the sign-in service are.
import { readFileSync } from 'node:fs'
import { literal } from './lab-egress-gate.mjs'
import { FIRESTORE_DATA_VOLUME, FIRESTORE_EMULATOR_SERVICE } from './lab-firebase-names.mjs'
import { lastLine, serviceContainer } from './lab-network.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ host: string, port: number }} Address
 * @typedef {{ kind: 'loaded' } | { kind: 'loaded_older', savedAt: Date, why: 'cut_off' | 'not_saved' } | { kind: 'empty' }
 *   | { kind: 'empty_cut' } | { kind: 'unreadable' } | { kind: 'unknown' }} EmulatorStart `loaded_older`: with the last whole save; a
 *   later one was `cut_off`, or the run after it ended and had `not_saved`; `empty`: nothing was saved for this project; `empty_cut`: its
 *   only save was cut off; `unknown`: the container did not say
 * @typedef {import('./lab-news.mjs').FoundAgain<'lab_firestore_not_saved'>} NotSavedWarning
 */

/** In the image this folder belongs to the user 1000, and a new volume there takes that over: the container needs no root. */
const FOLDER = '/home/ubuntu'
const PROGRAM = readFileSync(new URL('../assets/lab-firestore/save.sh', import.meta.url), 'utf8')

/** @param {string} projectId @param {Address} address */
const where = (projectId, { host, port }) => [FOLDER, projectId, host, String(port)]

/** What the emulator's service runs so that its data is kept. @param {string} projectId @param {Address} address @param {string[]} command */
export const savingEntrypoint = (projectId, address, command) =>
  ['bash', '-c', literal(PROGRAM), 'save.sh', 'start', ...where(projectId, address), ...command]
export const SAVES_MOUNT = Object.freeze({ type: 'volume', source: FIRESTORE_DATA_VOLUME, target: FOLDER })
/**
 * Whether this emulator's service saves its data. That of a lab an older Kovo started does not, and a restart runs it as it was.
 * @param {{ volumes: { source: string }[] }} service as the lab's override has it
 */
export const savesItsData = service => service.volumes.some(({ source }) => source === FIRESTORE_DATA_VOLUME)

/** @param {LabEngine} engine @param {string} container @param {string[]} args */
const inContainer = (engine, container, args) =>
  engine.docker(['exec', '-i', container, 'bash', '-s', '--', ...args], { input: Buffer.from(PROGRAM) })

/** How the emulator in this container started. @param {LabEngine} engine @param {string} container @returns {Promise<EmulatorStart>} */
export async function emulatorStart(engine, container) {
  const { code, stdout } = await inContainer(engine, container, ['started'])
  const [, word, second] = (code === 0 && /^([a-z-]+)(?: (\d+))?$/.exec(stdout.trim())) || []
  if (word === 'loaded' || word === 'empty' || word === 'unreadable') return { kind: word }
  if (word === 'empty-cut') return { kind: 'empty_cut' }
  const why = word === 'loaded-older' ? 'cut_off' : word === 'loaded-unsaved' ? 'not_saved' : null
  if (why !== null && second !== undefined) return { kind: 'loaded_older', savedAt: new Date(Number(second) * 1000), why }
  return { kind: 'unknown' }
}

/**
 * Saves what the lab's Firestore holds once a boot is done: the lab's seed has run by then. A save that fails leaves the one before it.
 * @param {LabEngine} engine @param {string} project the lab's @param {string} projectId the app's, in Firebase @param {Address} address
 * @returns {Promise<NotSavedWarning[]>}
 */
export async function saveFirestore(engine, project, projectId, address) {
  const container = await serviceContainer(engine, project, FIRESTORE_EMULATOR_SERVICE)
  const why = async () => {
    if (container.kind === 'failed') return container.reason
    const saved = await inContainer(engine, container.id, ['save', ...where(projectId, address)])
    return saved.code === 0 ? null : lastLine(saved)
  }
  const reason = await why()
  if (reason === null) return []
  const message =
    `Kovo could not save the data of the lab's Firestore (${reason}). The lab works, and Kovo saves again when the lab stops. If it ends ` +
    'without a stop before that, such as in a power cut, what the seed wrote is lost.'
  return [{ code: 'lab_firestore_not_saved', message }]
}
