// The Firestore of a lab whose app keeps its data there (`firebase.firestore` in `.kovo/lab.json`, part of the `firebase` block). The
// app stays as it is: it calls `firestore.googleapis.com`, and the lab leads it here. Two containers:
//
//   `kovo-firestore`            Kovo's own strict server (`assets/lab-firestore/`) on Kovo's Node image. It knows the lab's tokens by the
//                               keys of `kovo-firebase`, whose volume it reads, and answers in the real service's words
//   `kovo-firestore-emulator`   Google's emulator, which judges the app's rules and is reached by that server alone
//
// The server gives the emulator the rules before it opens its own port, and ends when the emulator does: one that comes back has no
// rules, and is open to everybody. A server that crashes starts again inside its container (`server.mjs`), beside the emulator. Neither
// has a `restart` policy, like everything else that Kovo adds: Docker would give the server a network space without the emulator.
// A rules file with a mistake is a server that does not start ({@link rulesRefusal}).
import { posix } from 'node:path'
import { FIRESTORE_HOST, RULES_REFUSED } from '../assets/lab-firestore/names.mjs'
import { ranThrough } from './lab-boot-diagnostics.mjs'
import { SEED_AGAIN } from './lab-database.mjs'
import { FAKE_TLS_PORT, GATE_IMAGE, readOverride, TRUST_DIR } from './lab-egress.mjs'
import { HARDENED, listensOn } from './lab-ext.mjs'
import {
  FIREBASE_SERVICE, FIREBASE_VOLUME, FIRESTORE_DATA_VOLUME, FIRESTORE_EMULATOR_SERVICE, FIRESTORE_SERVICE,
} from './lab-firebase-names.mjs'
import { EMULATOR_ADDRESS, EMULATOR_VOLUMES, emulatorService } from './lab-firestore-emulator.mjs'
import { emulatorStart, savesItsData } from './lab-firestore-save.mjs'
import { PROJECT_LABEL, SERVICE_LABEL, serviceContainer } from './lab-network.mjs'
import { programFiles } from './lab-program-files.mjs'

/**
 * @typedef {import('./lab-firebase-config.mjs').FirebaseOn} FirebaseOn
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ code: 'lab_firestore_empty' | 'lab_firestore_older', message: string }} FirestoreEmptyWarning
 */

/** The variable that makes Google's libraries for servers ask an emulator, as `owner`. */
export const FIRESTORE_EMULATOR_VARIABLE = 'FIRESTORE_EMULATOR_HOST'
/** What of Firestore the lab leaves out so far. */
export const FIRESTORE_NOT_COVERED = Object.freeze([
  'Firestore: BulkWriter on a server', 'Firestore: missing indexes', "Firestore in Kovo's own browser",
])

const PROGRAM = ['lab-firestore', 'lab-sign-in', 'lab-firebase/certificate.mjs', 'lab-firebase/keys.mjs']
const FOLDER = 'firestore'
const SETTINGS_FILE = `${FOLDER}/settings.json`
const RULES_FILE = `${FOLDER}/app.rules`
const KEYS_DIR = '/kovo-firebase'

/**
 * Its program, its settings, the app's rules and its certificate.
 * @param {FirebaseOn} firebase with Firestore on @param {{ cert: string, key: string }} leaf @returns {{ path: string, content: string }[]}
 */
export function firestoreFiles({ projectId, firestore }, { cert, key }) {
  if (firestore.kind !== 'on') throw new Error('the lab has no Firestore')
  const certFile = `${FOLDER}/tls-cert.pem`
  const keyFile = `${FOLDER}/tls-key.pem`
  /** @type {import('../assets/lab-firestore/server.mjs').Settings} */
  const settings = {
    project: projectId, keysDir: KEYS_DIR, rulesFile: `${TRUST_DIR}/${RULES_FILE}`, rulesName: firestore.rulesFile,
    emulator: EMULATOR_ADDRESS,
    listen: { host: '0.0.0.0', port: FAKE_TLS_PORT, certFile: `${TRUST_DIR}/${certFile}`, keyFile: `${TRUST_DIR}/${keyFile}` },
  }
  return [
    ...programFiles(FOLDER, PROGRAM),
    { path: SETTINGS_FILE, content: JSON.stringify(settings) },
    { path: RULES_FILE, content: firestore.rules },
    { path: certFile, content: cert },
    { path: keyFile, content: key },
  ]
}

/**
 * Both services as compose runs them, and the volume they need beside the lab's own.
 * @param {FirebaseOn} firebase @param {Record<string, string>} labels change with whatever the server is started from
 */
export const firestoreServices = ({ projectId }, labels) => ({
  services: {
    [FIRESTORE_SERVICE]: {
      ...HARDENED,
      image: GATE_IMAGE,
      user: 'node',
      entrypoint: ['node', `${TRUST_DIR}/${FOLDER}/lab-firestore/server.mjs`, `${TRUST_DIR}/${SETTINGS_FILE}`],
      labels,
      // The keys are there once the sign-in service has started.
      depends_on: { [FIREBASE_SERVICE]: { condition: 'service_healthy' } },
      volumes: [{
        type: 'volume', source: FIREBASE_VOLUME, target: KEYS_DIR, read_only: true,
        volume: { subpath: posix.join('projects', projectId), nocopy: true },
      }],
      healthcheck: listensOn(FAKE_TLS_PORT),
    },
    [FIRESTORE_EMULATOR_SERVICE]: emulatorService(labels, projectId),
  },
  volumes: EMULATOR_VOLUMES,
})

/** What the ready message says of it. @param {FirebaseOn} firebase */
export const firestoreNote = ({ firestore }) =>
  firestore.kind === 'on'
    ? `. Firestore: ${FIRESTORE_HOST} leads to Google's own emulator behind a strict server of Kovo's, with the rules of ` +
      `${firestore.rulesFile}. ` +
      "The app's server reaches it with Google's libraries (firebase-admin, google-cloud-firestore) and with plain calls " +
      "(firebase/firestore/lite, REST), and so do the app's pages (firebase/firestore), in a browser or built on the server. " +
      'Listening (onSnapshot) works in a browser and on a server. ' +
      'Kovo saves its data when a boot is done and when the lab stops'
    : ''

/** The mistake in the app's rules, from the log of the server; null when it did not end over that. @param {string[]} logTail */
export function rulesRefusal(logTail) {
  const line = logTail.findLast(text => text.includes(RULES_REFUSED))
  return line === undefined ? null : line.slice(line.indexOf(RULES_REFUSED) + RULES_REFUSED.length)
}

/**
 * Before a start: unless the server and the emulator work together, stop what runs of them, so that both start anew. The emulator lives
 * in the network space the server had when the emulator started, so beside a server that started again it is in a space nobody is in.
 * @param {LabEngine} engine @param {string} project @param {string} override what `compose up` gets
 */
export async function stopHalfFirestore(engine, project, override) {
  if (readOverride(override).services?.[FIRESTORE_SERVICE] === undefined) return
  const rowsOf = async (/** @type {string} */ name) => {
    const filters = [`label=${PROJECT_LABEL}=${project}`, `label=${SERVICE_LABEL}=${name}`].flatMap(filter => ['--filter', filter])
    const { code, stdout } = await engine.docker(['ps', ...filters, '--format', '{{.ID}} {{.Status}}'])
    return code === 0 ? stdout.split('\n').filter(line => line.trim() !== '') : []
  }
  const [server, emulator] = [await rowsOf(FIRESTORE_SERVICE), await rowsOf(FIRESTORE_EMULATOR_SERVICE)]
  const works = emulator.length > 0 && server.some(row => row.includes('(healthy)'))
  const running = [...emulator, ...server].map(row => row.split(' ')[0])
  if (!works && running.length > 0) await engine.docker(['stop', ...running])
}

/**
 * The warning that the lab's Firestore started without the data it had, or without the last of it: nothing was saved for this project,
 * the emulator could not read what was, the last save was cut off, or there was none before it ended. A boot runs the lab's seeds, a
 * restart does not.
 * @param {LabEngine} engine
 * @param {{ project: string, override: string, attempt: 'boot' | 'restart', before: import('./lab-boot-diagnostics.mjs').ContainerStops }}
 *   lab `before`: the lab's containers just before this start @returns {Promise<FirestoreEmptyWarning[]>}
 */
export async function firestoreEmptied(engine, { project, override, attempt, before }) {
  const service = readOverride(override).services?.[FIRESTORE_EMULATOR_SERVICE]
  if (service === undefined) return []
  const container = await serviceContainer(engine, project, FIRESTORE_EMULATOR_SERVICE)
  if (container.kind === 'found' && ranThrough(before, container.id)) return []
  /** @returns {Promise<import('./lab-firestore-save.mjs').EmulatorStart>} */
  const asked = async () => {
    // An older Kovo started this lab, and saved nothing.
    if (!savesItsData(service)) return { kind: 'empty' }
    return container.kind === 'found' ? emulatorStart(engine, container.id) : { kind: 'unknown' }
  }
  const start = await asked()
  if (start.kind === 'loaded_older') {
    const why = {
      cut_off: 'saving it took longer than the lab had to stop',
      not_saved: 'the lab ended without saving it, as in a crash or a power cut',
    }[start.why]
    const message =
      `What was changed in the lab's Firestore since ${start.savedAt.toISOString()} is lost: ${why}. The lab has the data of that time, ` +
      'from the last whole save.'
    return [{ code: 'lab_firestore_older', message }]
  }
  const isFirst = before.kind === 'known' && !before.rows.some(row => row.service === FIRESTORE_EMULATOR_SERVICE)
  const why = whyEmpty(start, isFirst)
  if (why === null) return []
  const holds =
    attempt === 'boot'
      ? "It holds only what the lab's seed has written since"
      : `If the lab's seed fills it, run \`${SEED_AGAIN}\` to fill it again`
  return [{ code: 'lab_firestore_empty', message: `${why} ${holds}.` }]
}

/**
 * @param {Exclude<import('./lab-firestore-save.mjs').EmulatorStart, { kind: 'loaded_older' }>} start
 * @param {boolean} isFirst no emulator of this lab was there before
 */
function whyEmpty(start, isFirst) {
  switch (start.kind) {
    case 'loaded':
      return null
    case 'empty':
      return isFirst ? null : "The lab's Firestore started empty: no data was saved for this `projectId`."
    case 'empty_cut':
      return (
        "The lab's Firestore started empty: saving its data took longer than the lab had to stop, and there was no whole save before that."
      )
    case 'unreadable':
      return (
        "The lab's Firestore started empty, because Google's emulator could not read the data that Kovo saved. Kovo keeps that data in " +
        `the lab's volume ${FIRESTORE_DATA_VOLUME} until \`kovo lab down\`.`
      )
    case 'unknown':
      return isFirst ? null : "Kovo could not tell whether the lab's Firestore came back with its data. It may have started empty."
    default:
      throw new Error(`unexpected start of the emulator ${JSON.stringify(start)}`)
  }
}
