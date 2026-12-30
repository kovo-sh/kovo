// The Firestore of a lab whose app keeps its data there (`firebase.firestore` in `.kovo/lab.json`, part of the `firebase` block). The
// app stays as it is: it calls `firestore.googleapis.com`, and the lab leads it here. Two containers:
//
//   `kovo-firestore`            Kovo's own strict server (`assets/lab-firestore/`) on Kovo's Node image. It knows the lab's tokens by the
//                               keys of `kovo-firebase`, whose volume it reads, and answers in the real service's words
//   `kovo-firestore-emulator`   Google's emulator, which judges the app's rules and is reached by that server alone
//
// The server gives the emulator the rules before it opens its own port, and ends when the emulator does: one that comes back has no
// rules, and is open to everybody. So a rules file with a mistake is a server that does not start ({@link rulesRefusal}).
import { posix } from 'node:path'
import { FIRESTORE_HOST, RULES_REFUSED } from '../assets/lab-firestore/names.mjs'
import { ranThrough } from './lab-boot-diagnostics.mjs'
import { SEED_AGAIN } from './lab-database.mjs'
import { FAKE_TLS_PORT, GATE_IMAGE, readOverride, TRUST_DIR } from './lab-egress.mjs'
import { HELPER_HEALTH_TIMING } from './lab-ext.mjs'
import {
  FIREBASE_SERVICE, FIREBASE_VOLUME, FIRESTORE_EMULATOR_SERVICE, FIRESTORE_SERVICE,
} from './lab-firebase-names.mjs'
import { EMULATOR_ADDRESS, EMULATOR_VOLUMES, emulatorService } from './lab-firestore-emulator.mjs'
import { PROJECT_LABEL, SERVICE_LABEL, serviceContainer } from './lab-network.mjs'
import { programFiles } from './lab-program-files.mjs'

/**
 * @typedef {import('./lab-firebase-config.mjs').FirebaseOn} FirebaseOn
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ code: 'lab_firestore_empty', message: string }} FirestoreEmptyWarning
 */

/** The variable that makes Google's libraries for servers ask an emulator, as `owner`. */
export const FIRESTORE_EMULATOR_VARIABLE = 'FIRESTORE_EMULATOR_HOST'
/** What of Firestore the lab leaves out so far. */
export const FIRESTORE_NOT_COVERED = Object.freeze([
  "Firestore: Google's libraries for servers, such as firebase-admin (gRPC)", 'Firestore: pages that listen (onSnapshot, getDoc)',
  'Firestore: missing indexes', 'Firestore: data after a stop of the lab', "Firestore in Kovo's own browser",
])

const PROGRAM = [
  'lab-firestore', ...['answers', 'certificate', 'files', 'jwt', 'keys'].map(name => `lab-firebase/${name}.mjs`),
]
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

const LISTENING =
  `process.getBuiltinModule('node:net').connect(${FAKE_TLS_PORT},'127.0.0.1')` +
  ".on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))"

/**
 * Both services as compose runs them, and the volume they need beside the lab's own.
 * @param {FirebaseOn} firebase @param {Record<string, string>} labels change with whatever the server is started from
 */
export const firestoreServices = ({ projectId }, labels) => ({
  services: {
    [FIRESTORE_SERVICE]: {
      image: GATE_IMAGE,
      init: true,
      user: 'node',
      read_only: true,
      cap_drop: ['ALL'],
      security_opt: ['no-new-privileges:true'],
      entrypoint: ['node', `${TRUST_DIR}/${FOLDER}/lab-firestore/server.mjs`, `${TRUST_DIR}/${SETTINGS_FILE}`],
      labels,
      // The keys are there once the sign-in service has started.
      depends_on: { [FIREBASE_SERVICE]: { condition: 'service_healthy' } },
      volumes: [{
        type: 'volume', source: FIREBASE_VOLUME, target: KEYS_DIR, read_only: true,
        volume: { subpath: posix.join('projects', projectId), nocopy: true },
      }],
      healthcheck: { test: ['CMD', 'node', '-e', LISTENING], ...HELPER_HEALTH_TIMING },
    },
    [FIRESTORE_EMULATOR_SERVICE]: emulatorService(labels),
  },
  volumes: EMULATOR_VOLUMES,
})

/** What the ready message says of it. @param {FirebaseOn} firebase */
export const firestoreNote = ({ firestore }) =>
  firestore.kind === 'on'
    ? `. Firestore: ${FIRESTORE_HOST} leads to Google's own emulator behind a strict server of Kovo's, with the rules of ` +
      `${firestore.rulesFile}. ` +
      'Plain calls work (firebase/firestore/lite, REST). It keeps its data only until the lab stops'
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
 * The warning that the emulator started empty although the lab ran before. A boot runs the lab's seeds, a restart does not.
 * @param {LabEngine} engine
 * @param {{ project: string, override: string, attempt: 'boot' | 'restart', before: import('./lab-boot-diagnostics.mjs').ContainerStops }}
 *   lab `before`: the lab's containers just before this start @returns {Promise<FirestoreEmptyWarning[]>}
 */
export async function firestoreEmptied(engine, { project, override, attempt, before }) {
  if (readOverride(override).services?.[FIRESTORE_EMULATOR_SERVICE] === undefined) return []
  if (before.kind === 'known' && !before.rows.some(row => row.service === FIRESTORE_EMULATOR_SERVICE)) return []
  const container = await serviceContainer(engine, project, FIRESTORE_EMULATOR_SERVICE)
  if (container.kind === 'found' && ranThrough(before, container.id)) return []
  const holds =
    attempt === 'boot'
      ? "it holds only what the lab's seed has written since"
      : `if the lab's seed fills it, run \`${SEED_AGAIN}\` to fill it again`
  const message = `The lab's Firestore started empty, because Google's emulator keeps nothing when it stops: ${holds}.`
  return [{ code: 'lab_firestore_empty', message }]
}
