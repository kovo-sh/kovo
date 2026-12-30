// The Firebase sign-in service Kovo runs in a lab whose app signs its users in with Firebase (`firebase` in `.kovo/lab.json`,
// `lab-firebase-config.mjs`). The app stays as it is: it goes on calling Google's host names, and the lab leads them here.
//
//   service    `kovo-firebase`: a strict copy of the real one (`assets/lab-firebase/`) on Kovo's own Node image. Its program, its
//              settings and its certificate come read-only over `kovo-trust` (`lab-egress.mjs`), since the engine may not see
//              the files of this computer. Its keys and accounts are in a volume of the lab, one folder per project id
//   addresses  Firebase's own hosts, the app's `authDomain`, where mailed links lead, and three hosts it shares with the
//              lab's stand-in for Google (`assets/lab-firebase/hosts.mjs`). A host still leads to one service: this one takes the
//              shared ones and hands on what is not its own
//   mail       to the lab's mail catcher
//   server     the app's own server signs in as the lab's service account, whose key every service of the lab file finds
//              read-only at {@link SERVICE_ACCOUNT_PATH}. The user's own key has no part in it
//   checks     `lab-firebase-checks.mjs`, at every boot and restart
//   data       with `firestore` in the block the lab has a Firestore too (`lab-firestore.mjs`)
import { createHash } from 'node:crypto'
import { posix } from 'node:path'
import { GOOGLE_SIGN_IN_HOST, OWN_HOSTS, SHARED_HOSTS } from '../assets/lab-firebase/hosts.mjs'
import { parseSettings } from '../assets/lab-firebase/settings.mjs'
import { FIRESTORE_HOST } from '../assets/lab-firestore/names.mjs'
import { FAKE_TLS_PORT, GATE_IMAGE, readOverride, TRUST_DIR } from './lab-egress.mjs'
import { HELPER_HEALTH_TIMING, LAB_EXT_PIPES, LAB_EXT_SERVICE } from './lab-ext.mjs'
import { FIREBASE_SERVICE, FIREBASE_VOLUME, FIRESTORE_SERVICE, SERVICE_ACCOUNT_PATH } from './lab-firebase-names.mjs'
import {
  FIRESTORE_EMULATOR_VARIABLE, FIRESTORE_NOT_COVERED, firestoreFiles, firestoreNote, firestoreServices,
} from './lab-firestore.mjs'
import { programFiles } from './lab-program-files.mjs'

/**
 * @typedef {import('./lab-firebase-config.mjs').LabFirebase} LabFirebase
 * @typedef {import('./lab-firebase-config.mjs').FirebaseOn} FirebaseOn
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 * @typedef {import('./lab-ca.mjs').TransparentPlan} TransparentPlan
 */

const LABEL = 'Firebase sign-in'
/** In the image this folder belongs to the user `node`, and a new volume there takes that over: the service needs no root. */
const HOME = '/home/node'
/** The folder of the volume that the app's services get, and nothing else of it. */
const APP_FOLDER = 'app'
/** The program and what it imports, from the CLI's `assets/`, at the same places from each other. */
const PROGRAM = ['lab-firebase', 'emulate-compat/resend/smtp.mjs']
const PROGRAM_DIR = `${TRUST_DIR}/firebase`
const SETTINGS_FILE = 'firebase/settings.json'
/** The check of the running service, as its container starts it (`lab-firebase-checks.mjs`). */
export const CHECK_COMMAND = Object.freeze(['node', `${PROGRAM_DIR}/lab-firebase/check.mjs`, `${TRUST_DIR}/${SETTINGS_FILE}`])
/** On the service: a hash of the block, and one of its files, so that compose replaces the container when they change. */
const BLOCK_LABEL = 'sh.kovo.lab-firebase-block'
const FILES_LABEL = 'sh.kovo.lab-firebase-files'
/** What of Firebase the lab leaves out. */
const NOT_COVERED = Object.freeze([
  'sign-in with Google through Firebase', 'phone sign-in', 'other sign-in providers', 'multi-factor sign-in', 'App Check', 'Firestore',
  'Realtime Database', 'Storage', 'Functions',
])
/** @param {FirebaseOn} firebase */
const notCovered = ({ firestore }) =>
  firestore.kind === 'on' ? [...NOT_COVERED.filter(what => what !== 'Firestore'), ...FIRESTORE_NOT_COVERED] : [...NOT_COVERED]
const EMULATOR_VARIABLE = 'FIREBASE_AUTH_EMULATOR_HOST'

const sha256 = text => createHash('sha256').update(text).digest('hex')
/** Of the rules file its text counts, not only its name. */
const blockHash = ({ block, firestore }) => sha256(JSON.stringify(firestore.kind === 'on' ? [block, firestore.rules] : block))

/**
 * Where the lab's sign-in hosts lead: the routes of its sign-in provider, and those of Firebase, which take a host both have.
 * @param {LabFirebase} firebase @param {FakeRoute[]} signInRoutes @returns {FakeRoute[]}
 */
export function withFirebaseRoutes(firebase, signInRoutes) {
  if (firebase.kind !== 'on') return signInRoutes
  const hosts = [...OWN_HOSTS, ...SHARED_HOSTS, firebase.authDomain]
  const own = hosts.map(host => {
    const standIn = host === GOOGLE_SIGN_IN_HOST ? signInRoutes.find(route => route.host === host) : undefined
    // Only the app's server asks Firebase there. To Kovo's browsers it stays the sign-in page of the stand-in, which gets no password.
    return { vendor: 'firebase', label: LABEL, ...standIn, host, composeService: FIREBASE_SERVICE }
  })
  // Like the other hosts one of Firebase's to Kovo's browsers, which know no call there and so are refused every one.
  const data = { vendor: 'firebase', label: 'Firestore', host: FIRESTORE_HOST, composeService: FIRESTORE_SERVICE }
  return [...signInRoutes.filter(({ host }) => !hosts.includes(host)), ...own, ...(firebase.firestore.kind === 'on' ? [data] : [])]
}

/**
 * Hand the service its program, settings and certificate, beside the files every service gets.
 * @param {TransparentPlan} transparent @param {LabFirebase} firebase
 * @param {{ appHosts: string[], signIn: { kind: string } }} lab `appHosts`: the names Kovo opens the app under, to which a mailed link
 *   may lead back; `signIn`: whether the lab has a stand-in for Google's own sign-in
 * @returns {TransparentPlan}
 */
export function withFirebaseFiles(transparent, firebase, { appHosts, signIn }) {
  if (firebase.kind !== 'on') return transparent
  if (transparent.kind !== 'on') throw new Error("the lab's Firebase sign-in service has no address")
  const kovoExt = socket => ({ host: LAB_EXT_SERVICE, port: LAB_EXT_PIPES.find(pipe => pipe.socket === socket)?.port })
  const { projectId, webKey, authDomain, signInMethods, hideAddresses, accounts } = firebase
  const settings = {
    project: projectId, webKey, authDomain, signInMethods, hideAddresses, accounts,
    // Another project id starts anew, beside the accounts of the one before.
    dataDir: `${HOME}/projects/${projectId}`,
    accountFile: `${HOME}/${APP_FOLDER}/${posix.basename(SERVICE_ACCOUNT_PATH)}`,
    listen: {
      host: '0.0.0.0', port: FAKE_TLS_PORT, certFile: `${PROGRAM_DIR}/tls-cert.pem`, keyFile: `${PROGRAM_DIR}/tls-key.pem`,
    },
    allowedDomains: [...new Set(['localhost', authDomain, `${projectId}.firebaseapp.com`, `${projectId}.web.app`, ...appHosts])],
    smtp: kovoExt('smtp.sock'),
    google: null,
    googleStandIn: signIn.kind === 'on' ? kovoExt('oidc.sock') : null,
  }
  parseSettings(settings)
  const leaves = transparent.leaves.map(leaf => {
    if (leaf.composeService === FIRESTORE_SERVICE) return { ...leaf, files: firestoreFiles(firebase, leaf) }
    if (leaf.composeService !== FIREBASE_SERVICE) return leaf
    return {
      ...leaf,
      files: [
        ...programFiles('firebase', PROGRAM),
        { path: SETTINGS_FILE, content: JSON.stringify(settings) },
        { path: 'firebase/tls-cert.pem', content: leaf.cert },
        { path: 'firebase/tls-key.pem', content: leaf.key },
      ],
    }
  })
  return { ...transparent, leaves }
}

const LISTENING =
  `process.getBuiltinModule('node:net').connect(${FAKE_TLS_PORT},'127.0.0.1')` +
  ".on('connect',()=>process.exit(0)).on('error',()=>process.exit(1))"

/**
 * Add the service to the `compose up` override. Every service of the lab file waits for it and finds the service account key.
 * `egressOverride` puts it on the lab networks and mounts its files.
 * @param {string} aliases the override's services so far, JSON @param {any} model the lab file's normalized model
 * @param {LabFirebase} firebase @param {TransparentPlan} transparent {@link withFirebaseFiles} @returns {string}
 */
export function withLabFirebase(aliases, model, firebase, transparent) {
  if (firebase.kind !== 'on') return aliases
  const parsed = JSON.parse(aliases)
  const services = (parsed.services ??= {})
  const key = {
    type: 'volume', source: FIREBASE_VOLUME, target: posix.dirname(SERVICE_ACCOUNT_PATH), read_only: true,
    volume: { subpath: APP_FOLDER, nocopy: true },
  }
  const waitedFor = [FIREBASE_SERVICE, ...(firebase.firestore.kind === 'on' ? [FIRESTORE_SERVICE] : [])]
  for (const name of Object.keys(model.services)) {
    const own = (services[name] ??= {})
    own.depends_on = { ...own.depends_on, ...Object.fromEntries(waitedFor.map(one => [one, { condition: 'service_healthy' }])) }
    own.volumes = [...(own.volumes ?? []), key]
  }
  /** What a service of Kovo's runs from: its container is made anew when that changes. @param {string} service */
  const labelsOf = service => {
    const files = transparent.kind === 'on' ? transparent.leaves.find(leaf => leaf.composeService === service)?.files : undefined
    return { [BLOCK_LABEL]: blockHash(firebase), [FILES_LABEL]: sha256(JSON.stringify(files)) }
  }
  services[FIREBASE_SERVICE] = {
    image: GATE_IMAGE,
    init: true,
    user: 'node',
    read_only: true,
    cap_drop: ['ALL'],
    security_opt: ['no-new-privileges:true'],
    entrypoint: ['node', `${PROGRAM_DIR}/lab-firebase/server.mjs`, `${TRUST_DIR}/${SETTINGS_FILE}`],
    labels: labelsOf(FIREBASE_SERVICE),
    volumes: [{ type: 'volume', source: FIREBASE_VOLUME, target: HOME }],
    healthcheck: { test: ['CMD', 'node', '-e', LISTENING], ...HELPER_HEALTH_TIMING },
  }
  parsed.volumes = { ...parsed.volumes, [FIREBASE_VOLUME]: {} }
  if (firebase.firestore.kind === 'on') {
    const more = firestoreServices(firebase, labelsOf(FIRESTORE_SERVICE))
    Object.assign(services, more.services)
    Object.assign(parsed.volumes, more.volumes)
  }
  return JSON.stringify(parsed)
}

/**
 * Whether a recorded override runs the service that `.kovo/lab.json` asks for now: a restart runs the recorded one.
 * @param {string} override the lab record's @param {LabFirebase} firebase
 * @returns {{ kind: 'same' } | { kind: 'changed', what: string }} `what`: a sentence
 */
export function recordsFirebase(override, firebase) {
  const recorded = readOverride(override).services?.[FIREBASE_SERVICE]?.labels?.[BLOCK_LABEL]
  if (recorded === (firebase.kind === 'on' ? blockHash(firebase) : undefined)) return { kind: 'same' }
  const orRules = firebase.kind === 'on' && firebase.firestore.kind === 'on' ? `, or its rules file ${firebase.firestore.rulesFile},` : ''
  return { kind: 'changed', what: `\`firebase\` in .kovo/lab.json${orRules} changed since this lab was booted.` }
}

/**
 * The services of the lab file that turn on what the real service does not do, and why the lab does not start with them.
 * @param {LabFirebase} firebase @param {any} model the lab file's normalized model
 * @returns {{ kind: 'fine' } | { kind: 'refused', services: import('./lab-boot-result.mjs').FailedLabService[], hint: string }}
 */
export function checkFirebaseLab(firebase, model) {
  if (firebase.kind !== 'on') return { kind: 'fine' }
  /** @param {string} variable */
  const setting = variable => Object.keys(model.services).filter(name => model.services[name]?.environment?.[variable]).sort()
  /** @param {string[]} names @param {string} hint */
  const refused = (names, hint) =>
    ({ kind: /** @type {const} */ ('refused'), services: names.map(name => ({ name, healthy: false, logTail: [] })), hint })
  /** @param {string[]} names @param {string} variable */
  const subject = (names, variable) => `${names.join(', ')} ${names.length === 1 ? 'sets' : 'set'} ${variable}`
  const signIn = setting(EMULATOR_VARIABLE)
  if (signIn.length > 0)
    return refused(
      signIn,
      `${subject(signIn, EMULATOR_VARIABLE)}. With it Google's library takes tokens that ` +
        'nobody signed, which production does not, so every finding about sign-in would be wrong. Remove it, also from env files the lab ' +
        `uses: Kovo's Firebase sign-in service answers at Google's own addresses. The app's server signs in with ` +
        `GOOGLE_APPLICATION_CREDENTIALS=${SERVICE_ACCOUNT_PATH}. Then retry.`,
    )
  // Without `firestore` in the block the lab file may run Google's emulator itself (`kovo guide external-services`).
  const data = firebase.firestore.kind === 'on' ? setting(FIRESTORE_EMULATOR_VARIABLE) : []
  if (data.length === 0) return { kind: 'fine' }
  return refused(
    data,
    `${subject(data, FIRESTORE_EMULATOR_VARIABLE)}. With it Google's library sends the word \`owner\` in place of a token, which only ` +
      `Google's emulator takes for the administrator. Remove it, also from env files the lab uses: Kovo's Firestore answers at ` +
      `${FIRESTORE_HOST}, as in production. Then retry.`,
  )
}

/**
 * The ready message's entry. A host that the lab's stand-in for Google also answers for stands in the entry of that one.
 * @param {LabFirebase} firebase @param {FakeRoute[]} signInRoutes @returns {import('./lab-vendors.mjs').VendorReport[]}
 */
export function firebaseReports(firebase, signInRoutes) {
  if (firebase.kind !== 'on') return []
  const note =
    `${LABEL}: Kovo runs a strict copy of Firebase's sign-in service for the project ${firebase.projectId}; mailed links are in ` +
    `\`kovo lab mail --json\`. The key of the lab's own service account is at ${SERVICE_ACCOUNT_PATH} in every service: set ` +
    "GOOGLE_APPLICATION_CREDENTIALS to that path for the app's server. `accounts` of .kovo/lab.json are made at the lab's first start " +
    'only, and `kovo persona add --all-lab-accounts` adds them as test accounts. Kovo\'s own browser signs in there by password alone. ' +
    `Not in the lab, so untested: ${notCovered(firebase).join(', ')}${firestoreNote(firebase)}`
  const own = withFirebaseRoutes(firebase, []).filter(({ host }) => !signInRoutes.some(route => route.host === host))
  const routes = own.map(({ host, label }) => `${host} -> Kovo's ${label}`)
  return [{ vendor: 'firebase', use: 'fake', decidedBy: 'kovo', untested: notCovered(firebase), note, routes }]
}
