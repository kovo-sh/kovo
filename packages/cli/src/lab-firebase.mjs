// The Firebase sign-in service Kovo runs in a lab whose app signs its users in with Firebase (`firebase` in `.kovo/lab.json`,
// `lab-firebase-config.mjs`): the entry of `lab-sign-in-services.mjs`, which says how such a service runs.
//
//   service    `kovo-firebase`, with `assets/lab-firebase/`. Its keys and accounts are in its volume, one folder per project id
//   addresses  Firebase's own hosts, the app's `authDomain`, where mailed links lead, and three hosts it shares with the
//              lab's stand-in for Google (`assets/lab-firebase/hosts.mjs`): it takes those and hands on what is not its own
//   mail       to the lab's mail catcher
//   server     the app's own server signs in as the lab's service account, whose key every service of the lab file finds
//              read-only at {@link SERVICE_ACCOUNT_PATH}. The user's own key has no part in it
//   data       with `firestore` in the block the lab has a Firestore too (`lab-firestore.mjs`)
import { posix } from 'node:path'
import { GOOGLE_SIGN_IN_HOST, OWN_HOSTS, SHARED_HOSTS } from '../assets/lab-firebase/hosts.mjs'
import { parseSettings } from '../assets/lab-firebase/settings.mjs'
import { FIRESTORE_HOST } from '../assets/lab-firestore/names.mjs'
import { labDnsNames } from './lab-compose-policy.mjs'
import { LAB_EXT_PIPES, LAB_EXT_SERVICE } from './lab-ext.mjs'
import { labFirebaseAccounts, readLabFirebase } from './lab-firebase-config.mjs'
import {
  FIREBASE_SERVICE, FIREBASE_VOLUME, FIRESTORE_DATA_VOLUME, FIRESTORE_EMULATOR_SERVICE, FIRESTORE_EMULATOR_VOLUME, FIRESTORE_NAME,
  FIRESTORE_SERVICE, SERVICE_ACCOUNT_PATH,
} from './lab-firebase-names.mjs'
import { getFirestoreEmulator } from './lab-firestore-emulator.mjs'
import {
  FIRESTORE_EMULATOR_VARIABLE, FIRESTORE_NOT_COVERED, firestoreFiles, firestoreNote, firestoreServices, rulesRefusal,
} from './lab-firestore.mjs'

/**
 * @typedef {import('./lab-firebase-config.mjs').FirebaseOn} FirebaseOn
 * @typedef {import('./lab-vendors.mjs').FakeRoute} FakeRoute
 */

const LABEL = 'Firebase sign-in'
/** The folder of the volume that the app's services get, and nothing else of it. */
const APP_FOLDER = 'app'
/** What of Firebase the lab leaves out. */
const NOT_COVERED = Object.freeze([
  'sign-in with Google through Firebase', 'phone sign-in', 'other sign-in providers', 'multi-factor sign-in', 'App Check', 'Firestore',
  'Realtime Database', 'Storage', 'Functions',
])
/** @param {FirebaseOn} firebase @param {import('./lab-sign-in-services.mjs').LabGatewayOf} gatewayOf */
const notCovered = ({ firestore }, gatewayOf) =>
  firestore.kind === 'on'
    ? [
        ...NOT_COVERED.filter(what => what !== 'Firestore'), ...FIRESTORE_NOT_COVERED,
        ...(gatewayOf === 'none' ? [] : ['Firestore: by requests of a scan']),
      ]
    : [...NOT_COVERED]
const EMULATOR_VARIABLE = 'FIREBASE_AUTH_EMULATOR_HOST'

/** @param {FirebaseOn} firebase @param {FakeRoute[]} signInRoutes @returns {FakeRoute[]} */
function routes({ authDomain, firestore }, signInRoutes) {
  const own = [...OWN_HOSTS, ...SHARED_HOSTS, authDomain].map(host => {
    const standIn = host === GOOGLE_SIGN_IN_HOST ? signInRoutes.find(route => route.host === host) : undefined
    // Only the app's server asks Firebase there. To Kovo's browsers it stays the sign-in page of the stand-in, which gets no password.
    return { vendor: 'firebase', label: LABEL, ...standIn, host, composeService: FIREBASE_SERVICE }
  })
  // Like the other hosts one of Firebase's to Kovo's browsers: the one that signs in may read there, and no other gets anything.
  const data = { vendor: 'firebase', label: 'Firestore', host: FIRESTORE_HOST, composeService: FIRESTORE_SERVICE }
  return firestore.kind === 'on' ? [...own, data] : own
}

/**
 * @param {FirebaseOn} firebase
 * @param {import('./lab-sign-in-services.mjs').ServicePlace} place `signIn`: the lab's stand-in for Google's own sign-in
 */
function settings(firebase, { appHosts, signIn, home, listen }) {
  const kovoExt = socket => ({ host: LAB_EXT_SERVICE, port: LAB_EXT_PIPES.find(pipe => pipe.socket === socket)?.port })
  const { projectId, webKey, authDomain, signInMethods, hideAddresses, accounts } = firebase
  const written = {
    project: projectId, webKey, authDomain, signInMethods, hideAddresses, accounts,
    // Another project id starts anew, beside the accounts of the one before.
    dataDir: `${home}/projects/${projectId}`,
    accountFile: `${home}/${APP_FOLDER}/${posix.basename(SERVICE_ACCOUNT_PATH)}`,
    listen,
    allowedDomains: [...new Set(['localhost', authDomain, `${projectId}.firebaseapp.com`, `${projectId}.web.app`, ...appHosts])],
    smtp: kovoExt('smtp.sock'),
    google: null,
    googleStandIn: signIn.kind === 'on' ? kovoExt('oidc.sock') : null,
  }
  parseSettings(written)
  return written
}

/**
 * The lab's Firestore, with the emulator behind it.
 * @param {FirebaseOn} firebase @returns {import('./lab-sign-in-services.mjs').Beside[]}
 */
function beside(firebase) {
  if (firebase.firestore.kind !== 'on') return []
  return [{
    service: FIRESTORE_SERVICE,
    files: leaf => firestoreFiles(firebase, leaf),
    // The emulator is there to be stopped after the app: it saves its data when it stops, and the app may write until it ends.
    waitedFor: { [FIRESTORE_SERVICE]: { condition: 'service_healthy' }, [FIRESTORE_EMULATOR_SERVICE]: { condition: 'service_started' } },
    containers: (labels, lab) => firestoreServices(firebase, labels, lab),
  }]
}

/** @type {import('./lab-sign-in-services.mjs').OwnContainer['mistake']} */
function rulesMistake(logTail, { again, retry }) {
  const mistake = rulesRefusal(logTail)
  if (mistake === null) return null
  return `The lab's Firestore did not start${again}, because the app's security rules have a mistake: ${mistake}. ` +
    `Google refuses such a file too. If the file is a copy of what production has, save that text again; else fix it, ${retry}.`
}

const FIRESTORE = Object.freeze({
  ports: [], what: 'the Firestore it runs', turnOn: '`firebase.firestore` in .kovo/lab.json if the app needs Firestore',
})
/** What {@link beside} may add. */
const MORE = Object.freeze({
  containers: [
    // The server waits for the emulator and ends with it.
    { ...FIRESTORE, name: FIRESTORE_SERVICE, failing: "Kovo's Firestore", endsWith: FIRESTORE_EMULATOR_SERVICE, mistake: rulesMistake },
    {
      ...FIRESTORE, name: FIRESTORE_EMULATOR_SERVICE, failing: "Google's Firestore emulator, which Kovo runs", endsWith: null, mistake: null,
    },
  ],
  volumes: [
    { name: FIRESTORE_EMULATOR_VOLUME, what: "Google's Firestore emulator" },
    { name: FIRESTORE_DATA_VOLUME, what: 'the saved data of its Firestore' },
  ],
})

/**
 * The services of the lab file that turn on what the real service does not do, or that have the name of the lab's Firestore, and why the
 * lab does not start with them. @param {FirebaseOn} firebase @param {any} model the lab file's normalized model
 * @param {import('./lab-sign-in-services.mjs').LabNames['aliasOf']} aliasOf
 * @returns {import('./lab-sign-in-services.mjs').LabFit}
 */
function refuses(firebase, model, aliasOf) {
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
  if (firebase.firestore.kind !== 'on') return { kind: 'fine' }
  // Where an account's token goes, nothing else of the lab may answer.
  const alias = aliasOf(FIRESTORE_NAME)
  const sharing = Object.keys(model.services).sort()
    .filter(name => aliasOf(name) === alias || labDnsNames(name, model.services[name] ?? {}).some(({ dns }) => dns.toLowerCase() === alias))
  if (sharing.length > 0)
    return refused(
      sharing,
      `${sharing.join(', ')} would answer as ${alias}, where Kovo's own Firestore answers in this lab (\`firebase.firestore\` in ` +
        '.kovo/lab.json). Remove the service if it is a Firestore emulator, or give it another name, then retry.',
    )
  const data = setting(FIRESTORE_EMULATOR_VARIABLE)
  if (data.length === 0) return { kind: 'fine' }
  return refused(
    data,
    `${subject(data, FIRESTORE_EMULATOR_VARIABLE)}. With it Google's library sends the word \`owner\` in place of a token, which only ` +
      `Google's emulator takes for the administrator. Remove it, also from env files the lab uses: Kovo's Firestore answers at ` +
      `${FIRESTORE_HOST}, as in production. Then retry.`,
  )
}

/** @type {import('./lab-sign-in-services.mjs').SignInService<FirebaseOn>['report']} */
function report(firebase, _form, gatewayOf) {
  const untested = notCovered(firebase, gatewayOf)
  const note =
    `${LABEL}: Kovo runs a strict copy of Firebase's sign-in service for the project ${firebase.projectId}; mailed links are in ` +
    `\`kovo lab mail --json\`. The key of the lab's own service account is at ${SERVICE_ACCOUNT_PATH} in every service: set ` +
    "GOOGLE_APPLICATION_CREDENTIALS to that path for the app's server. `accounts` of .kovo/lab.json are made at the lab's first start " +
    'only, and `kovo persona add --all-lab-accounts` adds them as test accounts. Kovo\'s own browser signs in there by password alone. ' +
    `Not in the lab, so untested: ${untested.join(', ')}${firestoreNote(firebase, gatewayOf)}`
  return { untested, note }
}

/** @type {import('./lab-sign-in-services.mjs').SignInService<FirebaseOn>} */
export const FIREBASE = Object.freeze({
  name: 'firebase',
  label: LABEL,
  product: 'Firebase',
  read: readLabFirebase,
  alsoReads: ({ firestore }) => (firestore.kind === 'on' ? [{ what: `its rules file ${firestore.rulesFile}`, text: firestore.rules }] : []),
  // Its own are in its volume, and the web key is the app's.
  makeKeys: () => {},
  service: FIREBASE_SERVICE,
  ports: [],
  volume: FIREBASE_VOLUME,
  download: ({ firestore }) => (firestore.kind === 'on' ? { what: "Google's Firestore emulator", get: getFirestoreEmulator } : null),
  container: () => ({ before: [], service: {}, volumes: {} }),
  mistake: null,
  program: ['lab-firebase', 'lab-sign-in', 'emulate-compat/resend/smtp.mjs'],
  settings,
  routes,
  appFolders: [{ folder: APP_FOLDER, at: posix.dirname(SERVICE_ACCOUNT_PATH) }],
  beside,
  more: MORE,
  signInVia: () => 'form',
  accountsAt: 'firebase.accounts',
  accounts: labFirebaseAccounts,
  refuses,
  events: () => null,
  report,
  warnings: () => [],
})

/**
 * The Firestore among the lab's services, which a boot and a restart look after by themselves (`lab-firestore.mjs`).
 * @param {import('./lab-sign-in-services.mjs').ServiceOn[]} services
 * @returns {{ kind: 'off' } | { kind: 'on', projectId: string }} `projectId`: the app's, in Firebase
 */
export function labFirestore(services) {
  /** @type {FirebaseOn | undefined} */
  const firebase = services.find(({ entry }) => entry === FIREBASE)?.on
  return firebase?.firestore.kind === 'on' ? { kind: 'on', projectId: firebase.projectId } : { kind: 'off' }
}
