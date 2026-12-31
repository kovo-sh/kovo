// The names of the lab's Firebase services (`lab-firebase.mjs`) that other parts of the lab need too. Imports nothing.

/** The service, and what a lab file may not call anything of its own. */
export const FIREBASE_SERVICE = 'kovo-firebase'
/** Its data: the lab's keys and accounts, and in a folder apart what the app's server gets. */
export const FIREBASE_VOLUME = 'kovo-firebase-data'
/** Where every service of the lab file finds the lab's service account key. */
export const SERVICE_ACCOUNT_PATH = '/etc/kovo-firebase/service-account.json'
/** Kovo's Firestore server (`lab-firestore.mjs`), and Google's emulator behind it (`lab-firestore-emulator.mjs`). */
export const FIRESTORE_SERVICE = 'kovo-firestore'
export const FIRESTORE_EMULATOR_SERVICE = 'kovo-firestore-emulator'
/** What `labAlias` makes the name of a lab's Firestore from, which no other lab has, and the port that takes plain calls there. */
export const FIRESTORE_NAME = 'firestore'
export const FIRESTORE_PLAIN_PORT = 8080
/** The volume with the emulator's file, one for all labs. */
export const FIRESTORE_EMULATOR_VOLUME = 'kovo-firestore-emulator'
/** What the lab's Firestore saved (`lab-firestore-save.mjs`), a volume of each lab. */
export const FIRESTORE_DATA_VOLUME = 'kovo-firestore-data'
/** On a volume that all labs of an engine share: it names no lab, and only this label tells an uninstall what it is. */
export const SHARED_LABEL = 'dev.kovo.shared'
