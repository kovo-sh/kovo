// The names of the lab's Firebase sign-in service (`lab-firebase.mjs`) that other parts of the lab need too. Imports nothing.

/** The service, and what a lab file may not call anything of its own. */
export const FIREBASE_SERVICE = 'kovo-firebase'
/** Its data: the lab's keys and accounts, and in a folder apart what the app's server gets. */
export const FIREBASE_VOLUME = 'kovo-firebase-data'
/** Where every service of the lab file finds the lab's service account key. */
export const SERVICE_ACCOUNT_PATH = '/etc/kovo-firebase/service-account.json'
