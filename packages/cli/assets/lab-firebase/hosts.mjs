// The hosts of Google this service answers for. The CLI leads them here (`lab-firebase-config.mjs`), beside the project's
// own `authDomain`.

/** Whatever is asked there, it is asked of this service. */
export const OWN_HOSTS = Object.freeze(['identitytoolkit.googleapis.com', 'securetoken.googleapis.com'])
/** Google's own sign-in answers here too. A lab may have a stand-in for that: it gets every request that is not this service's. */
export const SHARED_HOSTS = Object.freeze(['oauth2.googleapis.com', 'www.googleapis.com'])
