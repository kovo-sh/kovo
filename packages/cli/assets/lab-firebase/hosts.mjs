// The hosts of Google this service answers for. The CLI leads them here (`lab-firebase-config.mjs`), beside the project's
// own `authDomain`.

/** Whatever is asked there, it is asked of this service. */
export const OWN_HOSTS = Object.freeze([
  'identitytoolkit.googleapis.com', 'securetoken.googleapis.com', 'securetoken.google.com', 'iamcredentials.googleapis.com',
])
/** Where people sign in with Google. In a lab with a stand-in for that it stays the stand-in's for every browser. */
export const GOOGLE_SIGN_IN_HOST = 'accounts.google.com'
/** Google's own sign-in answers here too. A lab may have a stand-in for that: it gets every request that is not this service's. */
export const SHARED_HOSTS = Object.freeze(['oauth2.googleapis.com', 'www.googleapis.com', GOOGLE_SIGN_IN_HOST])
