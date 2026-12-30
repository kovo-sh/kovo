// ID tokens, renewal tokens and session cookies. A renewal token is sealed text that says who signed in, when and how, so
// nothing about it is stored: a session ends when its sign-in time lies before the user's `validSince`. Both are whole
// seconds, as in the real service, so a sign-in within the second of the change counts as after it.
import { Refusal } from './answers.mjs'
import { isSignedBy, readJwt, signJwt } from './jwt.mjs'

/**
 * @typedef {import('./store.mjs').User} User
 * @typedef {'password' | 'custom' | 'google.com'} Provider
 * @typedef {{ localId: string, authTime: number, provider: Provider, claims: Record<string, unknown> }} Session `claims`:
 *   those of the custom token it began with
 */

/** How long the real service's ID tokens last. */
const ID_TOKEN_SECONDS = 3600
/** How far the real service lets clocks differ: 290 s past the end it still takes a token, 310 s past it no more. */
export const CLOCK_SECONDS = 300
/** The bounds of a session cookie's length as recorded; the upper one is also its length when none is asked for. */
const COOKIE_SECONDS = { min: 300, max: 1_209_600 }

/** @param {{ keys: import('./keys.mjs').LabKeys, store: import('./store.mjs').Store, now: () => number }} lab */
export function createSessions({ keys, store, now }) {
  const seconds = () => Math.floor(now() / 1000)
  const issuer = `https://securetoken.google.com/${keys.project}`

  /** @param {User} user @param {Session} session */
  function idTokenFor(user, session) {
    const iat = seconds()
    const identities = {
      ...(user.google === null ? {} : { 'google.com': [user.google.sub] }),
      ...(user.email === null ? {} : { email: [user.email] }),
    }
    // The service's own values come last: a claim named `email` or `user_id` never changes them.
    const claims = {
      ...JSON.parse(user.claims ?? '{}'),
      ...session.claims,
      // Nobody asked for the token of an account whose name was emptied, or that has a picture: neither gets a claim.
      ...(user.displayName ? { name: user.displayName } : {}),
      iss: issuer,
      aud: keys.project,
      auth_time: session.authTime,
      user_id: user.localId,
      sub: user.localId,
      iat,
      exp: iat + ID_TOKEN_SECONDS,
      ...(user.email === null ? {} : { email: user.email, email_verified: user.emailVerified }),
      firebase: { identities, sign_in_provider: session.provider },
    }
    return signJwt({ kid: keys.idTokens.id, typ: 'JWT' }, claims, keys.idTokens.privateKey)
  }

  /** The account of a session, unless either has ended. @param {string} localId @param {number} authTime */
  function accountOf(localId, authTime) {
    const user = store.user(localId)
    if (user === null) throw new Refusal('USER_NOT_FOUND')
    if (user.disabled) throw new Refusal('USER_DISABLED')
    if (authTime < user.validSince) throw new Refusal('TOKEN_EXPIRED')
    return user
  }

  /** @param {string} token @returns {{ user: User, claims: Record<string, any> }} */
  function readIdToken(token) {
    const jwt = readJwt(token)
    if (
      jwt === null ||
      jwt.header.kid !== keys.idTokens.id ||
      !isSignedBy(jwt, keys.idTokens.publicKey) ||
      jwt.claims.iss !== issuer ||
      jwt.claims.aud !== keys.project ||
      !(seconds() < jwt.claims.exp + CLOCK_SECONDS)
    )
      throw new Refusal('INVALID_ID_TOKEN')
    return { user: accountOf(jwt.claims.sub, jwt.claims.auth_time), claims: jwt.claims }
  }

  return {
    /**
     * Begin a session. The caller stores the user this gives back.
     * @param {User} user @param {Provider} provider @param {Record<string, unknown>} [claims]
     */
    begin(user, provider, claims = {}) {
      const at = now()
      /** @type {Session} */
      const session = { localId: user.localId, authTime: Math.floor(at / 1000), provider, claims }
      const signedIn = { ...user, lastLoginAt: at, lastRefreshAt: at }
      const idToken = idTokenFor(signedIn, session)
      return { user: signedIn, tokens: { idToken, refreshToken: keys.seal('renewal', session), expiresIn: String(ID_TOKEN_SECONDS) } }
    },

    readIdToken,

    /** `POST /v1/token`. @param {URLSearchParams} form */
    renew(form) {
      const grantType = form.get('grant_type')
      if (!grantType) throw new Refusal('MISSING_GRANT_TYPE')
      if (grantType !== 'refresh_token') throw new Refusal('INVALID_GRANT_TYPE')
      const refreshToken = form.get('refresh_token')
      if (!refreshToken) throw new Refusal('MISSING_REFRESH_TOKEN')
      /** @type {Session | null} */
      const session = keys.unseal('renewal', refreshToken)
      if (session === null) throw new Refusal('INVALID_REFRESH_TOKEN')
      const user = store.put({ ...accountOf(session.localId, session.authTime), lastRefreshAt: now() })
      const idToken = idTokenFor(user, session)
      return {
        access_token: idToken,
        expires_in: String(ID_TOKEN_SECONDS),
        token_type: 'Bearer',
        refresh_token: refreshToken,
        id_token: idToken,
        user_id: user.localId,
        project_id: keys.projectNumber,
      }
    },

    /** @param {string} idToken @param {number} [length] in seconds */
    sessionCookie(idToken, length = COOKIE_SECONDS.max) {
      if (length < COOKIE_SECONDS.min || length > COOKIE_SECONDS.max) throw new Refusal('INVALID_DURATION')
      const iat = seconds()
      const claims = { ...readIdToken(idToken).claims, iss: `https://session.firebase.google.com/${keys.project}`, iat, exp: iat + length }
      return signJwt({ kid: keys.cookies.id }, claims, keys.cookies.privateKey)
    },
  }
}

/** @typedef {ReturnType<typeof createSessions>} Sessions */
