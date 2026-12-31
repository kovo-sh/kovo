// Who asks: the one place that decides it, for every call. A token is read by the sign-in service's own reader
// (`lab-firebase/keys.mjs`). The administrator shows an access token, or one that the app's library signed itself with the key of the
// service account, as Google's libraries for servers do. Whether the user of a token was disabled, deleted or signed out since does not
// count: the real service takes a token until its end.
import { FIRESTORE_HOST } from './names.mjs'
import { notAllowed, scopeMissing, tokenRanOut, wrongCredential } from './refusals.mjs'

/**
 * @typedef {{ kind: 'visitor' } | { kind: 'user', claims: Record<string, any> } | { kind: 'administrator' }} Asker
 * @typedef {Asker | { kind: 'refused', by: 'front' | 'firestore', refusal: import('./refusals.mjs').Refusal }} Who `by`: a plain call
 *   ends either way. A channel is refused by Google's front at once, and by Firestore itself only when something is asked in it
 * @typedef {{ authorization: string[], inAddress: boolean }} Given `authorization`: every such header; `inAddress`: a token stands in
 *   the address, which is refused whatever it is
 */

/** The real service took a token 5 seconds after its end and refused it 4 minutes after; between the two nobody asked. */
export const TAKEN_AFTER_ITS_END_SECONDS = 5

/** What a self-made token names as the service it is for, unless it names scopes. */
const FIRESTORE_ADDRESS = `https://${FIRESTORE_HOST}/`
/** The longest a self-made token may last: the real service refused one for two hours. */
const SELF_MADE_SECONDS = 3600

/**
 * Every `authorization` of a request. The usual headers of HTTP/2 keep one of two without a word. @param {import('./server.mjs').Req} req
 */
export const authorizationsOf = ({ rawHeaders }) =>
  rawHeaders.filter((_, i) => i % 2 === 1 && rawHeaders[i - 1].toLowerCase() === 'authorization')

/** @param {import('./refusals.mjs').Refusal} refusal @returns {Who} */
const refused = refusal => ({ kind: 'refused', by: 'firestore', refusal })
/** @param {import('./refusals.mjs').Refusal} refusal @returns {Who} */
const refusedAtOnce = refusal => ({ kind: 'refused', by: 'front', refusal })

/**
 * Who shows a token that the service account signed itself. Three things are not recorded: how many seconds after its end, or before its
 * start, one is still taken (here as many as an ID token); what one with scopes for another service gets (here what an access token
 * gets there); and one with both an address and scopes (here both have to be right).
 * @param {{ keys: import('../lab-firebase/keys.mjs').LabKeys, now: () => number }} lab @param {Record<string, any>} claims @returns {Who}
 */
function accountItself({ keys, now }, { iat, exp, aud, scope }) {
  const at = Math.floor(now() / 1000)
  const isInTime =
    Number.isSafeInteger(iat) && Number.isSafeInteger(exp) && exp - iat <= SELF_MADE_SECONDS &&
    iat - TAKEN_AFTER_ITS_END_SECONDS <= at && at <= exp + TAKEN_AFTER_ITS_END_SECONDS
  const isForUs = aud === undefined ? typeof scope === 'string' : aud === FIRESTORE_ADDRESS
  if (!isInTime || !isForUs) return refusedAtOnce(wrongCredential())
  const isWideEnough = scope === undefined || keys.scopesOpen(String(scope).split(' '), 'firestore')
  return isWideEnough ? { kind: 'administrator' } : refusedAtOnce(scopeMissing())
}

/**
 * @param {{ keys: import('../lab-firebase/keys.mjs').LabKeys, now: () => number }} lab
 * @param {Given} given @returns {Who}
 */
export function whoAsks({ keys, now }, { authorization, inAddress }) {
  if (inAddress) return refused(notAllowed())
  if (authorization.length === 0) return { kind: 'visitor' }
  // Two of these headers are one value with a comma (RFC 9110 5.3), and that is no token.
  const token = /^Bearer (.+)$/.exec(authorization.join(', '))?.[1]
  if (token === undefined) return refused(notAllowed())
  const idToken = keys.readIdToken(token)
  switch (idToken.kind) {
    case 'forged':
      return refused(notAllowed())
    case 'genuine': {
      const { claims } = idToken
      const isInTime = Math.floor(now() / 1000) <= claims.exp + TAKEN_AFTER_ITS_END_SECONDS
      return isInTime ? { kind: 'user', claims } : refused(tokenRanOut())
    }
    case 'other': {
      const selfMade = keys.readAccountToken(token)
      if (selfMade !== null) return accountItself({ keys, now }, selfMade)
      const access = keys.readAccessToken(token, 'firestore', now())
      if (access === 'refused') return refusedAtOnce(wrongCredential())
      return access === 'opens' ? { kind: 'administrator' } : refusedAtOnce(scopeMissing())
    }
    default:
      throw new Error(`unexpected token ${JSON.stringify(idToken)}`)
  }
}
