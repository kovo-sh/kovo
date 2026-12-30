// Who asks: the one place that decides it, for every call. A token is read by the sign-in service's own reader
// (`lab-firebase/keys.mjs`). Whether its user was disabled, deleted or signed out since does not count: the real service takes a
// token until its end.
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

/** @param {import('./refusals.mjs').Refusal} refusal @returns {Who} */
const refused = refusal => ({ kind: 'refused', by: 'firestore', refusal })
/** @param {import('./refusals.mjs').Refusal} refusal @returns {Who} */
const refusedAtOnce = refusal => ({ kind: 'refused', by: 'front', refusal })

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
      const access = keys.readAccessToken(token, 'firestore', now())
      if (access === 'refused') return refusedAtOnce(wrongCredential())
      return access === 'opens' ? { kind: 'administrator' } : refusedAtOnce(scopeMissing())
    }
    default:
      throw new Error(`unexpected token ${JSON.stringify(idToken)}`)
  }
}
