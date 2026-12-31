// Sign-in with Google's identity: takes an ID token of the one issuer the lab names, checked with the keys that issuer
// publishes, made for the app's client ID. Codes and access tokens of Google are refused: the record shows no accepted one.
import { createHash, createPublicKey, randomBytes } from 'node:crypto'
import { isObject, isSignedBy, readJwt } from '../lab-sign-in/jwt.mjs'
import { Refusal } from './answers.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'

/** @typedef {{ sub: string, email: string, emailVerified: boolean, displayName: string | null }} GoogleIdentity */

/** @param {string} detail */
const refused = detail => new Refusal('INVALID_IDP_RESPONSE', { detail })

/** @param {string} address */
async function getJson(address) {
  const answer = await fetch(address, { redirect: 'error' })
  const body = answer.ok ? await answer.json() : null
  if (!isObject(body)) throw new Error(`${address} answered ${answer.status} without a JSON object`)
  return body
}

/** @param {{ google: import('./settings.mjs').GoogleSettings, now: () => number, log: (line: string) => void }} lab */
export function createGoogle({ google: { issuer, clientId }, now, log }) {
  /** What the issuer says about itself. @param {string} name @returns {Promise<string>} */
  async function published(name) {
    const about = await getJson(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`)
    const value = about[name]
    if (about.issuer !== issuer || typeof value !== 'string') throw new Error(`the issuer publishes no ${name} under its own name`)
    return value
  }

  /** @template T @param {() => Promise<T>} ask */
  async function fromIssuer(ask) {
    try {
      return await ask()
    } catch (error) {
      log(`lab-firebase google=unreachable cause=${JSON.stringify(error instanceof Error ? error.message : String(error))}`)
      throw refused('The identity provider could not be asked.')
    }
  }

  /** @param {unknown} kid */
  async function issuerKey(kid) {
    const { keys } = await getJson(await published('jwks_uri'))
    const jwk = Array.isArray(keys) ? keys.find(key => isObject(key) && key.kid === kid && key.kty === 'RSA') : undefined
    return jwk === undefined ? null : createPublicKey({ key: jwk, format: 'jwk' })
  }

  return {
    /** @param {string} idToken @param {string | null} nonce as the app made it @returns {Promise<GoogleIdentity>} */
    async identityOf(idToken, nonce) {
      const jwt = readJwt(idToken)
      if (jwt === null) throw refused('Unable to parse Google id_token')
      const unverified = refused('Unable to verify the ID Token signature.')
      if (jwt.header.alg !== 'RS256' || typeof jwt.header.kid !== 'string') throw unverified
      const key = await fromIssuer(() => issuerKey(jwt.header.kid))
      if (key === null || !isSignedBy(jwt, key)) throw unverified
      const { iss, aud, exp, iat, sub, email, email_verified: emailVerified, name, nonce: nonceHash } = jwt.claims
      if (iss !== issuer || aud !== clientId) throw refused('The ID Token was not made for this project.')
      const at = now() / 1000
      if (!(Number.isSafeInteger(exp) && Number.isSafeInteger(iat) && at < exp && iat <= at + CLOCK_SECONDS))
        throw refused('The ID Token is not valid at this time.')
      const expectedNonce = nonce === null ? undefined : createHash('sha256').update(nonce).digest('hex')
      if (nonceHash !== expectedNonce) throw new Refusal('MISSING_OR_INVALID_NONCE')
      if (typeof sub !== 'string' || sub === '' || typeof email !== 'string') throw refused('The ID Token names no user.')
      return { sub, email, emailVerified: emailVerified === true, displayName: typeof name === 'string' && name !== '' ? name : null }
    },

    /** The address of the sign-in window. @param {string} continueUri */
    async windowAddress(continueUri) {
      const address = new URL(await fromIssuer(() => published('authorization_endpoint')))
      const query = { response_type: 'code', client_id: clientId, redirect_uri: continueUri, scope: 'openid email profile' }
      for (const [name, value] of Object.entries(query)) address.searchParams.set(name, value)
      address.searchParams.set('state', randomBytes(24).toString('base64url'))
      return address.href
    },
  }
}

/** @typedef {ReturnType<typeof createGoogle>} Google */
