// The app's side of a sign-in: `/user_management/authenticate` takes a code or a renewal token and gives an access token, and
// `/user_management/sessions/logout` ends the session. The grants of the app's own forms are in `password.mjs`, `codes.mjs` and
// `steps.mjs`: each says who signed in, and the session is made here. What is allowed and refused, and in which order, is in the table of
// `tests/helpers/lab-workos-questions.mjs`. No refusal repeats what was sent.
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto'
import { certificateOf, keyId } from '../lab-sign-in/certificate.mjs'
import { isObject, signJwt } from '../lab-sign-in/jwt.mjs'
import { redirectTo, refusalPage } from './page.mjs'
import { isSameText, newNumber, newSecret } from './store.mjs'

/** How long a code is good. */
export const CODE_MS = 600_000
/** How long WorkOS's access tokens last when nobody sets another time. */
const ACCESS_TOKEN_SECONDS = 300
/** How long a replaced renewal token stays good after the one in its place was first used. */
const REPLACED_MS = 30_000

/** Every grant WorkOS lists for this call, in its order. The first and the third are this module's. */
const GRANTS = [
  'authorization_code',
  'password',
  'refresh_token',
  'urn:workos:oauth:grant-type:magic-auth:code',
  'urn:workos:oauth:grant-type:email-verification:code',
  'urn:workos:oauth:grant-type:mfa-totp',
  'urn:workos:oauth:grant-type:organization-selection',
  'urn:workos:oauth:grant-type:radar-email-challenge:code',
  'urn:workos:oauth:grant-type:radar-sms-challenge:code',
  'urn:workos:oauth:grant-type:email-completion',
  'urn:ietf:params:oauth:grant-type:device_code',
]

/** A refusal: thrown by a call, sent by the server. */
export class Refusal extends Error {
  /** @param {number} status @param {string} code the word for the log @param {object} body */
  constructor(status, code, body) {
    super(code)
    this.status = status
    this.code = code
    this.body = body
  }
}
/** In the form of RFC 6749 5.2. @param {string} error @param {string} description */
export const refused = (error, description) => new Refusal(400, error, { error, error_description: description })
const wrongGrant = (/** @type {string} */ description) => refused('invalid_grant', description)
/** @param {number} status @param {string} code @param {string} message @param {object} [more] */
export const failed = (status, code, message, more = {}) => new Refusal(status, code, { message, code, ...more })
/** @param {string} code @param {string} message */
export const wrongField = (code, message) =>
  failed(422, 'invalid_request_parameters', 'Validation failed', { errors: [{ code, message }] })

/** The key of the lab, which every call of the app's server brings. @param {string} apiKey @param {string} authorization */
export function assertKey(apiKey, authorization) {
  if (!isSameText(/^Bearer (.+)$/i.exec(authorization)?.[1], apiKey)) throw failed(401, 'unauthorized', 'Unauthorized')
}

const titleOf = (/** @type {string} */ name) =>
  name
    .split('_')
    .map(word => word[0].toUpperCase() + word.slice(1))
    .join(' ')

/**
 * A field that may be left out, but is a text that says something when it is there.
 * @param {Record<string, unknown>} asked @param {string} name
 */
export function optional(asked, name) {
  const value = asked[name] ?? null
  const title = titleOf(name)
  if (value !== null && typeof value !== 'string') throw wrongField(`${name}_string_required`, `${title} must be a string.`)
  if (value === '') throw wrongField(`${name}_string_required`, `${title} must be a non-empty string.`)
  return value
}

/** A field that has to be there. @param {Record<string, unknown>} asked @param {string} name */
export function required(asked, name) {
  const value = optional(asked, name)
  if (value === null) throw wrongField(`${name}_string_required`, `${titleOf(name)} must be a non-empty string.`)
  return value
}

/** @param {string} body @param {string} contentType @returns {Record<string, unknown>} */
export function fieldsOf(body, contentType) {
  if (!contentType.toLowerCase().includes('application/json')) return Object.fromEntries(new URLSearchParams(body))
  try {
    const value = JSON.parse(body)
    return isObject(value) ? value : {}
  } catch {
    throw failed(400, 'invalid_request_body', 'Problems parsing JSON')
  }
}

/** @param {number} at */
export const timeText = at => new Date(at).toISOString()

/** @param {import('./store.mjs').Account} account */
export const userOf = ({ id, email, name, firstName, lastName, metadata, locale, lastSignInAt, ...own }) => ({
  object: 'user',
  id,
  email,
  email_verified: own.emailVerified,
  name: name ?? ([firstName, lastName].filter(Boolean).join(' ') || null),
  first_name: firstName,
  last_name: lastName,
  profile_picture_url: null,
  external_id: own.externalId,
  metadata,
  locale,
  last_sign_in_at: lastSignInAt === null ? null : timeText(lastSignInAt),
  created_at: timeText(own.createdAt),
  updated_at: timeText(own.updatedAt),
})

/**
 * @typedef {{ userId: string, organizationId: string | null, method: import('./store.mjs').Method,
 *   spend: (draft: import('./store.mjs').Data) => void }} Proven who may have a session, and what of the proof is used up with it
 * @typedef {Record<string, (asked: Record<string, unknown>) => Proven>} Grants by the name of the grant; one that proves nothing throws a
 *   {@link Refusal}
 */

/**
 * @param {{ settings: import('./settings.mjs').Settings, store: import('./store.mjs').Store, now: () => number, grants: Grants }} lab
 *   `grants`: those of the app's own forms
 */
export function createSessions({ settings, store, now, grants }) {
  const { clientId } = settings
  const origin = `https://${settings.host}`
  const issuer = `${origin}/user_management/${clientId}`
  const privateKey = createPrivateKey(store.data().signingKey)
  const kid = keyId(privateKey)
  const certificate = Buffer.from(certificateOf(privateKey, settings.host).replace(/-----[^-]+-----|\s/g, ''), 'base64')
  const { n, e } = createPublicKey(privateKey).export({ format: 'jwk' })
  /** With everything WorkOS's API description promises for a key, its name `alg` and the certificate included. */
  const publicKey = {
    ...{ alg: 'RS256', kty: 'RSA', use: 'sig', kid, n, e },
    x5c: [certificate.toString('base64')],
    'x5t#S256': createHash('sha256').update(certificate).digest('base64url'),
  }

  /**
   * Whose code or session it is. Null: it is good for nothing any more, because the account or its place in the organization is
   * gone, or because it was made for another client.
   * @param {import('./store.mjs').SignedIn} signedIn
   */
  function holderOf({ clientId: madeFor, userId, organizationId }) {
    const account = store.data().accounts.find(({ id }) => id === userId)
    if (madeFor !== clientId || account === undefined) return null
    const membership = organizationId === null ? null : store.activeMembership(userId, organizationId)
    return organizationId !== null && membership === null ? null : { account, membership }
  }

  /** @param {import('./store.mjs').Session} session */
  function answerFor(session) {
    const holder = holderOf(session)
    if (holder === null) throw new Error('a session of nobody was to be answered')
    const { account, membership } = holder
    const inOrganization =
      membership === null
        ? {}
        : {
            org_id: membership.organizationId,
            role: membership.role,
            roles: [membership.role],
            permissions: settings.roles.find(({ slug }) => slug === membership.role)?.permissions ?? [],
          }
    const iat = Math.floor(now() / 1000)
    const claims = {
      iss: issuer,
      sub: account.id,
      client_id: clientId,
      sid: session.id,
      jti: newNumber(),
      ...inOrganization,
      auth_time: Math.floor(session.signedInAt / 1000),
      iat,
      exp: iat + ACCESS_TOKEN_SECONDS,
    }
    return {
      user: userOf(account),
      organization_id: session.organizationId,
      access_token: signJwt({ typ: 'JWT', kid }, claims, privateKey),
      refresh_token: session.renewalTokens.at(-1)?.token,
      authentication_method: session.method,
    }
  }

  /** @param {unknown} code */
  const openCode = code => store.data().codes.find(open => open.code === code)

  /**
   * Whether the verifier shows that the code belongs to who sends it. Without a challenge none may come.
   * @param {Record<string, unknown>} asked
   */
  function isVerified({ code, code_verifier: verifier }) {
    const challenge = openCode(code)?.codeChallenge ?? null
    if (challenge === null && !verifier) return false
    const given = typeof verifier === 'string' ? createHash('sha256').update(verifier).digest('base64url') : null
    if (challenge === null || !isSameText(given, challenge)) throw wrongGrant('Invalid code verifier.')
    return true
  }

  /** A new session, and the use of its proof with it. @param {Proven & { signedInAt: number }} proven */
  function begin({ userId, organizationId, method, spend, signedInAt }) {
    /** @type {import('./store.mjs').Session} */
    const session = {
      id: `session_${newNumber()}`,
      clientId,
      userId,
      organizationId,
      signedInAt,
      method,
      renewalTokens: [{ token: newSecret(), usedAt: null }],
    }
    store.change(draft => {
      spend(draft)
      draft.sessions.push(session)
      for (const account of draft.accounts) if (account.id === userId) account.lastSignInAt = signedInAt
    })
    return answerFor(session)
  }

  /** @param {string} code */
  function redeem(code) {
    const open = openCode(code)
    if (open === undefined || now() - open.signedInAt >= CODE_MS || holderOf(open) === null)
      throw wrongGrant('The code has expired or is invalid.')
    const { userId, organizationId, signedInAt } = open
    const spend = (/** @type {import('./store.mjs').Data} */ draft) => {
      draft.codes = draft.codes.filter(other => other.code !== code)
    }
    // Kovo's proof on the sign-in page is made with the account's password.
    return begin({ userId, organizationId, method: 'Password', spend, signedInAt })
  }

  /** @param {string} token @param {string | null} organizationId the one to change to @param {boolean} withKey */
  function renew(token, organizationId, withKey) {
    const session = store.data().sessions.find(({ renewalTokens }) => renewalTokens.some(own => own.token === token))
    if (session === undefined || holderOf(session) === null) throw wrongGrant('Invalid refresh token.')
    /** Whether the token before `next` is still good. @param {import('./store.mjs').RenewalToken | undefined} next */
    const isGoodBefore = next => next === undefined || next.usedAt === null || now() - next.usedAt <= REPLACED_MS
    const next = session.renewalTokens[session.renewalTokens.findIndex(own => own.token === token) + 1]
    if (!isGoodBefore(next)) throw wrongGrant('Refresh token already exchanged.')
    if (organizationId !== null && !store.data().organizations.some(({ id }) => id === organizationId))
      throw refused('organization_not_found', 'Organization not found.')
    if (organizationId !== null && store.activeMembership(session.userId, organizationId) === null)
      throw refused('organization_membership_not_found', 'User is not a member of the organization.')
    const changes = organizationId === null ? {} : { organizationId }
    // A replaced token gives the newest again: nothing is replaced once more, and the session keeps its organization.
    if (next !== undefined) return answerFor({ ...session, ...changes })
    const { id } = session
    return answerFor(
      store.change(draft => {
        const own = /** @type {import('./store.mjs').Session} */ (draft.sessions.find(other => other.id === id))
        Object.assign(own, changes)
        const tokens = own.renewalTokens
        const newest = tokens[tokens.length - 1]
        newest.usedAt ??= now()
        if (!withKey) tokens.push({ token: newSecret(), usedAt: null })
        own.renewalTokens = tokens.filter((_, at) => isGoodBefore(tokens[at + 1]))
        return own
      }),
    )
  }

  return {
    /**
     * `POST /user_management/authenticate`. The order is WorkOS's: client, verifier, key, and only then the grant.
     * @param {string} body @param {string} contentType
     */
    authenticate(body, contentType) {
      const asked = fieldsOf(body, contentType)
      const { client_id: client, client_secret: key, grant_type: grant } = asked
      if (!client) throw refused('invalid_request', 'Missing required parameter: client_id.')
      if (client !== clientId) throw refused('invalid_client', 'Invalid client id.')
      const hasVerifier = grant === 'authorization_code' && isVerified(asked)
      const withKey = Boolean(key)
      // A renewal token is a credential of its own.
      if (withKey ? !isSameText(key, settings.apiKey) : !hasVerifier && grant !== 'refresh_token')
        throw refused('invalid_client', 'Invalid client secret.')

      if (!grant) throw wrongField('grant_type_string_required', 'Grant Type must be a non-empty string.')
      if (typeof grant !== 'string' || !GRANTS.includes(grant))
        throw wrongField('grant_type_required', `grant_type must be one of the following values: ${GRANTS.join(', ')}`)
      if (grant === 'authorization_code') {
        const code = required(asked, 'code')
        // An app that hands one on would believe that its user has joined.
        if (optional(asked, 'invitation_token') !== null) throw refused('invitation_invalid', 'This lab has no invitations.')
        return redeem(code)
      }
      if (grant === 'refresh_token') {
        const token = optional(asked, 'refresh_token')
        if (token === null) throw refused('invalid_request', 'Missing refresh token.')
        return renew(token, optional(asked, 'organization_id'), withKey)
      }
      if (Object.hasOwn(grants, grant)) return begin({ ...grants[grant](asked), signedInAt: now() })
      // One of the list above, so its name is safe to log.
      throw new Refusal(400, `invalid_request ${grant}`, {
        error: 'invalid_request',
        error_description: `The grant type is not supported by the Kovo lab: ${grant}`,
      })
    },

    /** `GET /user_management/sessions/logout`. @param {URLSearchParams} query */
    signOut(query) {
      const ended = query.get('session_id')
      if (!ended) throw failed(422, 'invalid_request', 'session_id is required')
      if (store.data().sessions.some(({ id }) => id === ended))
        store.change(draft => {
          draft.sessions = draft.sessions.filter(({ id }) => id !== ended)
        })
      const to = query.get('return_to') ?? settings.signOutUris[0]
      if (to === undefined)
        return refusalPage(400, 'sign_out_uri_missing', 'You are signed out. The lab has no sign-out address to go on to.')
      if (settings.signOutUris.includes(to)) return redirectTo(to)
      const registered = settings.signOutUris.join(', ') || 'none'
      return refusalPage(
        400,
        'return_to_not_registered',
        `You are signed out. The return_to of the request is not registered, by its exact text. Registered: ${registered}.`,
      )
    },

    /** `GET /sso/jwks/<client>`. */
    publicKeys: () => ({ keys: [publicKey] }),

    /** The discovery document: these five names are all that WorkOS's has. */
    aboutIssuer: () => ({
      issuer,
      authorization_endpoint: `${origin}/user_management/authorize`,
      token_endpoint: `${origin}/user_management/authenticate`,
      response_types_supported: ['code'],
      jwks_uri: `${origin}/sso/jwks/${clientId}`,
    }),
  }
}
