// The calls of the administrator: whoever shows an access token got with the lab's own service account key. The word
// `owner`, which Google's emulator takes for one, is nobody here.
import { noAdministrator, OAuthRefusal, readFields, Refusal, wrongAdministrator } from './answers.mjs'
import { isSignedBy, readJwt } from './jwt.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'
import { claimsText, emailAddress, lookupAnswer, newPassword, updateAnswer } from './users.mjs'

const TOKEN_ADDRESS = 'https://oauth2.googleapis.com/token'
/** How long Google's access tokens last, and the longest an assertion for one may (RFC 7523 leaves it to the server). */
const ACCESS_TOKEN_SECONDS = 3600
/** A token for any of these may administer the accounts of a project. */
const SCOPES = ['cloud-platform', 'identitytoolkit', 'firebase'].map(name => `https://www.googleapis.com/auth/${name}`)

/**
 * @param {{ settings: import('./settings.mjs').Settings, keys: import('./keys.mjs').LabKeys, store: import('./store.mjs').Store,
 *   sessions: import('./sessions.mjs').Sessions, codes: import('./codes.mjs').Codes, now: () => number }} lab
 */
export function createAdministrator({ settings, keys, store, sessions, codes, now }) {
  /** @param {string | undefined} localId */
  function named(localId) {
    if (!localId) throw new Refusal('MISSING_LOCAL_ID')
    const user = store.user(localId)
    if (user === null) throw new Refusal('USER_NOT_FOUND')
    return user
  }

  /** @type {Record<string, import('./accounts.mjs').Call>} */
  const accountCalls = {
    lookup(body) {
      const { localId = [], email = [] } = readFields(body, { localId: 'texts', email: 'texts' })
      const found = [...localId.map(store.user), ...email.map(address => store.userByEmail(address.toLowerCase()))]
      return lookupAnswer([...new Set(found.filter(user => user !== null))])
    },

    update(body) {
      const fields = readFields(body, {
        localId: 'text',
        customAttributes: 'text',
        disableUser: 'flag',
        password: 'text',
        validSince: 'whole',
      })
      const user = named(fields.localId)
      const changed = { ...user }
      if (fields.customAttributes !== undefined) changed.claims = claimsText(fields.customAttributes)
      if (fields.disableUser !== undefined) changed.disabled = fields.disableUser
      // Never back in time: that would bring ended sessions to life.
      if (fields.validSince !== undefined) changed.validSince = Math.max(user.validSince, fields.validSince)
      if (fields.password !== undefined) {
        if (user.email === null) throw new Refusal('MISSING_EMAIL')
        changed.password = newPassword(fields.password, now())
        changed.validSince = Math.max(changed.validSince, Math.floor(now() / 1000))
      }
      return updateAnswer(store.put(changed))
    },

    delete(body) {
      store.remove(named(readFields(body, { localId: 'text' }).localId))
      return { kind: 'identitytoolkit#DeleteAccountResponse' }
    },

    sendOobCode(body) {
      const fields = readFields(body, {
        requestType: 'text',
        email: 'text',
        continueUrl: 'text',
        canHandleCodeInApp: 'flag',
        returnOobLink: 'flag',
      })
      const type = codes.checkRequest(fields.requestType ?? '', fields.continueUrl)
      if (!fields.email) throw new Refusal('MISSING_EMAIL')
      const email = emailAddress(fields.email)
      const user = store.userByEmail(email)
      const answer = { kind: 'identitytoolkit#GetOobConfirmationCodeResponse', email }
      if (user === null && type !== 'EMAIL_SIGNIN') {
        if (type === 'PASSWORD_RESET' && settings.hideAddresses) return answer
        throw new Refusal('EMAIL_NOT_FOUND')
      }
      if (user?.disabled) throw new Refusal('USER_DISABLED')
      if (!fields.returnOobLink && !codes.canMail)
        throw new Refusal('OPERATION_NOT_ALLOWED', { detail: 'This Kovo lab has no mail server.' })
      const { oobCode, oobLink } = codes.make(type, email, fields.continueUrl)
      if (fields.returnOobLink) return { ...answer, oobCode, oobLink }
      codes.mail(type, email, oobLink)
      return answer
    },

    query() {
      // Recorded only for those who may not ask it.
      throw new Refusal('OPERATION_NOT_ALLOWED', { detail: 'The list of accounts is not supported in a Kovo lab.' })
    },
  }

  return {
    accountCalls,

    /** @param {string | undefined} authorization the request's header */
    check(authorization) {
      if (!authorization) throw noAdministrator()
      const [, token] = /^Bearer +(\S+)$/i.exec(authorization) ?? []
      const grant = token === undefined ? null : keys.unseal('administrator', token)
      if (grant === null || now() / 1000 >= grant.exp) throw wrongAdministrator()
    },

    /** @type {import('./accounts.mjs').Call} */
    createSessionCookie(body) {
      const { idToken, validDuration } = readFields(body, { idToken: 'text', validDuration: 'whole' })
      if (idToken === undefined) throw new Refusal('MISSING_ID_TOKEN')
      return { sessionCookie: sessions.sessionCookie(idToken, validDuration) }
    },

    /** Whether a request for an access token is one of the lab's service account, going by its name alone. @param {URLSearchParams} form */
    asksAsAccount: form => readJwt(form.get('assertion') ?? '')?.claims.iss === keys.accountEmail,

    /** An access token for an assertion signed with the service account key (RFC 7523). @param {URLSearchParams} form */
    accessToken(form) {
      if (form.get('grant_type') !== 'urn:ietf:params:oauth:grant-type:jwt-bearer') throw new OAuthRefusal('unsupported_grant_type')
      const jwt = readJwt(form.get('assertion') ?? '')
      if (jwt === null || !isSignedBy(jwt, keys.account.publicKey)) throw new OAuthRefusal('invalid_grant')
      const { iss, sub = iss, aud, iat, exp, scope } = jwt.claims
      const at = now() / 1000
      const isInTime =
        Number.isSafeInteger(iat) &&
        Number.isSafeInteger(exp) &&
        at < exp &&
        iat <= at + CLOCK_SECONDS &&
        exp - iat <= ACCESS_TOKEN_SECONDS
      if (iss !== keys.accountEmail || sub !== iss || aud !== TOKEN_ADDRESS || !isInTime) throw new OAuthRefusal('invalid_grant')
      if (typeof scope !== 'string' || !scope.split(' ').some(name => SCOPES.includes(name))) throw new OAuthRefusal('invalid_scope')
      const token = keys.seal('administrator', { exp: Math.floor(at) + ACCESS_TOKEN_SECONDS })
      return { access_token: token, expires_in: ACCESS_TOKEN_SECONDS, token_type: 'Bearer' }
    },
  }
}
