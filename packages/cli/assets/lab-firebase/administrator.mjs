// The calls of the administrator: whoever shows an access token got with the lab's own service account key. The word
// `owner`, which Google's emulator takes for one, is nobody here.
//
// Where the answers come from. Recorded, in `tests/fixtures/firebase-expected.json` and `firebase-administrator-expected.json`:
// `lookup`, `delete`, `sendOobCode`, the session cookie, `create`, `batchGet`, `update`, the access tokens, and who may not ask for
// a signature. Not recorded: what `signBlob` answers when it works, because that service is off in the project that was asked. It
// is from Google's description (https://iamcredentials.googleapis.com/$discovery/rest?version=v1) and from what `firebase-admin` 11
// to 14 sends and reads.
//
// Where the lab differs from the record on purpose:
//   - A field it does not know is refused by its name. The real service ignores it, but then nobody would notice that the lab
//     lacks it.
//   - `validSince` never goes back in time. The real one does. Whether ended sessions come back by it was not asked.
//   - A value of the wrong kind, `maxResults=-1` among them, is refused in Kovo's words.
//   - The list has no `salt` and no `version` of a password.
import { sign } from 'node:crypto'
import { noAdministrator, noServiceAccount, notPermitted, OAuthRefusal, readFields, Refusal, wrongAdministrator } from './answers.mjs'
import { isSignedBy, readJwt } from './jwt.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'
import { claimsText, emailAddress, lookupAnswer, pageAnswer, passwordByAdministrator, requestedUser, updateAnswer } from './users.mjs'

/**
 * Where Google gives out access tokens. An assertion names one of them (`aud`), and each takes those made for any of the three.
 * A service account key file names the first, and `firebase-admin` uses it from 13.7 on. Its versions 11 and 12 have the second
 * in their own code (`lib/app/credential-internal.js`), and 13.0 to 13.6 the third (`gtoken` 7, through `google-auth-library` 9).
 */
export const TOKEN_ADDRESSES = Object.freeze([
  'https://oauth2.googleapis.com/token', 'https://accounts.google.com/o/oauth2/token', 'https://www.googleapis.com/oauth2/v4/token',
])
/** How long Google's access tokens last, by their own word. */
const ACCESS_TOKEN_SECONDS = 3599
/** The longest an assertion for one may last. */
const ASSERTION_SECONDS = 3600
/** A token for any of these may administer the accounts of a project. */
const SCOPES = ['cloud-platform', 'identitytoolkit', 'firebase'].map(name => `https://www.googleapis.com/auth/${name}`)
/** The only one that lets a token sign as the service account. */
const SIGNING_SCOPE = SCOPES[0]
/**
 * How many accounts a page of the list has when the request names no number. The most is not recorded: the real service took 1001,
 * but had only 28 to show. Here a page is as long as asked for.
 */
const USUAL_PAGE = 20
/** What an account may lose. */
const REMOVABLE = ['DISPLAY_NAME', 'PHOTO_URL']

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

  /** @param {string | undefined} authorization the request's header @returns {{ exp: number, canSign?: boolean }} */
  function grantOf(authorization) {
    if (!authorization) throw noAdministrator()
    const [, token] = /^Bearer +(\S+)$/i.exec(authorization) ?? []
    const grant = token === undefined ? null : keys.unseal('administrator', token)
    if (grant === null || now() / 1000 >= grant.exp) throw wrongAdministrator()
    return grant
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
        displayName: 'text',
        photoUrl: 'text',
        email: 'text',
        emailVerified: 'flag',
        deleteAttribute: 'texts',
        password: 'text',
        validSince: 'whole',
      })
      const user = named(fields.localId)
      if (fields.deleteAttribute?.some(name => !REMOVABLE.includes(name)))
        throw new Refusal('UNEXPECTED_PARAMETER', { detail: `A Kovo lab removes only ${REMOVABLE.join(' and ')} from an account.` })
      const changed = { ...user }
      if (fields.displayName !== undefined) changed.displayName = fields.displayName
      if (fields.photoUrl !== undefined) changed.photoUrl = fields.photoUrl
      if (fields.deleteAttribute?.includes('DISPLAY_NAME')) changed.displayName = null
      if (fields.deleteAttribute?.includes('PHOTO_URL')) changed.photoUrl = null
      // The new address counts as confirmed when the old one did, as recorded. The record does not say whether sessions end by it:
      // they go on.
      if (fields.email !== undefined) {
        changed.email = emailAddress(fields.email)
        const holder = store.userByEmail(changed.email)
        if (holder !== null && holder.localId !== user.localId) throw new Refusal('EMAIL_EXISTS')
      }
      if (fields.emailVerified !== undefined) changed.emailVerified = fields.emailVerified
      if (fields.customAttributes !== undefined) changed.claims = claimsText(fields.customAttributes)
      if (fields.disableUser !== undefined) changed.disabled = fields.disableUser
      // Never back in time: that would bring ended sessions to life.
      if (fields.validSince !== undefined) changed.validSince = Math.max(user.validSince, fields.validSince)
      if (fields.password !== undefined) {
        changed.password = passwordByAdministrator(fields.password, now())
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
    check: authorization => void grantOf(authorization),

    /** A new account, with or without an address and a password. Nobody is signed in by it. @type {import('./accounts.mjs').Call} */
    create(body) {
      const fields = readFields(body, {
        localId: 'text',
        email: 'text',
        password: 'text',
        displayName: 'text',
        photoUrl: 'text',
        emailVerified: 'flag',
        disabled: 'flag',
      })
      const { displayName, photoUrl } = fields
      const user = store.put(requestedUser(store, now(), { ...fields, displayName: displayName || null, photoUrl: photoUrl || null }))
      return { kind: 'identitytoolkit#SignupNewUserResponse', localId: user.localId, email: user.email ?? '' }
    },

    /**
     * One page of the list of accounts. A page that is full has a mark for the next one, even when nothing follows. A mark that is
     * not the service's own gives the first page.
     * @param {URLSearchParams} query
     */
    batchGet(query) {
      const fields = readFields(Object.fromEntries(query), { maxResults: 'whole', nextPageToken: 'text' })
      const { maxResults = USUAL_PAGE, nextPageToken = '' } = fields
      const { after } = keys.unseal('page', nextPageToken) ?? { after: '' }
      const rest = store.users().filter(({ localId }) => localId > after)
      const users = rest.slice(0, maxResults)
      const last = users.at(-1)
      return pageAnswer(users, last === undefined || users.length < maxResults ? null : keys.seal('page', { after: last.localId }))
    },

    /**
     * A signature of the service account, for whoever has its access token.
     * @param {string | undefined} authorization the request's header @param {string} account
     */
    signBlob: (authorization, account) => body => {
      if (!grantOf(authorization).canSign) throw notPermitted('Request had insufficient authentication scopes.')
      if (account !== keys.accountEmail) throw noServiceAccount()
      const { payload } = readFields(body, { payload: 'text' })
      if (!payload || !/^[\w+/-]+={0,2}$/.test(payload)) throw new Refusal('INVALID_ARGUMENT', { detail: 'payload must be base64.' })
      const signature = sign('sha256', Buffer.from(payload, 'base64'), keys.account.privateKey)
      return { keyId: keys.account.id, signedBlob: signature.toString('base64') }
    },

    /** @type {import('./accounts.mjs').Call} */
    createSessionCookie(body) {
      const { idToken, validDuration } = readFields(body, { idToken: 'text', validDuration: 'whole' })
      if (idToken === undefined) throw new Refusal('MISSING_ID_TOKEN')
      return { sessionCookie: sessions.sessionCookie(idToken, validDuration) }
    },

    /** Whether a request for an access token is one of the lab's service account, going by its name alone. @param {URLSearchParams} form */
    asksAsAccount: form => readJwt(form.get('assertion') ?? '')?.claims.iss === keys.accountEmail,

    /**
     * An access token for an assertion signed with the service account key (RFC 7523).
     * @param {URLSearchParams} form sent to one of {@link TOKEN_ADDRESSES}
     */
    accessToken(form) {
      if (form.get('grant_type') !== 'urn:ietf:params:oauth:grant-type:jwt-bearer') throw new OAuthRefusal('unsupported_grant_type')
      const jwt = readJwt(form.get('assertion') ?? '')
      if (jwt === null) throw new OAuthRefusal('invalid_request')
      if (!isSignedBy(jwt, keys.account.publicKey)) throw new OAuthRefusal('invalid_grant')
      const { iss, sub = iss, aud, iat, exp, scope } = jwt.claims
      const at = now() / 1000
      const isInTime =
        Number.isSafeInteger(iat) &&
        Number.isSafeInteger(exp) &&
        at < exp &&
        iat <= at + CLOCK_SECONDS &&
        exp - iat <= ASSERTION_SECONDS
      if (iss !== keys.accountEmail || sub !== iss || !TOKEN_ADDRESSES.includes(aud) || !isInTime) throw new OAuthRefusal('invalid_grant')
      const scopes = typeof scope === 'string' ? scope.split(' ') : []
      if (!scopes.some(name => SCOPES.includes(name))) throw new OAuthRefusal('invalid_scope')
      const token = keys.seal('administrator', { exp: Math.floor(at) + ACCESS_TOKEN_SECONDS, canSign: scopes.includes(SIGNING_SCOPE) })
      return { access_token: token, expires_in: ACCESS_TOKEN_SECONDS, token_type: 'Bearer' }
    },
  }
}
