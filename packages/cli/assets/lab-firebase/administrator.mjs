// The calls of the administrator: whoever shows an access token got with the lab's own service account key. The word
// `owner`, which Google's emulator takes for one, is nobody here.
//
// Where the answers come from. Recorded: `lookup`, `delete`, `sendOobCode`, the session cookie, and `update` of claims, password,
// `disableUser` and `validSince`. Not recorded, and taken from Google's published description of the call (`identitytoolkit` v1 and
// `iamcredentials` v1, https://<host>/$discovery/rest?version=v1) and from what `firebase-admin` 11 to 14 sends and reads:
//   create, batchGet   the fields and the limits of a page from the description; DUPLICATE_LOCAL_ID and INVALID_PAGE_SELECTION are
//                      words the library knows (its `lib/auth/error.js`); the order by id is that of the description's `query`; a
//                      wrong address or password is refused as recorded for a visitor who signs up
//   update             `displayName`, `emailVerified` and `deleteAttribute` from the description
//   signBlob           the description
// Nobody saw the real words for an id that is too long, a number out of a page's limits, and a signature that is not allowed: that
// these are refused is Google's, how it is said is Kovo's.
import { sign } from 'node:crypto'
import { noAdministrator, notPermitted, OAuthRefusal, readFields, Refusal, wrongAdministrator } from './answers.mjs'
import { isSignedBy, readJwt } from './jwt.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'
import { claimsText, emailAddress, lookupAnswer, newPassword, newUser, pageAnswer, updateAnswer } from './users.mjs'

/**
 * Where Google gives out access tokens. An assertion names the address it is sent to (`aud`). A service account key file names the
 * first, and `firebase-admin` uses it from 13.7 on. Its versions 11 and 12 have the second in their own code (`lib/app/
 * credential-internal.js`), and 13.0 to 13.6 the third (`gtoken` 7, through `google-auth-library` 9).
 */
export const TOKEN_ADDRESSES = Object.freeze([
  'https://oauth2.googleapis.com/token', 'https://accounts.google.com/o/oauth2/token', 'https://www.googleapis.com/oauth2/v4/token',
])
/** How long Google's access tokens last, and the longest an assertion for one may (RFC 7523 leaves it to the server). */
const ACCESS_TOKEN_SECONDS = 3600
/** A token for any of these may administer the accounts of a project. */
const SCOPES = ['cloud-platform', 'identitytoolkit', 'firebase'].map(name => `https://www.googleapis.com/auth/${name}`)
/** The only one that lets a token sign as the service account. */
const SIGNING_SCOPE = SCOPES[0]
/** How many accounts a page of the list has: what the description allows, and what it says of a request that names no number. */
const PAGE = { most: 1000, usual: 20 }
/** What an account may lose. The lab keeps no photo, so there is never one to remove. */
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
        emailVerified: 'flag',
        deleteAttribute: 'texts',
        password: 'text',
        validSince: 'whole',
      })
      const user = named(fields.localId)
      if (fields.deleteAttribute?.some(name => !REMOVABLE.includes(name)))
        throw new Refusal('UNEXPECTED_PARAMETER', { detail: `A Kovo lab removes only ${REMOVABLE.join(' and ')} from an account.` })
      const changed = { ...user }
      if (fields.displayName !== undefined) changed.displayName = fields.displayName === '' ? null : fields.displayName
      if (fields.deleteAttribute?.includes('DISPLAY_NAME')) changed.displayName = null
      if (fields.emailVerified !== undefined) changed.emailVerified = fields.emailVerified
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
    check: authorization => void grantOf(authorization),

    /** A new account, with or without an address and a password. Nobody is signed in by it. @type {import('./accounts.mjs').Call} */
    create(body) {
      const fields = readFields(body, {
        localId: 'text',
        email: 'text',
        password: 'text',
        displayName: 'text',
        emailVerified: 'flag',
        disabled: 'flag',
      })
      const { localId, email, password, displayName, emailVerified = false, disabled = false } = fields
      if (localId !== undefined && (localId.length < 1 || localId.length > 128)) throw new Refusal('INVALID_LOCAL_ID')
      if (password !== undefined && !email) throw new Refusal('MISSING_EMAIL')
      const address = email === undefined ? null : emailAddress(email)
      if (localId !== undefined && store.user(localId) !== null) throw new Refusal('DUPLICATE_LOCAL_ID')
      if (address !== null && store.userByEmail(address) !== null) throw new Refusal('EMAIL_EXISTS')
      const user = store.put(
        newUser(now(), {
          ...(localId === undefined ? {} : { localId }),
          email: address,
          password: password === undefined ? null : newPassword(password, now()),
          displayName: displayName || null,
          emailVerified,
          disabled,
        }),
      )
      return {
        kind: 'identitytoolkit#SignupNewUserResponse',
        localId: user.localId,
        ...(user.email === null ? {} : { email: user.email }),
        ...(user.displayName === null ? {} : { displayName: user.displayName }),
      }
    },

    /** One page of the list of accounts. @param {URLSearchParams} query */
    batchGet(query) {
      const fields = readFields(Object.fromEntries(query), { maxResults: 'whole', nextPageToken: 'text' })
      const { maxResults = PAGE.usual, nextPageToken } = fields
      if (maxResults < 1 || maxResults > PAGE.most)
        throw new Refusal('INVALID_ARGUMENT', { detail: `maxResults must be from 1 to ${PAGE.most}.` })
      const page = nextPageToken === undefined ? { after: '' } : keys.unseal('page', nextPageToken)
      if (page === null) throw new Refusal('INVALID_PAGE_SELECTION')
      const rest = store.users().filter(({ localId }) => localId > page.after)
      const users = rest.slice(0, maxResults)
      return pageAnswer(users, rest.length === users.length ? null : keys.seal('page', { after: users.at(-1)?.localId }))
    },

    /**
     * A signature of the service account, for whoever has its access token.
     * @param {string | undefined} authorization the request's header @param {string} account
     */
    signBlob: (authorization, account) => body => {
      if (!grantOf(authorization).canSign) throw notPermitted('Request had insufficient authentication scopes.')
      if (account !== keys.accountEmail)
        throw notPermitted("Permission 'iam.serviceAccounts.signBlob' denied on resource (or it may not exist).")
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
     * @param {URLSearchParams} form @param {string} address the one of {@link TOKEN_ADDRESSES} it was sent to
     */
    accessToken(form, address) {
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
      if (iss !== keys.accountEmail || sub !== iss || aud !== address || !isInTime) throw new OAuthRefusal('invalid_grant')
      const scopes = typeof scope === 'string' ? scope.split(' ') : []
      if (!scopes.some(name => SCOPES.includes(name))) throw new OAuthRefusal('invalid_scope')
      const token = keys.seal('administrator', { exp: Math.floor(at) + ACCESS_TOKEN_SECONDS, canSign: scopes.includes(SIGNING_SCOPE) })
      return { access_token: token, expires_in: ACCESS_TOKEN_SECONDS, token_type: 'Bearer' }
    },
  }
}
