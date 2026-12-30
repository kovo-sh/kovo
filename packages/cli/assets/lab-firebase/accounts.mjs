// The calls anyone with the web key may make: a visitor, or a user with the own ID token. Everything after the request is
// read happens in one go (except asking Google's stand-in for its keys), so two calls at once cannot get between a check
// and the change it allows.
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { readFields, Refusal } from './answers.mjs'
import { checkContinueUrl } from './codes.mjs'
import { readCustomToken } from './custom-tokens.mjs'
import { hashPassword } from './store.mjs'
import { emailAddress, lookupAnswer, newPassword, newUser, updateAnswer } from './users.mjs'

/**
 * @typedef {import('./store.mjs').User} User
 * @typedef {import('./store.mjs').Password} Password
 * @typedef {(body: unknown) => object | Promise<object>} Call
 */

const NO_PROVIDER = { detail: 'The identity provider configuration is not found.' }

// Made when the service starts: on first use, that sign-in would be slower. The `kovo` command never loads this file.
const NOBODY = hashPassword(randomBytes(16).toString('base64url'), 0)

/**
 * Whether `text` is the password. An account without one takes as long to answer as one with a wrong password.
 * @param {Password | null} password @param {string} text
 */
function isPassword(password, text) {
  const { salt, hash } = password ?? NOBODY
  const same = timingSafeEqual(scryptSync(text, Buffer.from(salt, 'base64url'), 32), Buffer.from(hash, 'base64url'))
  return same && password !== null
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, keys: import('./keys.mjs').LabKeys, store: import('./store.mjs').Store,
 *   sessions: import('./sessions.mjs').Sessions, codes: import('./codes.mjs').Codes,
 *   google: import('./google.mjs').Google | null, now: () => number }} lab
 * @returns {Record<string, Call>} by the operation's name in version 1
 */
export function createAccountCalls({ settings, keys, store, sessions, codes, google, now }) {
  /** @param {import('./settings.mjs').SignInMethod} method */
  const needsMethod = method => {
    if (!settings.signInMethods.includes(method)) throw new Refusal('OPERATION_NOT_ALLOWED')
  }

  /** Sign a user in and store it. @param {User} user @param {import('./sessions.mjs').Provider} provider @param {Record<string, unknown>} [claims] */
  function signIn(user, provider, claims) {
    if (user.disabled) throw new Refusal('USER_DISABLED')
    const { user: signedIn, tokens } = sessions.begin(user, provider, claims)
    store.put(signedIn)
    return tokens
  }

  /** @param {string} oobCode the code from a mail that confirms an address */
  function confirmAddress(oobCode) {
    const email = store.codeEmail('VERIFY_EMAIL', oobCode)
    const user = email === null ? null : store.userByEmail(email)
    if (user === null) throw new Refusal('INVALID_OOB_CODE')
    if (user.disabled) throw new Refusal('USER_DISABLED')
    return updateAnswer(store.putWithCode({ ...user, emailVerified: true }, oobCode))
  }

  /** Google's window comes back with a code or an identity. @param {Record<string, any>} fields */
  async function signInWithGoogle({ postBody = '', requestUri = '' }) {
    const sent = new URLSearchParams(postBody)
    const idToken = sent.get('id_token')
    const accessToken = sent.get('access_token')
    if ((!idToken && !accessToken) || !URL.canParse(requestUri))
      throw new Refusal('INVALID_CREDENTIAL_OR_PROVIDER_ID', { detail: 'Invalid IdP response/credential' })
    if (google === null || !settings.signInMethods.includes('google') || sent.get('providerId') !== 'google.com')
      throw new Refusal('OPERATION_NOT_ALLOWED', NO_PROVIDER)
    if (!idToken || accessToken)
      throw new Refusal('INVALID_IDP_RESPONSE', { detail: 'Unsuccessful check authorization response from Google' })
    const identity = await google.identityOf(idToken, sent.get('nonce'))

    const known = store.userByGoogle(identity.sub)
    const email = emailAddress(identity.email)
    // The record does not say when the real service joins an identity to an account that has the address already.
    if (known === null && store.userByEmail(email) !== null) throw new Refusal('EMAIL_EXISTS')
    const { sub, emailVerified, displayName } = identity
    const user = known ?? newUser(now(), { email, emailVerified, displayName, google: { sub, email, displayName } })
    const tokens = signIn(user, 'google.com')
    return {
      kind: 'identitytoolkit#VerifyAssertionResponse',
      federatedId: `https://accounts.google.com/${sub}`,
      providerId: 'google.com',
      localId: user.localId,
      email: user.email,
      emailVerified: user.emailVerified,
      ...(user.displayName === null ? {} : { displayName: user.displayName }),
      rawUserInfo: JSON.stringify({ sub, email, email_verified: emailVerified, ...(displayName === null ? {} : { name: displayName }) }),
      ...tokens,
      isNewUser: known === null,
    }
  }

  return {
    signUp(body) {
      const { email, password } = readFields(body, { email: 'text', password: 'text', returnSecureToken: 'flag' })
      // Without either it asks for an account without a name, a method a Kovo lab does not offer.
      if (!email && !password) throw new Refusal('ADMIN_ONLY_OPERATION')
      needsMethod('password')
      if (!email) throw new Refusal('MISSING_EMAIL')
      const address = emailAddress(email)
      if (!password) throw new Refusal('MISSING_PASSWORD')
      const hashed = newPassword(password, now())
      if (store.userByEmail(address) !== null) throw new Refusal('EMAIL_EXISTS')
      const user = newUser(now(), { email: address, password: hashed })
      return { kind: 'identitytoolkit#SignupNewUserResponse', email: address, ...signIn(user, 'password'), localId: user.localId }
    },

    signInWithPassword(body) {
      const fields = readFields(body, { email: 'text', password: 'text', returnSecureToken: 'flag' })
      needsMethod('password')
      if (!fields.email) throw new Refusal('MISSING_EMAIL')
      const email = emailAddress(fields.email)
      if (!fields.password) throw new Refusal('MISSING_PASSWORD')
      const user = store.userByEmail(email)
      if (user?.disabled) throw new Refusal('USER_DISABLED')
      const isRight = isPassword(user?.password ?? null, fields.password)
      if (user === null || !isRight) {
        if (settings.hideAddresses) throw new Refusal('INVALID_LOGIN_CREDENTIALS')
        throw new Refusal(user === null ? 'EMAIL_NOT_FOUND' : 'INVALID_PASSWORD')
      }
      const { idToken, ...renewal } = signIn(user, 'password')
      return {
        kind: 'identitytoolkit#VerifyPasswordResponse',
        localId: user.localId,
        email,
        displayName: user.displayName ?? '',
        idToken,
        registered: true,
        ...(fields.returnSecureToken ? renewal : {}),
      }
    },

    signInWithCustomToken(body) {
      const { token } = readFields(body, { token: 'text', returnSecureToken: 'flag' })
      if (!token) throw new Refusal('MISSING_CUSTOM_TOKEN')
      const { uid, claims } = readCustomToken(token, keys, now())
      const known = store.user(uid)
      const tokens = signIn(known ?? newUser(now(), { localId: uid }), 'custom', claims)
      return { kind: 'identitytoolkit#VerifyCustomTokenResponse', ...tokens, isNewUser: known === null }
    },

    signInWithEmailLink(body) {
      const fields = readFields(body, { email: 'text', oobCode: 'text', returnSecureToken: 'flag' })
      needsMethod('emailLink')
      if (!fields.email) throw new Refusal('MISSING_EMAIL')
      if (!fields.oobCode) throw new Refusal('MISSING_OOB_CODE')
      const email = store.codeEmail('EMAIL_SIGNIN', fields.oobCode)
      if (email === null) throw new Refusal('INVALID_OOB_CODE')
      if (emailAddress(fields.email) !== email)
        throw new Refusal('INVALID_EMAIL', { detail: 'The email provided does not match the sign-in email address.' })
      const known = store.userByEmail(email)
      if (known?.disabled) throw new Refusal('USER_DISABLED')
      const user = known ?? newUser(now(), { email })
      // Whoever set a password without ever confirming the address may not be its owner: that password and its sessions end.
      const owned = user.emailVerified ? user : { ...user, emailVerified: true, password: null, validSince: Math.floor(now() / 1000) }
      const { user: signedIn, tokens } = sessions.begin(owned, 'password')
      store.putWithCode(signedIn, fields.oobCode)
      return { kind: 'identitytoolkit#EmailLinkSigninResponse', email, ...tokens, localId: user.localId, isNewUser: known === null }
    },

    signInWithIdp(body) {
      return signInWithGoogle(
        readFields(body, { postBody: 'text', requestUri: 'text', returnSecureToken: 'flag', returnIdpCredential: 'flag', sessionId: 'text' }),
      )
    },

    async createAuthUri(body) {
      const { identifier, continueUri, providerId } = readFields(body, { identifier: 'text', continueUri: 'text', providerId: 'text' })
      const answer = { kind: 'identitytoolkit#CreateAuthUriResponse', sessionId: randomBytes(20).toString('base64url') }
      if (providerId !== undefined) {
        if (google === null || !settings.signInMethods.includes('google') || providerId !== 'google.com')
          throw new Refusal('OPERATION_NOT_ALLOWED', NO_PROVIDER)
        if (!continueUri) throw new Refusal('MISSING_CONTINUE_URI')
        checkContinueUrl(continueUri, settings.allowedDomains)
        return { ...answer, authUri: await google.windowAddress(continueUri), providerId: 'google.com' }
      }
      if (!identifier) throw new Refusal('MISSING_IDENTIFIER')
      const user = store.userByEmail(emailAddress(identifier))
      if (settings.hideAddresses) return answer
      if (user === null) return { ...answer, registered: false }
      const methods = [...(user.password === null ? [] : ['password']), ...(user.google === null ? [] : ['google.com'])]
      return { ...answer, registered: true, ...(methods.length === 0 ? {} : { allProviders: methods, signinMethods: methods }) }
    },

    lookup(body) {
      const { idToken } = readFields(body, { idToken: 'text', localId: 'any', email: 'any' })
      if (idToken === undefined) throw new Refusal('MISSING_ID_TOKEN')
      return lookupAnswer([sessions.readIdToken(idToken).user])
    },

    delete(body) {
      const { idToken } = readFields(body, { idToken: 'text', localId: 'any' })
      if (idToken === undefined) throw new Refusal('MISSING_ID_TOKEN')
      store.remove(sessions.readIdToken(idToken).user)
      return { kind: 'identitytoolkit#DeleteAccountResponse' }
    },

    update(body) {
      const fields = readFields(body, {
        idToken: 'text',
        oobCode: 'text',
        displayName: 'text',
        password: 'text',
        deleteProvider: 'texts',
        validSince: 'whole',
        returnSecureToken: 'flag',
        // Taken without effect, as recorded: a user cannot name another account or change these.
        localId: 'any',
        emailVerified: 'any',
        createdAt: 'any',
        // Refused below, each with the recorded answer.
        email: 'any',
        customAttributes: 'any',
        mfa: 'any',
        disableUser: 'any',
        linkProviderUserInfo: 'any',
      })
      if (fields.idToken === undefined) {
        if (fields.oobCode === undefined) throw new Refusal('INVALID_REQ_TYPE', { detail: 'Unsupported request parameters.' })
        return confirmAddress(fields.oobCode)
      }
      const { user } = sessions.readIdToken(fields.idToken)
      if (fields.customAttributes !== undefined || fields.mfa !== undefined) throw new Refusal('INSUFFICIENT_PERMISSION')
      if (fields.disableUser !== undefined || fields.email !== undefined) throw new Refusal('OPERATION_NOT_ALLOWED')
      if (fields.linkProviderUserInfo !== undefined)
        throw new Refusal('UNEXPECTED_PARAMETER', { detail: 'link_provider_user_info is not allowed with ID token.' })
      if (fields.oobCode !== undefined || fields.deleteProvider?.includes('password'))
        throw new Refusal('UNEXPECTED_PARAMETER', { detail: 'This change is not supported in a Kovo lab.' })

      const changed = { ...user }
      if (fields.displayName !== undefined) changed.displayName = fields.displayName === '' ? null : fields.displayName
      if (fields.deleteProvider?.includes('google.com')) changed.google = null
      // Whatever time the user names, the service takes that of the call, so a session that ended stays ended.
      if (fields.validSince !== undefined || fields.password !== undefined)
        changed.validSince = Math.max(user.validSince, Math.floor(now() / 1000))
      if (fields.password === undefined) return updateAnswer(store.put(changed))
      needsMethod('password')
      if (user.email === null) throw new Refusal('MISSING_EMAIL')
      changed.password = newPassword(fields.password, now())
      if (!fields.returnSecureToken) return updateAnswer(store.put(changed))
      const { user: signedIn, tokens } = sessions.begin(changed, 'password')
      return updateAnswer(store.put(signedIn), tokens)
    },

    resetPassword(body) {
      const { oobCode, newPassword: password } = readFields(body, { oobCode: 'text', newPassword: 'text' })
      if (!oobCode) throw new Refusal('MISSING_OOB_CODE')
      const email = store.codeEmail('PASSWORD_RESET', oobCode)
      const user = email === null ? null : store.userByEmail(email)
      if (user === null) throw new Refusal('INVALID_OOB_CODE')
      if (user.disabled) throw new Refusal('USER_DISABLED')
      if (password !== undefined) {
        const validSince = Math.max(user.validSince, Math.floor(now() / 1000))
        store.putWithCode({ ...user, password: newPassword(password, now()), emailVerified: true, validSince }, oobCode)
      }
      return { kind: 'identitytoolkit#ResetPasswordResponse', email, requestType: 'PASSWORD_RESET' }
    },

    sendOobCode(body) {
      const fields = readFields(body, {
        requestType: 'text',
        email: 'text',
        idToken: 'text',
        continueUrl: 'text',
        canHandleCodeInApp: 'flag',
        returnOobLink: 'flag',
      })
      if (fields.returnOobLink) throw new Refusal('INSUFFICIENT_PERMISSION')
      const type = codes.checkRequest(fields.requestType ?? '', fields.continueUrl)
      if (!codes.canMail) throw new Refusal('OPERATION_NOT_ALLOWED', { detail: 'This Kovo lab has no mail server.' })
      const answer = email => ({ kind: 'identitytoolkit#GetOobConfirmationCodeResponse', email })
      let email
      if (type === 'VERIFY_EMAIL') {
        if (fields.idToken === undefined) throw new Refusal('MISSING_ID_TOKEN')
        email = sessions.readIdToken(fields.idToken).user.email
        if (email === null) throw new Refusal('MISSING_EMAIL')
      } else {
        if (!fields.email) throw new Refusal('MISSING_EMAIL')
        email = emailAddress(fields.email)
        const user = store.userByEmail(email)
        if (type === 'PASSWORD_RESET' && user === null) {
          if (settings.hideAddresses) return answer(email)
          throw new Refusal('EMAIL_NOT_FOUND')
        }
        if (user?.disabled) throw new Refusal('USER_DISABLED')
      }
      codes.mail(type, email, codes.make(type, email, fields.continueUrl).oobLink)
      return answer(email)
    },
  }
}
