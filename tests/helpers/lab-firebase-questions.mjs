/**
 * How each question of `tests/fixtures/firebase-expected.json` is asked of the lab's Firebase sign-in service, by group and
 * by the question's own words. Each gives the answer, and `facts` where the record has some. Accounts are new for each
 * question, so none depends on another. `lab`: all methods on, hiding on; `open`: hiding off; `bare`: password sign-in only.
 */
import { X509Certificate } from 'node:crypto'
import { AUDIENCE, encoded, jwtOf, newKey, partsOf, PROJECT } from './lab-firebase-rig.mjs'

/** @typedef {Awaited<ReturnType<typeof import('./lab-firebase-rig.mjs').startRig>>} Rig */

const OWN = `${PROJECT}.firebaseapp.com`
const otherKey = newKey()
const flipped = (text, at) => `${text.slice(0, at)}${text[at] === 'A' ? 'B' : 'A'}${text.slice(at + 1)}`

/** The kinds of a value's fields, in the words of the record. */
export function kindsOf(value) {
  if (Array.isArray(value)) return value.slice(0, 1).map(kindsOf)
  if (typeof value === 'object' && value !== null)
    return Object.fromEntries(Object.entries(value).map(([name, field]) => [name, kindsOf(field)]))
  return typeof value === 'string' && /^\d+$/.test(value) ? 'string of digits' : typeof value
}

/** The published keys. @param {Rig} lab */
const published = async (lab, path) => (await lab.ask('www.googleapis.com', path, { method: 'GET' })).body
const tokenKeys = lab => published(lab, '/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com')
const cookieKeys = lab => published(lab, '/identitytoolkit/v3/relyingparty/publicKeys')
/** Whether one of the published certificates signed the token, by Node's own reading of them. */
async function signedByOneOf(token, certificates) {
  const { verify } = await import('node:crypto')
  const at = token.lastIndexOf('.')
  const signature = Buffer.from(token.slice(at + 1), 'base64url')
  return Object.values(certificates).some(pem =>
    verify('sha256', Buffer.from(token.slice(0, at)), new X509Certificate(pem).publicKey, signature),
  )
}
const roleIn = token => partsOf(token).claims.role ?? null
const kindsInToken = token => {
  const { header, claims } = partsOf(token)
  return { header: kindsOf(header), alg: header.alg, claims: kindsOf({ ...claims, sub: 'x', user_id: 'x' }) }
}

/** The same questions with hiding of addresses on and off. @param {Rig} lab */
const f2 = lab => {
  const signIn = async change => {
    const { email, password } = await lab.person()
    return lab.call('signInWithPassword', { email, password, returnSecureToken: true, ...change })
  }
  const signInDisabled = async change => {
    const { email, password, localId } = await lab.person()
    await lab.admin('accounts:update', { localId, disableUser: true })
    return lab.call('signInWithPassword', { email, password, returnSecureToken: true, ...change })
  }
  const signUp = change =>
    lab.call('signUp', { email: `new-${lab.seconds()}@app-a.test`, password: 'right-password', returnSecureToken: true, ...change })
  const methods = identifier => lab.call('createAuthUri', { identifier, continueUri: 'http://localhost' })
  return {
    'right password': () => signIn({}),
    'right password, without returnSecureToken': () => signIn({ returnSecureToken: undefined }),
    'right password, address in capitals': async () => {
      const { email, password } = await lab.person()
      return lab.signIn(email.toUpperCase(), password)
    },
    'wrong password': () => signIn({ password: 'wrong-password' }),
    'unknown address': () => signIn({ email: 'nobody@app-a.test' }),
    'disabled user, right password': () => signInDisabled({}),
    'disabled user, wrong password': () => signInDisabled({ password: 'wrong-password' }),
    'no password': () => signIn({ password: undefined }),
    'no address': () => signIn({ email: undefined }),
    'not an address': () => signIn({ email: 'kovo' }),
    'new account': () => signUp({}),
    'new account, address already in use': async () => signUp({ email: (await lab.person()).email }),
    'new account, weak password (5 characters)': () => signUp({ password: '12345' }),
    'new account, address in use and weak password': async () => signUp({ email: (await lab.person()).email, password: '12345' }),
    'new account, no password': () => signUp({ password: undefined }),
    'new account, not an address': () => signUp({ email: 'kovo' }),
    'which methods has a known address': async () => methods((await lab.person()).email),
    'which methods has an unknown address': () => methods('nobody@app-a.test'),
    'signed-out visitor, method not turned on': () => lab.call('signUp', { returnSecureToken: true }),
  }
}

/** Sign-in with Google's identity, turned on and off. @param {Rig} lab @param {any} issuer */
const f10 = (lab, issuer) => {
  const ask = (sent, requestUri = 'http://localhost') =>
    lab.call('signInWithIdp', {
      postBody: new URLSearchParams({ ...sent, providerId: 'google.com' }).toString(),
      requestUri,
      returnSecureToken: true,
      returnIdpCredential: true,
    })
  const claims = issuer.claims(lab.seconds())
  return {
    'identity as plain text, as the emulator takes it': () => ask({ id_token: JSON.stringify(claims) }),
    'identity unsigned (alg none)': () => ask({ id_token: `${encoded({ alg: 'none', typ: 'JWT' })}.${encoded(claims)}.` }),
    'identity signed with another key': () => ask({ id_token: issuer.idToken(lab.seconds(), {}, otherKey) }),
    'made-up Google access token': () => ask({ access_token: 'ya29.kovo-check' }),
    'neither identity nor code': () => ask({}, 'http://localhost?providerId=google.com'),
    'made-up code in the address the window came back with': () =>
      ask({}, `https://${OWN}/__/auth/handler?code=kovo-check&state=kovo-check&providerId=google.com`),
    "the address of Google's window": () =>
      lab.call('createAuthUri', { providerId: 'google.com', continueUri: `https://${OWN}/__/auth/handler` }),
  }
}

/** @param {{ lab: Rig, open: Rig, bare: Rig, issuer: any }} rigs @returns {Record<string, Record<string, () => Promise<any>>>} */
export function questionsFor({ lab, open, bare, issuer }) {
  /** Each question of `questions` under its name and ` (suffix)`. */
  const tagged = (questions, suffix) => Object.fromEntries(Object.entries(questions).map(([name, ask]) => [`${name} (${suffix})`, ask]))
  const signIn = async more => {
    const { email, password } = await lab.person()
    return lab.call('signInWithPassword', { email, password, returnSecureToken: true }, more)
  }
  /** Ask with a new person. @param {(person: any) => Promise<any>} ask */
  const withPerson = ask => async () => ask(await lab.person())
  /** A lookup so many seconds after the ID token was made. */
  const lookupAfter = count =>
    withPerson(async ({ idToken }) => {
      lab.pass(count)
      return lab.lookup(idToken)
    })
  const claimsOf = ({ idToken }) => partsOf(idToken).claims
  const resigned = (person, header, key, changes = {}) =>
    lab.lookup(jwtOf({ typ: 'JWT', ...header }, { ...claimsOf(person), ...changes }, key))
  const kidOf = ({ idToken }) => ({ kid: partsOf(idToken).header.kid })
  const unsigned = person => `${encoded({ alg: 'none', typ: 'JWT' })}.${encoded(claimsOf(person))}.`
  const altered = ({ idToken }) => {
    const [header, , signature] = idToken.split('.')
    return `${header}.${encoded({ ...partsOf(idToken).claims, sub: 'somebody-else' })}.${signature}`
  }

  const custom = (uid, changes, how) => async () => {
    const answer = await lab.call('signInWithCustomToken', { token: lab.customToken(uid, changes, how), returnSecureToken: true })
    if (answer.status !== 200) return answer
    const { claims } = partsOf(answer.body.idToken)
    const facts = {
      claimNames: Object.keys(claims).sort().join(' '),
      provider: claims.firebase.sign_in_provider,
      role: claims.role ?? null,
      subIsUid: claims.sub === uid,
    }
    return { ...answer, facts }
  }
  const at = seconds => lab.seconds() + seconds
  const ranOut = seconds => () => custom('u-1', { iat: at(-seconds - 3600), exp: at(-seconds) })()
  const issuedIn = seconds => () => custom('u-1', { iat: at(seconds), exp: at(seconds + 3600) })()
  const validFor = seconds => () => custom('u-1', { exp: at(seconds) })()
  const customText = token => () => lab.call('signInWithCustomToken', { token, returnSecureToken: true })
  const foreignAccount = `firebase-adminsdk@another-project.iam.gserviceaccount.com`

  const setClaims = (localId, claims) =>
    lab.admin('accounts:update', { localId, customAttributes: typeof claims === 'string' ? claims : JSON.stringify(claims) })
  const ofLength = length => JSON.stringify({ a: 'x'.repeat(length - '{"a":""}'.length) })
  /** A change the user makes to the own account, after the display name was set, as when it was recorded. */
  const ownChange = change =>
    withPerson(async ({ idToken }) => {
      await lab.call('update', { idToken, displayName: 'Ada' })
      return lab.call('update', { idToken, ...change })
    })
  const firstChange = change => withPerson(({ idToken }) => lab.call('update', { idToken, ...change }))

  /** The changes that may end a session. @type {Record<string, (person: any) => Promise<any>>} */
  const changes = {
    'disabled by the administrator': ({ localId }) => lab.admin('accounts:update', { localId, disableUser: true }),
    'deleted by the administrator': ({ localId }) => lab.admin('accounts:delete', { localId }),
    'password changed by the administrator': ({ localId }) => lab.admin('accounts:update', { localId, password: 'new-password' }),
    'password changed by the user': ({ idToken }) => lab.call('update', { idToken, password: 'new-password', returnSecureToken: true }),
    'signed out by the administrator (validSince)': ({ localId }) =>
      lab.admin('accounts:update', { localId, validSince: String(lab.seconds()) }),
    'claims changed by the administrator': ({ localId }) => setClaims(localId, { role: 'admin' }),
  }
  const reset = async ({ email }) => {
    const { oobCode } = (await lab.link('PASSWORD_RESET', email)).body
    return lab.call('resetPassword', { oobCode, newPassword: 'new-password' })
  }
  /** What is asked `then`, 4 s after signing in, once `change` was made. */
  const after = (change, then) =>
    withPerson(async person => {
      lab.pass(4)
      const changed = await change(person)
      if (changed.status !== 200) throw new Error(`the change was refused: ${changed.text}`)
      return then(person, changed)
    })
  const oldIdToken = person => lab.lookup(person.idToken)
  const oldRenewal = person => lab.renew(person.refreshToken)
  const offAndOn = async ({ localId }) => {
    await lab.admin('accounts:update', { localId, disableUser: true })
    return lab.admin('accounts:update', { localId, disableUser: false })
  }

  const cookie = validDuration =>
    withPerson(({ idToken }) => lab.admin('createSessionCookie', { idToken, ...(validDuration === undefined ? {} : { validDuration }) }))
  const signOut = changes['signed out by the administrator (validSince)']

  const linkFacts = answer =>
    answer.body?.oobLink === undefined
      ? answer
      : { ...answer, facts: { namesInTheLink: [...new URL(answer.body.oobLink).searchParams.keys()].join(' ') } }
  const link = (type, page) => withPerson(async ({ email }) => linkFacts(await lab.link(type, email, page)))
  const strangerLink = async () => linkFacts(await lab.link('EMAIL_SIGNIN', `stranger-${lab.seconds()}@app-a.test`, 'http://localhost:3000/after'))
  /** Use a sign-in link. @param {(code: string, email: string) => Promise<any>} use */
  const signInCode = use =>
    withPerson(async ({ email }) => use((await lab.link('EMAIL_SIGNIN', email, 'http://localhost:3000/after')).body.oobCode, email))
  const byLink = (email, oobCode) => lab.call('signInWithEmailLink', { email, oobCode })
  const resetCode = use => withPerson(async person => use((await lab.link('PASSWORD_RESET', person.email)).body.oobCode, person))

  return {
    'web key': {
      'no web key': () => signIn({ key: '' }),
      'empty web key': () => signIn({ key: '?key=' }),
      'made-up web key of the right form': () => signIn({ key: `?key=AIza${'x'.repeat(35)}` }),
      'a word as web key': () => signIn({ key: '?key=kovo' }),
      'right web key in the header x-goog-api-key': () => signIn({ key: '', headers: { 'x-goog-api-key': lab.apiKey } }),
      'right web key, Referer and Origin of another page': () =>
        signIn({ headers: { origin: 'https://example.com', referer: 'https://example.com/' } }),
      'renewal: no web key': withPerson(({ refreshToken }) => lab.token({ grant_type: 'refresh_token', refresh_token: refreshToken }, '')),
      'renewal: made-up web key': withPerson(({ refreshToken }) =>
        lab.token({ grant_type: 'refresh_token', refresh_token: refreshToken }, '?key=kovo'),
      ),
      'what the library reads about the project': () =>
        lab.ask('identitytoolkit.googleapis.com', `/v1/projects?key=${lab.apiKey}`, { method: 'GET' }),
      'unknown operation': () => lab.call('kovoCheck', {}),
      'the list of accounts, asked for by a visitor': () => lab.call('query', {}),
    },
    F2: { ...tagged(f2(lab), 'hiding on'), ...tagged(f2(open), 'hiding off') },
    F3: { ...tagged(f2(lab), 'hiding on'), ...tagged(f2(open), 'hiding off') },
    F4: {
      'right token': withPerson(oldIdToken),
      'claims of an ID token after a password sign-in': async () => {
        const { idToken, localId, expiresIn } = (await signIn()).body
        const { claims } = partsOf(idToken)
        const facts = {
          ...kindsInToken(idToken),
          audIsProject: claims.aud === PROJECT,
          issIsProject: claims.iss === `https://securetoken.google.com/${PROJECT}`,
          subIsUserId: claims.sub === claims.user_id && claims.sub === localId,
          lifetime: claims.exp - claims.iat,
          expiresIn,
          authTimeMinusIat: claims.auth_time - claims.iat,
          provider: claims.firebase.sign_in_provider,
        }
        return { facts }
      },
      'lookup with the fresh token': async () => lab.lookup((await signIn()).body.idToken),
      "the ID token and Google's published keys": withPerson(async ({ idToken }) => {
        const signedByTokenKeys = await signedByOneOf(idToken, await tokenKeys(lab))
        return { facts: { signedByTokenKeys, signedByCookieKeys: await signedByOneOf(idToken, await cookieKeys(lab)) } }
      }),
    },
    F5: {
      'altered content, old signature': withPerson(person => lab.lookup(altered(person))),
      'altered signature': withPerson(({ idToken }) => lab.lookup(flipped(idToken, idToken.length - 20))),
      'signature left out': withPerson(({ idToken }) => lab.lookup(`${idToken.split('.').slice(0, 2).join('.')}.`)),
      'only two parts': withPerson(({ idToken }) => lab.lookup(idToken.split('.').slice(0, 2).join('.'))),
      'unsigned (alg none), as the emulator makes them': withPerson(person => lab.lookup(unsigned(person))),
      'not a token': () => lab.lookup('kovo'),
      'empty token': () => lab.lookup(''),
      'no token': () => lab.call('lookup', {}),
      'a renewal token in place of an ID token': withPerson(({ refreshToken }) => lab.lookup(refreshToken)),
      'change the own name with an altered token': withPerson(person => lab.call('update', { idToken: altered(person), displayName: 'Eve' })),
      'delete the account with an unsigned token': withPerson(person => lab.call('delete', { idToken: unsigned(person) })),
    },
    F7: {
      'signed with another key, under the real key id': withPerson(person => resigned(person, kidOf(person), otherKey)),
      'signed with another key, unknown key id': withPerson(person => resigned(person, { kid: 'kovo' }, otherKey)),
      'signed with another key, no key id': withPerson(person => resigned(person, {}, otherKey)),
      'signed with the service account key': withPerson(person => resigned(person, kidOf(person), lab.accountKey)),
      'names another project, signed with another key': withPerson(person =>
        resigned(person, kidOf(person), otherKey, { aud: 'another-project', iss: 'https://securetoken.google.com/another-project' }),
      ),
    },
    F6: {
      'run out, signed with another key': withPerson(person => resigned(person, kidOf(person), otherKey, { iat: at(-7200), exp: at(-3600) })),
      ...Object.fromEntries([60, 5].map(count => [`lookup ${count} s before the token runs out`, lookupAfter(3600 - count)])),
      ...Object.fromEntries(
        [2, 15, 60, 240, 290, 310, 360].map(count => [`lookup ${count} s after the token runs out`, lookupAfter(3600 + count)]),
      ),
    },
    F12: {
      '"owner" as administrator': () => lab.admin('accounts:query', {}, { authorization: 'Bearer owner' }),
      "a user's ID token as administrator": withPerson(({ idToken }) =>
        lab.admin('accounts:query', {}, { authorization: `Bearer ${idToken}` }),
      ),
    },
    F9: {
      'right renewal token': withPerson(oldRenewal),
      'the same renewal token a second time': withPerson(async ({ refreshToken }) => {
        const first = await lab.renew(refreshToken)
        return { ...(await lab.renew(refreshToken)), facts: { firstRenewalGaveTheSameToken: first.body.refresh_token === refreshToken } }
      }),
      'the older ID token after a renewal': after(oldRenewal, oldIdToken),
      'made-up renewal token': () => lab.renew('AMf-kovo-check'),
      'made-up, as the emulator writes them': withPerson(({ localId }) =>
        lab.renew(
          Buffer.from(
            JSON.stringify({ _AuthEmulatorRefreshToken: 'DO NOT MODIFY', localId, provider: 'password', extraClaims: {}, projectId: PROJECT }),
          ).toString('base64'),
        ),
      ),
      'altered renewal token': withPerson(({ refreshToken }) => lab.renew(flipped(refreshToken, 40))),
      'shortened renewal token': withPerson(({ refreshToken }) => lab.renew(refreshToken.slice(0, -10))),
      'an ID token in place of a renewal token': withPerson(({ idToken }) => lab.renew(idToken)),
      'empty renewal token': () => lab.renew(''),
      'no grant type': withPerson(({ refreshToken }) => lab.token({ refresh_token: refreshToken })),
      'another grant type': withPerson(({ refreshToken }) => lab.token({ grant_type: 'password', refresh_token: refreshToken })),
      'renewal with the renewal token of the same sign-in, after an hour': withPerson(person => {
        lab.pass(3600)
        return oldRenewal(person)
      }),
      'lookup with the renewed token': withPerson(async person => {
        lab.pass(3600)
        const renewed = (await oldRenewal(person)).body
        const { claims } = partsOf(renewed.id_token)
        const facts = {
          authTimeUnchanged: claims.auth_time === claimsOf(person).auth_time,
          renewalTokenUnchanged: renewed.refresh_token === person.refreshToken,
          lifetime: claims.exp - claims.iat,
        }
        return { ...(await lab.lookup(renewed.id_token)), facts }
      }),
      'on its own: right renewal token': withPerson(oldRenewal),
      'on its own: the same renewal token a second time': withPerson(async person => {
        const first = await oldRenewal(person)
        const second = await oldRenewal(person)
        const facts = {
          firstRenewalGaveTheSameToken: first.body.refresh_token === person.refreshToken,
          accessTokenIsTheIdToken: second.body.access_token === second.body.id_token,
          projectIdIsANumber: /^\d+$/.test(second.body.project_id),
        }
        return { ...second, facts }
      }),
      'on its own: lookup with the ID token from before the renewal': withPerson(async person => {
        lab.pass(4)
        const { claims } = partsOf((await oldRenewal(person)).body.id_token)
        const facts = {
          renewedTokenKeepsAuthTime: claims.auth_time === claimsOf(person).auth_time,
          renewedTokenHasLaterIat: claims.iat > claimsOf(person).iat,
          provider: claims.firebase.sign_in_provider,
        }
        return { ...(await oldIdToken(person)), facts }
      }),
      'on its own: the renewal token with its last four characters cut off': withPerson(({ refreshToken }) =>
        lab.renew(refreshToken.slice(0, -4)),
      ),
    },
    F10: { ...tagged(f10(bare, issuer), 'Google sign-in off'), ...tagged(f10(lab, issuer), 'Google sign-in on') },
    F11: {
      'right token': custom('u-1'),
      'right token with claims { role: "admin" }': custom('u-1', { claims: { role: 'admin' } }),
      'signed with another key': custom('u-1', {}, { key: otherKey }),
      'signed with another key, under the real key id': custom(
        'u-1',
        {},
        { key: otherKey, header: { kid: lab.account.private_key_id } },
      ),
      'unsigned (alg none)': customText(
        `${encoded({ alg: 'none', typ: 'JWT' })}.${encoded({
          iss: lab.account.client_email,
          sub: lab.account.client_email,
          aud: AUDIENCE,
          iat: at(0),
          exp: at(3600),
          uid: 'u-1',
        })}.`,
      ),
      'plain text, as the emulator takes it': customText(JSON.stringify({ uid: 'u-1' })),
      'run out an hour ago': ranOut(3600),
      'run out 60 seconds ago': ranOut(60),
      'issued an hour from now': issuedIn(3600),
      'valid for two hours': validFor(7200),
      'for another project: names a made-up service account of it, signed with our key': custom('u-1', {
        iss: foreignAccount,
        sub: foreignAccount,
      }),
      'the same, signed with another key': custom('u-1', { iss: foreignAccount, sub: foreignAccount }, { key: otherKey }),
      'another audience': custom('u-1', { aud: 'https://example.com' }),
      'no user id': custom(undefined),
      'user id of 129 characters': custom('u'.repeat(129)),
      'claims with the reserved name "sub"': custom('u-1', { claims: { sub: 'u-2' } }),
      'claims with the reserved name "firebase"': custom('u-1', { claims: { firebase: {} } }),
      'no token': () => lab.call('signInWithCustomToken', { returnSecureToken: true }),
      'right token of a disabled user': withPerson(async ({ localId }) => {
        await lab.admin('accounts:update', { localId, disableUser: true })
        return custom(localId)()
      }),
      ...Object.fromEntries([240, 290, 310, 360].map(count => [`custom token run out ${count} s ago`, ranOut(count)])),
      ...Object.fromEntries([240, 360].map(count => [`custom token issued ${count} s from now`, issuedIn(count)])),
      ...Object.fromEntries([3600, 3660, 3960].map(count => [`custom token valid for ${count} s`, validFor(count)])),
      'custom token run out an hour ago and signed with another key': () =>
        custom('u-1', { iat: at(-7200), exp: at(-3600) }, { key: otherKey })(),
    },
    F13: {
      'claims { role: "admin" }': withPerson(({ localId }) => setClaims(localId, { role: 'admin' })),
      'the ID token from before the change': after(changes['claims changed by the administrator'], async person => ({
        ...(await oldIdToken(person)),
        facts: { roleInToken: roleIn(person.idToken) },
      })),
      'the first renewal after the change': after(changes['claims changed by the administrator'], async person => {
        const renewed = await oldRenewal(person)
        return { ...renewed, facts: { roleInToken: roleIn(renewed.body.id_token) } }
      }),
      'a new sign-in after the change': after(changes['claims changed by the administrator'], async ({ email, password }) => {
        const signedIn = await lab.signIn(email, password)
        return { ...signedIn, facts: { roleInToken: roleIn(signedIn.body.idToken) } }
      }),
      'claims {} take the role away': after(changes['claims changed by the administrator'], ({ localId }) => setClaims(localId, {})),
      'the first renewal after taking it away': after(changes['claims changed by the administrator'], async person => {
        await setClaims(person.localId, {})
        const renewed = await oldRenewal(person)
        return { ...renewed, facts: { roleInToken: roleIn(renewed.body.id_token) } }
      }),
      'names of claims, one at a time': withPerson(async person => {
        const names =
          'acr amr at_hash aud auth_time azp cnf c_hash exp firebase iat iss jti nbf nonce sub ' +
          'user_id uid email email_verified phone_number name picture tenant role admin'
        const facts = {}
        for (const name of names.split(' ')) {
          const answer = await setClaims(person.localId, { [name]: 'kovo-check' })
          if (answer.status !== 200) facts[name] = answer.body.error.message
          else {
            const inToken = partsOf((await oldRenewal(person)).body.id_token).claims[name]
            const kept = inToken === 'kovo-check' ? 'in the token as set' : 'the token keeps the real value'
            facts[name] = name === 'role' || name === 'admin' ? 'accepted' : `accepted, ${kept}`
          }
        }
        return { facts }
      }),
      'claims of exactly 1000 characters': withPerson(({ localId }) => setClaims(localId, ofLength(1000))),
      'claims of 1001 characters': withPerson(({ localId }) => setClaims(localId, ofLength(1001))),
      'claims that are not JSON': withPerson(({ localId }) => setClaims(localId, '"admin"')),
      'claims that are a list': withPerson(({ localId }) => setClaims(localId, '["admin"]')),
      'the user on the own account: set the display name': firstChange({ displayName: 'Ada' }),
      'the user on the own account: set claims': ownChange({ customAttributes: '{"role":"admin"}' }),
      'the user on the own account: set the address as checked': ownChange({ emailVerified: true }),
      'the user on the own account: disable': ownChange({ disableUser: true }),
      'the user on the own account: set validSince': ownChange({ validSince: String(at(0)) }),
      'a visitor names an account without any token': withPerson(({ localId }) => lab.call('update', { localId, displayName: 'Eve' })),
      'a visitor deletes an account by naming it': withPerson(({ localId }) => lab.call('delete', { localId })),
      'the user on the own account: link a made-up Google identity': ownChange({
        linkProviderUserInfo: { providerId: 'google.com', rawId: '1234567890' },
      }),
      'the user on the own account: name another account in localId': withPerson(async ({ idToken }) =>
        lab.call('update', { idToken, localId: (await lab.person()).localId, displayName: 'Ada' }),
      ),
      'the user on the own account: replace the second factors': ownChange({ mfa: { enrollments: [] } }),
      'the user on the own account: set createdAt': ownChange({ createdAt: '1' }),
      'what the accounts hold after these tries': withPerson(async own => {
        const other = await lab.person()
        const before = (await lab.lookup(own.idToken)).body.users[0]
        await lab.call('update', { idToken: own.idToken, linkProviderUserInfo: { providerId: 'google.com', rawId: '1234567890' } })
        await lab.call('update', { idToken: own.idToken, localId: other.localId, displayName: 'Ada', createdAt: '1' })
        const { users } = (await lab.admin('accounts:lookup', { localId: [own.localId, other.localId] })).body
        const [mine, others] = users
        const facts = {
          googleLinked: mine.providerUserInfo.some(({ providerId }) => providerId === 'google.com'),
          ownNameChanged: mine.displayName === 'Ada',
          otherNameChanged: others.displayName !== undefined,
          createdAtChanged: mine.createdAt !== before.createdAt,
        }
        return { facts }
      }),
      'unlink a provider of the own account': ownChange({ deleteProvider: ['google.com'] }),
      'the user on the own account: set validSince to 1': ownChange({ validSince: '1' }),
      'on its own: the user sets the own address as checked': firstChange({ emailVerified: true }),
      'on its own: the user sets own claims': firstChange({ customAttributes: '{"role":"admin"}' }),
      'on its own: the user disables the own account': firstChange({ disableUser: true }),
      'on its own: what a lookup by the user shows after these tries': withPerson(async ({ idToken, password }) => {
        for (const change of [{ emailVerified: true }, { customAttributes: '{"role":"admin"}' }, { disableUser: true }])
          await lab.call('update', { idToken, ...change })
        const answer = await lab.lookup(idToken)
        const [user] = answer.body.users
        const facts = {
          addressChecked: user.emailVerified,
          hasRole: 'customAttributes' in user,
          disabled: user.disabled,
          passwordInClearInTheAnswer: answer.text.includes(password),
        }
        return { ...answer, facts }
      }),
    },
    F14: {
      'the user changes the password, 4 s after the sign-in': after(changes['password changed by the user'], async (_, changed) => {
        const [user] = (await lab.lookup(changed.body.idToken)).body.users
        const facts = { passwordHashInLookupIsTheWordRedacted: Buffer.from(user.passwordHash, 'base64').toString() === 'REDACTED' }
        return { ...changed, facts }
      }),
      'lookup with the token that made the change': after(changes['password changed by the user'], oldIdToken),
      'renewal with the renewal token of the same sign-in': after(changes['password changed by the user'], oldRenewal),
      'the user sets validSince on the own account: lookup with the old ID token': after(
        ({ idToken }) => lab.call('update', { idToken, validSince: '1' }),
        async person => {
          const [user] = (await lab.admin('accounts:lookup', { localId: [person.localId] })).body.users
          const facts = { validSinceIsNowTheTimeOfTheCall: Number(user.validSince) === at(0), itWasSetBack: user.validSince === '1' }
          return { ...(await oldIdToken(person)), facts }
        },
      ),
      ...Object.fromEntries(
        Object.entries(changes).flatMap(([name, change]) => [
          [name, after(change, async (_, changed) => changed)],
          [`${name}: lookup with the old ID token`, after(change, oldIdToken)],
          [`${name}: renewal with the old renewal token`, after(change, oldRenewal)],
        ]),
      ),
      'password changed by the user: lookup with the token given with the change': after(
        changes['password changed by the user'],
        (_, changed) => lab.lookup(changed.body.idToken),
      ),
      'disabled, then enabled again: lookup with the old ID token': after(offAndOn, oldIdToken),
      'disabled, then enabled again: renewal with the old renewal token': after(offAndOn, oldRenewal),
      'password reset by link: lookup with the old ID token': after(reset, oldIdToken),
      'password reset by link: renewal with the old renewal token': after(reset, oldRenewal),
      'on its own: renewal after the administrator changed the password': after(changes['password changed by the administrator'], oldRenewal),
    },
    F15: {
      ...Object.fromEntries([299, 300, 1209600, 1209601].map(count => [`valid for ${count} seconds`, cookie(String(count))])),
      'no length given': cookie(undefined),
      'inside the cookie': withPerson(async ({ idToken }) => {
        const { sessionCookie } = (await lab.admin('createSessionCookie', { idToken, validDuration: '1209600' })).body
        const { claims } = partsOf(sessionCookie)
        const facts = {
          ...kindsInToken(sessionCookie),
          issuer: claims.iss.replace(PROJECT, '<project>'),
          audIsProject: claims.aud === PROJECT,
          lifetime: claims.exp - claims.iat,
          authTimeAsInIdToken: claims.auth_time === partsOf(idToken).claims.auth_time,
          signedByCookieKeys: await signedByOneOf(sessionCookie, await cookieKeys(lab)),
          signedByTokenKeys: await signedByOneOf(sessionCookie, await tokenKeys(lab)),
        }
        return { facts }
      }),
      'from an altered ID token': withPerson(person => lab.admin('createSessionCookie', { idToken: altered(person) })),
      'from a session cookie': withPerson(async ({ idToken }) => {
        const { sessionCookie } = (await lab.admin('createSessionCookie', { idToken })).body
        return lab.admin('createSessionCookie', { idToken: sessionCookie })
      }),
      'asked for by a visitor with the web key only': withPerson(({ idToken }) =>
        lab.admin('createSessionCookie', { idToken }, { 'x-goog-api-key': lab.apiKey }),
      ),
      'the cookie in place of an ID token': withPerson(async ({ idToken }) =>
        lab.lookup((await lab.admin('createSessionCookie', { idToken })).body.sessionCookie),
      ),
      "after signing out: what the administrator's lookup says": withPerson(async person => {
        const { sessionCookie } = (await lab.admin('createSessionCookie', { idToken: person.idToken })).body
        lab.pass(4)
        await signOut(person)
        const [user] = (await lab.admin('accounts:lookup', { localId: [person.localId] })).body.users
        const { claims } = partsOf(sessionCookie)
        const isEnded = Number(user.validSince) > claims.auth_time
        return {
          facts: { validSinceIsLaterThanAuthTimeOfTheCookie: isEnded, soRefusedWithCheckRevoked: isEnded, cookieItselfStillInTime: claims.exp > at(0) },
        }
      }),
      'after signing out: a new cookie from the old ID token': after(signOut, ({ idToken }) => lab.admin('createSessionCookie', { idToken })),
    },
    F16: {
      'PASSWORD_RESET: no page address': link('PASSWORD_RESET'),
      'PASSWORD_RESET: http://localhost:3000/after': link('PASSWORD_RESET', 'http://localhost:3000/after'),
      'PASSWORD_RESET: https://<project>.firebaseapp.com/after': link('PASSWORD_RESET', `https://${OWN}/after`),
      'PASSWORD_RESET: http instead of https on the own domain': link('PASSWORD_RESET', `http://${OWN}/after`),
      'PASSWORD_RESET: own domain with a port': link('PASSWORD_RESET', `https://${OWN}:8443/after`),
      'PASSWORD_RESET: a name below the own domain': link('PASSWORD_RESET', `https://a.${OWN}/after`),
      'PASSWORD_RESET: a name below localhost': link('PASSWORD_RESET', 'http://a.localhost:3000/after'),
      'PASSWORD_RESET: http://127.0.0.1:3000/after': link('PASSWORD_RESET', 'http://127.0.0.1:3000/after'),
      'PASSWORD_RESET: https://example.com/after': link('PASSWORD_RESET', 'https://example.com/after'),
      'PASSWORD_RESET: own domain as the beginning of a foreign one': link('PASSWORD_RESET', `https://${OWN}.example.com/after`),
      'PASSWORD_RESET: own domain as the user name of a foreign one': link('PASSWORD_RESET', `https://${OWN}@example.com/after`),
      'PASSWORD_RESET: javascript:alert(1)': link('PASSWORD_RESET', 'javascript:alert(1)'),
      'PASSWORD_RESET: not an address': link('PASSWORD_RESET', 'kovo'),
      'PASSWORD_RESET: empty page address': link('PASSWORD_RESET', ''),
      'PASSWORD_RESET: unknown user': () => lab.link('PASSWORD_RESET', 'nobody@app-a.test'),
      'VERIFY_EMAIL: https://example.com/after': link('VERIFY_EMAIL', 'https://example.com/after'),
      'EMAIL_SIGNIN: sign-in link while it is turned off': async () =>
        bare.link('EMAIL_SIGNIN', (await bare.person()).email, 'http://localhost:3000/after'),
      'EMAIL_SIGNIN: http://localhost:3000/after': link('EMAIL_SIGNIN', 'http://localhost:3000/after'),
      'EMAIL_SIGNIN: https://example.com/after': link('EMAIL_SIGNIN', 'https://example.com/after'),
      'EMAIL_SIGNIN: no page address': link('EMAIL_SIGNIN'),
      'EMAIL_SIGNIN: for using the code': link('EMAIL_SIGNIN', 'http://localhost:3000/after'),
      'made-up code': withPerson(({ email }) => byLink(email, 'kovo-check')),
      'right code, another address': signInCode(oobCode => byLink('another@app-a.test', oobCode)),
      'right code': signInCode((oobCode, email) => byLink(email, oobCode)),
      'the same code a second time': signInCode(async (oobCode, email) => {
        await byLink(email, oobCode)
        return byLink(email, oobCode)
      }),
      'EMAIL_SIGNIN: unknown user, sign-in link': strangerLink,
      'right code of an address without an account': async () => {
        const { email, oobCode } = (await strangerLink()).body
        return byLink(email, oobCode)
      },
      'PASSWORD_RESET: for using the code': link('PASSWORD_RESET'),
      'made-up reset code': () => lab.call('resetPassword', { oobCode: 'kovo-check', newPassword: 'new-password' }),
      'right reset code, weak password': resetCode(oobCode => lab.call('resetPassword', { oobCode, newPassword: '12345' })),
      'right reset code, only looked at': resetCode(oobCode => lab.call('resetPassword', { oobCode })),
      'right reset code': resetCode(oobCode => lab.call('resetPassword', { oobCode, newPassword: 'new-password' })),
      'the same reset code a second time': resetCode(async oobCode => {
        await lab.call('resetPassword', { oobCode, newPassword: 'new-password' })
        return lab.call('resetPassword', { oobCode, newPassword: 'other-password' })
      }),
      'password reset by link, nothing before it': withPerson(async person => {
        const isChecked = async () => (await lab.admin('accounts:lookup', { localId: [person.localId] })).body.users[0].emailVerified
        const addressCheckedBefore = await isChecked()
        const answer = await reset(person)
        return { ...answer, facts: { addressCheckedBefore, addressCheckedAfter: await isChecked() } }
      }),
    },
  }
}
