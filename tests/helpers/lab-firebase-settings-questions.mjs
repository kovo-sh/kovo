/**
 * The recorded questions that were asked twice, with a setting on and off: hiding of addresses, and sign-in with Google.
 * `lab-firebase-questions.mjs` asks them of a lab with each.
 */
import { encoded, OTHER_KEY as otherKey, OWN_DOMAIN as OWN } from './lab-firebase-rig.mjs'

/** @typedef {Awaited<ReturnType<typeof import('./lab-firebase-rig.mjs').startRig>>} Rig */

/** The same questions with hiding of addresses on and off. @param {Rig} lab */
export const hidingQuestions = lab => {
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
    lab.call('signUp', {
      email: `new-${lab.seconds()}@app-a.test`,
      password: 'right-password',
      returnSecureToken: true,
      ...change,
    })
  const methods = identifier =>
    lab.call('createAuthUri', { identifier, continueUri: 'http://localhost' })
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
    'new account, address already in use': async () =>
      signUp({ email: (await lab.person()).email }),
    'new account, weak password (5 characters)': () => signUp({ password: '12345' }),
    'new account, address in use and weak password': async () =>
      signUp({ email: (await lab.person()).email, password: '12345' }),
    'new account, no password': () => signUp({ password: undefined }),
    'new account, not an address': () => signUp({ email: 'kovo' }),
    'which methods has a known address': async () => methods((await lab.person()).email),
    'which methods has an unknown address': () => methods('nobody@app-a.test'),
    'signed-out visitor, method not turned on': () =>
      lab.call('signUp', { returnSecureToken: true }),
  }
}

/** Sign-in with Google's identity, turned on and off. @param {Rig} lab @param {any} issuer */
export const googleQuestions = (lab, issuer) => {
  const ask = (sent, requestUri = 'http://localhost') =>
    lab.call('signInWithIdp', {
      postBody: new URLSearchParams({ ...sent, providerId: 'google.com' }).toString(),
      requestUri,
      returnSecureToken: true,
      returnIdpCredential: true,
    })
  const claims = issuer.claims(lab.seconds())
  return {
    'identity as plain text, as the emulator takes it': () =>
      ask({ id_token: JSON.stringify(claims) }),
    'identity unsigned (alg none)': () =>
      ask({ id_token: `${encoded({ alg: 'none', typ: 'JWT' })}.${encoded(claims)}.` }),
    'identity signed with another key': () =>
      ask({ id_token: issuer.idToken(lab.seconds(), {}, otherKey) }),
    'made-up Google access token': () => ask({ access_token: 'ya29.kovo-check' }),
    'neither identity nor code': () => ask({}, 'http://localhost?providerId=google.com'),
    'made-up code in the address the window came back with': () =>
      ask(
        {},
        `https://${OWN}/__/auth/handler?code=kovo-check&state=kovo-check&providerId=google.com`,
      ),
    "the address of Google's window": () =>
      lab.call('createAuthUri', {
        providerId: 'google.com',
        continueUri: `https://${OWN}/__/auth/handler`,
      }),
  }
}
