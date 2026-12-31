// Proof, at every boot of the lab, that this service lets the right ones in and nobody else. It runs in the service's own
// container (`docker exec`, `packages/cli/src/lab-firebase-checks.mjs`), where the keys are, so no key and no token leaves it. Each
// question goes the way the app's do: through the lab's gate, to Google's host names, over the lab's certificates.
//
// First what must work: an account of Kovo's own signs in, its token is accepted and renewed. Else a refusal proves
// nothing. Then what must be refused. The account goes at the end, and one that a stopped check left goes at the start.
// Start: `node check.mjs <settings.json>`, with `{ gate: { host, port }, caFile, timeoutMs }` on standard input. It prints one
// `Report` (`lab-sign-in/boot-check.mjs`) as JSON.
import { generateKeyPairSync, randomBytes, verify, X509Certificate } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { bootCheck, NotWorking, throughGate } from '../lab-sign-in/boot-check.mjs'
import { readJsonFile } from '../lab-sign-in/files.mjs'
import { readJwt, signJwt } from '../lab-sign-in/jwt.mjs'
import { TOKEN_ADDRESSES } from './administrator.mjs'
import { wrongAdministrator, wrongWebKey } from './answers.mjs'
import { accountEmailOf, keysFile, signingKey } from './keys.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'
import { readSettings } from './settings.mjs'
import { CHECK_ACCOUNT } from './users.mjs'

const TOOLKIT = 'identitytoolkit.googleapis.com'
const TOKEN_AUDIENCE = 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit'
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer'

/** The word an answer says no with, never more of it. @param {import('../lab-sign-in/boot-check.mjs').Reply} reply */
const codeOf = ({ body }) => {
  const said = typeof body?.error === 'string' ? body.error : body?.error?.message
  return typeof said === 'string' ? said.split(' : ')[0] : null
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, ask: import('../lab-sign-in/boot-check.mjs').Ask, now?: () => number }} lab
 * @returns {Promise<import('../lab-sign-in/boot-check.mjs').Report>}
 */
export async function checkService({ settings, ask, now = Date.now }) {
  const { project, signInMethods } = settings
  const secrets = readJsonFile(keysFile(settings.dataDir))
  if (secrets === undefined) return { kind: 'not_working', tried: 'reading its keys', said: 'has none yet', answered: false }
  const webKey = settings.webKey ?? secrets.webKey
  const [idTokenKey, accountKey] = [signingKey(secrets.idTokenKey), signingKey(secrets.accountKey)]
  const seconds = () => Math.floor(now() / 1000)
  const madeUp = () => randomBytes(27).toString('base64url')
  const { must, refuses, report } = bootCheck(codeOf)

  /** @param {string} host @param {string} path @param {object} body @param {Record<string, string>} [headers] */
  const post = (host, path, body, headers = {}) =>
    ask({ host, method: 'POST', path, headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(body) })
  /** @param {string} host @param {string} path @param {Record<string, string>} form */
  const postForm = (host, path, form) =>
    ask({
      host,
      method: 'POST',
      path,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(form).toString(),
    })
  const call = (name, body, key = webKey) => post(TOOLKIT, `/v1/accounts:${name}?key=${key}`, body)
  const renew = (token, key = webKey) =>
    postForm('securetoken.googleapis.com', `/v1/token?key=${key}`, { grant_type: 'refresh_token', refresh_token: token })
  const admin = (name, body, token) =>
    post(TOOLKIT, `/v1/projects/${project}/accounts:${name}`, body, { authorization: `Bearer ${token}` })
  const accessToken = (key, address = TOKEN_ADDRESSES[0]) => {
    const { host, pathname } = new URL(address)
    const account = accountEmailOf(project)
    const scope = 'https://www.googleapis.com/auth/cloud-platform'
    const claims = { iss: account, sub: account, aud: address, scope, iat: seconds(), exp: seconds() + 3600 }
    return postForm(host, pathname, { grant_type: JWT_BEARER, assertion: signJwt({ typ: 'JWT' }, claims, key) })
  }
  const customToken = key => {
    const account = accountEmailOf(project)
    const claims = { iss: account, sub: account, aud: TOKEN_AUDIENCE, iat: seconds(), exp: seconds() + 3600, uid: CHECK_ACCOUNT.localId }
    return signJwt({ typ: 'JWT' }, claims, key)
  }

  /** The access token of the lab's service account. @type {string | null} */
  let administrator = null
  const removeAccount = async () => {
    const { localId, email } = CHECK_ACCOUNT
    const names = { localId: [localId], email: [email] }
    const { users = [] } = await must("the administrator's look at an account", admin('lookup', names, administrator))
    for (const user of users)
      await must("the administrator's removal of Kovo's own account", admin('delete', { localId: user.localId }, administrator))
  }

  /** The way in that this app uses, as its own code goes it. */
  async function signIn() {
    const returnSecureToken = true
    if (!signInMethods.includes('password'))
      return must(
        "a custom token of the app's server",
        call('signInWithCustomToken', { token: customToken(accountKey.privateKey), returnSecureToken }),
      )
    const { email } = CHECK_ACCOUNT
    const password = madeUp()
    await must('a new account signing up', call('signUp', { email, password, returnSecureToken }))
    await refuses(
      'an account with a wrong password',
      call('signInWithPassword', { email, password: madeUp(), returnSecureToken }),
      400,
      settings.hideAddresses ? 'INVALID_LOGIN_CREDENTIALS' : 'INVALID_PASSWORD',
    )
    return must('an account signing in', call('signInWithPassword', { email, password, returnSecureToken }))
  }

  async function askAll() {
    administrator = (await must("the lab's own service account", accessToken(accountKey.privateKey))).access_token
    await removeAccount()
    const { idToken, refreshToken } = await signIn()
    // Made once the service has answered: a check that is made again until it does costs no key each time.
    const strangersKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    const jwt = readJwt(idToken)
    if (jwt === null) throw new NotWorking('an account signing in', 'got no token')
    const { header, claims } = jwt
    const lookup = (token, key = webKey) => call('lookup', { idToken: token }, key)
    await must('the token of a signed-in account', lookup(idToken))
    // What the app's own server does with a token.
    const keysPath = '/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
    const keysAsked = ask({ host: 'www.googleapis.com', method: 'GET', path: keysPath, headers: {}, body: '' })
    const published = await must('the published token keys', keysAsked)
    const certificate = published[String(header.kid)]
    const isSigned =
      typeof certificate === 'string' &&
      verify('sha256', Buffer.from(jwt.signedPart), new X509Certificate(certificate).publicKey, jwt.signature)
    if (!isSigned) throw new NotWorking('the published token keys', 'do not fit the token of a signed-in account')
    await must('the renewal of a session', renew(refreshToken))
    // The expired token below differs from this one in its time alone.
    const signed = (changes, key = idTokenKey.privateKey) => signJwt(header, { ...claims, ...changes }, key)
    await must("a token Kovo signed with the lab's own key", lookup(signed({})))

    const [head, , signature] = idToken.split('.')
    const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
    const past = seconds() - 2 * CLOCK_SECONDS
    const badTokens = {
      'a token changed after it was signed': `${head}.${part({ ...claims, admin: true })}.${signature}`,
      'a token without a signature (alg none)': `${part({ alg: 'none', typ: 'JWT' })}.${part(claims)}.`,
      "a token signed with another key under the id of the lab's": signed({}, strangersKey),
      'a token that has expired': signed({ iat: past - 3600, exp: past }),
    }
    for (const [tried, token] of Object.entries(badTokens)) await refuses(tried, lookup(token), 400, 'INVALID_ID_TOKEN')
    await refuses('a made-up renewal token', renew(madeUp()), 400, 'INVALID_REFRESH_TOKEN')
    const someone = { localId: [CHECK_ACCOUNT.localId] }
    const owner = "`Bearer owner`, which Google's emulator takes for the administrator"
    await refuses(owner, admin('lookup', someone, 'owner'), 401, wrongAdministrator().message)
    for (const address of TOKEN_ADDRESSES) {
      const at = new URL(address).host
      // Else a refusal there may be the answer of something that is not this service.
      await must(`the lab's own service account at ${at}`, accessToken(accountKey.privateKey, address))
      await refuses(`the lab's service account with another key at ${at}`, accessToken(strangersKey, address), 400, 'invalid_grant')
    }
    const signBlob = `/v1/projects/-/serviceAccounts/${accountEmailOf(project)}:signBlob`
    const payload = Buffer.from('kovo').toString('base64')
    const signedBlob = as => post('iamcredentials.googleapis.com', signBlob, { payload }, { authorization: `Bearer ${as}` })
    await must("a signature as the lab's service account", signedBlob(administrator))
    const unsigned = "a signature as the lab's service account with a made-up access token"
    await refuses(unsigned, signedBlob(madeUp()), 401, wrongAdministrator().message)
    const stranger = { token: customToken(strangersKey), returnSecureToken: true }
    await refuses('a custom token signed with another key', call('signInWithCustomToken', stranger), 400, 'INVALID_CUSTOM_TOKEN')
    const strangersWebKey = `AIza${madeUp().slice(0, 35)}`
    const wrongKey = wrongWebKey().message
    await refuses("a web key that is not the app's", lookup(idToken, strangersWebKey), 400, wrongKey)
    await refuses("a renewal with a web key that is not the app's", renew(refreshToken, strangersWebKey), 400, wrongKey)

    const signOut = { localId: claims.sub, validSince: String(Number(claims.auth_time) + 1) }
    await must('the administrator signing an account out', admin('update', signOut, administrator))
    await refuses('a renewal after the administrator signed the account out', renew(refreshToken), 400, 'TOKEN_EXPIRED')
    await refuses('a token of an account that the administrator signed out', lookup(idToken), 400, 'TOKEN_EXPIRED')
  }

  // Without the administrator nothing was made, and nothing can be removed.
  return report(askAll, async () => {
    if (administrator !== null) await removeAccount()
  })
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const way = JSON.parse(readFileSync(0, 'utf8'))
  const report = await checkService({ settings: readSettings(process.argv[2]), ask: throughGate(way) })
  console.log(JSON.stringify(report))
}
