// Proof, at every boot of the lab, that this service lets the right ones in and nobody else. It runs in the service's own
// container (`docker exec`, `packages/cli/src/lab-firebase-checks.mjs`), where the keys are, so no key and no token leaves it. Each
// question goes the way the app's do: through the lab's gate, to Google's host names, over the lab's certificates.
//
// First what must work: an account of Kovo's own signs in, its token is accepted and renewed. Else a refusal proves
// nothing. Then what must be refused. The account goes at the end, and one that a stopped check left goes at the start.
// Start: `node check.mjs <settings.json>`, with `{ gate: { host, port }, caFile, timeoutMs }` on standard input. It prints one
// {@link Report} as JSON.
import { generateKeyPairSync, randomBytes, verify, X509Certificate } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import http from 'node:http'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'
import { TOKEN_ADDRESSES } from './administrator.mjs'
import { wrongAdministrator, wrongWebKey } from './answers.mjs'
import { readJsonFile } from './files.mjs'
import { readJwt, signJwt } from './jwt.mjs'
import { accountEmailOf, keysFile, signingKey } from './keys.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'
import { readSettings } from './settings.mjs'
import { CHECK_ACCOUNT } from './users.mjs'

/**
 * @typedef {{ host: string, method: 'GET' | 'POST', path: string, headers: Record<string, string>, body: string }} Question
 * @typedef {{ status: number, body: any }} Reply `status` 0: no answer; `body`: null when it is no JSON
 * @typedef {(question: Question) => Promise<Reply>} Ask
 * @typedef {{ tried: string, result: 'refused' | 'accepted' | 'unproven', said: string, answered: boolean }} Check `said`: the
 *   answer's status and code; `answered`: false when there was none, or one of a server in trouble
 * @typedef {{ kind: 'asked', checks: Check[] } | { kind: 'not_working', tried: string, said: string, answered: boolean }
 *   | { kind: 'account_left', said: string }} Report
 */

const TOOLKIT = 'identitytoolkit.googleapis.com'
const TOKEN_AUDIENCE = 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit'
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer'

/** The word an answer says no with, never more of it. @param {Reply} reply */
const codeOf = ({ body }) => {
  const said = typeof body?.error === 'string' ? body.error : body?.error?.message
  return typeof said === 'string' ? said.split(' : ')[0] : null
}
/** @param {Reply} reply */
const answerText = reply => {
  const code = codeOf(reply)
  return reply.status === 0 ? 'gave no answer' : `answered ${reply.status}${code === null ? '' : ` ${code}`}`
}
/** @param {Reply} reply */
const isAnswer = ({ status }) => status !== 0 && status < 500
const isSuccess = ({ status }) => status >= 200 && status < 300

/** What must work did not. */
class NotWorking extends Error {
  /** @param {string} tried @param {Reply} reply @param {string} [said] */
  constructor(tried, reply, said = answerText(reply)) {
    super(tried)
    this.report = /** @type {const} */ ({ kind: 'not_working', tried, said, answered: isAnswer(reply) })
  }
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, ask: Ask, now?: () => number }} lab @returns {Promise<Report>}
 */
export async function checkService({ settings, ask, now = Date.now }) {
  const { project, signInMethods } = settings
  const secrets = readJsonFile(keysFile(settings.dataDir))
  if (secrets === undefined) return { kind: 'not_working', tried: 'reading its keys', said: 'has none yet', answered: false }
  const webKey = settings.webKey ?? secrets.webKey
  const [idTokenKey, accountKey] = [signingKey(secrets.idTokenKey), signingKey(secrets.accountKey)]
  const seconds = () => Math.floor(now() / 1000)
  const madeUp = () => randomBytes(27).toString('base64url')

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

  /** @param {string} tried @param {Promise<Reply>} asked @returns {Promise<any>} the answer's body */
  const must = async (tried, asked) => {
    const reply = await asked
    if (!isSuccess(reply) || reply.body === null) throw new NotWorking(tried, reply)
    return reply.body
  }
  /** @type {Check[]} */
  const checks = []
  /** @param {string} tried @param {Promise<Reply>} asked @param {number} status @param {string} code the one right refusal */
  const refuses = async (tried, asked, status, code) => {
    const reply = await asked
    const isRefusal = reply.status === status && codeOf(reply) === code
    const result = isSuccess(reply) ? 'accepted' : isRefusal ? 'refused' : 'unproven'
    checks.push({ tried, result, said: answerText(reply), answered: isAnswer(reply) })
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
    const { idToken, refreshToken } = await signIn()
    // Made once the service has answered: a check that is made again until it does costs no key each time.
    const strangersKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    const jwt = readJwt(idToken)
    if (jwt === null) throw new NotWorking('an account signing in', { status: 200, body: null }, 'got no token')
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
    if (!isSigned) {
      const said = 'do not fit the token of a signed-in account'
      throw new NotWorking('the published token keys', { status: 200, body: null }, said)
    }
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

  /** @type {Report} */
  let report
  try {
    administrator = (await must("the lab's own service account", accessToken(accountKey.privateKey))).access_token
    await removeAccount()
    await askAll()
    report = { kind: 'asked', checks }
  } catch (error) {
    if (!(error instanceof NotWorking)) throw error
    // An acceptance counts, whatever failed after it.
    report = checks.some(({ result }) => result === 'accepted') ? { kind: 'asked', checks } : error.report
  }
  // Nothing was made without it, and nothing can be removed.
  if (administrator === null) return report
  try {
    await removeAccount()
  } catch (error) {
    if (!(error instanceof NotWorking)) throw error
    if (report.kind === 'asked' && checks.every(({ result }) => result === 'refused'))
      return { kind: 'account_left', said: `${error.report.tried} ${error.report.said}` }
  }
  return report
}

/**
 * Ask through the lab's gate, as Kovo's browsers do. @param {{ gate: { host: string, port: number }, caFile: string,
 *   timeoutMs: number }} way @returns {Ask}
 */
export function throughGate({ gate, caFile, timeoutMs }) {
  const ca = readFileSync(caFile, 'utf8')
  return ({ host, method, path, headers, body }) =>
    new Promise(resolve => {
      const none = () => resolve({ status: 0, body: null })
      const tunnel = http.request({ ...gate, method: 'CONNECT', path: `${host}:443`, timeout: timeoutMs, agent: false })
      tunnel.on('error', none).on('timeout', () => tunnel.destroy(new Error('timeout')))
      tunnel.on('response', none)
      tunnel.on('connect', (opened, socket) => {
        if (opened.statusCode !== 200) {
          socket.destroy()
          return none()
        }
        const secure = tls.connect({ socket, servername: host, ca: [ca] }, () => {
          const length = { 'content-length': String(Buffer.byteLength(body)) }
          const options = { createConnection: () => secure, method, path, headers: { host, connection: 'close', ...headers, ...length } }
          const asked = http.request({ ...options, timeout: timeoutMs }, async answer => {
            try {
              const chunks = []
              for await (const chunk of answer) chunks.push(chunk)
              resolve({ status: answer.statusCode ?? 0, body: jsonOrNull(Buffer.concat(chunks).toString('utf8')) })
            } catch {
              none() // cut short: no answer
            }
          })
          asked.on('error', none).on('timeout', () => asked.destroy(new Error('timeout')))
          asked.end(body)
        })
        secure.on('error', none)
      })
      tunnel.end()
    })
}

/** @param {string} text */
function jsonOrNull(text) {
  try {
    return JSON.parse(text)
  } catch {
    return null // a page or nothing: the caller goes by the status
  }
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const way = JSON.parse(readFileSync(0, 'utf8'))
  const report = await checkService({ settings: readSettings(process.argv[2]), ask: throughGate(way) })
  console.log(JSON.stringify(report))
}
