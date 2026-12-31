// Proof, at every boot of the lab, that its Neon Auth lets the right ones in and nobody else. It runs in the service's own container
// (`docker exec`, `packages/cli/src/lab-sign-in-checks.mjs`), so no password, cookie or token leaves it. Each question goes the way
// the app's do: through the lab's gate, to the host in `NEON_AUTH_BASE_URL`, over the lab's certificate.
//
// First what must work, for two accounts of Kovo's own and an organization of the first: else a refusal proves nothing. Then what must
// be refused. Neon has no call that deletes an account, so Kovo's go by the database, at the end, and at the start those that a
// stopped check left.
// Start: `node check.mjs <settings.json>`, with `{ gate: { host, port }, caFile, timeoutMs }` on standard input. It prints one
// `Report` (`lab-sign-in/boot-check.mjs`) as JSON.
import { createPublicKey, randomBytes, verify } from 'node:crypto'
import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { bootCheck, NotWorking, throughGate } from '../lab-sign-in/boot-check.mjs'
import { readJwt } from '../lab-sign-in/jwt.mjs'
import { readSettings } from './settings.mjs'

/** What Kovo makes for the check; no lab file may name it. */
export const CHECK_ACCOUNTS = Object.freeze(['check@kovo-lab.invalid', 'other-check@kovo-lab.invalid'])
export const CHECK_ORGANIZATION = 'kovo-lab-check'
/** The path of `BASE_PATH` in `auth.mjs`, which needs the packages. */
const BASE_PATH = '/neondb/auth'
const SESSION_COOKIE = '__Secure-neon-auth.session_token='
/** A cookie that is worth nothing gets 200 and this text (Better Auth `src/api/routes/session.ts`). */
const NO_SESSION = 'null'

/** The word an answer says no with, never more of it. @param {import('../lab-sign-in/boot-check.mjs').Reply} reply */
const codeOf = ({ text, body }) => (text === NO_SESSION ? NO_SESSION : typeof body?.code === 'string' ? body.code : null)
/** Another first character: a cookie is a token and its signature, so this one is signed no more. @param {string} cookie */
const altered = cookie => {
  const [name, value] = [cookie.slice(0, SESSION_COOKIE.length), cookie.slice(SESSION_COOKIE.length)]
  return `${name}${value[0] === 'A' ? 'B' : 'A'}${value.slice(1)}`
}

/**
 * @param {{ settings: import('./settings.mjs').Settings, ask: import('../lab-sign-in/boot-check.mjs').Ask,
 *   remove: () => Promise<void> }} lab `remove`: takes away {@link CHECK_ACCOUNTS} and {@link CHECK_ORGANIZATION}, with all they have
 * @returns {Promise<import('../lab-sign-in/boot-check.mjs').Report>}
 */
export async function checkService({ settings, ask, remove }) {
  const { host } = new URL(settings.origin)
  const appOrigin = settings.appOrigins[0] ?? 'http://localhost:3000'
  const { must, refuses, report } = bootCheck(codeOf)

  const get = (path, cookie = '') =>
    ask({ host, method: 'GET', path: `${BASE_PATH}${path}`, headers: { cookie, origin: appOrigin }, body: '' })
  /** @param {string} path @param {object} body @param {Record<string, string>} [headers] */
  const post = (path, body, headers = { origin: appOrigin }) => {
    const type = { 'content-type': 'application/json' }
    return ask({ host, method: 'POST', path: `${BASE_PATH}${path}`, headers: { ...headers, ...type }, body: JSON.stringify(body) })
  }
  /** Whatever answers with a session gives a cookie for it. @param {string} tried @param {ReturnType<typeof post>} asked */
  const cookieOf = async (tried, asked) => {
    await must(tried, asked)
    const cookie = ((await asked).headers['set-cookie'] ?? []).find(line => line.startsWith(SESSION_COOKIE))
    if (cookie === undefined) throw new NotWorking(tried, 'got no session cookie')
    return cookie.split(';')[0]
  }

  async function askAll() {
    await remove()
    const madeUp = () => randomBytes(24).toString('base64url')
    const [email, otherEmail] = CHECK_ACCOUNTS
    const password = madeUp()
    const signUp = address => cookieOf('a new account signing up', post('/sign-up/email', { email: address, password, name: 'Kovo' }))
    const signIn = (given, headers) => post('/sign-in/email', { email, password: given }, headers)
    await signUp(email)
    const other = await signUp(otherEmail)
    const own = await cookieOf('an account signing in', signIn(password))
    const session = cookie => get('/get-session', cookie)
    const mustBeOf = async (address, tried, cookie) => {
      const { user } = await must(tried, session(cookie))
      if (user?.email !== address) throw new NotWorking(tried, "is not that account's")
    }
    await mustBeOf(email, 'the session of a signed-in account', own)

    const { token } = await must('a token for a signed-in account', get('/token', own))
    const { keys } = await must('the published token keys', get('/.well-known/jwks.json'))
    const jwt = readJwt(String(token))
    const key = Array.isArray(keys) ? keys.find(({ kid }) => kid === jwt?.header.kid) : undefined
    const isSigned = jwt !== null && key?.kty === 'OKP' && jwt.header.alg === 'EdDSA' &&
      verify(null, Buffer.from(jwt.signedPart), createPublicKey({ key, format: 'jwk' }), jwt.signature)
    if (!isSigned) throw new NotWorking('the published token keys', 'do not fit the token of a signed-in account')

    const made = { name: 'Kovo', slug: CHECK_ORGANIZATION }
    const { id } = await must('an account making an organization', post('/organization/create', made, { origin: appOrigin, cookie: own }))
    const organization = cookie => get(`/organization/get-full-organization?organizationId=${encodeURIComponent(id)}`, cookie)
    const read = await must('the owner reading an organization', organization(own))
    if (read.id !== id) throw new NotWorking('the owner reading an organization', 'got another one')
    // Else a refusal of the other account may be that of an account without a session.
    await mustBeOf(otherEmail, 'the session of the other account', other)

    await refuses('an account with a wrong password', signIn(madeUp()), 401, 'INVALID_EMAIL_OR_PASSWORD')
    const invented = `${SESSION_COOKIE}${encodeURIComponent(`${madeUp()}.${randomBytes(32).toString('base64')}`)}`
    await refuses('a made-up session cookie', session(invented), 200, NO_SESSION)
    await refuses('an altered session cookie', session(altered(own)), 200, NO_SESSION)
    const elsewhere = { origin: 'https://elsewhere.kovo-lab.invalid' }
    await refuses("a sign-in from an address that is not the app's", signIn(password, elsewhere), 403, 'INVALID_ORIGIN')
    await refuses('a sign-in that does not say from where', signIn(password, {}), 403, 'MISSING_OR_NULL_ORIGIN')
    const users = get('/admin/list-users?limit=1', own)
    await refuses("an ordinary account's call as administrator", users, 403, 'YOU_ARE_NOT_ALLOWED_TO_LIST_USERS')
    const foreign = 'an account reading an organization it is not in'
    await refuses(foreign, organization(other), 403, 'USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION')
    await must('an account signing out', post('/sign-out', {}, { origin: appOrigin, cookie: own }))
    await refuses('the session of an account that signed out', session(own), 200, NO_SESSION)
  }
  return report(askAll, remove)
}

/** By the database, where all that an account or an organization has goes with it. @param {import('./settings.mjs').Settings} settings */
const removeByDatabase = ({ database }) => async () => {
  const { default: pg } = await import('pg')
  const client = new pg.Client(database)
  // Without a listener a connection that breaks would end the process.
  client.on('error', () => {})
  try {
    await client.connect()
    await client.query('delete from neon_auth.organization where slug = $1', [CHECK_ORGANIZATION])
    await client.query('delete from neon_auth."user" where email = any($1)', [[...CHECK_ACCOUNTS]])
  } catch (error) {
    // Never its message, which can quote a row.
    throw new NotWorking("the removal of Kovo's own accounts", `failed (${error?.code ?? error?.name})`, false)
  } finally {
    await client.end().catch(() => {})
  }
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const way = JSON.parse(readFileSync(0, 'utf8'))
  const settings = readSettings(process.argv[2])
  console.log(JSON.stringify(await checkService({ settings, ask: throughGate(way), remove: removeByDatabase(settings) })))
}
