/**
 * The questions a lab with `@neon/auth` depends on, asked of the lab's own Neon Auth (`packages/cli/assets/lab-neon/`) in a
 * container, through Neon's unchanged libraries. `tests/lab-neon-auth.test.mjs` starts it and holds the expected answers; the
 * packages are those of the test's image, never of this repository.
 *   node lab-neon-questions.mjs <settings.json without `smtp`> ask|confirm|start
 * The last line it prints is a JSON document. `confirm` asks a server with `confirmAddress`; `start` only starts one and waits until
 * it is healthy.
 */
import { generateKeyPairSync } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import pg from 'pg'
import { startMailServer } from './lab-firebase-rig.mjs'
import { startForTest } from './spawn-async.ts'

/** Where the image has the libraries. */
const fromClient = createRequire('/opt/client/package.json')
const SERVER = new URL('../../packages/cli/assets/lab-neon/server.mjs', import.meta.url).pathname
const LIBRARIES = ['@neon/auth', '@neondatabase/auth']

const settings = JSON.parse(readFileSync(process.argv[2], 'utf8'))
const BASE = `${settings.origin}/neondb/auth`
const APP = settings.appOrigins[0]
const [ADA, BEN, CLEO] = settings.accounts
const SESSION_COOKIE = '__Secure-neon-auth.session_token'
const CACHED_COOKIE = '__Secure-neon-auth.local.session_data'

/** What must not be in the log: every password, cookie, token and code of this run. */
const secrets = new Set([process.env.KOVO_NEON_AUTH_SECRET, settings.database.password])
for (const { password } of settings.accounts) secrets.add(password)
/** The number of every answer, as its header has it. */
const requestIds = []
const plainFetch = globalThis.fetch
globalThis.fetch = async (...args) => {
  const answer = await plainFetch(...args)
  requestIds.push(answer.headers.get('x-neon-ret-request-id'))
  return answer
}

/** What to do at the end, whatever happens before. @type {(() => unknown)[]} */
const cleanUps = []
const run = { after: (/** @type {() => unknown} */ cleanUp) => void cleanUps.push(cleanUp) }

/** Start the server and wait until it says that it is ready. @param {{ host: string, port: number }} smtp */
async function startServer(smtp) {
  const file = join(mkdtempSync(join(tmpdir(), 'lab-neon-')), 'settings.json')
  writeFileSync(file, JSON.stringify({ ...settings, smtp }))
  const server = startForTest(run, process.execPath, [SERVER, file], {
    cwd: tmpdir(),
    env: process.env,
  })
  await new Promise((resolve, reject) => {
    const look = () => server.output().includes('lab-neon ready') && resolve(undefined)
    server.child.stdout?.on('data', look)
    server.child.once('exit', code =>
      reject(new Error(`the server ended with ${code}:\n${server.output()}`)),
    )
  })
  return server
}

const codeOf = text => {
  try {
    return JSON.parse(text)?.code
  } catch {
    return undefined
  }
}
/** A call without a library. */
async function direct(path, { method = 'POST', headers = {}, body } = {}) {
  const answer = await fetch(`${BASE}${path}`, {
    method,
    headers: { ...(body && { 'content-type': 'application/json' }), ...headers },
    body: body && JSON.stringify(body),
    redirect: 'manual',
  })
  const text = await answer.text()
  return { status: answer.status, code: codeOf(text), text, headers: answer.headers }
}
const short = ({ status, code }) => `${status} ${code}`

const partsOf = token =>
  token
    .split('.')
    .slice(0, 2)
    .map(part => JSON.parse(Buffer.from(part, 'base64url')))
/** One character of `text` changed. */
const altered = (text, at) =>
  text.slice(0, at) + (text[at] === 'A' ? 'B' : 'A') + text.slice(at + 1)

/** An app with this library, and the people who use it. @param {string} library @param {() => Promise<{ to: string, text: string }>} nextMail */
async function appWith(library, nextMail) {
  const { createAuthServer, handleAuthProxyRequest, parseSetCookies } = await import(
    fromClient.resolve(`${library}/server`)
  )
  const tag = library.slice(1).replace('/', '-')
  const cookieSecret = 'c'.repeat(32)

  /** What the app's own route answers, which is this function of the library (`auth.handler()` in Next.js). A body makes it a POST. */
  const appRoute = (path, { cookie = '', origin = APP, body }) => {
    const headers = { cookie, origin, 'content-type': 'application/json' }
    const post = body && { method: 'POST', body: JSON.stringify(body) }
    const request = new Request(`${APP}/api/auth/${path}`, { headers, ...post })
    return handleAuthProxyRequest({
      request,
      path: path.split('?')[0],
      baseUrl: BASE,
      cookieSecret,
    })
  }

  /** Somebody at a browser of their own. */
  function visitor(origin = APP) {
    /** @type {Map<string, string>} */
    const jar = new Map()
    const cookies = () =>
      [...jar].map(([name, value]) => `${name}=${encodeURIComponent(value)}`).join('; ')
    return {
      jar,
      cookies,
      /** A call through the app. @param {string} path @param {object} [body] */
      async call(path, body) {
        const answer = await appRoute(path, { cookie: cookies(), origin, body })
        for (const { name, value, maxAge } of answer.headers
          .getSetCookie()
          .flatMap(parseSetCookies)) {
          if (maxAge === 0) jar.delete(name)
          else jar.set(name, value)
          if (value !== '') secrets.add(value)
        }
        return { status: answer.status, data: await answer.json() }
      },
    }
  }
  const said = ({ status, data }) => (status === 200 ? 'ok' : `${status} ${data?.code}`)
  const must = answer => {
    if (answer.status !== 200) throw new Error(`${library}: ${said(answer)}`)
    return answer.data
  }
  async function signedIn({ email, password }) {
    const one = visitor()
    must(await one.call('sign-in/email', { email, password }))
    return one
  }
  /** The next mail, with the code or the link in it. */
  const mailed = async () => {
    const { to, text } = await nextMail()
    const [, secret] = text.split('\r\n\r\n')
    secrets.add(secret)
    return { to, secret }
  }
  /** Another code of the same form. @param {string} code */
  const otherThan = code => (code[0] === '1' ? '2' : '1') + code.slice(1)
  return {
    ...{ createAuthServer, tag, cookieSecret, appRoute, visitor, said, must, signedIn },
    ...{ mailed, otherThan },
  }
}

async function ask(library, nextMail) {
  const app = await appWith(library, nextMail)
  const { createAuthServer, tag, cookieSecret, appRoute, visitor, said, must, signedIn } = app
  const { mailed, otherThan } = app
  const jose = await import(fromClient.resolve('jose'))
  let people = 0
  async function newPerson() {
    const person = {
      email: `${tag}-${++people}@app-a.test`,
      password: `password-${tag}-${people}`,
      name: 'New',
    }
    secrets.add(person.password)
    const one = visitor()
    must(await one.call('sign-up/email', person))
    return { ...one, ...person }
  }
  const tokenOf = async one => {
    const { token } = must(await one.call('token'))
    secrets.add(token)
    return token
  }
  const claimsOf = async one => partsOf(await tokenOf(one))[1]
  const idOf = async (one, slug) =>
    must(await one.call('organization/list')).find(o => o.slug === slug).id
  const [north, south] = settings.organizations

  const answers = {}

  const signIn = await direct('/sign-in/email', {
    headers: { origin: APP },
    body: { email: ADA.email, password: ADA.password },
  })
  const setCookies = signIn.headers.getSetCookie()
  for (const cookie of setCookies)
    secrets.add(decodeURIComponent(cookie.split(';')[0].split('=')[1]))
  // As a server action of the app signs in, with the library's other half.
  const actionCookies = new Map()
  const context = {
    getCookies: () => '',
    setCookie: (name, value) => void actionCookies.set(name, value),
    getHeader: () => null,
    getOrigin: () => APP,
    getFramework: () => 'nextjs',
  }
  const action = createAuthServer({ baseUrl: BASE, context: () => context, cookieSecret })
  const { data, error } = await action.signIn.email({ email: ADA.email, password: ADA.password })
  for (const value of actionCookies.values()) secrets.add(value)
  answers[1] = {
    action: error?.message ?? data.user.email,
    app: [...(await signedIn(ADA)).jar.keys()].sort(),
    status: signIn.status,
    cookies: setCookies.map(cookie => {
      const [pair, ...attributes] = cookie.split('; ')
      return [
        pair.split('=')[0],
        ...attributes.filter(a => /^(HttpOnly|Secure|SameSite)/i.test(a)).sort(),
      ]
    }),
  }

  answers[2] = {
    wrongPassword: said(
      await visitor().call('sign-in/email', { email: ADA.email, password: 'not-the-password' }),
    ),
    unknownAddress: said(
      await visitor().call('sign-in/email', { email: 'nobody@app-a.test', password: ADA.password }),
    ),
  }

  answers[3] = said(
    await visitor().call('sign-up/email', {
      email: ADA.email,
      password: 'another-password',
      name: 'Ada',
    }),
  )

  const cookie = (await signedIn(ADA)).cookies()
  const body = { email: ADA.email, password: ADA.password, name: 'Ada' }
  const withoutOrigin = [
    {},
    { cookie },
    { referer: `${APP}/sign-in` },
    { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors' },
    { 'x-neon-auth-proxy': 'nextjs', 'x-forwarded-host': new URL(APP).host },
  ]
  const each = async path => {
    const got = new Set()
    for (const headers of withoutOrigin) got.add(short(await direct(path, { headers, body })))
    return [...got]
  }
  answers[4] = {
    signIn: await each('/sign-in/email'),
    signInWithCode: await each('/sign-in/email-otp'),
    signOut: await each('/sign-out'),
    signUp: await each('/sign-up/email'),
    nullOrigin: short(
      await direct('/sign-in/email', {
        headers: { origin: 'null', 'sec-fetch-site': 'same-origin' },
        body,
      }),
    ),
    stillSignedIn:
      (await direct('/get-session', { method: 'GET', headers: { cookie } })).text !== 'null',
  }

  const from = async origin =>
    said(await visitor(origin).call('sign-in/email', { email: ADA.email, password: ADA.password }))
  answers[5] = {
    foreign: await from('https://elsewhere.test'),
    looksLikeOurs: await from(`${APP}.elsewhere.test`),
    foreignSignOut: short(
      await direct('/sign-out', { headers: { origin: 'https://elsewhere.test' } }),
    ),
    foreignCode: short(
      await direct('/sign-in/email-otp', { headers: { origin: 'https://elsewhere.test' }, body }),
    ),
    localhost: await from('http://localhost:4321'),
    listed: await from('https://one.preview.app-a.test'),
  }

  answers[6] = {}
  for (const url of [
    'https://elsewhere.test/',
    '//elsewhere.test/',
    'http://localhost:4321@elsewhere.test/',
    '/dashboard',
  ]) {
    const got = await direct('/sign-in/email', {
      headers: { origin: APP },
      body: { ...body, callbackURL: url },
    })
    const location = got.headers.get('location')
    answers[6][url] =
      got.status === 200
        ? `200 ${location}`
        : `${short(got)}${location === null ? '' : ` ${location}`}`
  }

  const session = async value => {
    const got = await direct('/get-session', {
      method: 'GET',
      headers: { cookie: `${SESSION_COOKIE}=${encodeURIComponent(value)}` },
    })
    return `${got.status} ${got.text === 'null' ? 'null' : 'a session'}`
  }
  const ada = await signedIn(ADA)
  const kept = ada.jar.get(SESSION_COOKIE)
  answers[7] = {
    right: await session(kept),
    madeUp: await session('made-up.c2lnbmF0dXJl'),
    unsigned: await session(kept.split('.')[0]),
    otherToken: await session(altered(kept, 0)),
    otherSignature: await session(altered(kept, kept.indexOf('.') + 1)),
  }

  const cached = ada.cookies()
  const [, cachedClaims] = partsOf(ada.jar.get(CACHED_COOKIE))
  must(await ada.call('sign-out', {}))
  answers[8] = await session(kept)
  const appSays = async cookie =>
    (await (await appRoute('get-session', { cookie })).json())?.user?.email ?? null
  answers[9] = {
    withCopy: (await appSays(cached)) === ADA.email,
    withoutCopy: await appSays(`${SESSION_COOKIE}=${encodeURIComponent(kept)}`),
    seconds: cachedClaims.exp - cachedClaims.iat,
  }

  const person = await newPerson()
  must(await person.call('update-user', { image: 'https://app-a.test/me.png' }))
  const token = await tokenOf(person)
  const [header, claims] = partsOf(token)
  const user = must(await person.call('get-session?disableCookieCache=true')).user
  answers[10] = {
    alg: header.alg,
    seconds: claims.exp - claims.iat,
    iss: claims.iss,
    aud: claims.aud,
    role: claims.role,
    subjectIsUser: claims.sub === user.id,
    imageOfUser: user.image,
    names: Object.keys(claims).sort(),
  }

  const keysAt = new URL(`${BASE}/.well-known/jwks.json`)
  const { keys } = await (await fetch(keysAt)).json()
  const keySet = jose.createRemoteJWKSet(keysAt)
  const verified = (jwt, more) =>
    jose
      .jwtVerify(jwt, keySet, {
        algorithms: ['EdDSA'],
        issuer: settings.origin,
        audience: settings.origin,
        ...more,
      })
      .then(
        () => 'ok',
        error => error.code,
      )
  const foreignKey = generateKeyPairSync('ed25519').privateKey
  const foreign = await new jose.SignJWT(claims).setProtectedHeader(header).sign(foreignKey)
  const [first, second, signature] = token.split('.')
  const promoted = Buffer.from(JSON.stringify({ ...claims, sub: ADA.id })).toString('base64url')
  answers[11] = {
    keysWithItsKid: keys.filter(key => key.kid === header.kid).length,
    privateParts: keys.filter(key => 'd' in key).length,
    right: await verified(token),
    altered: await verified(`${first}.${promoted}.${signature}`),
    alteredSignature: await verified(`${first}.${second}.${altered(signature, 0)}`),
    expired: await verified(token, { currentDate: new Date((claims.exp + 1) * 1000) }),
    foreign: await verified(foreign),
  }

  const ben = await signedIn(BEN)
  const northId = await idOf(ben, north.slug)
  const before = 'o' in (await claimsOf(ben))
  must(await ben.call('organization/set-active', { organizationId: northId }))
  const active = await claimsOf(ben)
  answers[12] = { before, sameId: active.o.id === northId, active: { ...active.o, id: 'its id' } }

  const boss = await signedIn(ADA)
  must(await boss.call('organization/set-active', { organizationId: northId }))
  const { members } = must(
    await boss.call(`organization/get-full-organization?organizationId=${northId}`),
  )
  const memberId = members.find(member => member.user.email === BEN.email).id
  const setRole = role =>
    boss.call('organization/update-member-role', { memberId, role, organizationId: northId })
  const oldToken = await tokenOf(ben)
  must(await setRole('admin'))
  answers[13] = {
    next: (await claimsOf(ben)).o.role,
    old: partsOf(oldToken)[1].o.role,
    oldStillVerifies: await verified(oldToken),
  }
  must(await setRole('member'))

  const slugOf = n => `${tag}-${n}`
  const made = must(await person.call('organization/create', { name: 'First', slug: slugOf(1) }))
  const madeClaims = await claimsOf(person)
  answers[14] = { active: madeClaims.o.id === made.id, role: madeClaims.o.role }

  // One joined and nine created are ten.
  const invited = must(
    await boss.call('organization/invite-member', {
      email: person.email,
      role: 'member',
      organizationId: northId,
    }),
  )
  const strangersInvitation = said(
    await ben.call('organization/accept-invitation', { invitationId: invited.id }),
  )
  must(await person.call('organization/accept-invitation', { invitationId: invited.id }))
  for (let n = 2; n <= 9; n++)
    must(await person.call('organization/create', { name: `No. ${n}`, slug: slugOf(n) }))
  answers[15] = {
    has: must(await person.call('organization/list')).length,
    oneMore: said(await person.call('organization/create', { name: 'Too many', slug: slugOf(11) })),
  }

  answers[16] = said(
    await ben.call('organization/update', { data: { name: 'Mine' }, organizationId: northId }),
  )

  const cleo = await signedIn(CLEO)
  const southId = await idOf(cleo, south.slug)
  answers[17] = {
    full: said(await ben.call(`organization/get-full-organization?organizationId=${southId}`)),
    members: said(await ben.call(`organization/list-members?organizationId=${southId}`)),
    setActive: said(await ben.call('organization/set-active', { organizationId: southId })),
  }

  answers[18] = strangersInvitation

  answers[19] = {
    list: said(await ben.call('admin/list-users')),
    setRole: said(await ben.call('admin/set-role', { userId: BEN.id, role: 'admin' })),
    administrator: said(await boss.call('admin/list-users')),
  }

  const wanted = {
    email: `${tag}-wants@app-a.test`,
    password: `password-${tag}-wants`,
    name: 'Wants',
  }
  secrets.add(wanted.password)
  const eager = visitor()
  const signUp = await eager.call('sign-up/email', {
    ...wanted,
    role: 'admin',
    plan: 'gold',
    emailVerified: true,
    id: BEN.id,
  })
  const { user: got } = must(await eager.call('get-session?disableCookieCache=true'))
  answers[20] = {
    answer: said(signUp),
    role: got.role,
    emailVerified: got.emailVerified,
    hasPlan: 'plan' in got,
    ownId: got.id !== BEN.id,
    administrator: said(await eager.call('admin/list-users')),
  }

  const codeFor = async (email, type = 'sign-in') => {
    must(await visitor().call('email-otp/send-verification-otp', { email, type }))
    const { to, secret } = await mailed()
    return { to, otp: secret }
  }
  const { to, otp } = await codeFor(CLEO.email)
  const useCode = async code =>
    said(await visitor().call('sign-in/email-otp', { email: CLEO.email, otp: code }))
  const once = await useCode(otp)
  const twice = await useCode(otp)
  const { otp: later } = await codeFor(CLEO.email)
  const misses = []
  for (let n = 0; n < 3; n++) misses.push(await useCode(otherThan(later)))
  const rightAfterThem = await useCode(later)
  const { otp: last } = await codeFor(CLEO.email)
  const seconds = await runOut(`sign-in-otp-${CLEO.email}`)
  answers[27] = {
    ...{
      mailedTo: to,
      digits: /^\d+$/.test(otp) && otp.length,
      once,
      twice,
      misses,
      rightAfterThem,
    },
    ...{ seconds, late: await useCode(last) },
  }

  // Somebody who forgot the password, with the two ways to a new one. Each time the old one is refused after it.
  const forgetful = await newPerson()
  const newPassword = n => {
    const password = `password-${tag}-anew-${n}`
    secrets.add(password)
    return password
  }
  const { email, password: forgotten } = forgetful
  const signInWith = async password =>
    said(await visitor().call('sign-in/email', { email, password }))
  const byCode = async (otp, password) =>
    said(await visitor().call('email-otp/reset-password', { email, otp, password }))
  // The call that Neon's document names.
  must(await visitor().call('forget-password/email-otp', { email }))
  const forCode = await mailed()
  const [next, newest] = [newPassword(1), newPassword(2)]
  answers.newPasswordByCode = {
    mailedToIt: forCode.to === email,
    wrong: await byCode(otherThan(forCode.secret), next),
    right: await byCode(forCode.secret, next),
    again: await byCode(forCode.secret, newest),
    old: await signInWith(forgotten),
    new: await signInWith(next),
  }

  const askForLink = (email, origin = APP, redirectTo = '/auth/reset-password') =>
    visitor(origin).call('request-password-reset', { email, redirectTo })
  /** What the app's route answers to the link, as a browser gets it. */
  const open = async () => {
    const { pathname, search } = new URL(forLink.secret)
    const answer = await appRoute(`${pathname.slice('/api/auth/'.length)}${search}`, {})
    const location = answer.headers.get('location')?.replace(inLink, 'its token') ?? 'nowhere'
    return `${answer.status} ${location}`
  }
  const byLink = async newPassword =>
    said(await visitor().call('reset-password', { newPassword, token: inLink }))
  must(await askForLink(email))
  const forLink = await mailed()
  const inLink = new URL(forLink.secret).pathname.split('/').at(-1) ?? ''
  secrets.add(inLink)
  const opened = await open()
  const linkSeconds = await secondsOf(`reset-password:${inLink}`)
  const right = await byLink(newest)
  const again = await byLink(newPassword(3))
  const openedAgain = await open()
  // Nobody has that address, so the next mail is the one after it.
  const unknown = said(await askForLink('nobody@app-a.test'))
  // Without cookies Better Auth lets it pass: the address of the link is still the app's.
  const headers = { origin: 'https://elsewhere.test' }
  must(await direct('/request-password-reset', { headers, body: { email } }))
  const fromElsewhere = await mailed()
  answers.newPasswordByLink = {
    mailedToIt: forLink.to === email,
    leadsTo: forLink.secret.replace(inLink, 'its token'),
    ...{ opened, seconds: linkSeconds, right, again },
    ...{ openedAgain, unknown, old: await signInWith(next), new: await signInWith(newest) },
    foreign: said(await askForLink(email, 'https://elsewhere.test')),
    foreignPage: said(await askForLink(email, APP, 'https://elsewhere.test/')),
    foreignOriginInLink: fromElsewhere.to !== email || new URL(fromElsewhere.secret).origin !== APP,
  }

  return answers
}

/** What a server with `confirmAddress` answers. BEN has no confirmed address, and CLEO has one. */
async function askConfirm(library, nextMail) {
  const { tag, visitor, said, must, mailed, otherThan } = await appWith(library, nextMail)
  const signIn = async ({ email, password }) => {
    const one = visitor()
    return { said: said(await one.call('sign-in/email', { email, password })), one }
  }
  const emailOf = async one =>
    must(await one.call('get-session?disableCookieCache=true'))?.user.email ?? null
  const noSession = ({ jar }) => !jar.has(SESSION_COOKIE)

  const listed = await signIn(BEN)
  const toListed = await mailed()
  const person = {
    email: `${tag}-confirms@app-a.test`,
    password: `password-${tag}-confirms`,
    name: 'Confirms',
  }
  secrets.add(person.password)
  const one = visitor()
  const { user } = must(await one.call('sign-up/email', person))
  const atSignUp = await mailed()
  const refused = await signIn(person)
  const atSignIn = await mailed()
  const wrongPassword = await signIn({ ...person, password: 'not-the-password' })
  const again = said(await visitor().call('send-verification-email', { email: person.email }))
  const atRequest = await mailed()
  const confirm = async (who, otp) =>
    said(await who.call('email-otp/verify-email', { email: person.email, otp }))
  const codes = [atSignUp, atSignIn, atRequest]
  const answers = {
    confirmed: (await signIn(CLEO)).said,
    notConfirmed: listed.said,
    mailedToIt: toListed.to === BEN.email,
    signUp: { emailVerified: user.emailVerified, noSession: noSession(one) },
    signIn: { said: refused.said, noSession: noSession(refused.one) },
    wrongPassword: wrongPassword.said,
    again,
    mailedTo: codes.every(({ to }) => to === person.email),
    // Each new one takes the place of the one before.
    older: await confirm(one, atSignIn.secret === atRequest.secret ? 'none' : atSignIn.secret),
    wrong: await confirm(one, otherThan(atRequest.secret)),
    right: await confirm(one, atRequest.secret),
    signedIn: (await emailOf(one)) === person.email,
    twice: await confirm(visitor(), atRequest.secret),
    then: (await signIn(person)).said,
  }
  return answers
}

/** How long what Neon Auth mailed is good for. @param {string} identifier its name in the database */
async function secondsOf(identifier) {
  const { rows } = await database.query(
    'select "createdAt" as made, "expiresAt" as ends from neon_auth.verification where identifier = $1',
    [identifier],
  )
  return Math.round((rows[0].ends - rows[0].made) / 1000)
}
/** Its time is over. @param {string} identifier */
async function runOut(identifier) {
  const seconds = await secondsOf(identifier)
  const past = 'update neon_auth.verification set "expiresAt" = "createdAt" where identifier = $1'
  await database.query(past, [identifier])
  return seconds
}

/** Calls that are no part of Neon Auth here, by what they answer. */
async function askNotServed() {
  const paths = [
    'ok',
    'error',
    'sign-in/social',
    'callback/google?code=a-code-in-a-query',
    'verify-email?token=a-token-in-a-query',
    'delete-user',
    'magic-link/verify',
  ]
  secrets.add('a-code-in-a-query').add('a-token-in-a-query')
  const statuses = {}
  for (const path of [...paths, 'token/anonymous', 'sign-in/social/', '../../elsewhere'])
    for (const method of ['GET', 'POST']) {
      const headers = { origin: APP }
      const { status } = await direct(`/${path}`, {
        method,
        headers,
        body: method === 'POST' ? {} : undefined,
      })
      statuses[status] = [...(statuses[status] ?? []), `${method} ${path}`]
    }
  return statuses
}

const result = {}
const database = new pg.Pool(settings.database)
run.after(() => database.end())
const what = process.argv[3]
if (what === 'confirm') settings.confirmAddress = true
try {
  const mail = await startMailServer(run)
  const server = await startServer(mail.settings)
  // No answer of Neon Auth, so it has no line in the log.
  result.health = await (await plainFetch(`${settings.origin}/health`)).json()
  if (what !== 'start') {
    const asked = what === 'ask' ? ask : askConfirm
    result.answers = {}
    for (const library of LIBRARIES) result.answers[library] = await asked(library, mail.next)
    result.mailsLeft = mail.mails.length
  }
  if (what === 'ask') result.notServed = await askNotServed()
  const closed = once(server.child, 'close')
  server.child.kill('SIGTERM')
  await closed
  const logText = server.output()
  result.log = logText.trimEnd().split('\n')
  result.requestIds = requestIds
  // Which secret it is must not be printed either.
  result.leaked = [...secrets].filter(
    secret => logText.includes(secret) || logText.includes(encodeURIComponent(secret)),
  ).length
  result.secrets = secrets.size
} finally {
  for (const cleanUp of cleanUps) await cleanUp()
}
console.log(JSON.stringify(result))
