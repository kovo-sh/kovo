/**
 * What the lab's WorkOS sign-in service (`packages/cli/assets/lab-workos/`) must answer, by number: how each question is asked,
 * the answer, and where that is written down. Each asks its own service, so none depends on another.
 *
 * Sources: D WorkOS's public documents, L the code of its libraries (`workos/workos-node` dbd716c, `workos/authkit-nextjs`
 * 6592829), E its emulator (`workos/emulate` 2feacdf), S its API description (`workos/openapi-spec` 120d54c). "?": only a real
 * environment could settle it, and the answer is Kovo's choice, the stricter one.
 */
import {
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  verify,
  X509Certificate,
} from 'node:crypto'
import { EventEmitter, once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { startLabWorkos } from '../../packages/cli/assets/lab-workos/server.mjs'
import { EVENT_TYPES, parseSettings } from '../../packages/cli/assets/lab-workos/settings.mjs'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../../src/server/core/auth/lab-idp-challenge.ts'
import { encoded, jwtOf, OTHER_KEY, partsOf, request, writeTlsFiles } from './lab-firebase-rig.mjs'

export const HOST = 'api.workos.com'
export const CLIENT = 'client_01KOVOLABAPPA'
export const KEY = 'sk_test_lab_key_of_app_a'
export const CALLBACK = 'http://localhost:3000/callback'
export const SIGNED_OUT = 'http://localhost:3000/signed-out'
export const ORIGIN = `https://${HOST}`
const ADA = { email: 'ada@app-a.test', password: 'made-up password of Ada' }
export const BEN = { email: 'ben@app-a.test', password: 'made-up password of Ben' }

/** An app with two organizations and two roles. Ada is in both, Ben in the second, and no more in the first. */
export const APP = {
  clientId: CLIENT,
  apiKey: KEY,
  host: HOST,
  // Nobody listens there: the questions ask for no mail.
  smtp: { host: '127.0.0.1', port: 9 },
  redirectUris: [CALLBACK, 'http://localhost:3000/other?kept=1'],
  signOutUris: [SIGNED_OUT, 'http://localhost:3000/bye'],
  roles: [
    { slug: 'admin', permissions: ['posts:read', 'posts:write'] },
    { slug: 'member', permissions: ['posts:read'] },
  ],
  organizations: [{ id: 'org_alpha', name: 'Alpha' }, { name: 'Beta' }],
  accounts: [
    {
      ...ADA,
      firstName: 'Ada',
      memberships: [{ organization: 'Alpha', role: 'admin' }, { organization: 'Beta' }],
    },
    {
      ...BEN,
      memberships: [{ organization: 'Alpha', status: 'inactive' }, { organization: 'Beta' }],
    },
  ],
}

export const USERS = '/user_management/users'
export const MEMBERSHIPS = '/user_management/organization_memberships'

/** @typedef {Awaited<ReturnType<typeof startWorkos>>} Lab */

/**
 * A running service on loopback, with a clock the test moves. `restart()` starts it again on the same folder.
 * @param {import('node:test').TestContext} t @param {object} [changes] of the settings
 * @param {{ policy?: object }} [more] when an event is tried again
 */
export async function startWorkos(t, changes = {}, more = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-workos-'))
  const dir = join(root, 'data')
  const listen = { host: '127.0.0.1', port: 0, ...writeTlsFiles(root) }
  const log = []
  const clock = { at: Math.floor(Date.now() / 1000) * 1000 + 500 }
  let settings
  const start = again => {
    settings = parseSettings({ ...APP, dataDir: dir, listen, ...changes, ...again })
    return startLabWorkos({
      settings,
      now: () => clock.at,
      log: line => log.push(line),
      ...more,
    })
  }
  let server = await start({})
  t.after(async () => {
    await server.close()
    rmSync(root, { recursive: true, force: true })
  })

  /** @param {string} path @param {object} [more] */
  const ask = (path, more) => request(server.port, HOST, path, { method: 'GET', ...more })
  const form = fields => ({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields).toString(),
  })
  const lab = {
    dir,
    log,
    settings: () => settings,
    ask,
    state: () => JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8')),
    seconds: () => Math.floor(clock.at / 1000),
    /** Let time pass. @param {number} count seconds */
    pass: count => (clock.at += count * 1000),
    async restart(more = {}) {
      await server.close()
      server = await start(more)
    },

    /** What an app sends the browser to; a field that is `undefined` is left out. @param {object} [fields] */
    authorize(fields = {}) {
      const app = { client_id: CLIENT, redirect_uri: CALLBACK, response_type: 'code' }
      const all = Object.entries({ ...app, provider: 'authkit', ...fields })
      const query = new URLSearchParams(all.filter(([, value]) => value !== undefined))
      return ask(`/user_management/authorize?${query}`)
    },
    /** The sign-in request that `authorize` leads to. @param {object} [fields] @returns {Promise<string>} */
    async begin(fields) {
      const { headers, text } = await lab.authorize(fields)
      if (headers.location === undefined) throw new Error(`no sign-in page: ${text}`)
      return new URL(headers.location, ORIGIN).searchParams.get('request')
    },
    /** What Kovo's browser does on the page. */
    prove: (asked, { email, password } = ADA, proof) =>
      ask(
        `${LAB_IDP_SIGN_IN_PATH}?${new URLSearchParams({ request: asked })}`,
        form({
          [LAB_IDP_FIELDS.account]: email,
          [LAB_IDP_FIELDS.proof]:
            proof ?? labIdpProof(password, { origin: ORIGIN, request: asked }, email),
        }),
      ),
    /** The code an app gets. @param {object} [fields] @param {typeof ADA} [account] @returns {Promise<string>} */
    async code(fields, account) {
      const { headers, text } = await lab.prove(await lab.begin(fields), account)
      if (headers.location === undefined) throw new Error(`no code: ${text}`)
      return new URL(headers.location).searchParams.get('code')
    },
    /** `POST /user_management/authenticate`, as the libraries send it. @param {object} fields */
    authenticate: fields =>
      ask('/user_management/authenticate', {
        method: 'POST',
        headers: { 'content-type': 'application/json;charset=utf-8' },
        body: JSON.stringify({ client_id: CLIENT, ...fields }),
      }),
    redeem: (code, more = { client_secret: KEY }) =>
      lab.authenticate({ grant_type: 'authorization_code', code, ...more }),
    renew: (token, more = { client_secret: KEY }) =>
      lab.authenticate({ grant_type: 'refresh_token', refresh_token: token, ...more }),
    /** A signed-in account: the answer to its code. @param {object} [fields] @param {typeof ADA} [account] */
    async session(fields, account) {
      const { status, body, text } = await lab.redeem(await lab.code(fields, account))
      if (status !== 200) throw new Error(`not signed in: ${text}`)
      return body
    },
    signOut: query =>
      ask(`/user_management/sessions/logout?${new URLSearchParams(query)}`).then(landing),
    keys: async (client = CLIENT) => ask(`/sso/jwks/${client}`),
    /** A call of the app's server. @param {string} call method and path @param {object} [fields] @param {string | null} [key] */
    manage(call, fields, key = KEY) {
      const [method, path] = call.split(' ')
      const authorization = key === null ? {} : { authorization: `Bearer ${key}` }
      const headers = { ...authorization, 'content-type': 'application/json;charset=utf-8' }
      return ask(path, { method, headers, body: JSON.stringify(fields) })
    },
    /** A new account that can sign in, a member of the first organization. @param {string} name @param {object} [role] */
    async member(name, role) {
      const account = { email: `${name}@app-a.test`, password: `made-up password of ${name}` }
      const { body: user } = await lab.manage(`POST ${USERS}`, { ...account, email_verified: true })
      const place = { user_id: user.id, organization_id: 'org_alpha', ...role }
      const { body: membership } = await lab.manage(`POST ${MEMBERSHIPS}`, place)
      return { account, user, membership }
    },
  }
  return lab
}

export const EVENTS_SECRET = 'made-up webhook secret of app-a'
/** Quick tries, as many as the lab's own. */
export const QUICK = { retryDelaysMs: [10, 20, 40], timeoutMs: 5_000 }

/**
 * An app that takes events. `events`: what the settings need for it; `got`: every POST; `reply(n)`: its answer to the n-th, from 0.
 * `up()` lets it listen: before that nothing answers at its port.
 * @param {import('node:test').TestContext} t @param {string[]} [types]
 */
export async function startReceiver(t, types = [...EVENT_TYPES]) {
  const news = new EventEmitter()
  const got = []
  const app = {
    got,
    reply: _n => [200, 'taken'],
    /** The events whose try the app answered with 200. */
    taken: () => got.filter(({ status }) => status === 200).map(({ event }) => event),
    /** Wait until `isThere(got)`. @param {(got: object[]) => unknown} isThere */
    async until(isThere) {
      while (!isThere(got)) await once(news, 'post')
    },
    up: () => new Promise(resolve => server.listen(port, '127.0.0.1', resolve)),
  }
  const server = http.createServer(async (req, res) => {
    if (req.method !== 'POST') return res.end('front page')
    let body = ''
    for await (const chunk of req) body += chunk
    const [status, text] = app.reply(got.length)
    got.push({ status, body, event: JSON.parse(body), signature: req.headers['workos-signature'] })
    res.writeHead(status).end(text)
    news.emit('post')
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  await new Promise(resolve => server.close(resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const url = `http://127.0.0.1:${port}/api/webhooks/workos`
  return Object.assign(app, { events: { url, types, secret: EVENTS_SECRET } })
}

/**
 * What `webhooks.constructEvent` of `@workos-inc/node` says of an event (L `signature-provider.ts`): whether it is WorkOS's.
 * @param {{ body: string, signature: string }} event @param {string} secret @param {number} at the app's clock, in milliseconds
 */
export function libraryTakes({ body, signature }, secret, at) {
  const [timestamp, hash] = signature.split(',').map(part => part.split('=')[1])
  if (!/^\d+$/.test(timestamp) || Math.abs(at - Number(timestamp)) > 180_000) return false
  return hash === createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')
}

/** Where the browser is led, without what is new each time; `null`: nowhere. */
export function landing({ status, headers, text }) {
  const isPage = String(headers['content-type']).startsWith('text/html')
  const to = headers.location ?? null
  if (to === null) return { status, to, page: isPage ? text : null }
  const { origin, pathname, searchParams } = new URL(to, ORIGIN)
  return { status, to: `${origin}${pathname}`, names: [...searchParams.keys()] }
}
/** Whether a page says no and leads nowhere. */
const refusedOnPage = answer => {
  const { status, to, page } = landing(answer)
  return { status, to, isPage: page !== null }
}
const PAGE_400 = { status: 400, to: null, isPage: true }
const PAGE_403 = { status: 403, to: null, isPage: true }

/** A refusal of a call of the app's server: with the codes inside, if it has some. */
export const denied = ({ status, body }) =>
  [status, body.code, body.errors?.map(({ code }) => code)].filter(part => part !== undefined)

/** A refusal of `authenticate`. */
const said = ({ status, body }) => [status, body.error ?? null, body.error_description ?? null]
const INVALID_CODE = [400, 'invalid_grant', 'The code has expired or is invalid.']
const INVALID_VERIFIER = [400, 'invalid_grant', 'Invalid code verifier.']
const INVALID_SECRET = [400, 'invalid_client', 'Invalid client secret.']
const INVALID_RENEWAL = [400, 'invalid_grant', 'Invalid refresh token.']

export const newVerifier = () => randomBytes(32).toString('base64url')
export const challengeOf = verifier => ({
  code_challenge: createHash('sha256').update(verifier).digest('base64url'),
  code_challenge_method: 'S256',
})

/**
 * The check of a token as the libraries make it (`jwtVerify` with the published keys), with `node:crypto` alone: the algorithm
 * of the key, the signature, the end.
 */
function appTakes(token, keys, at) {
  const [head, claims, signature] = token.split('.')
  const { kid, alg } = partsOf(token).header
  const jwk = keys.find(key => key.kid === kid && key.alg === alg)
  if (jwk === undefined) return false
  const key = createPublicKey({ key: jwk, format: 'jwk' })
  const content = Buffer.from(`${head}.${claims}`)
  const isSigned = verify('sha256', content, key, Buffer.from(signature, 'base64url'))
  return isSigned && partsOf(token).claims.exp > at
}

const membershipTo = async (lab, organization) => {
  const { refresh_token: token } = await lab.session(undefined, BEN)
  const answer = await lab.renew(token, { client_secret: KEY, organization_id: organization })
  return [said(answer), (await lab.renew(token)).status]
}

/** @type {Record<string, { source: string, answer: unknown, ask: (lab: Lab) => Promise<unknown> }>} */
export const QUESTIONS = {
  "1 authorize with the lab's client and a registered address": {
    source: 'S /user_management/authorize',
    answer: { status: 302, to: `${ORIGIN}/kovo/sign-in`, names: ['request'] },
    ask: async lab => landing(await lab.authorize({ provider: undefined })),
  },
  '2 authorize with another, well-formed client': {
    source: 'D "Redirect URIs"; the page ?',
    answer: PAGE_400,
    ask: async lab => refusedOnPage(await lab.authorize({ client_id: 'client_01KOVOLABAPPB' })),
  },
  '3 an address that is not registered, on another host and on the same one': {
    source: 'D "Redirect URIs"; the page ?',
    answer: [PAGE_400, PAGE_400, PAGE_400, PAGE_400],
    ask: lab =>
      Promise.all(
        ['https://app-b.test/callback', `${CALLBACK}/more`, `${CALLBACK}?a=1`, undefined].map(
          async redirect_uri => refusedOnPage(await lab.authorize({ redirect_uri })),
        ),
      ),
  },
  '4 javascript:, data: and an address without a host': {
    source: 'E tokens.md "Redirect URI Hosts"',
    answer: [PAGE_400, PAGE_400, PAGE_400],
    ask: lab =>
      Promise.all(
        ['javascript:alert(1)', 'data:text/html,x', 'view-source:about:blank'].map(
          async redirect_uri => refusedOnPage(await lab.authorize({ redirect_uri })),
        ),
      ),
  },
  '5 code_challenge_method=plain': {
    source: 'S: only S256',
    answer: PAGE_400,
    ask: async lab =>
      refusedOnPage(
        await lab.authorize({ ...challengeOf(newVerifier()), code_challenge_method: 'plain' }),
      ),
  },
  "6 a login_hint for another account, then the proof of one's own": {
    source: "Kovo's rule",
    answer: BEN.email,
    ask: async lab => (await lab.session({ login_hint: ADA.email }, BEN)).user.email,
  },
  '7 a wrong proof, an unknown account, the proof of another request': {
    source: "Kovo's rule",
    answer: [PAGE_403, PAGE_403, PAGE_403],
    async ask(lab) {
      const [asked, other] = [await lab.begin(), await lab.begin()]
      const elsewhere = labIdpProof(ADA.password, { origin: ORIGIN, request: other }, ADA.email)
      return [
        refusedOnPage(await lab.prove(asked, { ...ADA, password: 'another' })),
        refusedOnPage(await lab.prove(asked, { ...ADA, email: 'nobody@app-a.test' })),
        refusedOnPage(await lab.prove(asked, ADA, elsewhere)),
      ]
    },
  },
  '8 the code with the key': {
    source:
      'L authentication-response.serializer.ts; E behavior.md; S UserlandAuthenticateResponse',
    answer: {
      status: 200,
      names: ['access_token', 'authentication_method', 'organization_id', 'refresh_token', 'user'],
      organization: 'org_alpha',
      method: 'Password',
      user: { object: 'user', email: ADA.email, email_verified: true, first_name: 'Ada' },
    },
    async ask(lab) {
      const { status, body } = await lab.redeem(await lab.code())
      const { object, email, email_verified, first_name } = body.user
      return {
        status,
        names: Object.keys(body).sort(),
        organization: body.organization_id,
        method: body.authentication_method,
        user: { object, email, email_verified, first_name },
      }
    },
  },
  '9 the same code again': {
    source: 'E behavior.md "Authentication failure shapes"',
    answer: [200, INVALID_CODE],
    async ask(lab) {
      const code = await lab.code()
      return [(await lab.redeem(code)).status, said(await lab.redeem(code))]
    },
  },
  '10 a made-up code; one after 10 minutes, and one just before': {
    source: 'E the same; the time ?',
    answer: [INVALID_CODE, INVALID_CODE, 200],
    async ask(lab) {
      const late = await lab.code()
      lab.pass(1)
      const inTime = await lab.code()
      lab.pass(599)
      return [
        said(await lab.redeem('made-up')),
        said(await lab.redeem(late)),
        (await lab.redeem(inTime)).status,
      ]
    },
  },
  '11 a wrong, a missing and an unneeded verifier; then the right one': {
    source: 'E behavior.md "Client credentials"',
    answer: [INVALID_VERIFIER, INVALID_VERIFIER, INVALID_VERIFIER, 200, 200],
    async ask(lab) {
      const verifier = newVerifier()
      const bound = await lab.code(challengeOf(verifier))
      const free = await lab.code()
      const withKey = { client_secret: KEY }
      return [
        said(await lab.redeem(bound, { ...withKey, code_verifier: newVerifier() })),
        said(await lab.redeem(bound, withKey)),
        said(await lab.redeem(free, { ...withKey, code_verifier: newVerifier() })),
        // The code was not used up, and the verifier alone is enough.
        (await lab.redeem(bound, { code_verifier: verifier })).status,
        (await lab.redeem(free)).status,
      ]
    },
  },
  '12 no key and no verifier; a wrong key, with and without the right verifier': {
    source: 'E the same',
    answer: [INVALID_SECRET, INVALID_SECRET, INVALID_SECRET],
    async ask(lab) {
      const verifier = newVerifier()
      const wrong = { client_secret: 'sk_test_another' }
      const bound = await lab.code(challengeOf(verifier))
      return [
        said(await lab.redeem(await lab.code(), {})),
        said(await lab.redeem(await lab.code(), wrong)),
        said(await lab.redeem(bound, { ...wrong, code_verifier: verifier })),
      ]
    },
  },
  '13 the client is missing, malformed, another one': {
    source: 'E the same',
    answer: [
      [400, 'invalid_request', 'Missing required parameter: client_id.'],
      [400, 'invalid_client', 'Invalid client id.'],
      [400, 'invalid_client', 'Invalid client id.'],
    ],
    ask: async lab =>
      Promise.all(
        [undefined, 'app-a', 'client_01KOVOLABAPPB'].map(async client_id =>
          said(await lab.redeem('made-up', { client_secret: KEY, client_id })),
        ),
      ),
  },
  '14 the claims of the token, with an organization and without one': {
    source: 'D "Sessions"',
    answer: {
      header: { alg: 'RS256', typ: 'JWT' },
      names: ['auth_time', 'client_id', 'exp', 'iat', 'iss', 'jti', 'org_id', 'permissions'].concat(
        ['role', 'roles', 'sid', 'sub'],
      ),
      iss: `${ORIGIN}/user_management/${CLIENT}`,
      client_id: CLIENT,
      organization: ['org_alpha', 'admin', ['admin'], ['posts:read', 'posts:write']],
      lasts: 300,
      sinceSignIn: 0,
      sameUser: true,
      withoutOne: ['auth_time', 'client_id', 'exp', 'iat', 'iss', 'jti', 'sid', 'sub'],
    },
    async ask(lab) {
      const { access_token: token, user } = await lab.session()
      const { header, claims } = partsOf(token)
      const { iss, client_id, org_id, role, roles, permissions, exp, iat, auth_time, sub } = claims
      const alone = { email: 'cy@app-a.test', password: 'made-up password of Cy' }
      await lab.restart({ accounts: [alone] })
      const single = await lab.session(undefined, alone)
      return {
        header: { alg: header.alg, typ: header.typ },
        names: Object.keys(claims).sort(),
        ...{ iss, client_id, organization: [org_id, role, roles, permissions] },
        ...{ lasts: exp - iat, sinceSignIn: iat - auth_time, sameUser: sub === user.id },
        withoutOne: Object.keys(partsOf(single.access_token).claims).sort(),
      }
    },
  },
  '15 the issuer of the token and the discovery document': {
    source: 'D "Sessions"; E tokens.md "OIDC Discovery"',
    answer: [
      {
        issuer: `${ORIGIN}/user_management/${CLIENT}`,
        authorization_endpoint: `${ORIGIN}/user_management/authorize`,
        token_endpoint: `${ORIGIN}/user_management/authenticate`,
        response_types_supported: ['code'],
        jwks_uri: `${ORIGIN}/sso/jwks/${CLIENT}`,
      },
      true,
      404,
    ],
    async ask(lab) {
      const about = client => lab.ask(`/user_management/${client}/.well-known/openid-configuration`)
      const { body } = await about(CLIENT)
      const { iss } = partsOf((await lab.session()).access_token).claims
      return [body, iss === body.issuer, (await about('client_01KOVOLABAPPB')).status]
    },
  },
  "16 the public keys of the lab's client, and of another": {
    source: 'S /sso/jwks/{clientId}, JwksResponse',
    answer: [
      ['RS256', 'RSA', 'sig'],
      ['alg', 'e', 'kid', 'kty', 'n', 'use', 'x5c', 'x5t#S256'],
      { sameKey: true, sameThumbprint: true },
      404,
    ],
    async ask(lab) {
      const { keys } = (await lab.keys()).body
      const [key] = keys
      if (keys.length !== 1) throw new Error(`${keys.length} keys`)
      const certificate = new X509Certificate(Buffer.from(key.x5c[0], 'base64'))
      const thumbprint = createHash('sha256').update(certificate.raw).digest('base64url')
      return [
        [key.alg, key.kty, key.use],
        Object.keys(key).sort(),
        {
          sameKey: certificate.publicKey.export({ format: 'jwk' }).n === key.n,
          sameThumbprint: thumbprint === key['x5t#S256'],
        },
        (await lab.keys('client_01KOVOLABAPPB')).status,
      ]
    },
  },
  '17 the token at the app: as it is, altered, unsigned, with a foreign key, run out': {
    source: 'L session.ts',
    answer: [true, false, false, false, false],
    async ask(lab) {
      const { access_token: token } = await lab.session()
      const { keys } = (await lab.keys()).body
      const { header, claims } = partsOf(token)
      const [head, , signature] = token.split('.')
      const more = { ...claims, role: 'owner' }
      const tokens = [
        token,
        `${head}.${encoded(more)}.${signature}`,
        `${encoded({ ...header, alg: 'none' })}.${encoded(claims)}.`,
        jwtOf(header, claims, OTHER_KEY),
      ]
      const taken = tokens.map(each => appTakes(each, keys, lab.seconds()))
      return [...taken, appTakes(token, keys, lab.seconds() + 300)]
    },
  },
  '18 a renewal with the key, five times': {
    source: 'D "Session resilience"',
    answer: { statuses: [200], renewalTokens: 1, accessTokens: 5, sessions: 1 },
    async ask(lab) {
      const first = await lab.session()
      const answers = []
      for (let i = 0; i < 5; i++) answers.push(await lab.renew(first.refresh_token))
      const numberOf = values => new Set(values).size
      const bodies = answers.map(({ body }) => body)
      return {
        statuses: [...new Set(answers.map(({ status }) => status))],
        renewalTokens: numberOf([first, ...bodies].map(({ refresh_token }) => refresh_token)),
        accessTokens: numberOf(bodies.map(({ access_token }) => access_token)),
        sessions: numberOf(
          [first, ...bodies].map(({ access_token }) => partsOf(access_token).claims.sid),
        ),
      }
    },
  },
  '19 a renewal without the key': {
    source: 'D "Session resilience"',
    answer: [200, true],
    async ask(lab) {
      const { refresh_token: token } = await lab.session()
      const { status, body } = await lab.renew(token, {})
      return [status, body.refresh_token !== token]
    },
  },
  '20 the replaced token: at once, long after, and 30 and 31 s after the new one was used': {
    source: 'D "Session resilience"; the time from E, ?',
    answer: { atOnce: 'newest', unused: 'newest', after30: 'newest', after31: 400, newest: 200 },
    async ask(lab) {
      const { refresh_token: old } = await lab.session()
      const { refresh_token: next } = (await lab.renew(old, {})).body
      const gives = async token => {
        const { status, body } = await lab.renew(old, {})
        return body.refresh_token === token ? 'newest' : status
      }
      const atOnce = await gives(next)
      lab.pass(86_400)
      const unused = await gives(next)
      const { refresh_token: newest } = (await lab.renew(next, {})).body
      lab.pass(30)
      const after30 = await gives(newest)
      lab.pass(1)
      const [, error] = said(await lab.renew(old, {}))
      const after31 = error === 'invalid_grant' ? 400 : error
      return { atOnce, unused, after30, after31, newest: (await lab.renew(newest, {})).status }
    },
  },
  '21 a made-up renewal token': {
    source: 'D "Session resilience"',
    answer: INVALID_RENEWAL,
    ask: async lab => said(await lab.renew('made-up')),
  },
  '22 a renewal into a foreign organization, and into one that does not exist': {
    source: 'E behavior.md "Organization-scoped sessions"',
    answer: [
      [
        [400, 'organization_membership_not_found', 'User is not a member of the organization.'],
        200,
      ],
      [[400, 'organization_not_found', 'Organization not found.'], 200],
    ],
    ask: async lab => [
      await membershipTo(lab, 'org_alpha'),
      await membershipTo(lab, 'org_01KOVOLABNOBODYS'),
    ],
  },
  '23 a renewal after the sign-out, and the access token until its end': {
    source: 'D "Revoking a session"',
    answer: [INVALID_RENEWAL, true],
    async ask(lab) {
      const { access_token: token, refresh_token: renewal } = await lab.session()
      await lab.signOut({ session_id: partsOf(token).claims.sid })
      const { keys } = (await lab.keys()).body
      return [said(await lab.renew(renewal)), appTakes(token, keys, lab.seconds() + 299)]
    },
  },
  '24 a sign-out to a registered address, to none, to another one, and of an unknown session': {
    source: 'D "Sign-out URIs"; the page ?',
    answer: [
      { status: 302, to: 'http://localhost:3000/bye', names: [] },
      { status: 302, to: SIGNED_OUT, names: [] },
      [400, null, true],
      { status: 302, to: SIGNED_OUT, names: [] },
    ],
    async ask(lab) {
      const ended = async () => ({
        session_id: partsOf((await lab.session()).access_token).claims.sid,
      })
      const elsewhere = { ...(await ended()), return_to: `${SIGNED_OUT}/more` }
      const { status, to, page } = await lab.signOut(elsewhere)
      return [
        await lab.signOut({ ...(await ended()), return_to: 'http://localhost:3000/bye' }),
        await lab.signOut(await ended()),
        [status, to, page !== null],
        await lab.signOut({ session_id: 'session_01KOVOLABNOBODYS' }),
      ]
    },
  },
  "25 a call of the app's server without a key, and with a made-up one": {
    source: 'E core/middleware/auth.ts',
    answer: [
      [401, 'unauthorized'],
      [401, 'unauthorized'],
    ],
    ask: async lab => [
      denied(await lab.manage(`GET ${USERS}`, undefined, null)),
      denied(await lab.manage(`GET ${USERS}`, undefined, 'sk_test_another')),
    ],
  },
  '26 a user with an address that exists, in other capitals': {
    source: 'E routes/users.ts',
    answer: [400, 'user_creation_error', ['email_not_available']],
    ask: async lab => denied(await lab.manage(`POST ${USERS}`, { email: 'ADA@App-A.test' })),
  },
  '27 a membership with an unknown role': {
    source: 'E behavior.md "Organization Memberships"',
    answer: [422, 'invalid_role'],
    async ask(lab) {
      const { user } = await lab.member('q27')
      const { body: organization } = await lab.manage('POST /organizations', { name: 'Q27' })
      const place = { user_id: user.id, organization_id: organization.id }
      return denied(await lab.manage(`POST ${MEMBERSHIPS}`, { ...place, role_slug: 'owner' }))
    },
  },
  '28 a membership without a role': {
    source: 'D "Roles", "Default role"',
    answer: [{ slug: 'member' }, 'member'],
    async ask(lab) {
      const { account, membership } = await lab.member('q28')
      const { access_token: token } = await lab.session(undefined, account)
      return [membership.role, partsOf(token).claims.role]
    },
  },
  '29 a deactivated member renews, also once active again': {
    source: 'D "Membership management": deactivation revokes the active sessions',
    answer: [INVALID_RENEWAL, INVALID_RENEWAL],
    async ask(lab) {
      const { account, membership } = await lab.member('q29')
      const { refresh_token: token } = await lab.session(undefined, account)
      await lab.manage(`PUT ${MEMBERSHIPS}/${membership.id}/deactivate`, {})
      const deactivated = said(await lab.renew(token))
      await lab.manage(`PUT ${MEMBERSHIPS}/${membership.id}/reactivate`, {})
      return [deactivated, said(await lab.renew(token))]
    },
  },
  '30 the user is deleted, then renews; the access token until its end': {
    source: 'E behavior.md "Authentication failure shapes"',
    answer: [INVALID_RENEWAL, true],
    async ask(lab) {
      const { account, user } = await lab.member('q30')
      const { access_token: token, refresh_token: renewal } = await lab.session(undefined, account)
      await lab.manage(`DELETE ${USERS}/${user.id}`)
      const { keys } = (await lab.keys()).body
      return [said(await lab.renew(renewal)), appTakes(token, keys, lab.seconds() + 299)]
    },
  },
  '31 a role changes, then a renewal': {
    source: 'D "Sessions": a refresh picks up the change',
    answer: [
      ['member', ['posts:read']],
      ['admin', ['posts:read', 'posts:write']],
    ],
    async ask(lab) {
      const { account, membership } = await lab.member('q31')
      const roleIn = ({ access_token: token }) => {
        const { role, permissions } = partsOf(token).claims
        return [role, permissions]
      }
      const session = await lab.session(undefined, account)
      await lab.manage(`PUT ${MEMBERSHIPS}/${membership.id}`, { role_slug: 'admin' })
      return [roleIn(session), roleIn((await lab.renew(session.refresh_token)).body)]
    },
  },
  // The next three need an app that takes events (`lab.app`).
  '32 the library checks an event; the time is in milliseconds': {
    source: 'L signature-provider.ts',
    answer: [true, true],
    async ask(lab) {
      const [event] = lab.app.got
      const { created_at } = event.event
      const at = Number(/^t=(\d+), v1=[0-9a-f]{64}$/.exec(event.signature)[1])
      return [libraryTakes(event, EVENTS_SECRET, at), at >= Date.parse(created_at)]
    },
  },
  '33 the same event with another secret, with a changed body, 3 and 4 minutes old': {
    source: 'L signature-provider.ts: it allows 3 minutes',
    answer: [false, false, true, false],
    async ask(lab) {
      const [event] = lab.app.got
      const at = Number(/^t=(\d+)/.exec(event.signature)[1])
      return [
        libraryTakes(event, 'another secret', at),
        libraryTakes({ ...event, body: event.body.replace('Alpha', 'Omega') }, EVENTS_SECRET, at),
        libraryTakes(event, EVENTS_SECRET, at + 180_000),
        libraryTakes(event, EVENTS_SECRET, at + 240_000),
      ]
    },
  },
  '34 the app makes an organization, and does what the list does not name': {
    source: 'D "Webhooks"',
    answer: { same: true, unlisted: 0 },
    async ask(lab) {
      const { app } = lab
      const { user } = await lab.member('q34')
      await lab.manage(`DELETE ${USERS}/${user.id}`)
      const { body } = await lab.manage('POST /organizations', { name: 'Q34' })
      const told = () =>
        app.got.map(({ event }) => event).find(({ data }) => data.id === body.id)
      await app.until(told)
      const { event, data } = told()
      const same = event === 'organization.created' && isDeepStrictEqual(data, body)
      // They come in order, so one about the user would be there by now.
      return { same, unlisted: app.got.filter(({ event: e }) => e.event === 'user.deleted').length }
    },
  },
}
