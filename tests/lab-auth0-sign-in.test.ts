/**
 * An app that signs in with Auth0, on Kovo's fake sign-in provider: the lab file's `signIn.auth0`, what the tenant's host
 * answers, and what its tokens say. In-process (no listener): the lab file goes through the CLI's own code, and a plain
 * request stands for the app's library. The boot check and a real browser have their cases beside the other providers'.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../src/server/core/auth/lab-idp-challenge.ts'
import type { ExtHttpReply } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import type { LabIdpConfig } from '../src/server/runtime/lab/lab-idp-config.ts'
import { LabIdp } from '../src/server/runtime/lab/lab-idp.ts'
import { labIdpCli, labRepo, selfPostedForm, verifiedClaims } from './helpers/lab-idp-lab.ts'

const DOMAIN = 'app-a.eu.auth0.com'
const ORIGIN = `https://${DOMAIN}`
const APP = 'http://app-a-web:3000'
const CALLBACK = `${APP}/auth/callback`
const REPORTS = 'https://api.app-a.test'
const ORDERS = 'orders'
const ROLES = 'https://app-a.test/roles'
const SPA_ID = 'spaClientIdFromTheCode'
const ADA = {
  ...{ email: 'ada@app-a.test', password: 'lab-ada-1', name: 'Ada Owner', roles: ['admin'] },
  permissions: ['read:reports'],
}
const BOB = {
  ...{ email: 'bob@app-b.test', password: 'lab-bob-1', id: 'auth0|bob' },
  emailVerified: false,
}
const TENANT = {
  domain: DOMAIN,
  clients: [
    { name: 'web', redirectUris: ['/auth/callback'], logoutUris: ['/', '/Bye', '/bye?from=app'] },
    { name: 'spa', redirectUris: ['/auth/callback'], public: true, clientId: SPA_ID },
  ],
  apis: [
    { audience: REPORTS, permissions: ['read:reports', 'delete:reports'], rbac: true },
    { audience: ORDERS, permissions: ['read:orders'] },
  ],
}
const SIGN_IN = { auth0: TENANT, claimNames: { roles: ROLES }, accounts: [ADA, BOB] }

const VERIFIER = 'a-code-verifier-of-the-app-that-is-long-enough'
const PKCE = {
  code_challenge: createHash('sha256').update(VERIFIER).digest('base64url'),
  code_challenge_method: 'S256',
}
const DAY_SEC = 86_400
type Query = Record<string, string>
type Tokens = Record<string, any>
type Headers = Array<[string, string]>

const parse = (reply: ExtHttpReply): Tokens => JSON.parse(reply.body)
const locationOf = (reply: ExtHttpReply): URL => {
  const location = reply.headers.find(([name]) => name === 'location')?.[1]
  return new URL(location ?? assert.fail(`${reply.status} ${reply.body}`), ORIGIN)
}

/** The tenant as a lab boot makes it from the lab file. */
function auth0Lab(t: TestContext, signIn: Record<string, unknown> = SIGN_IN) {
  const repo = labRepo(t, { signIn })
  const file = labIdpCli.readLabSignIn(repo)
  assert.equal(file.kind, 'on', file.reason)
  labIdpCli.mintSignInClients(repo, file)
  const config = labIdpConfigSchema.parse(labIdpCli.planLabIdp(repo, file, [APP]))
  const tenant = config.providers.find(p => p.kind === 'auth0') ?? assert.fail('no tenant')
  const [web] = tenant.clients
  const client = { client_id: web!.clientId, client_secret: web!.clientSecret ?? '' }
  let now = 1_800_000_000_000
  const log: string[] = []
  const budget = 256 * 1024
  const options = (primary: MockOidcProvider) => ({
    ...{ primary, grantBudgetBytes: budget, nowMs: () => now },
    log: (line: string) => void log.push(line),
  })
  let primary = MockOidcProvider.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 3600, grantBudgetBytes: budget },
    () => now,
  )
  let idp = LabIdp.configure(config, null, options(primary))
  const send = (method: string, path: string, headers: Headers = [], body = '') =>
    idp.handle(DOMAIN, { method, path, headers, body: Buffer.from(body) })
  const post = (path: string, form: Query, headers: Headers = []) =>
    send('POST', path, headers, new URLSearchParams(form).toString())
  const authorize = (query: Query = {}) =>
    send(
      'GET',
      `/authorize?${new URLSearchParams({
        ...{ client_id: client.client_id, redirect_uri: CALLBACK, response_type: 'code' },
        ...{ scope: 'openid', state: 'st-1', ...PKCE, ...query },
      })}`,
    )
  /** The account's answer to Kovo's page, and what the tenant says to it. */
  const answerPage = (page: URL, who: { email: string; password: string } = ADA): ExtHttpReply => {
    assert.equal(page.pathname, LAB_IDP_SIGN_IN_PATH, page.href)
    const request = page.searchParams.get('request') ?? ''
    return post(page.pathname + page.search, {
      [LAB_IDP_FIELDS.account]: who.email,
      [LAB_IDP_FIELDS.proof]: labIdpProof(who.password, { origin: ORIGIN, request }, who.email),
    })
  }
  /** Where the browser is sent after the account signed in on Kovo's page. */
  const signIn_ = (query: Query = {}, who?: { email: string; password: string }): URL =>
    locationOf(answerPage(locationOf(authorize(query)), who))
  const codeFor = (query?: Query, who?: typeof BOB | typeof ADA): string =>
    signIn_(query, who).searchParams.get('code') ?? assert.fail('no code')
  const exchange = (code: string) => ({
    ...{ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, code_verifier: VERIFIER },
  })
  const tokensOf = (reply: ExtHttpReply): Tokens => {
    assert.equal(reply.status, 200, reply.body)
    return parse(reply)
  }
  return {
    ...{ config, tenant, client, log, send, post, authorize, signIn: signIn_, codeFor, exchange },
    answerPage,
    tokens: (query?: Query, who?: typeof BOB | typeof ADA) =>
      tokensOf(post('/oauth/token', { ...client, ...exchange(codeFor(query, who)) })),
    renew: (refresh_token: string, more: Query = {}) =>
      post('/oauth/token', { ...client, grant_type: 'refresh_token', refresh_token, ...more }),
    userinfo: (token: string) => send('GET', '/userinfo', [['Authorization', `Bearer ${token}`]]),
    keys: () => parse(send('GET', '/.well-known/jwks.json')),
    read: (token: string) =>
      verifiedClaims(token, parse(send('GET', '/.well-known/jwks.json')) as any),
    advance: (sec: number) => void (now += sec * 1000),
    nowSec: () => Math.floor(now / 1000),
    issued: () => primary.snapshotIssuanceLedger().records,
    /** The service starts again: from its saved state, and with the settings of the boot, or of another one. */
    restart: (settings: LabIdpConfig = config) => {
      const saved = JSON.parse(JSON.stringify([primary.snapshot(), idp.snapshot()]))
      primary = MockOidcProvider.restore(saved[0], () => now)
      const loaded = LabIdp.restore(saved[1], options(primary))
      idp = LabIdp.configure(settings, loaded.snapshot(), options(primary))
    },
  }
}

test('an app of an Auth0 tenant signs in', async t => {
  const lab = auth0Lab(t)

  await t.test('the discovery document has the slash and names only what is there', () => {
    const document = parse(lab.send('GET', '/.well-known/openid-configuration'))
    assert.equal(document['issuer'], `${ORIGIN}/`)
    const addresses = Object.entries(document).filter(([name]) => /_(endpoint|uri)$/.test(name))
    assert.deepEqual(Object.fromEntries(addresses), {
      authorization_endpoint: `${ORIGIN}/authorize`,
      token_endpoint: `${ORIGIN}/oauth/token`,
      userinfo_endpoint: `${ORIGIN}/userinfo`,
      jwks_uri: `${ORIGIN}/.well-known/jwks.json`,
      revocation_endpoint: `${ORIGIN}/oauth/revoke`,
      end_session_endpoint: `${ORIGIN}/oidc/logout`,
    })
    assert.deepEqual(document['code_challenge_methods_supported'], ['S256'])
    assert.deepEqual(document['response_types_supported'], ['code', 'id_token'])
    assert.deepEqual(document['response_modes_supported'], ['query', 'form_post'])
  })

  await t.test(
    'a token for an API names it, and with role-based access only what the user has',
    () => {
      const scope = 'openid profile email read:reports delete:reports made:up'
      const got = lab.tokens({ audience: REPORTS, scope })
      const access = lab.read(got['access_token'])
      const iat = lab.nowSec()
      assert.deepEqual(access, {
        ...{ iss: `${ORIGIN}/`, sub: access['sub'], iat, exp: iat + DAY_SEC },
        aud: [REPORTS, `${ORIGIN}/userinfo`],
        azp: lab.client.client_id,
        scope: 'openid profile email read:reports',
        permissions: ['read:reports'],
        [ROLES]: ['admin'],
      })
      assert.match(String(access['sub']), /^auth0\|[0-9a-f]{24}$/)
      assert.equal(got['scope'], access['scope'])
      assert.equal(got['expires_in'], DAY_SEC)
      // Bob has no right there; and without `openid` the token is for the API alone.
      const none = lab.tokens({ audience: REPORTS, scope: 'read:reports' }, BOB)
      const { aud, permissions, scope: given } = lab.read(none['access_token'])
      assert.deepEqual([aud, permissions, given], [REPORTS, [], ''])
      assert.equal('id_token' in none, false)
      assert.equal(lab.userinfo(none['access_token']).status, 401)
    },
  )

  await t.test(
    'without role-based access everybody gets every known right that is asked for',
    () => {
      const got = lab.tokens({ audience: ORDERS, scope: 'openid read:orders write:orders' }, BOB)
      const access = lab.read(got['access_token'])
      assert.equal(access['scope'], 'openid read:orders')
      assert.equal('permissions' in access, false)
    },
  )

  await t.test('without an API the access token is a text nobody can read, for userinfo', () => {
    const got = lab.tokens({ scope: 'openid email' })
    const token: string = got['access_token']
    assert.match(token, /^[\w-]+$/, 'no JWT')
    assert.ok(!Buffer.from(token, 'base64url').includes(ADA.email))
    const { sub } = lab.read(got['id_token'])
    const email = { email: ADA.email, email_verified: true }
    assert.deepEqual(parse(lab.userinfo(token)), { ...email, [ROLES]: ['admin'], sub })
    // One changed character, a longer spelling of the same bytes, and the ID token.
    const flipped = `${token.slice(0, 40)}${token[40] === 'A' ? 'B' : 'A'}${token.slice(41)}`
    for (const other of [flipped, `${token}=`, 'x', got['id_token']]) {
      const refused = lab.userinfo(other)
      assert.deepEqual([refused.status, parse(refused)['error']], [401, 'invalid_token'])
    }
    assert.equal(
      lab.issued().filter(r => r.signatureSha256 === null && r.kind === 'access_token').length,
      1,
    )
  })

  await t.test('the ID token has what profile and email ask for, for ten hours', () => {
    const about = (query: Query, who?: typeof BOB) => {
      const got = lab.tokens(query, who)
      const { iss, aud, sub, iat, exp, auth_time, ...rest } = lab.read(got['id_token'])
      assert.deepEqual([iss, aud], [`${ORIGIN}/`, lab.client.client_id])
      assert.equal(Number(exp) - Number(iat), 36_000)
      assert.equal(auth_time, iat)
      assert.deepEqual(parse(lab.userinfo(got['access_token'])), { ...rest, sub }, 'userinfo')
      return { sub, rest }
    }
    assert.deepEqual(about({ scope: 'openid' }, BOB), { sub: 'auth0|bob', rest: {} })
    assert.deepEqual(about({ scope: 'openid' }).rest, { [ROLES]: ['admin'] })
    const { rest } = about({ scope: 'openid profile email' }, BOB)
    const { picture, ...bob } = rest
    assert.match(String(picture), /^https:\/\/s\.gravatar\.com\/avatar\/[0-9a-f]{32}\?/)
    assert.deepEqual(bob, {
      ...{ name: 'bob', nickname: 'bob', updated_at: new Date(lab.nowSec() * 1000).toISOString() },
      ...{ email: BOB.email, email_verified: false },
    })
  })

  await t.test('a code works once, for its own app, address and verifier', () => {
    const refused = (form: Query, status: number, error: string) => {
      const answer = lab.post('/oauth/token', form)
      assert.deepEqual([answer.status, parse(answer)['error']], [status, error])
    }
    const used = { ...lab.client, ...lab.exchange(lab.codeFor()) }
    refused({ ...used, client_secret: 'wrong' }, 401, 'invalid_client')
    refused({ ...used, client_id: 'someone-else' }, 401, 'invalid_client')
    assert.equal(lab.post('/oauth/token', used).status, 200)
    refused(used, 400, 'invalid_grant')
    refused({ ...lab.client, ...lab.exchange('made-up') }, 400, 'invalid_grant')
    const wrong = { ...lab.exchange(lab.codeFor()), code_verifier: 'another' }
    refused({ ...lab.client, ...wrong }, 400, 'invalid_grant')
    refused({ client_id: SPA_ID, ...lab.exchange(lab.codeFor()) }, 400, 'invalid_grant')
    refused({ ...lab.client, grant_type: 'client_credentials' }, 400, 'unsupported_grant_type')
  })

  await t.test(
    'the token address takes JSON, a form, Basic, and a public client without a secret',
    () => {
      const json = (body: string) =>
        lab.send(
          'POST',
          '/oauth/token',
          [['Content-Type', 'application/json; charset=utf-8']],
          body,
        )
      const body = () => ({ ...lab.client, ...lab.exchange(lab.codeFor()) })
      assert.equal(json(JSON.stringify(body())).status, 200)
      for (const bad of ['{', '[]', 'null', JSON.stringify({ ...body(), code: 7 })])
        assert.equal(parse(json(bad))['error'], 'invalid_request', bad)
      const { client_id: id, client_secret: secret } = lab.client
      const basic = `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`
      const viaBasic = lab.post('/oauth/token', lab.exchange(lab.codeFor()), [
        ['Authorization', basic],
      ])
      assert.equal(viaBasic.status, 200, viaBasic.body)
      const spa = lab.post('/oauth/token', {
        ...{ client_id: SPA_ID, ...lab.exchange(lab.codeFor({ client_id: SPA_ID })) },
      })
      assert.equal(lab.read(parse(spa)['id_token'])['aud'], SPA_ID)
    },
  )

  await t.test('the proof is for the page of the tenant, and one page gives one code', () => {
    const page = locationOf(lab.authorize())
    const request = page.searchParams.get('request') ?? ''
    const answer = (origin: string) =>
      lab.post(page.pathname + page.search, {
        [LAB_IDP_FIELDS.account]: ADA.email,
        [LAB_IDP_FIELDS.proof]: labIdpProof(ADA.password, { origin, request }, ADA.email),
      })
    assert.equal(answer('https://accounts.google.com').status, 403, 'made for another service')
    assert.ok(locationOf(answer(ORIGIN)).searchParams.get('code'))
    assert.equal(answer(ORIGIN).status, 400, 'used up')
  })

  await t.test('a refused sign-in request goes back to the app, or nowhere', () => {
    const back = (query: Query) => {
      const to = locationOf(lab.authorize(query))
      assert.equal(to.origin + to.pathname, CALLBACK, to.href)
      assert.equal(to.searchParams.has('code'), false)
      assert.equal(to.searchParams.get('state'), 'st-1')
      return to.searchParams.get('error')
    }
    assert.equal(back({ prompt: 'none' }), 'login_required')
    assert.equal(back({ audience: 'https://other.app-a.test' }), 'access_denied')
    assert.equal(back({ code_challenge_method: 'plain' }), 'invalid_request')
    assert.equal(back({ code_challenge: '' }), 'invalid_request')
    assert.equal(back({ response_type: 'token' }), 'unsupported_response_type')
    assert.equal(back({ organization: 'org_1' }), 'invalid_request')
    for (const redirect_uri of ['https://elsewhere.test/cb', `${CALLBACK}/`, `${CALLBACK}?a=1`]) {
      const answer = lab.authorize({ redirect_uri })
      assert.equal(answer.status, 400, redirect_uri)
      assert.ok(!answer.headers.some(([name]) => name === 'location'))
    }
    for (const response_mode of ['fragment', 'web_message', ''])
      assert.equal(lab.authorize({ response_mode }).status, 400, response_mode)
    const bare = new URLSearchParams({
      ...{ client_id: SPA_ID, redirect_uri: CALLBACK, response_type: 'code', scope: 'openid' },
    })
    const spa = locationOf(lab.send('GET', `/authorize?${bare}`))
    assert.equal(spa.searchParams.get('error'), 'invalid_request', 'a public app needs PKCE')
    const twice = locationOf(
      lab.send('GET', `/authorize?${bare}&${new URLSearchParams(PKCE)}&scope=x`),
    )
    assert.equal(twice.searchParams.get('error'), 'invalid_request')
  })

  // As express-openid-connect asks unless it is told to ask for a code: no secret, no PKCE.
  const FORM = { response_mode: 'form_post' }
  const ID_TOKEN = { ...FORM, response_type: 'id_token', nonce: 'n-1', scope: 'openid email' }
  const withoutPkce = (query: Query) =>
    lab.send(
      'GET',
      `/authorize?${new URLSearchParams({ client_id: SPA_ID, redirect_uri: CALLBACK, state: 'st-1', ...query })}`,
    )

  await t.test('the answer goes to the app in a form, and no value leaves its field', () => {
    const state = `"><script>alert(1)</script><form action='https://elsewhere.test/'>&quot;&amp;\r\n\u00e9`
    const answer = lab.answerPage(locationOf(lab.authorize({ ...FORM, state })))
    const { action, fields } = selfPostedForm(answer)
    assert.equal(action, CALLBACK)
    const { code = '', ...rest } = fields
    assert.deepEqual(rest, { state })
    assert.ok(!answer.headers.some(([name]) => name === 'location'))
    const headers = Object.fromEntries(answer.headers)
    assert.equal(headers['cache-control'], 'no-store')
    // The page may run its own script and nothing else.
    const [, script = ''] = /<script>([^<]*)<\/script>$/.exec(answer.body) ?? []
    const digest = createHash('sha256').update(script).digest('base64')
    assert.equal(
      headers['content-security-policy'],
      `default-src 'none'; base-uri 'none'; script-src 'sha256-${digest}'`,
    )
    const redeemed = lab.post('/oauth/token', { ...lab.client, ...lab.exchange(code) })
    assert.equal(redeemed.status, 200, redeemed.body)
  })

  await t.test('an ID token comes at once in a form, is recorded, and one page gives one', () => {
    const before = lab.issued().length
    const page = locationOf(withoutPkce(ID_TOKEN))
    // Another start of the same app stands open beside it.
    const other = locationOf(withoutPkce({ ...ID_TOKEN, nonce: 'n-2' }))
    const { action, fields } = selfPostedForm(lab.answerPage(page))
    assert.equal(action, CALLBACK)
    assert.deepEqual(Object.keys(fields), ['id_token', 'state'])
    assert.equal(fields['state'], 'st-1')
    const token = fields['id_token'] ?? ''
    const { sub, iat, ...claims } = lab.read(token)
    assert.deepEqual(claims, {
      ...{ iss: `${ORIGIN}/`, aud: SPA_ID, nonce: 'n-1', auth_time: iat },
      ...{ exp: Number(iat) + 36_000, email: ADA.email, email_verified: true, [ROLES]: ['admin'] },
    })
    const [record, ...more] = lab.issued().slice(before)
    assert.deepEqual(more, [], 'no code and no access token')
    const { kind, clientId, redirectUri, hasPkce, consentPersona, artifactSha256 } = record!
    assert.deepEqual(
      { kind, sub: record!.sub, clientId, redirectUri, hasPkce, consentPersona, artifactSha256 },
      {
        ...{ kind: 'id_token', sub, clientId: SPA_ID, redirectUri: CALLBACK, hasPkce: null },
        consentPersona: ADA.email,
        artifactSha256: createHash('sha256').update(token).digest('hex'),
      },
    )
    assert.equal(lab.answerPage(page).status, 400, 'used up')
    lab.restart()
    assert.equal(lab.answerPage(page).status, 400, 'after a restart too')
    const { id_token: second = '' } = selfPostedForm(lab.answerPage(other, BOB)).fields
    assert.deepEqual([lab.read(second)['sub'], lab.read(second)['nonce']], ['auth0|bob', 'n-2'])
    assert.equal(lab.userinfo(token).status, 401, 'it opens nothing at the tenant')
  })

  await t.test('no ID token without a nonce, outside a form or for a foreign address', () => {
    const before = lab.issued().length
    const inForm = (query: Query) => {
      const { action, fields } = selfPostedForm(withoutPkce({ ...ID_TOKEN, ...query }))
      assert.deepEqual([action, fields['state']], [CALLBACK, 'st-1'])
      assert.deepEqual(Object.keys(fields).slice(-2), ['error_description', 'state'])
      return fields['error']
    }
    assert.equal(inForm({ nonce: '' }), 'invalid_request')
    const { nonce: _none, ...bare } = ID_TOKEN
    assert.equal(selfPostedForm(withoutPkce(bare)).fields['error'], 'invalid_request')
    assert.equal(inForm({ scope: 'email' }), 'invalid_request')
    assert.equal(inForm({ prompt: 'none' }), 'login_required')
    assert.equal(inForm({ audience: 'https://other.app-a.test' }), 'access_denied')
    const code = withoutPkce({ ...FORM, response_type: 'code', scope: 'openid' })
    assert.equal(selfPostedForm(code).fields['error'], 'invalid_request', 'a code needs PKCE')
    for (const response_type of ['token', 'id_token token', 'code id_token', ''])
      assert.equal(
        selfPostedForm(withoutPkce({ ...ID_TOKEN, response_type })).fields['error'],
        'unsupported_response_type',
        response_type,
      )
    const { response_mode: _form, ...inAddress } = ID_TOKEN
    for (const query of [inAddress, { ...inAddress, response_mode: 'query' }]) {
      const to = locationOf(withoutPkce(query))
      assert.equal(to.origin + to.pathname, CALLBACK)
      assert.equal(to.searchParams.get('error'), 'unsupported_response_type')
    }
    assert.equal(withoutPkce({ ...inAddress, response_mode: 'fragment' }).status, 400)
    const twice = lab.send(
      'GET',
      `/authorize?${new URLSearchParams({ client_id: SPA_ID, redirect_uri: CALLBACK, ...ID_TOKEN })}&nonce=n-2`,
    )
    assert.equal(selfPostedForm(twice).fields['error'], 'invalid_request', 'two nonces')
    for (const redirect_uri of [
      'https://elsewhere.test/cb',
      `${CALLBACK}/`,
      'javascript:alert(1)',
    ]) {
      const answer = withoutPkce({ ...ID_TOKEN, redirect_uri })
      assert.equal(answer.status, 400, redirect_uri)
      assert.doesNotMatch(answer.body, /<form|elsewhere|javascript/)
    }
    assert.equal(lab.issued().length, before, 'nothing was given out')
  })

  await t.test('what only changes the page changes nothing, and a hint picks nobody', () => {
    const more = { connection: 'google-oauth2', screen_hint: 'signup', ui_locales: 'de' }
    const got = lab.tokens({ ...more, login_hint: ADA.email, scope: 'openid email' }, BOB)
    assert.equal(lab.read(got['id_token'])['sub'], 'auth0|bob')
  })

  await t.test('a renewal gives the same rights or fewer, and no new renewal token', () => {
    assert.equal('refresh_token' in lab.tokens({ audience: REPORTS }), false)
    const scope = 'openid email offline_access read:reports'
    const first = lab.tokens({ audience: REPORTS, scope })
    const signedInAt = lab.nowSec()
    lab.advance(3600)
    const renewed = parse(lab.renew(first['refresh_token']))
    assert.equal('refresh_token' in renewed, false)
    assert.equal(renewed['scope'], scope)
    assert.equal(lab.read(renewed['id_token'])['auth_time'], signedInAt, 'no new sign-in')
    const wants = { scope: 'openid read:reports delete:reports', audience: REPORTS }
    const fewer = lab.read(parse(lab.renew(first['refresh_token'], wants))['access_token'])
    assert.equal(fewer['scope'], 'openid read:reports')
    assert.equal(parse(lab.renew(first['refresh_token']))['scope'], scope, 'not narrowed for good')
    assert.equal(
      parse(lab.renew(first['refresh_token'], { audience: ORDERS }))['error'],
      'invalid_grant',
    )
    assert.equal(parse(lab.renew('made-up'))['error'], 'invalid_grant')
  })

  await t.test('a restart keeps keys, codes, renewal tokens and sealed tokens', () => {
    const { access_token: sealed, refresh_token: renewal } = lab.tokens({
      scope: 'openid offline_access',
    })
    const keys = lab.keys()
    const code = lab.codeFor({ audience: REPORTS, scope: 'openid read:reports' })
    lab.restart()
    assert.deepEqual(lab.keys(), keys)
    assert.equal(lab.userinfo(sealed).status, 200)
    assert.equal(lab.renew(renewal).status, 200)
    const answer = parse(lab.post('/oauth/token', { ...lab.client, ...lab.exchange(code) }))
    assert.deepEqual(lab.read(answer['access_token'])['aud'], [REPORTS, `${ORIGIN}/userinfo`])
    lab.advance(DAY_SEC)
    assert.equal(lab.userinfo(sealed).status, 401, 'good for a day')
  })

  await t.test('after signing out the browser goes only where the client lists it', () => {
    const id = lab.client.client_id
    const out = (path: string, query: Query) =>
      lab.send('GET', `${path}?${new URLSearchParams(query)}`)
    const leads = (reply: ExtHttpReply, to: string) =>
      assert.deepEqual([reply.status, locationOf(reply).href], [302, to])
    const refused = (reply: ExtHttpReply, why: RegExp) => {
      assert.equal(reply.status, 400, reply.body)
      assert.ok(!reply.headers.some(([name]) => name === 'location'))
      assert.match(reply.body, why)
      assert.doesNotMatch(reply.body, /elsewhere/)
    }
    const notListed = /not in logoutUris of this app/
    const v2 = (query: Query) => out('/v2/logout', query)
    // Without a path or with one, and with what Auth0 does not compare there.
    for (const returnTo of [APP, `${APP}/Bye`, `${APP}/Bye?a=1&error=x#top`])
      leads(v2({ client_id: id, returnTo }), new URL(returnTo).href)
    leads(v2({ client_id: id, returnTo: 'HTTP://App-A-Web:3000/Bye' }), `${APP}/Bye`)
    leads(v2({ client_id: id }), `${APP}/`)
    const foreign = ['https://elsewhere.test/', `${APP}.elsewhere.test/`, `${APP}@elsewhere.test/`]
    for (const returnTo of [...foreign, `${APP}/BYE`, `${APP}/Bye/`, '/Bye', 'javascript:alert(1)'])
      refused(v2({ client_id: id, returnTo }), notListed)
    refused(v2({ returnTo: `${APP}/Bye` }), /list of the whole tenant/)
    refused(v2({ client_id: SPA_ID, returnTo: `${APP}/Bye` }), notListed)
    refused(v2({ client_id: 'elsewhere' }), /no app with this client_id/)
    assert.equal(v2({ client_id: SPA_ID }).status, 200, 'the app lists no address')
    assert.equal(lab.send('POST', '/v2/logout').status, 405)

    const got = lab.tokens({ audience: REPORTS, scope: 'openid read:reports' })
    const id_token_hint: string = got['id_token']
    const oidc = (query: Query) => out('/oidc/logout', query)
    const post_logout_redirect_uri = `${APP}/Bye`
    const asks = { post_logout_redirect_uri, state: 's 1' }
    leads(oidc({ ...asks, client_id: id, id_token_hint }), `${APP}/Bye?state=s+1`)
    leads(oidc({ ...asks, client_id: id }), `${APP}/Bye?state=s+1`)
    leads(lab.post('/oidc/logout', { ...asks, id_token_hint }), `${APP}/Bye?state=s+1`)
    leads(oidc({ client_id: id }), `${APP}/`)
    const listed = { post_logout_redirect_uri: `${APP}/bye?from=app` }
    leads(oidc({ ...listed, client_id: id }), `${APP}/bye?from=app`)
    // Here Auth0 wants the exact address.
    for (const uri of [...foreign, `${APP}/Bye?a=1`, `${APP}/bye`, `${APP}/bYE`])
      refused(oidc({ client_id: id, post_logout_redirect_uri: uri }), notListed)
    refused(oidc({ ...asks, client_id: SPA_ID, id_token_hint }), /another app than client_id/)
    const made = `${id_token_hint.slice(0, -8)}AAAAAAAA`
    for (const other of [got['access_token'], lab.tokens()['access_token'], made, 'x'])
      refused(oidc({ ...asks, client_id: id, id_token_hint: other }), /no ID token of this tenant/)
    lab.advance(DAY_SEC)
    leads(oidc({ ...asks, id_token_hint }), `${APP}/Bye?state=s+1`)
  })

  await t.test('a renewal token ends at once, and the access token lives on', () => {
    const scope = 'openid offline_access'
    const { refresh_token: token, access_token: access } = lab.tokens({ scope })
    const { refresh_token: other } = lab.tokens({ scope })
    const revoke = (form: Query) => lab.post('/oauth/revoke', form)
    const answer = (reply: ExtHttpReply) => [reply.status, parse(reply)['error']]
    assert.deepEqual(answer(revoke({ ...lab.client, client_secret: 'wrong', token })), [
      ...[401, 'invalid_client'],
    ])
    assert.deepEqual(answer(revoke({ client_id: SPA_ID, token })), [400, 'invalid_grant'])
    assert.deepEqual(answer(revoke(lab.client)), [400, 'invalid_request'])
    assert.equal(lab.send('GET', '/oauth/revoke').status, 405)
    assert.equal(lab.renew(token).status, 200, 'nobody ended it yet')
    for (const text of ['made-up', access, token, token]) {
      const done = revoke({ ...lab.client, token: text, token_type_hint: 'refresh_token' })
      assert.deepEqual([done.status, done.body], [200, ''])
    }
    lab.restart()
    assert.deepEqual(answer(lab.renew(token)), [400, 'invalid_grant'])
    assert.equal(lab.userinfo(access).status, 200)
    assert.equal(lab.renew(other).status, 200, 'the one of another sign-in')
    const json = JSON.stringify({ ...lab.client, token: other })
    const viaJson = lab.send('POST', '/oauth/revoke', [['Content-Type', 'application/json']], json)
    assert.equal(viaJson.status, 200)
    assert.deepEqual(answer(lab.renew(other)), [400, 'invalid_grant'])
  })

  await t.test('other addresses answer 404, and the log has no secret', () => {
    lab.log.length = 0
    for (const path of [
      '/logout',
      '/samlp/logout',
      '/api/v2/users',
      '/oauth/device/code',
      '/token',
    ])
      assert.equal(lab.send('GET', `${path}?token=s3cret-value`).status, 404, path)
    assert.equal(lab.log.length, 5)
    assert.equal(lab.log[0], 'Auth0 stand-in: GET /logout is not in the lab (404)')
    lab.renew('s3cret-value')
    lab.userinfo('s3cret-value')
    lab.authorize({ audience: 's3cret-value' })
    lab.tokens()
    lab.post('/oauth/revoke', { ...lab.client, client_secret: 's3cret-value' })
    const out = (returnTo: string) =>
      lab.send(
        'GET',
        `/v2/logout?${new URLSearchParams({ client_id: lab.client.client_id, returnTo })}`,
      )
    assert.equal(out(`${APP}/Bye?error=s3cret-value`).status, 302, 'the query is the app’s own')
    out('https://s3cret-value.test/')
    withoutPkce({ ...ID_TOKEN, nonce: 's3cret-value', state: 's3cret-value', scope: 'email' })
    lab.answerPage(locationOf(withoutPkce({ ...ID_TOKEN, nonce: 's3cret-value' })))
    assert.deepEqual(lab.log.slice(5), [
      'Auth0 stand-in: POST /oauth/token refused (400 invalid_grant)',
      'Auth0 stand-in: GET /userinfo refused (401 invalid_token)',
      'Auth0 stand-in: GET /authorize refused (302 access_denied)',
      'Auth0 stand-in: POST /oauth/revoke refused (401 invalid_client)',
      'Auth0 stand-in: GET /v2/logout refused (400)',
      'Auth0 stand-in: GET /authorize refused (200 invalid_request)',
    ])
    assert.ok(!lab.log.join().includes('s3cret-value'))
  })
})

test('a tenant with a default audience, and a role without a claim name', t => {
  const { claimNames: _none, ...rest } = SIGN_IN
  const lab = auth0Lab(t, { ...rest, auth0: { ...TENANT, defaultAudience: ORDERS } })
  const got = lab.tokens({ scope: 'openid profile read:orders' })
  const access = lab.read(got['access_token'])
  assert.deepEqual(access['aud'], [ORDERS, `${ORIGIN}/userinfo`])
  const said = [access, lab.read(got['id_token']), parse(lab.userinfo(got['access_token']))]
  assert.ok(!JSON.stringify(said).includes('admin'), 'the role is in no token')
})

/** Ada and Bob are in one organization each, Cleo in none; `spa` needs one, and `kiosk` takes none. */
const CLEO = { email: 'cleo@app-c.test', password: 'lab-cleo-1' }
const KIOSK_ID = 'kioskClientIdFromTheCode'
const [web, spa] = TENANT.clients
const ORGANIZATIONS = {
  auth0: {
    ...TENANT,
    organizations: true,
    clients: [
      web,
      { ...spa, organizationUsage: 'require' },
      { ...spa, name: 'kiosk', clientId: KIOSK_ID, organizationUsage: 'deny' },
    ],
  },
  accounts: [
    { ...ADA, persona: { tenant: 'org-a' } },
    { ...BOB, persona: { tenant: 'org-b' } },
    CLEO,
  ],
}

test('accounts of two organizations sign in, each to its own', async t => {
  const lab = auth0Lab(t, ORGANIZATIONS)
  const [ofAda, ofBob] = lab.tenant.organizations.map(o => o.id)
  assert.ok(ofAda !== undefined && ofBob !== undefined)
  const scope = 'openid email offline_access read:reports'
  /** The organization in both tokens, which have to agree. */
  const organizationIn = (got: Tokens) => {
    const [access, id] = [lab.read(got['access_token']), lab.read(got['id_token'])]
    assert.deepEqual([id['org_id'], id['org_name']], [access['org_id'], access['org_name']])
    return [access['org_id'], access['org_name']]
  }
  const refusal = (to: URL) => {
    assert.equal(to.origin + to.pathname, CALLBACK, to.href)
    assert.equal(to.searchParams.has('code'), false)
    assert.equal(to.searchParams.get('state'), 'st-1')
    return [to.searchParams.get('error'), to.searchParams.get('error_description')]
  }

  await t.test('a member gets org_id in both tokens, by number or name, and no org_name', () => {
    for (const organization of [ofAda, 'org-a', 'Org-A'])
      assert.deepEqual(
        organizationIn(lab.tokens({ audience: REPORTS, scope, organization })),
        [ofAda, undefined],
        organization,
      )
    const bob = lab.tokens({ audience: REPORTS, scope, organization: ofBob }, BOB)
    assert.deepEqual(organizationIn(bob), [ofBob, undefined])
  })

  await t.test('a stranger learns nothing: the sign-in page comes first, for everybody', () => {
    for (const organization of [ofAda, 'org-a', 'org_0000000000000000', 'nobody']) {
      const page = locationOf(lab.authorize({ organization }))
      assert.equal(page.pathname, LAB_IDP_SIGN_IN_PATH, organization)
      const silent = locationOf(lab.authorize({ organization, prompt: 'none' }))
      assert.equal(silent.searchParams.get('error'), 'login_required', organization)
    }
    const issued = lab.issued().length
    const [error, words] = refusal(lab.signIn({ organization: ofAda }, BOB))
    assert.equal(error, 'access_denied')
    for (const organization of ['org-a', 'org_0000000000000000', 'nobody'])
      assert.deepEqual(refusal(lab.signIn({ organization }, BOB)), [error, words], organization)
    assert.equal(lab.issued().length, issued, 'no code was given out')
    assert.ok(lab.log.includes('Auth0 stand-in: POST /kovo/sign-in refused (302 access_denied)'))
    const inForm = { response_mode: 'form_post', response_type: 'id_token', nonce: 'n-1' }
    const page = locationOf(lab.authorize({ ...inForm, organization: ofAda }))
    assert.equal(selfPostedForm(lab.answerPage(page, BOB)).fields['error'], error)
    assert.ok(lab.log.includes('Auth0 stand-in: POST /kovo/sign-in refused (200 access_denied)'))
    assert.equal(lab.issued().length, issued, 'and no ID token')
    const { id_token = '' } = selfPostedForm(lab.answerPage(page)).fields
    assert.equal(lab.read(id_token)['org_id'], ofAda, 'a member gets it')
  })

  await t.test('without the parameter the client decides', () => {
    for (const none of [{}, { organization: '' }] as Query[])
      assert.deepEqual(organizationIn(lab.tokens({ audience: REPORTS, scope, ...none })), [
        undefined,
        undefined,
      ])
    const viaSpa = lab.codeFor({ client_id: SPA_ID, audience: REPORTS, scope }, BOB)
    const got = parse(lab.post('/oauth/token', { client_id: SPA_ID, ...lab.exchange(viaSpa) }))
    assert.deepEqual(organizationIn(got), [ofBob, undefined], 'require: the first of the account')
    assert.equal(refusal(lab.signIn({ client_id: SPA_ID }, CLEO))[0], 'access_denied')
    const kiosk = { client_id: KIOSK_ID }
    assert.equal(
      refusal(locationOf(lab.authorize({ ...kiosk, organization: ofAda })))[0],
      'invalid_request',
    )
    const plain = lab.post('/oauth/token', { ...kiosk, ...lab.exchange(lab.codeFor(kiosk)) })
    assert.equal('org_id' in lab.read(parse(plain)['id_token']), false)
  })

  await t.test('a renewal keeps the organization, and ends with the membership', () => {
    const inOrganization = lab.tokens({ audience: REPORTS, scope, organization: ofAda })
    const outside = lab.tokens({ audience: REPORTS, scope })
    const open = lab.codeFor({ audience: REPORTS, scope, organization: ofAda })
    lab.restart()
    const asksAnother = { organization: ofBob }
    for (const more of [{}, asksAnother]) {
      const renewed = lab.renew(inOrganization['refresh_token'], more)
      assert.deepEqual(organizationIn(parse(renewed)), [ofAda, undefined])
    }
    assert.deepEqual(organizationIn(parse(lab.renew(outside['refresh_token']))), [
      undefined,
      undefined,
    ])
    // The next boot has Ada in Bob's organization.
    const accounts = lab.tenant.accounts.map(a =>
      a.email === ADA.email ? { ...a, organizations: [ofBob] } : a,
    )
    lab.restart({ ...lab.config, providers: [{ ...lab.tenant, accounts }] })
    const ended = [
      lab.renew(inOrganization['refresh_token']),
      lab.post('/oauth/token', { ...lab.client, ...lab.exchange(open) }),
    ]
    for (const answer of ended)
      assert.deepEqual([answer.status, parse(answer)['error']], [400, 'invalid_grant'])
    assert.equal(lab.renew(outside['refresh_token']).status, 200, 'the account itself goes on')
  })
})

test('a tenant with numbers of its own, and names in the tokens', t => {
  const [acme, second] = ['org_9ybsU1dN2dKfDkBi', 'org_vIK75NKFvaozQsFy']
  const organizations = [
    { tenant: 'org-a', id: acme, name: 'acme' },
    { tenant: 'org-a', id: second, name: 'acme-labs' },
  ]
  const auth0 = { ...ORGANIZATIONS.auth0, organizations, organizationNames: true }
  const lab = auth0Lab(t, { ...ORGANIZATIONS, auth0 })
  const said = (query: Query, client: Query = lab.client) => {
    const code = lab.codeFor({ client_id: client['client_id'] ?? '', ...query })
    const got = parse(lab.post('/oauth/token', { ...client, ...lab.exchange(code) }))
    const { org_id, org_name } = lab.read(got['id_token'])
    return [org_id, org_name]
  }
  assert.deepEqual(said({ organization: 'acme-labs' }), [second, 'acme-labs'])
  assert.deepEqual(said({}), [undefined, undefined])
  assert.deepEqual(said({}, { client_id: SPA_ID }), [acme, 'acme'], 'the first of two')
  const { searchParams } = lab.signIn({ organization: acme }, BOB)
  assert.equal(searchParams.get('error'), 'access_denied', 'his tenant is not in the list')
})

test('the lab file: made-up organizations are the same at every boot, and the message has them', t => {
  const read = (signIn: object) => {
    const repo = labRepo(t, { signIn })
    const file = labIdpCli.readLabSignIn(repo)
    labIdpCli.mintSignInClients(repo, file)
    const [provider] = labIdpCli.planLabIdp(repo, file, [APP]).providers
    return { provider, note: labIdpCli.signInReports(file)[0].note }
  }
  const { provider, note } = read(ORGANIZATIONS)
  const [first, second] = provider.organizations
  assert.deepEqual([first.name, second.name], ['org-a', 'org-b'])
  assert.match(first.id, /^org_[0-9a-f]{16}$/)
  assert.deepEqual(read(ORGANIZATIONS).provider.organizations, provider.organizations)
  assert.ok(note.includes(`its organizations: org-a is ${first.id}, org-b is ${second.id}.`), note)
  const listed = [{ tenant: 'org-a', id: 'org_1', name: 'acme' }]
  const own = read({ ...ORGANIZATIONS, auth0: { ...ORGANIZATIONS.auth0, organizations: listed } })
  assert.match(own.note, /its organizations: acme is org_1 \(tenant org-a\)\./)
  // A service from before organizations refuses a setting it does not know.
  const without = read(SIGN_IN)
  assert.ok(!JSON.stringify(without.provider).includes('rganization'))
  assert.doesNotMatch(without.note, /organization/)
})

test('the lab file: made-up clients, the tenant host, the warning about roles', t => {
  const repo = labRepo(t, { signIn: SIGN_IN })
  const file = labIdpCli.readLabSignIn(repo)
  labIdpCli.mintSignInClients(repo, file)
  const plan = () => labIdpCli.planLabIdp(repo, file, [APP]).providers[0]
  const { clients } = plan()
  labIdpCli.mintSignInClients(repo, file)
  assert.deepEqual(plan().clients, clients, 'made up once')
  assert.match(clients[0].clientId, /^[0-9a-f]{32}$/)
  assert.deepEqual(clients[0].logoutUris, [`${APP}/`, `${APP}/Bye`, `${APP}/bye?from=app`])
  assert.deepEqual(clients[1], {
    ...{ clientId: SPA_ID, clientSecret: null, redirectUris: [CALLBACK] },
  })
  const [route, ...others] = labIdpCli.signInRoutes(file)
  assert.deepEqual([route.host, route.composeService, others], [DOMAIN, 'kovo-ext', []])
  const [report] = labIdpCli.signInReports(file)
  assert.match(
    report.note,
    /KOVO_AUTH0_WEB_CLIENT_ID, KOVO_AUTH0_WEB_CLIENT_SECRET in \.kovo\/\.env/,
  )
  assert.doesNotMatch(report.note, /_SPA_/)
  assert.ok(!JSON.stringify(report).includes(clients[0].clientSecret))
  assert.deepEqual(labIdpCli.signInOrigins([report]), [{ label: 'Auth0 sign-in', origin: ORIGIN }])

  const oidc = { redirectUris: ['/cb'] }
  const warned = (signIn: Record<string, unknown>) =>
    labIdpCli
      .signInWarnings(labIdpCli.readLabSignIn(labRepo(t, { signIn })))
      .map((w: { code: string; message: string }) => [w.code, w.message.includes(BOB.email)])
  const { claimNames: _none, ...unnamed } = SIGN_IN
  assert.deepEqual(warned(SIGN_IN), [])
  assert.deepEqual(warned(unnamed), [['auth0_sends_no_roles', false]])
  assert.deepEqual(warned({ ...unnamed, oidc }), [], 'the other provider sends them')
})

test('a malformed signIn.auth0 is refused, naming the field', t => {
  const { apis, clients } = TENANT
  const refused = (signIn: Record<string, unknown>, reason: RegExp, more: object = {}) => {
    const read = labIdpCli.readLabSignIn(labRepo(t, { signIn: { ...SIGN_IN, ...signIn }, ...more }))
    assert.equal(read.kind, 'invalid', String(reason))
    assert.match(read.reason, reason)
  }
  const tenant = (over: object) => ({ auth0: { ...TENANT, ...over } })
  for (const domain of [
    ORIGIN,
    `${DOMAIN}/`,
    `${DOMAIN}:443`,
    'App-a.eu.auth0.com',
    'localhost',
    7,
  ])
    refused(tenant({ domain }), /auth0\.domain must be the bare host/)
  refused(tenant({ domain: 'accounts.google.com' }), /which another provider of signIn has already/)
  refused(tenant({ connections: true }), /auth0 has "connections"/)
  refused(tenant({ clients: [] }), /auth0\.clients must list/)
  refused(tenant({ clients: [{ ...clients[0], name: 'My App' }] }), /clients\[0\] needs a `name`/)
  refused(tenant({ clients: [clients[0], clients[0]] }), /two named "web"/)
  refused(tenant({ clients: [{ ...clients[0], logoutUrls: ['/'] }] }), /has "logoutUrls"/)
  for (const logoutUris of ['/', ['bye'], ['//elsewhere.test'], ['https://*.app-a.test']])
    refused(tenant({ clients: [{ ...clients[0], logoutUris }] }), /clients\[0\]\.logoutUris must/)
  refused(tenant({ clients: [{ name: 'web' }] }), /clients\[0\]\.redirectUris/)
  refused(tenant({ apis: [{ audience: `${ORIGIN}/api/v2/` }] }), /Management API is not in the lab/)
  refused(tenant({ apis: [...apis, { audience: ORDERS }] }), /one audience twice/)
  refused(tenant({ defaultAudience: 'other' }), /defaultAudience must be/)
  for (const name of ['roles', 'permissions', 'org_id', 'email', 'https://app-a.auth0.com/roles'])
    refused({ claimNames: { roles: name } }, /which Auth0 keeps to itself/)
  refused({ claimNames: { groups: 'groups' } }, /has "groups", which Auth0 keeps to itself/)
  refused({ accounts: [{ ...ADA, id: 'ada' }] }, /accounts\[0\]\.id must be the whole user id/)
  refused({ accounts: [{ ...ADA, id: BOB.id }, BOB] }, /has the id auth0\|bob twice/)
  refused({ accounts: [{ ...ADA, permissions: ['read:all'] }] }, /"read:all", which no API/)
  refused({ accounts: [{ ...ADA, emailVerified: 'no' }] }, /emailVerified must be true or false/)
  const { accounts, auth0: withOrganizations } = ORGANIZATIONS
  const organized = (over: object, reason: RegExp, own: object[] = accounts) =>
    refused({ auth0: { ...withOrganizations, ...over }, accounts: own }, reason)
  const list = (...organizations: object[]) => ({ organizations })
  organized({ organizations: 'yes' }, /organizations must be true, or a list/)
  organized({}, /no account has a `persona\.tenant`/, [ADA, BOB])
  for (const name of ['Org A', 'org_a'])
    organized({}, /is no name for an organization/, [{ ...ADA, persona: { tenant: name } }])
  organized(list({ tenant: 'org-c' }), /organizations\[0\] needs the `tenant`/)
  organized(list({ tenant: 'org-a', title: 'A' }), /organizations\[0\] has "title"/)
  organized(list({ tenant: 'org-a', name: 'Acme' }), /organizations\[0\] needs a `name`/)
  organized(list({ tenant: 'org-a', id: 'acme' }), /organizations\[0\]\.id must be the whole id/)
  organized(list({ tenant: 'org-a' }, { tenant: 'org-a' }), /organizations\[1\] has the id or/)
  organized({ organizationNames: 'yes' }, /organizationNames must be true or false/)
  organized({ clients: [{ ...web, organizationUsage: 'maybe' }] }, /organizationUsage must be one/)
  refused(tenant({ organizationNames: true }), /organizationNames needs `organizations`/)
  refused(
    tenant({ clients: [{ ...web, organizationUsage: 'deny' }] }),
    /clients\[0\]\.organizationUsage needs `organizations`/,
  )
  const plain = { auth0: undefined, oidc: { redirectUris: ['/cb'] } }
  refused(plain, /has "permissions"; only signIn\.auth0 takes it/)
  const externalServices = [{ name: 'Auth0', host: DOMAIN, mode: 'test' }]
  refused({}, /fakes app-a\.eu\.auth0\.com, which externalServices also lists/, {
    externalServices,
  })
})
