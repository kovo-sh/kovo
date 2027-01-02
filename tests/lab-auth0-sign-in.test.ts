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
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import type { OutgoingMail } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import type { LabIdpConfig } from '../src/server/runtime/lab/lab-idp-config.ts'
import { LabIdp } from '../src/server/runtime/lab/lab-idp.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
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
/** The number of a sign-in, `sid`. */
const SESSION = /^[\w-]{32}$/
type Query = Record<string, string>
type Who = { email: string; password: string }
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
  /** The mail catcher of the lab, or of one clone. */
  const newInbox = () => {
    const sensors = new LabPhysicalSensorJournal(budget, () => now, processHostOrderClock())
    return MockSmtpInbox.create(budget, () => now, sensors)
  }
  const into = (inbox: MockSmtpInbox) => (mail: OutgoingMail) => void inbox.deliver(mail)
  let mails = newInbox()
  const options = (primary: MockOidcProvider) => ({
    ...{ primary, grantBudgetBytes: budget, nowMs: () => now },
    log: (line: string) => void log.push(line),
    sendMail: into(mails),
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
  const answerPage = (page: URL, who: Who = ADA): ExtHttpReply => {
    assert.equal(page.pathname, LAB_IDP_SIGN_IN_PATH, page.href)
    const request = page.searchParams.get('request') ?? ''
    return post(page.pathname + page.search, {
      [LAB_IDP_FIELDS.account]: who.email,
      [LAB_IDP_FIELDS.proof]: labIdpProof(who.password, { origin: ORIGIN, request }, who.email),
    })
  }
  /** Where the browser is sent after the account signed in on Kovo's page. */
  const signIn_ = (query: Query = {}, who?: Who): URL =>
    locationOf(answerPage(locationOf(authorize(query)), who))
  const codeFor = (query?: Query, who?: Who): string =>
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
    tokens: (query?: Query, who?: Who) =>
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
    /** A clone of the lab: what `run` asks, the clone's app asks. */
    clone: () => {
      const inbox = newInbox()
      const own = idp.forClone(primary.clone(null), into(inbox))
      return <T>(run: () => T): T => {
        const ofTheLab = [idp, mails] as const
        ;[idp, mails] = [own, inbox]
        try {
          return run()
        } finally {
          ;[idp, mails] = ofTheLab
        }
      }
    },
    mails: () => mails,
    /** The service starts again: from its saved state, which `edit` may change, and with the settings of this boot or another. */
    restart: (settings: LabIdpConfig = config, edit = (state: Tokens): Tokens => state) => {
      const saved = JSON.parse(JSON.stringify([primary.snapshot(), edit(idp.snapshot())]))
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
      const { iss, aud, sub, iat, exp, auth_time, sid, ...rest } = lab.read(got['id_token'])
      assert.match(String(sid), SESSION)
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

  await t.test('sid is one number for a sign-in, in every ID token of it, and of no other', () => {
    const sidOf = (got: Tokens) => lab.read(got['id_token'])['sid']
    const scope = 'openid offline_access'
    const first = lab.tokens({ scope })
    const renewed = parse(lab.renew(first['refresh_token']))
    lab.restart()
    const later = parse(lab.renew(first['refresh_token']))
    assert.deepEqual([sidOf(renewed), sidOf(later)], [sidOf(first), sidOf(first)])
    const others = [lab.tokens({ scope }), lab.tokens({ scope }), lab.tokens({ scope }, BOB)]
    assert.equal(new Set([first, ...others].map(sidOf)).size, 4)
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
    refused({ ...lab.client, grant_type: 'password' }, 400, 'unsupported_grant_type')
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
    const { sub, iat, sid, ...claims } = lab.read(token)
    assert.match(String(sid), SESSION)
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
      '/api/v2/clients',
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

const MANAGEMENT = `${ORIGIN}/api/v2/`
/** The app's own server may do everything; `reader` signs nobody in and reads roles. */
const MANAGED = {
  ...SIGN_IN,
  auth0: {
    ...TENANT,
    clients: [
      {
        ...web,
        management: [
          ...['read:users', 'create:users', 'update:users', 'delete:users'],
          ...['read:roles', 'read:role_members'],
        ],
      },
      spa,
      { name: 'reader', clientId: 'reader', management: ['read:roles'] },
    ],
  },
  accounts: [ADA, { ...BOB, roles: ['viewer'] }],
}
const ALL_SCOPES = 'openid profile email offline_access'
type Lab = ReturnType<typeof auth0Lab>

const serverAnswer = (lab: Lab, form: Query = {}) =>
  lab.post('/oauth/token', {
    ...{ ...lab.client, grant_type: 'client_credentials', audience: MANAGEMENT, ...form },
  })
/** The Management API as the app's server calls it. */
function managementOf(lab: Lab, token: string = parse(serverAnswer(lab))['access_token']) {
  return (method: string, path: string, body?: unknown) => {
    const headers: Headers = [['Authorization', `Bearer ${token}`]]
    if (body !== undefined) headers.push(['Content-Type', 'application/json'])
    const sent = body === undefined ? '' : JSON.stringify(body)
    const { status, body: said } = lab.send(method, `/api/v2/${path}`, headers, sent)
    return { status, said: said === '' ? null : JSON.parse(said) }
  }
}
const idTokenOf = (lab: Lab, who?: Who) =>
  lab.read(lab.tokens({ scope: ALL_SCOPES }, who)['id_token'])

test('the server of an app gets a token for itself', t => {
  const lab = auth0Lab(t, MANAGED)
  const id = lab.client.client_id
  const got = parse(serverAnswer(lab))
  const iat = lab.nowSec()
  const own = { iss: `${ORIGIN}/`, sub: `${id}@clients`, azp: id, iat, exp: iat + DAY_SEC }
  const scope = lab.tenant.clients[0]!.management!.join(' ')
  const server = { ...own, gty: 'client-credentials' }
  assert.deepEqual(lab.read(got['access_token']), { ...server, aud: MANAGEMENT, scope })
  const { access_token: token, ...rest } = got
  assert.deepEqual(rest, { token_type: 'Bearer', expires_in: DAY_SEC, scope })
  assert.equal(lab.userinfo(token).status, 401, 'it is no account')
  const [record] = lab.issued().slice(-1)
  assert.deepEqual([record?.sub, record?.consent], [`${id}@clients`, 'unattributed'])

  const forApi = parse(serverAnswer(lab, { audience: REPORTS, scope: 'read:reports made:up' }))
  const rights = { scope: 'read:reports', permissions: ['read:reports'] }
  assert.deepEqual(lab.read(forApi['access_token']), { ...server, aud: REPORTS, ...rights })
  assert.equal(parse(serverAnswer(lab, { audience: ORDERS }))['scope'], 'read:orders')

  const refused = (form: Query) => {
    const answer = serverAnswer(lab, form)
    return [answer.status, parse(answer)['error']]
  }
  assert.deepEqual(refused({ client_id: SPA_ID }), [403, 'unauthorized_client'])
  assert.deepEqual(refused({ client_secret: 'wrong' }), [401, 'invalid_client'])
  assert.deepEqual(refused({ audience: '' }), [400, 'invalid_request'])
  assert.deepEqual(refused({ audience: 'https://other.test' }), [403, 'access_denied'])
  assert.deepEqual(refused({ audience: MANAGEMENT.slice(0, -1) }), [403, 'access_denied'])
  assert.deepEqual(refused({ organization: 'org_1' }), [400, 'invalid_request'])
  const without = auth0Lab(t)
  assert.equal(parse(serverAnswer(without))['error'], 'unauthorized_client', 'no `management`')
  const back = locationOf(lab.authorize({ audience: MANAGEMENT }))
  assert.equal(back.searchParams.get('error'), 'access_denied', 'no user gets such a token')
})

test('every call of the Management API wants a good token and the right', t => {
  const lab = auth0Lab(t, MANAGED)
  const role = { roles: [lab.tenant.roles[0]!.id] }
  const calls: Array<[string, string, string, unknown?]> = [
    ['GET', 'users', 'any of: read:users'],
    ['POST', 'users', 'any of: create:users', {}],
    ['GET', 'users/auth0%7Cbob', 'any of: read:users'],
    ['PATCH', 'users/auth0%7Cbob', 'any of: update:users', { blocked: true }],
    ['DELETE', 'users/auth0%7Cbob', 'any of: delete:users'],
    ['GET', 'users-by-email?email=x', 'any of: read:users'],
    ['GET', 'users/auth0%7Cbob/roles', 'all of: read:users, read:roles, read:role_members'],
    ['POST', 'users/auth0%7Cbob/roles', 'any of: update:users, create:role_members', role],
    ['DELETE', 'users/auth0%7Cbob/roles', 'any of: update:users, delete:role_members', role],
    ['GET', 'roles', 'any of: read:roles'],
    ['GET', `roles/${role.roles[0]}`, 'any of: read:roles'],
    ['GET', 'users/auth0%7Cbob/permissions', 'any of: read:users'],
    ['GET', 'users/auth0%7Cbob/organizations', 'any of: read:users, read:organizations'],
    ['GET', 'organizations', 'any of: read:organizations'],
    ['POST', 'organizations', 'any of: create:organizations', { name: 'acme' }],
    ['GET', 'organizations/org_1', 'any of: read:organizations'],
    ['PATCH', 'organizations/org_1', 'any of: update:organizations', { display_name: 'A' }],
    ['GET', 'organizations/name/acme', 'any of: read:organizations'],
    [
      ...(['GET', 'organizations/org_1/members'] as const),
      'any of: read:organization_members, read:organization_member_roles',
    ],
    ['POST', 'organizations/org_1/members', 'any of: create:organization_members', {}],
    ['DELETE', 'organizations/org_1/members', 'any of: delete:organization_members', {}],
    ...(
      [
        ['GET', 'read'],
        ['POST', 'create', role],
        ['DELETE', 'delete', role],
      ] as const
    ).map(([method, verb, sent]): [string, string, string, unknown?] => [
      ...([method, 'organizations/org_1/members/auth0%7Cbob/roles'] as const),
      ...([`any of: ${verb}:organization_member_roles`, sent] as const),
    ]),
    ['GET', 'organizations/org_1/invitations', 'any of: read:organization_invitations'],
    ['POST', 'organizations/org_1/invitations', 'any of: create:organization_invitations', {}],
    [
      ...(['DELETE', 'organizations/org_1/invitations/uinv_1'] as const),
      'any of: delete:organization_invitations',
    ],
    ['GET', 'guardian/factors', 'any of: read:guardian_factors'],
    ['GET', 'users/auth0%7Cbob/authentication-methods', 'any of: read:authentication_methods'],
    ['GET', 'organizations/org_1/enabled_connections', 'any of: read:organization_connections'],
  ]
  const before = lab.issued().length
  const good: string = parse(serverAnswer(lab))['access_token']
  const user = lab.tokens({ audience: REPORTS, scope: 'openid read:reports read:users' })
  const [head, body, signature = ''] = good.split('.')
  const bad = {
    none: '',
    altered: `${head}.${body}.${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`,
    'for another API': parse(serverAnswer(lab, { audience: REPORTS }))['access_token'],
    "a user's": user['access_token'],
    "a user's ID token": user['id_token'],
    "a user's for no API": lab.tokens()['access_token'],
  }
  const rightless = managementOf(lab, parse(serverAnswer(lab, { scope: 'x' }))['access_token'])
  lab.log.length = 0
  for (const [method, path, wants, sent] of calls) {
    for (const [name, token] of Object.entries(bad)) {
      const { status, said } = managementOf(lab, token)(method, path, sent)
      const error = { statusCode: 401, error: 'Unauthorized', message: 'Invalid token.' }
      assert.deepEqual([status, said], [401, error], `${method} ${path} ${name}`)
    }
    assert.deepEqual(rightless(method, path, sent), {
      status: 403,
      said: {
        ...{ statusCode: 403, error: 'Forbidden', errorCode: 'insufficient_scope' },
        message: `Insufficient scope, expected ${wants}`,
      },
    })
  }
  assert.equal(lab.log.length, calls.length * 7)
  assert.deepEqual(lab.log.slice(5, 7), [
    'Auth0 stand-in: GET /api/v2/users refused (401 Unauthorized)',
    'Auth0 stand-in: GET /api/v2/users refused (403 insufficient_scope)',
  ])
  const issued = [good, ...Object.values(bad)].filter(token => token !== '')
  assert.ok(!issued.some(token => lab.log.join().includes(token)))
  assert.ok(lab.issued().length > before)
  assert.equal(managementOf(lab, good)('GET', 'users/auth0%7Cbob').said.blocked, false)
  // One of the three rights is not enough to read the roles of a user.
  const some = parse(serverAnswer(lab, { scope: 'read:users read:roles' }))['access_token']
  assert.equal(managementOf(lab, some)('GET', 'users/auth0%7Cbob/roles').status, 403)

  lab.log.length = 0
  const api = managementOf(lab, good)
  for (const [method, path] of [
    ...[
      ['GET', 'clients'],
      ['PUT', 'users'],
      ['GET', 'users/'],
      ['POST', 'roles'],
    ],
    ...[
      ['GET', 'users/a/logs'],
      ['GET', 'users/%'],
    ],
  ] as Array<[string, string]>) {
    const { status, said } = api(method, path)
    assert.deepEqual([status, said.statusCode, said.error], [404, 404, 'Not Found'], path)
  }
  assert.equal(lab.log.length, 6)
  assert.equal(lab.log[0], 'Auth0 stand-in: GET /api/v2/clients is not in the lab (404)')
  lab.advance(DAY_SEC)
  assert.equal(api('GET', 'users').status, 401, 'good for a day')
})

test('the Management API lists users, and refuses what it does not know', t => {
  const lab = auth0Lab(t, MANAGED)
  const api = managementOf(lab)
  const at = new Date(lab.nowSec() * 1000).toISOString()
  const bob = api('GET', 'users/auth0%7Cbob').said
  assert.match(bob.picture, /^https:\/\/s\.gravatar\.com\/avatar\//)
  assert.deepEqual(bob, {
    ...{ user_id: 'auth0|bob', email: BOB.email, email_verified: false, blocked: false },
    ...{ name: 'bob', nickname: 'bob', picture: bob.picture, created_at: at, updated_at: at },
    identities: [
      {
        ...{ connection: 'Username-Password-Authentication', provider: 'auth0' },
        ...{ user_id: 'bob', isSocial: false },
      },
    ],
  })
  const everybody = api('GET', 'users').said
  assert.deepEqual([everybody.length, everybody[1]], [2, bob])
  const second = api('GET', 'users?page=1&per_page=1&include_totals=true').said
  assert.deepEqual(second, { start: 1, limit: 1, length: 1, total: 2, users: [bob] })
  const by = (q: string) => api('GET', `users?q=${encodeURIComponent(q)}`)
  assert.deepEqual(by(`email:"${BOB.email.toUpperCase()}"`).said, [bob])
  assert.deepEqual(by('email:"nobody@app-b.test"').said, [])
  const byEmail = (email: string) => api('GET', `users-by-email?email=${email}`).said
  assert.deepEqual([byEmail(BOB.email), byEmail(BOB.email.toUpperCase())], [[bob], []])

  const v3 = api('GET', `users?search_engine=v3&q=${encodeURIComponent(`email:"${BOB.email}"`)}`)
  assert.deepEqual(v3.said, [bob])

  const queries = ['', 'email:*', 'email:"*@app-b.test"', 'email:bob@app-b.test', 'name:"bob"']
  for (const q of [...queries, `email:"${BOB.email}" OR name:"x"`])
    assert.equal(by(q).status, 400, q)
  for (const path of [
    ...['users?sort=email:1', 'users?fields=email', 'users?connection=x', 'users?per_page=101'],
    ...['users?page=-1', 'users?include_totals=yes', 'users?page=0&page=1', 'users-by-email'],
    ...['users?search_engine=v2', 'users?search_engine=', 'users-by-email?search_engine=v3'],
    ...['users/auth0%7Cbob?fields=email', 'roles?name_filter=admin', 'users-by-email?mail=x'],
  ]) {
    const { status, said } = api('GET', path)
    assert.deepEqual([status, said.errorCode], [400, 'invalid_query_string'], path)
  }
  const missing = { statusCode: 404, error: 'Not Found', errorCode: 'inexistent_user' }
  for (const path of ['users/auth0%7Cnobody', 'users/x/roles', 'users/x/permissions'])
    assert.deepEqual(api('GET', path), {
      status: 404,
      said: { ...missing, message: 'The user does not exist.' },
    })
  assert.ok(lab.log.at(-1)?.endsWith('users/x/permissions refused (404 inexistent_user)'))
})

test('what the app changes is in the next token', async t => {
  const lab = auth0Lab(t, MANAGED)
  const api = managementOf(lab)
  const ada = `users/${encodeURIComponent(String(idTokenOf(lab)['sub']))}`

  await t.test('a name, in the ID token, the renewed one and userinfo', () => {
    const open = lab.tokens({ scope: ALL_SCOPES })
    const change = { name: 'Ada Lovelace', given_name: 'Ada' }
    const { status, said } = api('PATCH', ada, change)
    assert.deepEqual([status, said.name], [200, change.name])
    const [name, given] = [change.name, change.given_name]
    for (const claims of [
      idTokenOf(lab),
      lab.read(parse(lab.renew(open['refresh_token']))['id_token']),
      parse(lab.userinfo(open['access_token'])),
    ])
      assert.deepEqual([claims['name'], claims['given_name']], [name, given])
    const bare = lab.tokens({ audience: REPORTS, scope: 'openid' })
    assert.ok(!JSON.stringify(lab.read(bare['access_token'])).includes('Ada'), 'only by the scope')
    api('PATCH', ada, { given_name: null })
    assert.equal('given_name' in idTokenOf(lab), false)
  })

  await t.test('metadata is merged at the first level', () => {
    const user_metadata = { theme: 'dark', address: { city: 'Rome' } }
    api('PATCH', ada, { user_metadata, app_metadata: { plan: 'pro' } })
    const next = { user_metadata: { theme: null, address: { street: 'A 1' } } }
    const { said } = api('PATCH', ada, next)
    assert.deepEqual(said.user_metadata, { address: { street: 'A 1' } })
    assert.deepEqual(said.app_metadata, { plan: 'pro' })
    assert.equal('user_metadata' in api('PATCH', ada, { user_metadata: {} }).said, false)
  })

  await t.test('a role, taken and given', () => {
    const [admin, viewer] = lab.tenant.roles
    assert.deepEqual([admin?.name, viewer?.name], ['admin', 'viewer'])
    const shown = { ...admin, description: '' }
    assert.deepEqual(api('GET', 'roles').said, [shown, { ...viewer, description: '' }])
    assert.deepEqual(api('GET', `roles/${admin!.id}`).said, shown)
    assert.equal(api('GET', 'roles/rol_0').status, 404)
    assert.deepEqual(api('GET', `${ada}/roles?include_totals=true`).said, {
      ...{ start: 0, limit: 50, total: 1, roles: [shown] },
    })
    const open = lab.tokens({ scope: ALL_SCOPES })
    assert.equal(api('POST', `${ada}/roles`, { roles: [viewer!.id, 'rol_0'] }).status, 404)
    assert.deepEqual(idTokenOf(lab)[ROLES], ['admin'], 'all or none')
    assert.deepEqual(api('POST', `${ada}/roles`, { roles: [viewer!.id] }), {
      ...{ status: 204, said: null },
    })
    const renewed = lab.read(parse(lab.renew(open['refresh_token']))['id_token'])
    assert.deepEqual(renewed[ROLES], ['admin', 'viewer'])
    assert.equal(api('DELETE', `${ada}/roles`, { roles: [admin!.id] }).status, 204)
    assert.deepEqual(idTokenOf(lab)[ROLES], ['viewer'])
    const [right, ...more] = api('GET', `${ada}/permissions`).said
    assert.deepEqual(
      [right.permission_name, right.resource_server_identifier, more],
      ['read:reports', REPORTS, []],
    )
  })

  await t.test('a blocked account signs in no more and renews no more, until it may again', () => {
    const open = lab.tokens({ scope: ALL_SCOPES }, BOB)
    const code = lab.codeFor({}, BOB)
    api('PATCH', 'users/auth0%7Cbob', { blocked: true })
    const back = lab.signIn({}, BOB).searchParams
    const said = [back.get('error'), back.get('error_description'), back.get('code')]
    assert.deepEqual(said, ['unauthorized', 'user is blocked', null])
    for (const answer of [
      lab.renew(open['refresh_token']),
      lab.post('/oauth/token', { ...lab.client, ...lab.exchange(code) }),
    ])
      assert.deepEqual([answer.status, parse(answer)['error']], [400, 'invalid_grant'])
    // An ID token without a code asks for the same admission, and says what the app changed.
    const asForm = () => {
      const query = { response_mode: 'form_post', response_type: 'id_token', nonce: 'n-1' }
      const page = locationOf(lab.authorize({ ...query, scope: 'openid profile' }))
      return selfPostedForm(lab.answerPage(page, BOB)).fields
    }
    assert.deepEqual([asForm()['error'], asForm()['id_token']], ['unauthorized', undefined])
    api('PATCH', 'users/auth0%7Cbob', { blocked: false, name: 'Bobby' })
    assert.equal(lab.read(asForm()['id_token'] ?? '')['name'], 'Bobby')
    assert.equal(lab.renew(open['refresh_token']).status, 200)
  })

  await t.test('a new user signs in, and moves to another address and password', () => {
    const cleo = { email: 'Cleo@App-C.test', password: 'made-up-1' }
    const connection = 'Username-Password-Authentication'
    const made = api('POST', 'users', { ...cleo, connection, user_id: 'cleo' })
    assert.equal(made.status, 201)
    assert.ok(!JSON.stringify(made.said).includes(cleo.password))
    const { sub, name, email, email_verified } = idTokenOf(lab, cleo)
    assert.deepEqual([sub, name, email], ['auth0|cleo', 'cleo@app-c.test', 'cleo@app-c.test'])
    assert.equal(email_verified, false)
    assert.equal(api('POST', 'users', { ...cleo, connection }).status, 409)
    const taken = api('PATCH', 'users/auth0%7Ccleo', { email: ADA.email })
    assert.equal(taken.status, 400)
    api('PATCH', 'users/auth0%7Ccleo', { email_verified: true })
    const moved = { email: 'cleo@new.test', password: 'made-up-2' }
    assert.equal(api('PATCH', 'users/auth0%7Ccleo', moved).said.email_verified, false)
    const claims = idTokenOf(lab, moved)
    assert.deepEqual([claims['sub'], claims['email']], ['auth0|cleo', moved.email])
    assert.throws(() => idTokenOf(lab, cleo), /no code|403/, 'the old address is nobody’s')
    // Another user may take the old address.
    const id = api('POST', 'users', { ...cleo, connection }).said.user_id
    assert.match(id, /^auth0\|[0-9a-f]{24}$/)
    assert.equal(idTokenOf(lab, cleo)['sub'], id)
  })

  await t.test('a deleted user signs in no more, renews no more, and its id is used up', () => {
    const open = lab.tokens({ scope: ALL_SCOPES }, BOB)
    const connection = 'Username-Password-Authentication'
    assert.deepEqual(api('DELETE', 'users/auth0%7Cbob'), { status: 204, said: null })
    assert.equal(api('DELETE', 'users/auth0%7Cbob').status, 204)
    assert.throws(() => lab.tokens({}, BOB), /403/)
    assert.equal(parse(lab.renew(open['refresh_token']))['error'], 'invalid_grant')
    assert.equal(lab.userinfo(open['access_token']).status, 401)
    const again = { email: BOB.email, password: BOB.password, connection }
    assert.equal(api('POST', 'users', { ...again, user_id: 'bob' }).status, 409)
    const { user_id } = api('POST', 'users', again).said
    assert.equal(idTokenOf(lab, BOB)['sub'], user_id)
    assert.equal(parse(lab.renew(open['refresh_token']))['error'], 'invalid_grant')
  })

  await t.test('what the lab cannot do is refused, and nothing is changed', () => {
    const before = api('GET', 'users').said
    const connection = 'Username-Password-Authentication'
    const someone = { email: 'dan@app-d.test', password: 'made-up-1', connection }
    for (const body of [
      ...[
        { ...someone, connection: 'sms' },
        { ...someone, verify_email: true },
      ],
      ...[{ ...someone, phone_number: '+15550100' }, { email: someone.email, connection }, []],
    ])
      assert.equal(api('POST', 'users', body).said.errorCode, 'invalid_body')
    for (const body of [
      {},
      { roles: ['admin'] },
      { user_id: 'x' },
      { email: null },
      { blocked: 1 },
    ])
      assert.equal(api('PATCH', ada, body).said.errorCode, 'invalid_body', JSON.stringify(body))
    for (const body of [{ roles: [] }, { roles: 'admin' }, undefined])
      assert.equal(api('POST', `${ada}/roles`, body).said.errorCode, 'invalid_body')
    assert.deepEqual(api('GET', 'users').said, before)
    for (const secret of ['made-up-1', 'made-up-2', ADA.password])
      assert.ok(!lab.log.join().includes(secret))
  })
})

/** The rights that an app with pages for members and settings of an organization asks for. */
const ORGANIZATION_RIGHTS = [
  ...['read:users', 'create:users', 'delete:users', 'update:users', 'read:roles'],
  ...['read:organizations', 'create:organizations', 'update:organizations'],
  ...['member', 'member_role', 'invitation'].flatMap(what =>
    ['read', 'create', 'delete'].map(verb => `${verb}:organization_${what}s`),
  ),
  ...['read:organization_connections', 'read:guardian_factors', 'read:authentication_methods'],
]
/** Ada is an admin of the first organization, Bob a viewer of the second, and Cleo is in none. */
const B2B = {
  claimNames: { roles: ROLES },
  accounts: [
    { ...ADA, persona: { tenant: 'org-a' } },
    { ...BOB, roles: ['viewer'], persona: { tenant: 'org-b' } },
    { ...CLEO, emailVerified: false },
  ],
  auth0: {
    ...TENANT,
    organizations: true,
    clients: [
      { ...web, management: ORGANIZATION_RIGHTS, loginUri: '/auth/login?from=mail' },
      { ...spa, loginUri: 'https://app-a.test/login' },
      { name: 'bare', redirectUris: ['/cb'], clientId: 'bare' },
    ],
  },
}
/** A lab with {@link B2B}, its two organizations, its roles and Ada's id. */
function b2bLab(t: TestContext) {
  const lab = auth0Lab(t, B2B)
  const [first, second] = lab.tenant.organizations
  const [admin, viewer] = lab.tenant.roles
  const ada = String(idTokenOf(lab)['sub'])
  return {
    lab,
    api: managementOf(lab),
    first: first!,
    second: second!,
    admin: admin!,
    viewer: viewer!,
    ada,
  }
}
const refusal = ({ status, said }: { status: number; said: Tokens | null }) => [
  status,
  said?.['errorCode'] ?? said?.['message'],
]
const inviteBody = (lab: Lab, email: string, more: object = {}) => ({
  ...{ inviter: { name: 'Ada Owner' }, invitee: { email }, client_id: lab.client.client_id },
  ...more,
})

test('the calls of an app with pages for the members and settings of an organization', async t => {
  const { lab, api, first, second, admin, viewer, ada } = b2bLab(t)
  const own = `organizations/${first.id}`
  const shown = { ...first, display_name: first.name }
  assert.deepEqual(
    lab.tenant.clients.map(({ loginUri }) => loginUri),
    [`${APP}/auth/login?from=mail`, 'https://app-a.test/login', undefined],
  )

  await t.test('the frame of the pages: whose organizations are there', () => {
    const query = 'page=0&per_page=50&include_totals=true'
    assert.deepEqual(api('GET', `users/${encodeURIComponent(ada)}/organizations?${query}`), {
      status: 200,
      said: { start: 0, limit: 50, total: 1, organizations: [shown] },
    })
    assert.deepEqual(api('GET', `users/${encodeURIComponent(ada)}/organizations`).said, [shown])
    const nobody = api('GET', 'users/auth0%7Cnobody/organizations')
    assert.deepEqual(refusal(nobody), [404, 'inexistent_user'])
  })

  await t.test('the general page: read and change the name, and entries of the metadata', () => {
    assert.deepEqual(api('GET', own), { status: 200, said: shown })
    const changed = { ...shown, display_name: 'Acme & Söhne' }
    const { display_name } = changed
    assert.deepEqual(api('PATCH', own, { display_name }), { status: 200, said: changed })
    api('PATCH', own, { metadata: { mfa: 'on', plan: 'pro' } })
    const { said } = api('PATCH', own, { metadata: { mfa: null } })
    assert.deepEqual(said, { ...changed, metadata: { plan: 'pro' } })
    assert.deepEqual(api('GET', own).said, said)
  })

  await t.test('the members page: members with their roles, and a role taken and given', () => {
    const fields = 'fields=user_id,name,email,picture,roles&include_fields=true'
    const library = 'include_totals=true&take=50'
    const members = () => api('GET', `${own}/members?${fields}&${library}`)
    const { picture, ...one } = members().said.members[0]
    assert.match(picture, /^https:/)
    const role = { id: admin.id, name: 'admin' }
    assert.deepEqual(one, { user_id: ada, name: ADA.name, email: ADA.email, roles: [role] })
    assert.equal(members().said.members.length, 1)
    const roles = `${own}/members/${encodeURIComponent(ada)}/roles`
    assert.deepEqual(api('GET', roles).said, [{ ...role, description: '' }])
    assert.equal(api('DELETE', roles, { roles: [admin.id] }).status, 204)
    assert.deepEqual(api('GET', roles).said, [])
    assert.deepEqual(api('POST', roles, { roles: [viewer.id] }), { status: 204, said: null })
    assert.deepEqual(members().said.members[0].roles, [{ id: viewer.id, name: 'viewer' }])
  })

  await t.test('the members page: invite, list, take back, and remove a member', () => {
    const at = lab.nowSec() * 1000
    const body = inviteBody(lab, 'Dan@app-d.test', { roles: [admin.id] })
    const { status, said } = api('POST', `${own}/invitations`, body)
    assert.equal(status, 200)
    const { id, ticket_id, invitation_url, ...rest } = said
    assert.match(id, /^uinv_[0-9A-Za-z]{16}$/)
    assert.match(ticket_id, /^[0-9A-Za-z]{32}$/)
    const query = `from=mail&invitation=${ticket_id}&organization=${first.id}`
    assert.equal(invitation_url, `${APP}/auth/login?${query}&organization_name=org-a`)
    assert.deepEqual(rest, {
      ...{ organization_id: first.id, client_id: lab.client.client_id, roles: [admin.id] },
      ...{ inviter: { name: 'Ada Owner' }, invitee: { email: 'dan@app-d.test' } },
      created_at: new Date(at).toISOString(),
      expires_at: new Date(at + 7 * DAY_SEC * 1000).toISOString(),
    })
    const [mail] = lab.mails().list({ to: 'dan@app-d.test' })
    assert.deepEqual([mail?.subject, mail?.mailFrom], ['Join Acme & Söhne', `no-reply@${DOMAIN}`])
    assert.deepEqual(lab.mails().extractLinks(mail!.seq), [invitation_url])
    const silent = inviteBody(lab, 'eve@app-e.test', { send_invitation_email: false, ttl_sec: 60 })
    const newer = api('POST', `${own}/invitations`, silent).said
    assert.equal(newer.expires_at, new Date(at + 60_000).toISOString())
    assert.equal('roles' in newer, false)
    assert.deepEqual(lab.mails().list({ to: 'eve@app-e.test' }), [])
    assert.deepEqual(api('GET', `${own}/invitations`).said, [newer, said], 'the newest first')
    const page = api('GET', `${own}/invitations?page=1&per_page=1&include_totals=true`).said
    assert.deepEqual(page, { start: 1, limit: 1, invitations: [said] }, 'Auth0 gives no total')
    const elsewhere = `organizations/${second.id}/invitations`
    assert.deepEqual(api('GET', elsewhere).said, [])
    const missing = [404, 'inexistent_invitation']
    assert.deepEqual(refusal(api('DELETE', `${elsewhere}/${id}`)), missing, 'not its own')
    assert.equal(api('DELETE', `${own}/invitations/${id}`).status, 204)
    assert.deepEqual(refusal(api('DELETE', `${own}/invitations/${id}`)), missing)
    assert.deepEqual(api('DELETE', `${own}/members`, { members: [ada] }), {
      ...{ status: 204, said: null },
    })
    assert.deepEqual(api('GET', `${own}/members`).said, [])
    assert.ok(!lab.log.join().includes(ticket_id))
    assert.ok(!lab.log.join().includes('dan@'))
  })
})

test('second factors and company sign-in: an app may ask, and the lab has none', t => {
  const { api, first, ada } = b2bLab(t)
  const factors = api('GET', 'guardian/factors')
  assert.equal(factors.status, 200)
  assert.equal(factors.said.length, 9)
  assert.ok(factors.said.every((factor: Tokens) => factor['enabled'] === false && factor['name']))

  const methods = `users/${encodeURIComponent(ada)}/authentication-methods`
  const connections = (id: string) => `organizations/${id}/enabled_connections`
  // As Auth0's library asks.
  const page = 'page=0&per_page=50&include_totals=true'
  assert.deepEqual(api('GET', methods), { status: 200, said: [] })
  assert.deepEqual(api('GET', `${methods}?${page}`).said, {
    ...{ start: 0, limit: 50, total: 0, authenticators: [] },
  })
  assert.equal(api('GET', `${methods}?per_page=0`).status, 200)

  const userStore = {
    connection_id: 'con_KovoLabUserStore',
    assign_membership_on_login: false,
    is_signup_enabled: false,
    connection: { name: 'Username-Password-Authentication', strategy: 'auth0' },
  }
  const made = api('POST', 'organizations', { name: 'acme' }).said
  for (const { id } of [first, made])
    assert.deepEqual(api('GET', connections(id)), { status: 200, said: [userStore] })
  assert.deepEqual(api('GET', `${connections(first.id)}?${page}`).said, {
    ...{ start: 0, limit: 50, total: 1, enabled_connections: [userStore] },
  })
  assert.deepEqual(api('GET', `${connections(first.id)}?page=1`).said, [])

  const noUser = api('GET', 'users/auth0%7Cnobody/authentication-methods')
  assert.deepEqual(refusal(noUser), [404, 'inexistent_user'])
  const noOrganization = [404, 'The organization does not exist.']
  assert.deepEqual(refusal(api('GET', connections('org_0'))), noOrganization)
  for (const path of [
    ...['guardian/factors?page=0', `${methods}?type=phone`],
    ...[`${connections(first.id)}?per_page=0`, `${connections(first.id)}?from=x`],
  ])
    assert.deepEqual(refusal(api('GET', path)), [400, 'invalid_query_string'], path)
})

test('organizations and members through the Management API', async t => {
  const { lab, api, first, second, admin, viewer, ada } = b2bLab(t)
  const bob = 'auth0|bob'
  const rolesNow = (query: Query, who?: Who) =>
    lab.read(lab.tokens({ scope: ALL_SCOPES, ...query }, who)['id_token'])[ROLES]

  await t.test('make, find, change and list one', () => {
    const colors = { primary: '#0059d6', page_background: '#000' }
    const body = { name: 'acme', display_name: 'Acme', branding: { colors }, metadata: { a: '1' } }
    const { status, said } = api('POST', 'organizations', body)
    const { id, ...rest } = said
    assert.equal(status, 201)
    assert.match(id, /^org_[0-9A-Za-z]{16}$/)
    assert.deepEqual(rest, body)
    assert.deepEqual(api('GET', 'organizations/name/acme').said, said)
    const plain = api('POST', 'organizations', { name: 'plain' }).said
    assert.deepEqual(plain, { id: plain.id, name: 'plain', display_name: 'plain' })
    const missing = [404, 'The organization does not exist.']
    for (const path of ['organizations/org_0', 'organizations/name/nobody'])
      assert.deepEqual(refusal(api('GET', path)), missing)
    assert.ok(lab.log.at(-1)?.endsWith('organizations/name/nobody refused (404 Not Found)'))
    const taken = [409, 'An organization with this name already exists.']
    assert.deepEqual(refusal(api('POST', 'organizations', { name: 'acme' })), taken)
    assert.deepEqual(refusal(api('PATCH', `organizations/${plain.id}`, { name: 'acme' })), taken)
    const all = api('GET', 'organizations').said
    assert.deepEqual(
      all.map((o: Tokens) => o['name']),
      ['org-a', 'org-b', 'acme', 'plain'],
    )
    // As Auth0's library asks for a list: from a place on.
    const one = api('GET', 'organizations?take=3&include_totals=true').said
    assert.deepEqual(one, { organizations: all.slice(0, 3), next: plain.id })
    const rest_ = api('GET', `organizations?from=${one.next}&take=3`).said
    assert.deepEqual(rest_, { organizations: [plain] })
    const second_ = api('GET', 'organizations?page=1&per_page=1&include_totals=true').said
    assert.deepEqual(second_, { start: 1, limit: 1, total: 4, organizations: [all[1]] })
  })

  await t.test('a member signs in to it with its roles there, and only while it is one', () => {
    const inFirst = { organization: first.id }
    assert.deepEqual(rolesNow(inFirst), ['admin'])
    assert.equal(rolesNow({}), undefined, 'the role is one of the member')
    assert.equal(lab.signIn(inFirst, BOB).searchParams.get('error'), 'access_denied')
    const members = `organizations/${first.id}/members`
    assert.equal(api('POST', members, { members: [bob, bob] }).status, 204)
    assert.equal(api('POST', members, { members: [bob] }).status, 204, 'he is one already')
    assert.equal(rolesNow(inFirst, BOB), undefined, 'none of the other organization')
    api('POST', `${members}/auth0%7Cbob/roles`, { roles: [admin.id] })
    api('POST', 'users/auth0%7Cbob/roles', { roles: [viewer.id] })
    assert.deepEqual(rolesNow(inFirst, BOB), ['admin', 'viewer'], 'his own and the member’s')
    const open = lab.tokens({ ...inFirst, scope: ALL_SCOPES }, BOB)
    const code = lab.codeFor(inFirst, BOB)
    assert.deepEqual(parse(lab.userinfo(open['access_token']))[ROLES], ['admin', 'viewer'])
    api('DELETE', members, { members: [bob, 'auth0|nobody'] })
    for (const answer of [
      lab.renew(open['refresh_token']),
      lab.post('/oauth/token', { ...lab.client, ...lab.exchange(code) }),
    ])
      assert.deepEqual([answer.status, parse(answer)['error']], [400, 'invalid_grant'])
    assert.deepEqual(parse(lab.userinfo(open['access_token']))[ROLES], ['viewer'])
    api('POST', members, { members: [bob] })
    assert.deepEqual(api('GET', `${members}/auth0%7Cbob/roles`).said, [], 'the roles have ended')
    const ofBob = api('GET', 'users/auth0%7Cbob/organizations?take=1').said
    assert.deepEqual([ofBob.organizations[0].id, ofBob.next], [first.id, second.id])
  })

  await t.test('fields of a member, and the right to read its roles', () => {
    const members = `organizations/${first.id}/members`
    const fieldsOf = (query: string) => Object.keys(api('GET', `${members}?${query}`).said[0])
    assert.deepEqual(fieldsOf(''), ['user_id', 'email', 'picture', 'name'])
    assert.deepEqual(fieldsOf('fields=roles,name'), ['name', 'roles'])
    assert.deepEqual(fieldsOf('fields=name,roles&include_fields=false'), [
      ...['user_id', 'email', 'picture'],
    ])
    const scope = 'read:organization_members'
    const narrow = managementOf(lab, parse(serverAnswer(lab, { scope }))['access_token'])
    assert.equal(narrow('GET', members).status, 200)
    const wantsRoles = narrow('GET', `${members}?fields=name,roles`)
    assert.deepEqual(refusal(wantsRoles), [403, 'insufficient_scope'])
  })

  await t.test('a deleted user is a member of nothing, and a restart keeps the rest', () => {
    api('DELETE', 'users/auth0%7Cbob')
    lab.restart()
    assert.deepEqual(api('GET', `organizations/${second.id}/members`).said, [])
    assert.equal(api('GET', 'organizations/name/acme').status, 200)
    assert.deepEqual(rolesNow({ organization: first.id }), ['admin'])
  })

  await t.test('what the lab does not know is refused, and nothing is changed', () => {
    const before = [api('GET', 'organizations').said, api('GET', 'users').said]
    const own = `organizations/${first.id}`
    const branded = `organizations/${api('GET', 'organizations/name/acme').said.id}`
    for (const [method, path, body] of [
      ...['Acme', 'org_x', 'a b', ''].map(name => ['POST', 'organizations', { name }] as const),
      ['POST', 'organizations', { name: 'new', enabled_connections: [] }],
      ['POST', 'organizations', { name: 'new', metadata: { a: 1 } }],
      ['POST', 'organizations', { name: 'new', branding: { logo_url: 'http://app-a.test/' } }],
      ['PATCH', own, {}],
      ['PATCH', own, { id: 'org_1' }],
      ['PATCH', own, { metadata: {} }],
      ['PATCH', branded, { branding: { logo_url: 'https://app-a.test/logo.png' } }],
      ['POST', `${own}/members`, { members: [] }],
      ['DELETE', `${own}/members`, { members: ada }],
      ['POST', `${own}/members/${encodeURIComponent(ada)}/roles`, { roles: [] }],
    ] as ReadonlyArray<readonly [string, string, unknown]>)
      assert.deepEqual(refusal(api(method, path, body)), [400, 'invalid_body'], `${method} ${path}`)
    const cleo = api('GET', `users-by-email?email=${CLEO.email}`).said[0].user_id
    const ofCleo = `${own}/members/${encodeURIComponent(cleo)}/roles`
    const stranger = [400, 'The user is not a member of the organization.']
    assert.deepEqual(refusal(api('GET', ofCleo)), stranger)
    assert.deepEqual(refusal(api('POST', ofCleo, { roles: [admin.id] })), stranger)
    const half = api('POST', `${own}/members`, { members: [cleo, 'auth0|nobody'] })
    assert.deepEqual(refusal(half), [404, 'inexistent_user'], 'all or none')
    for (const query of [
      ...['sort=name:1', 'per_page=0', 'take=0', 'take=101', 'take=1&page=0', 'from=org_0'],
      ...['include_totals=yes&take=1', 'include_client_association_for=x'],
    ])
      assert.deepEqual(
        refusal(api('GET', `organizations?${query}`)),
        [400, 'invalid_query_string'],
        query,
      )
    for (const query of ['fields=password', 'fields=', 'include_fields=no', 'sort=name:1'])
      assert.equal(api('GET', `${own}/members?${query}`).status, 400, query)
    lab.log.length = 0
    for (const [method, path] of [
      ['DELETE', own],
      ['POST', `${own}/enabled_connections`],
      ['PATCH', `${own}/enabled_connections/con_KovoLabUserStore`],
      ['DELETE', `${own}/enabled_connections/con_KovoLabUserStore`],
      ['GET', `${own}/invitations/uinv_0`],
      ['GET', 'connections/con_0/scim-configuration'],
      ...['POST', 'PUT', 'DELETE'].map(
        method => [method, 'users/auth0%7Cada/authentication-methods'] as const,
      ),
      ['PUT', 'guardian/factors/sms'],
      ['POST', 'guardian/enrollments/ticket'],
    ] as const) {
      assert.equal(api(method, path).status, 404, path)
      const line = `Auth0 stand-in: ${method} /api/v2/${path} is not in the lab (404)`
      assert.equal(lab.log.at(-1), line)
    }
    assert.deepEqual([api('GET', 'organizations').said, api('GET', 'users').said], before)
  })
})

test('an invitation makes the account it was sent to a member, once', async t => {
  const { lab, api, first, second, admin, viewer } = b2bLab(t)
  const invitations = `organizations/${first.id}/invitations`
  /** What the app sends on from the link of a new invitation. */
  const invite = (email: string, more: object = {}): Query => {
    const { said } = api('POST', invitations, inviteBody(lab, email, more))
    const link = new URL(said.invitation_url).searchParams
    return {
      ...{ invitation: link.get('invitation') ?? '', organization: link.get('organization') ?? '' },
      ...{ organization_name: link.get('organization_name') ?? '', scope: ALL_SCOPES },
    }
  }
  const errorOf = (query: Query, who?: Who) => lab.signIn(query, who).searchParams.get('error')

  await t.test('only that account, at that app, to that organization', () => {
    const query = invite(CLEO.email.toUpperCase(), { roles: [viewer.id] })
    const issued = lab.issued().length
    const others = [
      [query, BOB],
      [{ ...query, organization: second.id }, CLEO],
      [{ ...query, client_id: SPA_ID }, CLEO],
      [{ ...query, invitation: '' }, CLEO],
      [{ ...query, invitation: 'made-up' }, CLEO],
    ] as Array<[Query, Who]>
    const words = others.map(([asked, who]) => {
      const { searchParams: back } = lab.signIn(asked, who)
      return [back.get('error'), back.get('code'), back.get('error_description')].join()
    })
    assert.deepEqual(new Set(words).size, 1, 'nobody learns what was wrong')
    assert.match(words[0]!, /^access_denied,,/)
    assert.equal(lab.issued().length, issued)
    const alone = locationOf(lab.authorize({ invitation: query['invitation']! }))
    assert.equal(alone.searchParams.get('error'), 'invalid_request', 'without the organization')
    const page = locationOf(lab.authorize(query))
    assert.equal(page.pathname, LAB_IDP_SIGN_IN_PATH, 'nobody joins before the password')
    assert.equal(api('GET', `organizations/${first.id}/members`).said.length, 1)

    const claims = lab.read(lab.tokens(query, CLEO)['id_token'])
    assert.deepEqual(
      [claims['org_id'], claims[ROLES], claims['email_verified']],
      [first.id, ['viewer'], true],
    )
    assert.equal(errorOf(query, CLEO), 'access_denied', 'used up')
    assert.deepEqual(api('GET', invitations).said, [])
    const { invitation: _used, ...again } = query
    assert.deepEqual(lab.read(lab.tokens(again, CLEO)['id_token'])[ROLES], ['viewer'])
    assert.ok(!lab.log.join().includes(query['invitation']!))
  })

  await t.test('not after its time, when it was taken back, or by a blocked account', () => {
    const short = invite(BOB.email, { ttl_sec: 60 })
    const kept = invite(BOB.email, { roles: [admin.id] })
    const gone = invite(BOB.email)
    api('DELETE', `${invitations}/${api('GET', invitations).said[0].id}`)
    assert.equal(errorOf(gone, BOB), 'access_denied')
    lab.advance(60)
    assert.equal(errorOf(short, BOB), 'access_denied')
    api('PATCH', 'users/auth0%7Cbob', { blocked: true })
    assert.equal(errorOf(kept, BOB), 'unauthorized')
    api('PATCH', 'users/auth0%7Cbob', { blocked: false })
    const clone = lab.clone()
    clone(() => {
      lab.tokens(kept, BOB)
      const own = managementOf(lab)
      own('POST', invitations, inviteBody(lab, 'dan@app-d.test'))
      assert.equal(lab.mails().list({ to: 'dan@app-d.test' }).length, 1)
      own('POST', 'organizations', { name: 'of-the-clone' })
    })
    assert.equal(api('GET', `organizations/${first.id}/members`).said.length, 2)
    assert.equal(api('GET', 'organizations/name/of-the-clone').status, 404)
    assert.equal(lab.mails().list({ to: 'dan@app-d.test' }).length, 0)
    lab.restart()
    const form = { ...kept, response_mode: 'form_post', response_type: 'id_token', nonce: 'n-1' }
    const { id_token = '' } = selfPostedForm(
      lab.answerPage(locationOf(lab.authorize(form)), BOB),
    ).fields
    assert.deepEqual(lab.read(id_token)[ROLES], ['admin'], 'good in the lab still')
  })

  await t.test('one that cannot be made is refused, and no mail is sent', () => {
    const count = lab.mails().list({}).length
    const listed = api('GET', invitations).said
    const saying = (body: object) => refusal(api('POST', invitations, body))
    const bad = [400, 'invalid_body']
    const body = inviteBody(lab, 'dan@app-d.test')
    for (const more of [
      ...[{ client_id: 'elsewhere' }, { client_id: 'bare' }, { roles: ['rol_0'] }, { roles: [] }],
      ...[{ ttl_sec: 2_592_001 }, { ttl_sec: -1 }, { connection_id: 'con_1' }, { invitee: {} }],
      ...[{ user_metadata: {} }, { app_metadata: {} }],
    ])
      assert.deepEqual(saying({ ...body, ...more }), bad, JSON.stringify(more))
    const { message } = api('POST', invitations, { ...body, client_id: 'bare' }).said
    assert.match(message, /^A default login route is required .* `loginUri`/)
    for (const query of ['sort=created_at:1', 'fields=id', 'take=5'])
      assert.equal(api('GET', `${invitations}?${query}`).status, 400, query)
    assert.equal(api('POST', 'organizations/org_0/invitations', body).status, 404)
    assert.deepEqual([lab.mails().list({}).length, api('GET', invitations).said], [count, listed])
    const plain = auth0Lab(t, ORGANIZATIONS)
    const asked = { invitation: 'x', organization: plain.tenant.organizations[0]!.id }
    const back = locationOf(plain.authorize(asked)).searchParams
    assert.equal(back.get('error'), 'invalid_request', 'nobody can invite without `management`')
  })
})

test('a tenant saved before its organizations could change gets those of the lab file', t => {
  const { lab, api, first, second, admin, ada } = b2bLab(t)
  api('POST', `users/${encodeURIComponent(ada)}/roles`, { roles: [admin.id] })
  api('DELETE', 'users/auth0%7Cbob')
  lab.restart(lab.config, ({ directory, ...state }) => {
    const { organizations: _none, invitations: _neither, ...older } = directory
    return { ...state, directory: older }
  })
  const [member, ...more] = api(
    'GET',
    `organizations/${first.id}/members?fields=user_id,roles`,
  ).said
  assert.deepEqual([member, more], [{ user_id: ada, roles: [] }, []])
  assert.deepEqual(api('GET', `organizations/${second.id}/members`).said, [], 'Bob is deleted')
  const inFirst = lab.tokens({ scope: ALL_SCOPES, organization: first.id })
  assert.deepEqual(lab.read(inFirst['id_token'])[ROLES], ['admin'], 'a role of the user')
})

test('changes stay over a restart, and a clone has its own', async t => {
  const rename = (lab: Lab, name: string) =>
    assert.equal(managementOf(lab)('PATCH', 'users/auth0%7Cbob', { name }).status, 200)

  await t.test('accounts are made at the first start only', () => {
    const lab = auth0Lab(t, MANAGED)
    const [, viewer] = lab.tenant.roles
    rename(lab, 'Bobby')
    managementOf(lab)('DELETE', 'users/auth0%7Cbob/roles', { roles: [viewer!.id] })
    const accounts = lab.config.accounts.map(a => ({ ...a, name: 'Another', password: 'other-1' }))
    lab.restart({ ...lab.config, accounts })
    const claims = idTokenOf(lab, BOB)
    assert.deepEqual([claims['name'], ROLES in claims], ['Bobby', false])
    managementOf(lab)('DELETE', 'users/auth0%7Cbob')
    lab.restart()
    assert.throws(() => lab.tokens({}, BOB), /403/, 'a deleted one is not made again')
    // The state of a tenant whose users nobody can change is as it was, and the accounts follow the file.
    const plain = auth0Lab(t)
    const renamed = plain.config.accounts.map(a => ({ ...a, name: 'Another' }))
    plain.restart({ ...plain.config, accounts: renamed })
    assert.equal(idTokenOf(plain)['name'], 'Another')
  })

  await t.test('two clones change one user: neither sees the other, and the lab sees none', () => {
    const lab = auth0Lab(t, MANAGED)
    rename(lab, 'Bob of the lab')
    const open = lab.tokens({ scope: ALL_SCOPES }, BOB)
    const code = lab.codeFor({ scope: ALL_SCOPES }, BOB)
    const [first, second] = [lab.clone(), lab.clone()]
    const later = lab.codeFor({ scope: ALL_SCOPES }, BOB)
    first(() => rename(lab, 'Bob of the first'))
    second(() => rename(lab, 'Bob of the second'))
    second(() => managementOf(lab)('PATCH', 'users/auth0%7Cbob', { blocked: true }))
    const nameNow = () => idTokenOf(lab, BOB)['name']
    assert.deepEqual([first(nameNow), nameNow()], ['Bob of the first', 'Bob of the lab'])
    assert.equal(second(() => lab.signIn({}, BOB)).searchParams.get('error'), 'unauthorized')
    // What the lab gave out before is good in a clone, with the clone's own data. Used there, it is still unused in the lab.
    const form = { ...lab.client, ...lab.exchange(code) }
    const viaCode = first(() => parse(lab.post('/oauth/token', form)))
    assert.equal(lab.read(viaCode['id_token'])['name'], 'Bob of the first')
    const again = first(() => parse(lab.post('/oauth/token', form)))
    assert.equal(again['error'], 'invalid_grant', 'used in this clone')
    const unknown = { ...lab.client, ...lab.exchange(later) }
    const viaLater = first(() => parse(lab.post('/oauth/token', unknown)))
    assert.equal(viaLater['error'], 'invalid_grant', 'given out after the clone was made')
    const revoked = { ...lab.client, token: open['refresh_token'] }
    assert.equal(first(() => lab.post('/oauth/revoke', revoked)).status, 200)
    assert.equal(first(() => lab.renew(open['refresh_token'])).status, 400, 'ended in this clone')
    assert.equal(parse(lab.post('/oauth/token', form))['error'], undefined, 'unused in the lab')
    assert.equal(second(() => lab.renew(open['refresh_token'])).status, 400)
    first(() => managementOf(lab)('DELETE', 'users/auth0%7Cbob'))
    lab.restart()
    assert.equal(nameNow(), 'Bob of the lab')
    assert.equal(lab.renew(open['refresh_token']).status, 200)
  })
})

test('the boot check passes after the app removed the first user, then every one, also over a restart', async t => {
  const { lab, api } = b2bLab(t)
  /** The probe's questions, asked of the tenant itself instead of through the lab's gate. */
  const docker = async (_args: string[], { input }: { input: Buffer }) => {
    const send = ({ method, path, headers, body }: any) =>
      lab.send(method, path, Object.entries<string>(headers), body ?? '')
    const answers = JSON.parse(String(input)).checks.map((check: any) => {
      const { token, leadsTo, headers } = check
      let own = headers
      if (token !== undefined) {
        const got: string = parse(send(token))['access_token']
        const altered = got.replace(/[^.]*$/, s => (s[0] === 'A' ? 'B' : 'A') + s.slice(1))
        own = { ...headers, authorization: `Bearer ${token.alter ? altered : got}` }
      }
      const reply = send({ ...check, headers: own })
      const location = reply.headers.find(([name]) => name === 'location')?.[1] ?? ''
      return leadsTo === undefined ? reply.status : [reply.status, location]
    })
    return { code: 0, stdout: JSON.stringify(answers), stderr: '' }
  }
  const where = { kovoId: 'kovo', gateAddress: '127.0.0.1', caPem: null, timeoutMs: 1_000 }
  const passes = async () => {
    const proof = await labIdpCli.probeLabIdp({ docker }, { ...where, config: lab.config })
    assert.equal(proof.kind, 'refuses_bogus', JSON.stringify(proof))
    assert.ok(proof.checks.some((c: Tokens) => c['tried'].startsWith('a server token without')))
  }
  await passes()
  // The tenant has no call that removes a client, a role or an organization; the members of one go with the users.
  const users = (): string[] => api('GET', 'users').said.map((user: Tokens) => user['user_id'])
  while (users().length > 0) {
    assert.equal(api('DELETE', `users/${encodeURIComponent(users()[0]!)}`).status, 204)
    await passes()
  }
  lab.restart()
  await passes()
  assert.deepEqual(users(), [])
})

test('the lab file: `management` numbers the roles, and a server needs no return address', t => {
  const read = (signIn: object) => {
    const repo = labRepo(t, { signIn })
    const file = labIdpCli.readLabSignIn(repo)
    labIdpCli.mintSignInClients(repo, file)
    const [provider] = labIdpCli.planLabIdp(repo, file, [APP]).providers
    const codes = labIdpCli.signInWarnings(file).map((w: { code: string }) => w.code)
    return { provider, codes, note: labIdpCli.signInReports(file)[0].note }
  }
  const { provider, note } = read(MANAGED)
  const [admin, viewer] = provider.roles
  assert.match(admin.id, /^rol_[0-9a-f]{16}$/)
  assert.ok(note.includes(`its roles: admin is ${admin.id}, viewer is ${viewer.id}.`), note)
  assert.doesNotMatch(note, /Management API|client_credentials/)
  assert.deepEqual(provider.clients[2].redirectUris, [])
  const { claimNames: _none, ...unnamed } = MANAGED
  assert.deepEqual(read(unnamed).codes, [], 'the app can ask for the roles')
  // A service from before the Management API refuses a setting it does not know.
  assert.doesNotMatch(JSON.stringify(read(SIGN_IN).provider), /"roles":\[|management/)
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
  assert.deepEqual(clients[0].logoutUris, [
    ...[`${APP}/`, APP, `${APP}/Bye`],
    `${APP}/bye?from=app`,
  ])
  assert.deepEqual(clients[1], {
    ...{ clientId: SPA_ID, clientSecret: null, redirectUris: [CALLBACK], webOrigins: [APP] },
  })
  const [route, ...others] = labIdpCli.signInRoutes(file)
  assert.deepEqual([route.host, route.composeService, others], [DOMAIN, 'kovo-ext', []])
  const [report] = labIdpCli.signInReports(file)
  assert.match(
    report.note,
    /KOVO_AUTH0_WEB_CLIENT_ID, KOVO_AUTH0_WEB_CLIENT_SECRET in \.kovo\/\.env/,
  )
  assert.doesNotMatch(report.note, /_SPA_/)
  assert.match(
    report.note,
    /An app with auth0-react or auth0-spa-js needs `"secureAddress": true` in \.kovo\/lab\.json; Kovo's own browser then signs in/,
  )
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

test("a page of the app's own address may read the tenant's answers, and one of any other address none", t => {
  const PLACES = [
    ['POST', '/oauth/token'],
    ['POST', '/oauth/revoke'],
    ['GET', '/userinfo'],
    ['GET', '/.well-known/openid-configuration'],
    ['GET', '/.well-known/jwks.json'],
  ] as const
  /** What of an answer is for pages. */
  const forPage = ({ headers }: ExtHttpReply) =>
    Object.fromEntries(headers.filter(([name]) => /^(vary|access-control-.*)$/.test(name)))
  const lab = auth0Lab(t)
  const ask = (method: string, path: string, origin: string | null) =>
    lab.send(method, path, origin === null ? [] : [['Origin', origin]])
  const mayRead = { vary: 'Origin', 'access-control-allow-origin': APP }
  for (const [method, path] of PLACES) {
    const own = ask(method, path, APP)
    assert.deepEqual(forPage(own), mayRead, path)
    const first = ask('OPTIONS', path, APP)
    assert.deepEqual([first.status, first.body], [204, ''], path)
    assert.deepEqual(forPage(first), {
      ...mayRead,
      'access-control-allow-methods': method,
      'access-control-allow-headers': 'Authorization, Auth0-Client, Content-Type',
    })
    // The app's server names no page: the same answer, and nothing for pages in it.
    const server = ask(method, path, null)
    assert.deepEqual([server.status, server.body], [own.status, own.body], path)
    assert.deepEqual(forPage(server), { vary: 'Origin' })
    const logged = lab.log.length
    for (const other of ['http://app-b-web:3000', `${APP}0`, `${APP}/`, 'null', '*', '']) {
      const refused = ask(method, path, other)
      assert.deepEqual([refused.status, refused.body], [own.status, own.body], other)
      assert.deepEqual(forPage(refused), { vary: 'Origin' }, other)
      assert.deepEqual(forPage(ask('OPTIONS', path, other)), { vary: 'Origin' }, other)
    }
    const line = `Auth0 stand-in: OPTIONS ${path} refused (204 origin_not_listed)`
    assert.equal(lab.log.slice(logged).filter(said => said === line).length, 6)
  }
  // No page reads these at Auth0, and an app's server may still ask with OPTIONS as before.
  for (const path of ['/authorize', '/v2/logout', '/api/v2/users', '/kovo/sign-in'])
    for (const method of ['GET', 'OPTIONS']) assert.deepEqual(forPage(ask(method, path, APP)), {})
  assert.equal(ask('OPTIONS', '/oauth/token', null).status, 405)

  const [web, spa] = TENANT.clients
  const withOrigins = (webOrigins: string[]) => {
    const clients = [
      { ...web, webOrigins: [] },
      { ...spa, webOrigins },
    ]
    return auth0Lab(t, { ...SIGN_IN, auth0: { ...TENANT, clients } })
  }
  const elsewhere = 'http://localhost:5173'
  const listed = withOrigins(['/', `${elsewhere}/`])
  assert.deepEqual(listed.tenant.clients[1]?.webOrigins, [APP, elsewhere])
  const keys = (lab: Lab, origin: string) =>
    forPage(lab.send('GET', '/.well-known/jwks.json', [['Origin', origin]]))
  for (const origin of [APP, elsewhere])
    assert.deepEqual(keys(listed, origin), { ...mayRead, 'access-control-allow-origin': origin })
  assert.deepEqual(keys(withOrigins([]), APP), mayRead, 'the address of its callback')

  // A lab booted before the setting existed: its state has none, and then no page reads.
  lab.restart(lab.config, state => {
    const old = structuredClone(state)
    for (const client of old['config'].providers[0].clients) delete client.webOrigins
    return old
  })
  assert.deepEqual(keys(lab, APP), mayRead, 'the boot brings it')
  const older = structuredClone(lab.config)
  for (const provider of older.providers)
    if (provider.kind === 'auth0') for (const client of provider.clients) delete client.webOrigins
  lab.restart(older)
  assert.deepEqual(keys(lab, APP), {}, 'nobody, so the answer is the same for all')

  // A callback's address counts without a line in `webOrigins`, and only that address.
  const vite = { ...spa, redirectUris: [`${elsewhere}/callback`] }
  const byCallback = auth0Lab(t, { ...SIGN_IN, auth0: { ...TENANT, clients: [web, vite] } })
  assert.deepEqual(byCallback.tenant.clients[1]?.webOrigins, [APP, elsewhere])
  assert.deepEqual(keys(byCallback, elsewhere), {
    ...mayRead,
    'access-control-allow-origin': elsewhere,
  })
  for (const third of ['http://localhost:5174', 'https://localhost:5173', 'null'])
    assert.deepEqual(keys(byCallback, third), { vary: 'Origin' }, third)

  // A callback in an app's own scheme has no such address.
  const repo = labRepo(t, { signIn: SIGN_IN })
  const file = labIdpCli.readLabSignIn(repo)
  labIdpCli.mintSignInClients(repo, file)
  file.providers[0].clients[1].redirectUris = ['com.app-a://callback']
  assert.deepEqual(labIdpCli.planLabIdp(repo, file, [APP]).providers[0].clients[1].webOrigins, [
    APP,
  ])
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
  for (const webOrigins of [
    ...['/', ['/callback'], ['http://localhost:5173/app'], ['https://*.app-a.test'], ['*']],
    ...[['app-a.test'], ['null'], ['ws://localhost:5173'], ['http://ada:pw@localhost:5173'], [7]],
  ])
    refused(tenant({ clients: [{ ...clients[0], webOrigins }] }), /clients\[0\]\.webOrigins must/)
  for (const loginUri of ['', 'login', '//elsewhere.test', ['/login'], 'https://*.app-a.test/'])
    refused(tenant({ clients: [{ ...clients[0], loginUri }] }), /clients\[0\]\.loginUri must/)
  const url = '${KOVO_APP_URL}/x'
  for (const list of ['redirectUris', 'logoutUris', 'webOrigins'])
    refused(
      tenant({ clients: [{ ...clients[0], [list]: ['/', url] }] }),
      new RegExp(`signIn\\.auth0\\.clients\\[0\\]\\.${list}\\[1\\] has \\$\\{KOVO_APP_URL\\}`),
    )
  refused(
    tenant({ clients: [{ ...clients[0], loginUri: url }] }),
    /clients\[0\]\.loginUri has \$\{KOVO_APP_URL\}, .*Only \$\{KOVO_HOST_<SERVICE>\} may/,
  )
  refused(tenant({ clients: [{ name: 'web' }] }), /clients\[0\]\.redirectUris/)
  refused(tenant({ apis: [{ audience: MANAGEMENT }] }), /Management API are its `management`/)
  const [first] = clients
  for (const management of [[], 'read:users', ['read users']])
    refused(tenant({ clients: [{ ...first, management }] }), /clients\[0\]\.management must list/)
  refused(
    tenant({ clients: [{ ...first, public: true, management: ['read:users'] }] }),
    /clients\[0\] is public/,
  )
  refused(tenant({ clients: [{ ...first, public: true, redirectUris: [] }] }), /redirectUris must/)
  refused(tenant({ clients: [{ name: 'm2m', management: ['read:users'] }] }), /none that signs any/)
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
