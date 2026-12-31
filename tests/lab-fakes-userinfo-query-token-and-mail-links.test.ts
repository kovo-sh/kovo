/**
 * What a real app does with the lab's fakes (in-process, no listener):
 *   - each start of a sign-in gives it one code;
 *   - at Microsoft the answer may come in a form, and Google and the plain issuer go on refusing that;
 *   - its API takes an access token made for it and refuses an ID token, at every provider;
 *   - Google's userinfo takes the access token as `?access_token=` too, through the same check as the bearer header;
 *   - the links of a captured email are the ones its reader could open, not every URI in its markup.
 */
import assert from 'node:assert/strict'
import { createHmac, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { test } from 'node:test'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../src/server/core/auth/lab-idp-challenge.ts'
import type { ExtHttpReply } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockOidcProvider } from '../src/server/runtime/lab/ext-mock-oidc.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import { LabIdp } from '../src/server/runtime/lab/lab-idp.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { selfPostedForm } from './helpers/lab-idp-lab.ts'

const BUDGET = 256 * 1024
const CALLBACK = 'http://app-a-web:3000/auth/callback'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const TENANT = '5e1f3c1a-0b1d-4f5e-9a55-2f6f7b1c9d10'
const GOOGLE_USERINFO = [
  'https://www.googleapis.com/oauth2/v1/userinfo',
  'https://www.googleapis.com/oauth2/v2/userinfo',
  'https://www.googleapis.com/oauth2/v3/userinfo',
  'https://www.googleapis.com/userinfo/v2/me',
  'https://openidconnect.googleapis.com/v1/userinfo',
]

const ISSUER = 'http://mock-idp:8080'
const OWN_USERINFO = `${ISSUER}/userinfo`
const CLIENT_ID = 'app-a'
type Provider = 'google' | 'microsoft' | 'oidc'
type Tokens = Record<'access_token' | 'id_token' | 'refresh_token' | 'scope', string>
/** Where an app signs in, exchanges its code, reads its keys and the account's profile. */
const AT: Record<Provider, Record<'authorize' | 'token' | 'keys' | 'userinfo', string>> = {
  google: {
    authorize: 'https://accounts.google.com/o/oauth2/v2/auth',
    token: 'https://oauth2.googleapis.com/token',
    keys: 'https://www.googleapis.com/oauth2/v3/certs',
    userinfo: 'https://openidconnect.googleapis.com/v1/userinfo',
  },
  microsoft: {
    authorize: `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/authorize`,
    token: `https://login.microsoftonline.com/${TENANT}/oauth2/v2.0/token`,
    keys: `https://login.microsoftonline.com/${TENANT}/discovery/v2.0/keys`,
    userinfo: 'https://graph.microsoft.com/oidc/userinfo',
  },
  oidc: {
    authorize: `${ISSUER}/authorize`,
    token: `${ISSUER}/token`,
    keys: `${ISSUER}/jwks.json`,
    userinfo: OWN_USERINFO,
  },
}

function signInLab(api: { audience?: string[]; scopes?: string[] } = {}, budget = BUDGET) {
  let now = 1_800_000_000_000
  const nowMs = () => now
  const log = () => undefined
  const sendMail = () => assert.fail('no provider here sends a mail')
  const client = { clientId: CLIENT_ID, clientSecret: 's3cret', redirectUris: [CALLBACK] }
  const config = labIdpConfigSchema.parse({
    providers: [
      { kind: 'google', client },
      { kind: 'microsoft', client, tenantId: TENANT },
      { kind: 'oidc', client, ...api },
    ],
    accounts: [{ ...ADA, name: 'Ada A', roles: [], groups: [], hd: null }],
    claimNames: { roles: 'roles', groups: 'groups' },
  })
  let primary = MockOidcProvider.create(
    { issuer: ISSUER, tokenLifetimeSec: 3600, grantBudgetBytes: budget },
    nowMs,
  )
  let idp = LabIdp.configure(config, null, {
    primary,
    grantBudgetBytes: budget,
    nowMs,
    log,
    sendMail,
  })
  const ask = (
    href: string,
    headers: Array<[string, string]> = [],
    form: Record<string, string> | null = null,
  ): ExtHttpReply => {
    const url = new URL(href)
    return idp.handle(url.hostname, {
      method: form === null ? 'GET' : 'POST',
      path: url.pathname + url.search,
      headers,
      body: Buffer.from(form === null ? '' : new URLSearchParams(form).toString()),
    })
  }
  const locationOf = (reply: ExtHttpReply, base: string): URL => {
    const location = reply.headers.find(([name]) => name === 'location')?.[1]
    assert.ok(location !== undefined, `${reply.status} ${reply.body}`)
    return new URL(location, base)
  }
  /** The provider's answer to a grant. */
  const redeem = (provider: Provider, grant: Record<string, string>): Tokens => {
    const secret = { client_id: client.clientId, client_secret: client.clientSecret }
    const answer = ask(AT[provider].token, [], { ...grant, ...secret })
    assert.equal(answer.status, 200, answer.body)
    return JSON.parse(answer.body)
  }
  /** The provider's answer to an app's start. */
  const request = (provider: Provider, more: Record<string, string>): ExtHttpReply => {
    const query = new URLSearchParams({
      client_id: client.clientId,
      redirect_uri: CALLBACK,
      response_type: 'code',
      scope: 'openid email',
      ...more,
    })
    return ask(`${AT[provider].authorize}?${query}`)
  }
  /** The sign-in page an app's start leads to. */
  const start = (provider: Provider, scope?: string, more?: Record<string, string>): URL => {
    const asked = request(provider, { ...(scope === undefined ? {} : { scope }), ...more })
    const page = locationOf(asked, AT[provider].authorize)
    assert.equal(page.pathname, LAB_IDP_SIGN_IN_PATH)
    return page
  }
  /** The account's answer to that page. */
  const answer = (page: URL): ExtHttpReply => {
    const request = page.searchParams.get('request') ?? ''
    return ask(page.href, [], {
      [LAB_IDP_FIELDS.account]: ADA.email,
      [LAB_IDP_FIELDS.proof]: labIdpProof(
        ADA.password,
        { origin: page.origin, request },
        ADA.email,
      ),
    })
  }
  const signIn = (provider: Provider, scope?: string): Tokens => {
    const back = answer(start(provider, scope))
    return redeem(provider, {
      grant_type: 'authorization_code',
      code: locationOf(back, CALLBACK).searchParams.get('code') ?? '',
      redirect_uri: CALLBACK,
    })
  }
  return {
    ask,
    advance: (ms: number) => (now += ms),
    ...{ request, start, answer, signIn, redeem, locationOf },
    saved: () => idp.snapshot(),
    renew: (provider: Provider, refresh_token: string) =>
      redeem(provider, { grant_type: 'refresh_token', refresh_token }),
    google: () => signIn('google').access_token,
    microsoft: () => signIn('microsoft').access_token,
    /** Start again from the saved state, as an update of Kovo does; `edit` puts it in an older form first. */
    restart: (edit: (saved: string) => string) => {
      const saved = JSON.parse(edit(JSON.stringify([primary.snapshot(), idp.snapshot()])))
      primary = MockOidcProvider.restore(saved[0], nowMs)
      idp = LabIdp.restore(saved[1], { primary, grantBudgetBytes: budget, nowMs, log, sendMail })
    },
    signingKey: () => createPrivateKey({ key: primary.snapshot().signingJwk, format: 'jwk' }),
  }
}

const withQuery = (endpoint: string, token: string) =>
  `${endpoint}?${new URLSearchParams({ alt: 'json', prettyPrint: 'false', access_token: token })}`
const bearer = (token: string): Array<[string, string]> => [['Authorization', `Bearer ${token}`]]

/** `token` with its payload changed and its signature kept. */
function altered(token: string, change: Record<string, unknown>): string {
  const [head, payload = '', signature] = token.split('.')
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  const other = Buffer.from(JSON.stringify({ ...claims, ...change })).toString('base64url')
  return `${head}.${other}.${signature}`
}

const claimsOf = (token: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'))

/** An app's own API: it takes a bearer that `provider` signed for `audience`, as a JWT library checks one. */
function api(lab: ReturnType<typeof signInLab>, provider: Provider, audience: string) {
  const [jwk] = JSON.parse(lab.ask(AT[provider].keys).body)['keys']
  const key = createPublicKey({ key: jwk, format: 'jwk' })
  return (token: string): number => {
    const [head, body, signature = ''] = token.split('.')
    const signed = Buffer.from(`${head}.${body}`)
    const { iss, aud } = claimsOf(token)
    const isMeant = iss === ISSUER && [aud].flat().includes(audience)
    return isMeant && verify('sha256', signed, key, Buffer.from(signature, 'base64url')) ? 200 : 401
  }
}

test('the access token names what signIn.oidc.audience says, the ID token always the client', () => {
  const API = 'https://api.app-a.test'
  for (const [audience, expected] of [
    [undefined, OWN_USERINFO],
    [[API], [API, OWN_USERINFO]],
    [
      [API, 'orders'],
      [API, 'orders', OWN_USERINFO],
    ],
    [['client'], [CLIENT_ID, OWN_USERINFO]],
    [[OWN_USERINFO], OWN_USERINFO],
  ] as const) {
    const lab = signInLab(audience === undefined ? {} : { audience: [...audience] })
    const tokens = lab.signIn('oidc')
    assert.deepEqual(claimsOf(tokens.access_token)['aud'], expected)
    assert.equal(claimsOf(tokens.access_token)['client_id'], CLIENT_ID)
    assert.equal(claimsOf(tokens.id_token)['aud'], CLIENT_ID)
    assert.equal(lab.ask(OWN_USERINFO, bearer(tokens.access_token)).status, 200)
  }
  const lab = signInLab({ audience: [API] })
  const { access_token: access, id_token: id } = lab.signIn('oidc')
  const orders = api(lab, 'oidc', API)
  assert.equal(orders(access), 200)
  assert.equal(orders(id), 401, 'an ID token is not for the API')
  assert.equal(orders(altered(access, { sub: 'someone-else' })), 401, 'nor is an altered token')
  assert.equal(api(lab, 'oidc', 'another-api')(access), 401)
})

test('at Google and Microsoft the access token is for their own profile address', () => {
  const lab = signInLab({ audience: ['client'] })
  for (const provider of ['google', 'microsoft'] as const) {
    const tokens = lab.signIn(provider)
    assert.equal(claimsOf(tokens.access_token)['aud'], AT[provider].userinfo)
    assert.equal(claimsOf(tokens.id_token)['aud'], CLIENT_ID)
  }
  const { access_token: token } = lab.signIn('google')
  const info = (version: string) => {
    const url = `https://www.googleapis.com/oauth2/${version}/tokeninfo?access_token=${token}`
    return JSON.parse(lab.ask(url).body)
  }
  assert.deepEqual([info('v3').aud, info('v3').azp], [CLIENT_ID, CLIENT_ID])
  for (const version of ['v1', 'v2'])
    assert.deepEqual([info(version).audience, info(version).issued_to], [CLIENT_ID, CLIENT_ID])
})

test('Microsoft answers in a form when the app asks for one, and nobody else does', () => {
  const lab = signInLab()
  const inForm = { response_mode: 'form_post', state: 'st-1', nonce: 'n-1' }
  const forCode = selfPostedForm(lab.answer(lab.start('microsoft', undefined, inForm)))
  assert.equal(forCode.action, CALLBACK)
  const { code = '', ...rest } = forCode.fields
  assert.deepEqual(rest, { state: 'st-1' })
  const grant = { grant_type: 'authorization_code', code, redirect_uri: CALLBACK }
  assert.equal(claimsOf(lab.redeem('microsoft', grant).id_token)['nonce'], 'n-1')

  const alone = { ...inForm, response_type: 'id_token' }
  const page = lab.start('microsoft', undefined, alone)
  const { action, fields } = selfPostedForm(lab.answer(page))
  assert.deepEqual([action, Object.keys(fields)], [CALLBACK, ['id_token', 'state']])
  const { nonce, aud, tid } = claimsOf(fields['id_token'] ?? '')
  assert.deepEqual([nonce, aud, tid], ['n-1', CLIENT_ID, TENANT])
  assert.equal(lab.answer(page).status, 400, 'one page gives one')
  const refused = selfPostedForm(lab.request('microsoft', { ...alone, nonce: '' }))
  assert.equal(refused.fields['error'], 'invalid_request')
  const discovery = `https://login.microsoftonline.com/${TENANT}/v2.0/.well-known/openid-configuration`
  const offered = (href: string) => {
    const { response_types_supported: types, response_modes_supported: modes } = JSON.parse(
      lab.ask(href).body,
    )
    return [types, modes]
  }
  assert.deepEqual(offered(discovery), [
    ['code', 'id_token'],
    ['query', 'form_post'],
  ])

  for (const [provider, issuer] of [
    ['google', 'https://accounts.google.com'],
    ['oidc', ISSUER],
  ] as const) {
    assert.equal(lab.request(provider, inForm).status, 400, provider)
    const back = lab.locationOf(
      lab.request(provider, { response_type: 'id_token', nonce: 'n-1' }),
      CALLBACK,
    )
    assert.equal(back.href, `${CALLBACK}?error=unsupported_response_type`)
    assert.deepEqual(offered(`${issuer}/.well-known/openid-configuration`), [['code'], ['query']])
  }
})

test('userinfo refuses an ID token at every provider', () => {
  const lab = signInLab({ audience: ['client'] })
  const graphMe = 'https://graph.microsoft.com/v1.0/me'
  for (const [provider, endpoints] of [
    ['google', GOOGLE_USERINFO],
    ['microsoft', [AT.microsoft.userinfo, graphMe]],
    ['oidc', [OWN_USERINFO]],
  ] as const) {
    const tokens = lab.signIn(provider)
    for (const endpoint of endpoints) {
      const refused = lab.ask(endpoint, bearer(tokens.id_token))
      assert.equal(refused.status, 401, endpoint)
      assert.deepEqual(JSON.parse(refused.body), { error: 'invalid_token' })
      assert.equal(lab.ask(endpoint, bearer(tokens.access_token)).status, 200, endpoint)
    }
  }
})

test('a right nobody listed is left out, and the answer says which were given', () => {
  const lab = signInLab({ scopes: ['orders:read'] })
  const asked = 'openid profile email offline_access orders:read orders:admin'
  const given = 'openid profile email offline_access orders:read'
  const tokens = lab.signIn('oidc', asked)
  assert.equal(tokens.scope, given)
  assert.equal(claimsOf(tokens.access_token)['scope'], given)
  assert.equal(lab.renew('oidc', tokens.refresh_token).scope, given)
  // The setting is for the plain issuer only. Google's full names are its own spelling of `email` and `profile`.
  const fullName = 'https://www.googleapis.com/auth/userinfo.email'
  assert.equal(lab.signIn('google', `openid ${fullName} orders:read`).scope, `openid ${fullName}`)
  assert.equal(lab.signIn('microsoft', 'openid orders:read').scope, 'openid')
})

test('what was issued before an update goes on, and a renewal follows the new rules', () => {
  const lab = signInLab()
  const providers = ['google', 'microsoft', 'oidc'] as const
  const before = providers.map(provider => [provider, lab.signIn(provider)] as const)
  // Before the update a grant kept every right that was asked for.
  lab.restart(saved => saved.replaceAll('"scope":"openid email"', '"scope":"openid email admin"'))
  for (const [provider, tokens] of before) {
    const renewed = lab.renew(provider, tokens.refresh_token)
    assert.equal(renewed.refresh_token, tokens.refresh_token)
    assert.equal(renewed.scope, 'openid email')
    assert.equal(claimsOf(renewed.access_token)['aud'], AT[provider].userinfo)
    assert.equal(claimsOf(renewed.id_token)['aud'], CLIENT_ID)
  }
  // An access token of then named the client; it stays good for the profile until it runs out.
  const [head, body] = altered(before[2]![1].access_token, { aud: CLIENT_ID }).split('.')
  const signature = sign('sha256', Buffer.from(`${head}.${body}`), lab.signingKey())
  const old = `${head}.${body}.${signature.toString('base64url')}`
  assert.equal(lab.ask(OWN_USERINFO, bearer(old)).status, 200)
})

test('a sign-in request is good for one code, also after a restart', () => {
  const lab = signInLab()
  const [status, NOT_VALID] = [(page: URL) => lab.answer(page).status, 400]
  for (const provider of ['google', 'microsoft', 'oidc'] as const) {
    const [used, open] = [lab.start(provider), lab.start(provider)]
    assert.notEqual(used.href, open.href, 'two starts are two requests')
    assert.equal(status(used), 302, provider)
    assert.equal(status(used), NOT_VALID, provider)
    lab.restart(saved => saved)
    assert.equal(status(used), NOT_VALID, `${provider}: restarted`)
    assert.equal(lab.ask(used.href).status, NOT_VALID, 'its page is gone too')
    assert.equal(status(open), 302, `${provider}: one that was open before the restart`)
  }
  // A lab that runs an older version shares the file, and refuses a key it does not know.
  assert.deepEqual(Object.keys(lab.saved()).sort(), ['config', 'sealKey', 'vendors'])
})

test('a request sealed before an update starts again from the app', () => {
  const lab = signInLab()
  const page = lab.start('google')
  const [payload = ''] = (page.searchParams.get('request') ?? '').split('.')
  const { provider, query } = JSON.parse(Buffer.from(payload, 'base64url').toString())
  const before = Buffer.from(JSON.stringify({ provider, query })).toString('base64url')
  const key = Buffer.from(lab.saved().sealKey, 'base64url')
  const mac = createHmac('sha256', key).update(before).digest('base64url')
  page.searchParams.set('request', `${before}.${mac}`)
  assert.equal(lab.ask(page.href).status, 400)
  assert.equal(lab.answer(page).status, 400)
})

test('a request whose code may have left the ledger is not taken again', () => {
  const lab = signInLab({}, 8 * 1024)
  const used = lab.start('oidc')
  assert.equal(lab.answer(used).status, 302)
  // Each sign-in is recorded in the ledger, whose oldest records make room.
  for (let i = 0; i < 8; i++) {
    lab.signIn('google')
    assert.equal(lab.answer(used).status, 400, `after ${i + 1} more sign-ins`)
  }
  assert.equal(lab.answer(lab.start('oidc')).status, 302)
})

test("Google's userinfo gives a query token the same answer as a bearer header", () => {
  const lab = signInLab()
  const token = lab.google()
  for (const endpoint of GOOGLE_USERINFO) {
    const header = lab.ask(endpoint, bearer(token))
    assert.equal(header.status, 200, `${endpoint}: ${header.body}`)
    assert.equal(JSON.parse(header.body)['email'], ADA.email)
    assert.deepEqual(lab.ask(withQuery(endpoint, token)), header, endpoint)
  }
})

test("Google's userinfo refuses the same tokens in the query as in the header", () => {
  const lab = signInLab()
  const token = lab.google()
  const refused = (bad: string, why: string) => {
    for (const endpoint of GOOGLE_USERINFO) {
      const header = lab.ask(endpoint, bearer(bad))
      assert.equal(header.status, 401, `${why} at ${endpoint}`)
      assert.deepEqual(lab.ask(withQuery(endpoint, bad)), header, `${why} at ${endpoint}`)
    }
  }
  refused('ya29.made-up', 'unknown')
  refused('', 'empty')
  refused(altered(token, { sub: 'kovo-bogus' }), 'forged subject')
  refused(altered(token, { aud: 'app-b' }), 'forged audience')
  refused(lab.microsoft(), "another provider's token")
  for (const endpoint of GOOGLE_USERINFO) assert.equal(lab.ask(endpoint).status, 401, 'no token')
  lab.advance(2 * 3600_000)
  refused(token, 'expired')
})

test("Google's userinfo refuses more than one token, and Microsoft's takes none in the query", () => {
  const lab = signInLab()
  const token = lab.google()
  for (const endpoint of GOOGLE_USERINFO) {
    const both = lab.ask(withQuery(endpoint, token), bearer(token))
    assert.equal(both.status, 400)
    assert.equal(JSON.parse(both.body)['error'], 'invalid_request')
    assert.equal(lab.ask(withQuery(endpoint, 'made-up'), bearer(token)).status, 400)
    assert.equal(lab.ask(`${withQuery(endpoint, token)}&access_token=made-up`).status, 400)
  }
  const graph = 'https://graph.microsoft.com/oidc/userinfo'
  const other = lab.microsoft()
  assert.equal(lab.ask(graph, bearer(other)).status, 200)
  assert.equal(lab.ask(withQuery(graph, other)).status, 401)
})

const RESET = 'https://app-a.test/password/update?c=Zm9v&id=7'
const RESET_HTML = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"
 "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml"><head>
<link href="https://fonts.example.test/css?family=Inter" rel="stylesheet">
<style>@import url(https://fonts.example.test/more.css);</style></head>
<body><!-- <a href="https://app-a.test/commented-out">old</a> -->
<img src="https://cdn.example.test/logo.png">
<A CLASS="button" HREF=" ${RESET.replace('&', '&amp;')} ">Reset password</A>
<a href="mailto:help@app-a.test">Help</a> <a href="#top">Top</a> <a>Nothing</a>
</body></html>`

function linksOf(message: string): string[] {
  const nowMs = () => 1_800_000_000_000
  const sensors = new LabPhysicalSensorJournal(BUDGET, nowMs, processHostOrderClock())
  const inbox = MockSmtpInbox.create(BUDGET, nowMs, sensors)
  const session = inbox.openSession('mock-smtp', { kind: 'loopback_tcp', peerIp: '127.0.0.1' })
  const data = message.replace(/\r?\n/g, '\r\n')
  session.feed(
    Buffer.from(
      `EHLO app\r\nMAIL FROM:<app@app-a.test>\r\nRCPT TO:<${ADA.email}>\r\nDATA\r\n${data}\r\n.\r\n`,
    ),
  )
  const [mail] = inbox.list({ to: ADA.email })
  assert.ok(mail !== undefined, 'the mail was captured')
  return inbox.extractLinks(mail.seq)
}

test('an HTML reset email has only its anchor link', () => {
  assert.deepEqual(linksOf(`Subject: Reset\nContent-Type: text/html\n\n${RESET_HTML}`), [RESET])
  const encoded = Buffer.from(RESET_HTML).toString('base64')
  const headers = 'Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64'
  assert.deepEqual(linksOf(`Subject: Reset\n${headers}\n\n${encoded}`), [RESET])
})

test('a plain-text part lists the URLs written in it, once across parts', () => {
  assert.deepEqual(linksOf(`Subject: Reset\n\nOpen ${RESET}.\n(or https://app-a.test/help)`), [
    RESET,
    'https://app-a.test/help',
  ])
  const part = (type: string, body: string) => `--b1\nContent-Type: ${type}\n\n${body}\n`
  const parts =
    part('text/plain', `Open ${RESET}`) +
    part('text/html', RESET_HTML) +
    part('text/css', '@import "https://fonts.example.test/part.css";')
  const mixed = `Subject: Reset\nContent-Type: multipart/mixed; boundary="b1"\n\n${parts}--b1--`
  assert.deepEqual(linksOf(mixed), [RESET])
})

test('a bracket around a plain-text URL is dropped, a balanced one inside it stays', () => {
  const balanced = ['http://[::1]', 'http://[::1]:3000/verify', 'https://app-a.test/x?a[0]=1&b[]']
  assert.deepEqual(linksOf(`Subject: Links\n\n${balanced.join('\n')}`), balanced)
  const wrapped = balanced.map(url => `[${url}].`).join('\n')
  assert.deepEqual(linksOf(`Subject: Links\n\n${wrapped}`), balanced)
})
