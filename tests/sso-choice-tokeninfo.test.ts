/**
 * Two ends of a lab sign-in through Kovo's fake provider (loopback only):
 *   - Google's token-check endpoints (`tokeninfo`), as client libraries call them, vouch only for the fake's own tokens;
 *   - `kovo persona add` stores that a listed account signs in there, and a refused password form points at that way in.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { labIdpCli, postForm, signInAt, startIdpLab } from './helpers/lab-idp-lab.ts'
import { personaAddLab } from './helpers/persona-add-lab.ts'
import { withCause } from './helpers/sign-in-cause.ts'

const APP = 'http://app-a-web:3000'
const CALLBACK = '/auth/callback'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const CYD = { email: 'cyd@app-a.test', password: 'lab-cyd-1', provider: 'oidc' }
const PROJECT = '11111111-1111-4111-8111-111111111111'
const cli = (rel: string): Promise<any> =>
  import(
    pathToFileURL(resolve(import.meta.dirname, '..', 'packages', 'cli', 'src', `${rel}.mjs`)).href
  )

const TOKENINFO = {
  v3: ['https://oauth2.googleapis.com/tokeninfo', 'https://www.googleapis.com/oauth2/v3/tokeninfo'],
  v2: ['https://www.googleapis.com/oauth2/v2/tokeninfo'],
  v1: ['https://www.googleapis.com/oauth2/v1/tokeninfo'],
}

async function googleTokens(t: TestContext) {
  const lab = await startIdpLab(t, { google: { redirectUris: [CALLBACK] }, accounts: [ADA] }, [APP])
  const { client } = lab.config.providers[0]!
  const query = new URLSearchParams({
    client_id: client.clientId,
    redirect_uri: `${APP}${CALLBACK}`,
    response_type: 'code',
    scope: 'openid email',
  })
  const back = await signInAt(lab, `https://accounts.google.com/o/oauth2/v2/auth?${query}`, ADA)
  const answer = await postForm(lab, 'https://oauth2.googleapis.com/token', {
    grant_type: 'authorization_code',
    code: new URL(back.location ?? '').searchParams.get('code') ?? '',
    redirect_uri: `${APP}${CALLBACK}`,
    client_id: client.clientId,
    client_secret: client.clientSecret,
  })
  const tokens = JSON.parse(answer.body) as { id_token: string; access_token: string }
  const check = async (endpoint: string, sent: Record<string, string>) => {
    const got = await lab.ask(`${endpoint}?${new URLSearchParams(sent)}`)
    return { status: got.status, body: JSON.parse(got.body) as Record<string, unknown> }
  }
  return { lab, client, tokens, check }
}

test("tokeninfo accepts the fake's ID and access tokens with each version's own field names", async t => {
  const { lab, client, tokens, check } = await googleTokens(t)
  for (const endpoint of TOKENINFO.v3) {
    const id = await check(endpoint, { id_token: tokens.id_token })
    assert.equal(id.status, 200, JSON.stringify(id.body))
    assert.equal(id.body['iss'], 'https://accounts.google.com')
    assert.equal(id.body['aud'], client.clientId)
    assert.equal(id.body['azp'], client.clientId)
    assert.equal(id.body['email'], ADA.email)
    assert.equal(id.body['alg'], 'RS256')
    assert.ok(
      Object.values(id.body).every(v => typeof v === 'string'),
      'v3 writes text',
    )
    assert.equal(id.body['email_verified'], 'true')

    const access = await check(endpoint, { access_token: tokens.access_token })
    assert.equal(access.status, 200, JSON.stringify(access.body))
    assert.equal(access.body['sub'], id.body['sub'])
    assert.equal(access.body['email'], ADA.email)
    assert.equal(access.body['scope'], 'openid https://www.googleapis.com/auth/userinfo.email')
    assert.ok(Number(access.body['expires_in']) > 3500)
  }
  for (const endpoint of [...TOKENINFO.v2, ...TOKENINFO.v1]) {
    for (const [name, token] of [
      ['id_token', tokens.id_token],
      ['access_token', tokens.access_token],
    ] as const) {
      const { status, body } = await check(endpoint, { [name]: token })
      assert.equal(status, 200, JSON.stringify(body))
      assert.equal(body['audience'], client.clientId)
      assert.equal(body['issued_to'], client.clientId)
      assert.match(String(body['user_id']), /^\d{21}$/)
      assert.equal(body['verified_email'], true)
      assert.equal(typeof body['expires_in'], 'number')
    }
  }
  const v1 = await check(TOKENINFO.v1[0]!, { id_token: tokens.id_token })
  assert.equal(v1.body['issuer'], 'https://accounts.google.com')

  // google-auth-library's `getTokenInfo` posts the access token as a bearer header; others post it as a form.
  const [endpoint = ''] = TOKENINFO.v3
  const headers = { authorization: `Bearer ${tokens.access_token}` }
  assert.equal((await lab.ask(endpoint, { method: 'POST', headers })).status, 200)
  assert.equal((await postForm(lab, endpoint, { id_token: tokens.id_token })).status, 200)
  const me = await lab.ask('https://www.googleapis.com/userinfo/v2/me', { headers })
  assert.equal(JSON.parse(me.body)['email'], ADA.email)
})

test('tokeninfo refuses forged, altered, expired, missing and mistyped tokens', async t => {
  const { lab, tokens, check } = await googleTokens(t)
  const [head, payload, signature] = tokens.id_token.split('.') as [string, string, string]
  const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
  const other = Buffer.from(JSON.stringify({ ...claims, email: 'eve@app-b.test' }))
  const none = Buffer.from('{"alg":"none"}').toString('base64url')
  const refused = async (sent: Record<string, string>, why: string) => {
    for (const endpoint of Object.values(TOKENINFO).flat()) {
      const { status, body } = await check(endpoint, sent)
      assert.equal(status, 400, `${why} at ${endpoint}`)
      assert.equal(body['error'], 'invalid_token', why)
    }
  }
  await refused({ id_token: `${head}.${other.toString('base64url')}.${signature}` }, 'altered')
  await refused({ id_token: `${none}.${payload}.` }, 'unsigned')
  await refused({ access_token: 'ya29.made-up' }, 'made up')
  await refused({ access_token: tokens.id_token }, 'an ID token is no access token')
  await refused({ id_token: tokens.access_token }, 'an access token is no ID token')
  await refused({}, 'no token')
  // The boot check asks every one of these endpoints to accept a forged token too.
  const probed = labIdpCli
    .idpChecks(lab.config.providers[0])
    .filter((c: { path: string }) => c.path.includes('tokeninfo'))
  assert.equal(probed.length, 8)
  for (const c of probed) assert.equal((await lab.ask(`https://${c.host}${c.path}`)).status, 400)
  lab.advance(2 * 3600_000)
  await refused({ id_token: tokens.id_token }, 'expired')
})

test('an account the lab provider signs in is stored as one, unless --sign-in-via says otherwise', async t => {
  const signIn = { oidc: { redirectUris: [CALLBACK] }, accounts: [ADA, CYD] }
  const { add } = await personaAddLab(t, { signIn, secret: ADA.password })
  const listed = await add({ handle: 'ada', email: ADA.email })
  assert.equal(listed.code, 0, listed.message)
  assert.equal(listed.loginConfig.signInVia, 'sso')
  assert.match(listed.message, /through the lab's sign-in provider, because `signIn\.accounts`/)

  const form = await add({ handle: 'ada-form', email: ADA.email, 'sign-in-via': 'form' })
  assert.equal('signInVia' in form.loginConfig, false)
  const other = await add({ handle: 'bob', email: 'bob@app-a.test' })
  assert.equal('signInVia' in other.loginConfig, false)
  const asked = await add({ handle: 'eve', email: 'eve@app-a.test', 'sign-in-via': 'sso' })
  assert.equal(asked.loginConfig.signInVia, 'sso')

  const chosen = await add({ handle: 'cyd', email: CYD.email })
  assert.equal(chosen.loginConfig.signInVia, 'oidc')
  assert.match(chosen.message, /through the lab's oidc sign-in provider, because/)
  const both = await add({ handle: 'cyd-sso', email: CYD.email, 'sign-in-via': 'sso' })
  assert.equal(both.loginConfig.signInVia, 'oidc')

  for (const wrong of [
    { 'sign-in-via': 'google' },
    { 'sign-in-via': 'sso', adapter: 'json' },
    { 'sign-in-via': 'sso', kind: 'bearer', email: undefined },
  ]) {
    const refused = await add({ handle: 'mal', email: 'mal@app-a.test', ...wrong })
    assert.equal(refused.code, 8, JSON.stringify(wrong))
    assert.match(refused.message, /--sign-in-via/)
  }
})

test('a refused password form beside a provider control points at the provider, not at the secret', async () => {
  const { parseSignInObservation, describeSignInObservation, signInObservationFix } = await cli(
    'persona-sign-in-observed',
  )
  const refusal = {
    step: 'completion',
    url: `${APP}/login`,
    httpStatus: 200,
    inputs: { identifier: true, password: true, oneTimeCode: false, ssoLink: false },
    errorResponses: [
      {
        ...{ responder: 'app', method: 'POST', url: `${APP}/api/v1/auth/login` },
        ...{ status: 401, codes: [], message: null },
      },
    ],
    blockedRequests: [],
  }
  const fix = (observation: object): string =>
    signInObservationFix(parseSignInObservation(withCause(observation)), ['ada'], PROJECT)[0].text
  assert.match(fix(refusal), /The HTTP 401 is the app's answer/)
  const beside = { ...refusal, providerControl: 'http://mock-idp:8080' }
  assert.match(fix(beside), /its secret is not the problem: make sure `signIn\.accounts`/)
  assert.match(
    describeSignInObservation(parseSignInObservation(beside), 'refer'),
    /another control of that page leads to the lab's sign-in provider \(http:\/\/mock-idp:8080\)/,
  )
  const lost = { ...refusal, step: 'provider_control', errorResponses: [] }
  assert.match(fix(lost), /does not lead to the lab's sign-in provider: .*--login-url/)
})
