/**
 * Role and group claims, and Google- and Microsoft-shaped sign-in, on Kovo's own fake sign-in provider. A hand-written
 * OpenID client (discovery, authorize, code exchange, signature check, profile) reaches the provider the way an app's
 * container does: by the real host name, through the lab gate, trusting only the lab CA. Loopback only.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { labIdpProof } from '../src/server/core/auth/lab-idp-challenge.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { oidcSeedView } from '../src/server/runtime/lab/seed-oidc-view.ts'
import {
  labIdpCli,
  labRepo,
  postForm,
  signInAt,
  startIdpLab,
  verifiedClaims,
} from './helpers/lab-idp-lab.ts'
import type { IdpLab } from './helpers/lab-idp-lab.ts'

const APP = 'http://app-a-web:3000'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada-1' }
const MALLORY = { email: 'mallory@app-b.test', password: 'lab-mallory-1' }
const ACCOUNTS = [
  { ...ADA, name: 'Ada Owner', roles: ['admin'], groups: ['eng', 'billing'], hd: 'app-a.test' },
  { ...MALLORY },
]
const CALLBACK = '/auth/callback'
const redirectUris = [CALLBACK]

const parse = (body: string): Record<string, any> => JSON.parse(body)
const authorizeUrl = (endpoint: string, lab: IdpLab, query: Record<string, string> = {}) =>
  `${endpoint}?${new URLSearchParams({
    client_id: lab.config.providers[0]!.client.clientId,
    redirect_uri: `${APP}${CALLBACK}`,
    response_type: 'code',
    scope: 'openid email profile',
    state: 'st-1',
    nonce: 'n-1',
    ...query,
  })}`

const exchangeForm = (lab: IdpLab, code: string, over: Record<string, string> = {}) => ({
  grant_type: 'authorization_code',
  code,
  redirect_uri: `${APP}${CALLBACK}`,
  client_id: lab.config.providers[0]!.client.clientId,
  client_secret: lab.config.providers[0]!.client.clientSecret,
  ...over,
})

/** The whole client side of one sign-in, from the discovery document alone. */
async function openIdLogin(
  lab: IdpLab,
  discoveryUrl: string,
  account: { email: string; password: string },
) {
  const discovery = parse((await lab.ask(discoveryUrl)).body)
  const back = await signInAt(lab, authorizeUrl(discovery['authorization_endpoint'], lab), account)
  assert.equal(back.status, 302, back.body)
  const callback = new URL(back.location ?? '')
  assert.equal(callback.origin + callback.pathname, `${APP}${CALLBACK}`)
  assert.equal(callback.searchParams.get('state'), 'st-1')
  const code = callback.searchParams.get('code') ?? ''
  const answer = await postForm(lab, discovery['token_endpoint'], exchangeForm(lab, code))
  assert.equal(answer.status, 200, answer.body)
  const tokens = parse(answer.body)
  const jwks = parse((await lab.ask(discovery['jwks_uri'])).body)
  const claims = verifiedClaims(tokens['id_token'], jwks as Parameters<typeof verifiedClaims>[1])
  assert.equal(claims['aud'], lab.config.providers[0]!.client.clientId)
  assert.equal(claims['nonce'], 'n-1')
  const profile = async (href: string) => {
    const got = await lab.ask(href, {
      headers: { authorization: `Bearer ${tokens['access_token']}` },
    })
    assert.equal(got.status, 200, got.body)
    return parse(got.body)
  }
  return { discovery, code, claims, profile, jwks }
}

const google = (t: TestContext) =>
  startIdpLab(t, { google: { redirectUris }, accounts: ACCOUNTS }, [APP])
const microsoft = (t: TestContext) =>
  startIdpLab(t, { microsoft: { redirectUris }, accounts: ACCOUNTS }, [APP])
const GOOGLE_AUTH = 'https://accounts.google.com/o/oauth2/v2/auth'
const GOOGLE_TOKEN = 'https://oauth2.googleapis.com/token'

describe('role and group claims', () => {
  test('a seed recipe persona carries them in its ID token and userinfo, and the ledger records them', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-idp-roles-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const host = await LabExternalServicesHost.create(
      { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 300, captureBudgetBytes: 64 * 1024 },
      { statePath: join(dir, 'ext.json'), socketDir: dir, loopback: 'disabled', nowMs: Date.now },
    )
    const redirect = `${APP}${CALLBACK}`
    host.oidc.upsertClient({ clientId: 'web', clientSecret: 's3cret', redirectUris: [redirect] })
    const view = oidcSeedView(
      host,
      {
        personas: [{ handle: 'ada', idpRoles: ['admin'], idpGroups: ['eng'] }, { handle: 'bob' }],
        idpClaimNames: { roles: 'roles', groups: 'https://app-a.test/groups' },
      },
      handle => `${handle}@app-a.test`,
    )
    const send = (path: string, headers: Array<[string, string]>, form: string) =>
      host.oidc.handle({
        method: form === '' ? 'GET' : 'POST',
        path,
        headers,
        body: Buffer.from(form),
      })
    const claimsOf = (handle: string) => {
      const query = new URLSearchParams({
        client_id: 'web',
        redirect_uri: redirect,
        response_type: 'code',
        scope: 'openid',
        login_hint: view.subjects[handle]!.consentTicket,
      })
      const to = send(`/authorize?${query}`, [], '').headers.find(([k]) => k === 'location')?.[1]
      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code: new URL(to ?? '').searchParams.get('code') ?? '',
        redirect_uri: redirect,
        client_id: 'web',
        client_secret: 's3cret',
      })
      const tokens = parse(send('/token', [], form.toString()).body)
      const jwks = parse(send('/jwks.json', [], '').body)
      const auth: Array<[string, string]> = [['authorization', `Bearer ${tokens['access_token']}`]]
      return {
        idToken: verifiedClaims(tokens['id_token'], jwks as Parameters<typeof verifiedClaims>[1]),
        userinfo: parse(send('/userinfo', auth, '').body),
      }
    }
    const ada = claimsOf('ada')
    for (const claims of [ada.idToken, ada.userinfo]) {
      assert.deepEqual(claims['roles'], ['admin'])
      assert.deepEqual(claims['https://app-a.test/groups'], ['eng'])
    }
    const recorded = host.oidc.snapshotIssuanceLedger().records.filter(r => r.sub === 'ada')
    for (const kind of ['id_token', 'userinfo']) {
      const record = recorded.find(r => r.kind === kind)
      assert.ok(record && JSON.stringify(record.claims).includes('https://app-a.test/groups'), kind)
    }
    const bob = claimsOf('bob')
    assert.equal('roles' in bob.idToken, false, 'no roles, no claim')
  })

  test('a lab account carries them under the claim names the lab file picks', async t => {
    const claimNames = { roles: 'app_roles', groups: 'groups' }
    const lab = await startIdpLab(t, { oidc: { redirectUris }, accounts: ACCOUNTS, claimNames }, [
      APP,
    ])
    const login = await openIdLogin(
      lab,
      'http://mock-idp:8080/.well-known/openid-configuration',
      ADA,
    )
    assert.equal(login.claims['iss'], 'http://mock-idp:8080')
    const userinfo = await login.profile('http://mock-idp:8080/userinfo')
    for (const claims of [login.claims, userinfo]) {
      assert.deepEqual(claims['app_roles'], ['admin'])
      assert.deepEqual(claims['groups'], ['eng', 'billing'])
      assert.equal(claims['email'], ADA.email)
    }
  })
})

describe('Google-shaped sign-in', () => {
  test('discovery, code exchange, ID token and every userinfo endpoint', async t => {
    const lab = await google(t)
    const login = await openIdLogin(
      lab,
      'https://accounts.google.com/.well-known/openid-configuration',
      ADA,
    )
    const { claims } = login
    assert.equal(claims['iss'], 'https://accounts.google.com')
    assert.match(String(claims['sub']), /^\d{21}$/)
    assert.equal(claims['email'], ADA.email)
    assert.equal(claims['email_verified'], true)
    assert.equal(claims['hd'], 'app-a.test')
    assert.equal('roles' in claims, false, 'Google sends no roles')
    for (const href of [
      'https://openidconnect.googleapis.com/v1/userinfo',
      'https://www.googleapis.com/oauth2/v3/userinfo',
    ]) {
      const info = await login.profile(href)
      assert.equal(info['sub'], claims['sub'])
      assert.equal(info['email_verified'], true)
    }
    const v2 = await login.profile('https://www.googleapis.com/oauth2/v2/userinfo')
    assert.equal(v2['id'], claims['sub'])
    assert.equal(v2['verified_email'], true)
    const pem = parse((await lab.ask('https://www.googleapis.com/oauth2/v1/certs')).body)
    assert.deepEqual(
      Object.keys(pem),
      login.jwks['keys'].map((k: { kid: string }) => k.kid),
    )
  })

  test('an app that asks only for the email scope still gets an ID token; a personal account has no hd', async t => {
    const lab = await google(t)
    const url = authorizeUrl('https://accounts.google.com/o/oauth2/auth', lab, { scope: 'email' })
    const back = await signInAt(lab, url, MALLORY)
    const code = new URL(back.location ?? '').searchParams.get('code') ?? ''
    const answer = await postForm(
      lab,
      'https://www.googleapis.com/oauth2/v4/token',
      exchangeForm(lab, code),
    )
    const jwks = parse((await lab.ask('https://www.googleapis.com/oauth2/v3/certs')).body)
    const claims = verifiedClaims(
      parse(answer.body)['id_token'],
      jwks as Parameters<typeof verifiedClaims>[1],
    )
    assert.equal(claims['email'], MALLORY.email)
    assert.equal('hd' in claims, false)
  })
})

describe('Microsoft-shaped sign-in', () => {
  test('the common endpoint, the tenant endpoint, the ID token and Graph /me', async t => {
    const lab = await microsoft(t)
    const provider = lab.config.providers[0]!
    assert.ok(provider.kind === 'microsoft')
    const { tenantId } = provider
    const at = (tenant: string) =>
      `https://login.microsoftonline.com/${tenant}/v2.0/.well-known/openid-configuration`
    const login = await openIdLogin(lab, at('common'), ADA)
    assert.equal(
      login.discovery['issuer'],
      'https://login.microsoftonline.com/{tenantid}/v2.0',
      'the alias publishes the issuer as a template',
    )
    const { claims } = login
    assert.equal(claims['iss'], `https://login.microsoftonline.com/${tenantId}/v2.0`)
    assert.equal(claims['tid'], tenantId)
    assert.match(String(claims['oid']), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-/)
    assert.equal(claims['preferred_username'], ADA.email)
    assert.equal(claims['email'], ADA.email)
    assert.deepEqual(claims['roles'], ['admin'])
    assert.deepEqual(claims['groups'], ['eng', 'billing'])
    const me = await login.profile('https://graph.microsoft.com/v1.0/me?$select=id,mail')
    assert.equal(me['id'], claims['oid'])
    assert.equal(me['mail'], ADA.email)
    assert.equal(me['givenName'], 'Ada')
    assert.equal(me['surname'], 'Owner')
    const again = await openIdLogin(lab, at(tenantId), ADA)
    assert.equal(again.discovery['issuer'], claims['iss'])
    assert.equal(again.claims['oid'], claims['oid'], 'the account keeps its id')
    assert.equal((await lab.ask(at('11111111-1111-4111-8111-111111111111'))).status, 404)
  })
})

describe('the provider refuses what it did not issue', () => {
  test('unknown client id, wrong secret, unregistered redirect URI, forged, foreign and reused codes', async t => {
    const lab = await google(t)
    const ask = (query: Record<string, string>) => lab.ask(authorizeUrl(GOOGLE_AUTH, lab, query))
    assert.equal((await ask({ client_id: 'someone-else' })).status, 400)
    const elsewhere = await ask({ redirect_uri: 'https://elsewhere.test/callback' })
    assert.equal(elsewhere.status, 400)
    assert.equal(elsewhere.location, null, 'nothing is ever sent to an unregistered redirect URI')

    const redeem = (code: string, over: Record<string, string> = {}) =>
      postForm(lab, GOOGLE_TOKEN, exchangeForm(lab, code, over))
    const newCode = async () => {
      const back = await signInAt(lab, authorizeUrl(GOOGLE_AUTH, lab), ADA)
      return new URL(back.location ?? '').searchParams.get('code') ?? ''
    }
    assert.equal((await redeem('forged')).status, 400)
    const code = await newCode()
    assert.equal((await redeem(code, { client_secret: 'wrong' })).status, 401)
    assert.equal((await redeem(code, { client_id: 'someone-else' })).status, 401)
    assert.equal((await redeem(code)).status, 200)
    assert.equal((await redeem(code)).status, 400, 'a code works once')
    const moved = await newCode()
    assert.equal((await redeem(moved, { redirect_uri: `${APP}/other` })).status, 400)
  })

  test('a PKCE code needs its verifier', async t => {
    const lab = await google(t)
    const challenge = createHash('sha256').update('verifier-1').digest('base64url')
    const pkce = { code_challenge: challenge, code_challenge_method: 'S256' }
    const attempt = async (over: Record<string, string>) => {
      const back = await signInAt(lab, authorizeUrl(GOOGLE_AUTH, lab, pkce), ADA)
      const code = new URL(back.location ?? '').searchParams.get('code') ?? ''
      return (await postForm(lab, GOOGLE_TOKEN, exchangeForm(lab, code, over))).status
    }
    assert.equal(await attempt({}), 400)
    assert.equal(await attempt({ code_verifier: 'verifier-1' }), 200)
  })

  test('a token it did not sign, on every profile endpoint', async t => {
    const signIn = { google: { redirectUris }, microsoft: { redirectUris }, accounts: ACCOUNTS }
    const lab = await startIdpLab(t, signIn, [APP])
    const back = await signInAt(lab, authorizeUrl(GOOGLE_AUTH, lab), ADA)
    const code = new URL(back.location ?? '').searchParams.get('code') ?? ''
    const token = parse((await postForm(lab, GOOGLE_TOKEN, exchangeForm(lab, code))).body)[
      'access_token'
    ] as string
    const [head, body] = token.split('.')
    const flat = Buffer.from('{"alg":"none"}').toString('base64url')
    const forged = [`${head}.${body}.${'A'.repeat(342)}`, `${flat}.${body}.`, 'opaque']
    const google = 'https://openidconnect.googleapis.com/v1/userinfo'
    const graph = 'https://graph.microsoft.com/v1.0/me'
    const status = async (href: string, bearer: string) =>
      (await lab.ask(href, { headers: { authorization: `Bearer ${bearer}` } })).status
    assert.equal(await status(google, token), 200)
    assert.equal(await status(graph, token), 401, "one provider refuses the other's token")
    for (const bearer of forged)
      for (const href of [google, graph]) assert.equal(await status(href, bearer), 401)
    lab.advance(3_600_000)
    assert.equal(await status(google, token), 401, 'an expired token')
  })

  test('nobody signs in as another account: hints, wrong proofs, altered sign-in pages', async t => {
    const lab = await google(t)
    const victimSub = String(
      (await openIdLogin(lab, 'https://accounts.google.com/.well-known/openid-configuration', ADA))
        .claims['sub'],
    )
    for (const hint of [ADA.email, victimSub]) {
      const start = await lab.ask(authorizeUrl(GOOGLE_AUTH, lab, { login_hint: hint }))
      assert.match(start.location ?? '', /^\/kovo\/sign-in\?/, 'a hint never signs anyone in')
    }
    const wrong = await signInAt(lab, authorizeUrl(GOOGLE_AUTH, lab), {
      email: ADA.email,
      password: MALLORY.password,
    })
    assert.equal(wrong.status, 403)
    assert.equal(wrong.location, null)

    const start = await lab.ask(authorizeUrl(GOOGLE_AUTH, lab))
    const request = new URL(start.location ?? '', GOOGLE_AUTH).searchParams.get('request') ?? ''
    const { origin } = new URL(GOOGLE_AUTH)
    const answer = (sealed: string, proofOver = sealed) =>
      postForm(
        lab,
        `https://accounts.google.com/kovo/sign-in?${new URLSearchParams({ request: sealed })}`,
        {
          account: ADA.email,
          proof: labIdpProof(ADA.password, { origin, request: proofOver }, ADA.email),
        },
      )
    assert.equal((await answer(request, `${request}x`)).status, 403, 'a proof for another page')
    const [payload = '', mac = ''] = request.split('.')
    const altered = Buffer.from(
      Buffer.from(payload, 'base64url').toString().replace('st-1', 'st-2'),
    ).toString('base64url')
    assert.equal((await answer(`${altered}.${mac}`)).status, 400, 'an altered request')
  })

  test('only the sign-in hosts are routed, and other paths on them answer 404', async t => {
    const lab = await google(t)
    await assert.rejects(lab.ask('https://storage.googleapis.com/'), /gate refused/)
    await assert.rejects(lab.ask('https://graph.microsoft.com/v1.0/me'), /gate refused/)
    assert.equal((await lab.ask('https://www.googleapis.com/calendar/v3/calendars')).status, 404)
  })
})

describe('the lab file', () => {
  test('client ids and secrets go to .kovo/.env once, private and git-ignored, and callbacks use the lab origin', async t => {
    const callback = 'https://app-a.example.com/cb'
    const repo = labRepo(t, {
      signIn: {
        google: { redirectUris: [CALLBACK, callback] },
        microsoft: { redirectUris },
        accounts: ACCOUNTS,
      },
    })
    const file = labIdpCli.readLabSignIn(repo)
    labIdpCli.mintSignInClients(repo, file)
    const env = readFileSync(join(repo, '.kovo', '.env'), 'utf8')
    labIdpCli.mintSignInClients(repo, file)
    assert.equal(readFileSync(join(repo, '.kovo', '.env'), 'utf8'), env, 'kept across boots')
    assert.equal(statSync(join(repo, '.kovo', '.env')).mode & 0o777, 0o600)
    assert.match(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), /^\.env$/m)
    assert.deepEqual(
      env
        .trim()
        .split('\n')
        .map(l => l.split('=')[0]),
      [
        'KOVO_GOOGLE_CLIENT_ID',
        'KOVO_GOOGLE_CLIENT_SECRET',
        'KOVO_MICROSOFT_CLIENT_ID',
        'KOVO_MICROSOFT_CLIENT_SECRET',
        'KOVO_MICROSOFT_TENANT_ID',
      ],
    )
    const plan = labIdpCli.planLabIdp(repo, file, [APP])
    assert.deepEqual(plan.providers[0].client.redirectUris, [`${APP}${CALLBACK}`, callback])
    const reports = JSON.stringify(labIdpCli.signInReports(file))
    for (const line of env.trim().split('\n'))
      assert.ok(!reports.includes(line.split('=')[1]!), 'a report names variables, never values')
  })

  test('a malformed signIn is refused, naming the field', t => {
    const google = { redirectUris }
    const cases: Array<[unknown, RegExp]> = [
      [{ accounts: ACCOUNTS }, /names no provider/],
      [{ google: {}, accounts: ACCOUNTS }, /google\.redirectUris/],
      [{ google: { redirectUris: ['//elsewhere.test/cb'] }, accounts: ACCOUNTS }, /redirectUris/],
      ...['google', 'microsoft', 'oidc'].map((kind): [unknown, RegExp] => [
        { [kind]: { redirectUris: ['/cb', 'http://${KOVO_HOST_WEB:?}/cb'] }, accounts: ACCOUNTS },
        new RegExp(`signIn\\.${kind}\\.redirectUris\\[1\\] has \\$\\{KOVO_HOST_WEB:\\?\\}`),
      ]),
      [{ google, accounts: [] }, /accounts must list/],
      [{ google, accounts: [{ email: ADA.email }] }, /accounts\[0\] needs an `email`/],
      [{ google, accounts: [ADA, ADA] }, /twice/],
      [{ google, accounts: [{ ...ADA, role: 'admin' }] }, /has "role"/],
      [{ google, accounts: [ADA], claimNames: { roles: 'x', groups: 'x' } }, /claimNames/],
      [{ gogle: google, accounts: [ADA] }, /has "gogle"/],
    ]
    for (const [signIn, reason] of cases) {
      const read = labIdpCli.readLabSignIn(labRepo(t, { signIn }))
      assert.equal(read.kind, 'invalid', JSON.stringify(signIn))
      assert.match(read.reason, reason)
    }
    const host = 'accounts.google.com'
    const both = labIdpCli.readLabSignIn(
      labRepo(t, {
        signIn: { google, accounts: [ADA] },
        externalServices: [{ name: 'Google', host, mode: 'test' }],
      }),
    )
    assert.equal(both.kind, 'invalid')
    assert.match(both.reason, /accounts\.google\.com, which externalServices also lists/)
    assert.deepEqual(labIdpCli.readLabSignIn(labRepo(t, {})), { kind: 'off' })
  })
})
