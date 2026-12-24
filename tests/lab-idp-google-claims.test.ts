/**
 * What Kovo's Google- and Microsoft-shaped sign-in fakes say about an account, field by field against the vendors' public
 * documentation. An app that reads a claim the fake leaves out crashes at its first sign-in, and no account exists after.
 *   Google     https://developers.google.com/identity/openid-connect/openid-connect#an-id-tokens-payload
 *   Microsoft  https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference and .../userinfo
 * Loopback only: the app's side goes through the lab gate to the real host names, as an app's container does.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { postForm, signInAt, startIdpLab, verifiedClaims } from './helpers/lab-idp-lab.ts'
import type { IdpLab } from './helpers/lab-idp-lab.ts'

const APP = 'http://app-a-web:3000'
const CALLBACK = '/auth/callback'
/** A Workspace account with a full name, and a personal one whose name is Kovo's default (the email's local part). */
const ADA = {
  email: 'ada@app-a.test',
  password: 'lab-ada-1',
  name: 'Ada van Owner',
  hd: 'app-a.test',
}
const BOB = { email: 'bob@app-b.test', password: 'lab-bob-1' }
const ACCOUNTS = [{ ...ADA, roles: ['admin'] }, BOB]

const parse = (body: string): Record<string, any> => JSON.parse(body)

/** One sign-in from the discovery document: the ID token's claims and the profile endpoints read with its token. */
async function signIn(lab: IdpLab, discoveryUrl: string, account: typeof BOB) {
  const { clientId, clientSecret } = lab.config.providers[0]!.client
  const redirect_uri = `${APP}${CALLBACK}`
  const discovery = parse((await lab.ask(discoveryUrl)).body)
  const query = { client_id: clientId, redirect_uri, response_type: 'code', nonce: 'n-1' }
  const asked = new URLSearchParams({ ...query, scope: 'openid email profile' })
  const back = await signInAt(lab, `${discovery['authorization_endpoint']}?${asked}`, account)
  const answer = await postForm(lab, discovery['token_endpoint'], {
    ...{ grant_type: 'authorization_code', redirect_uri },
    code: new URL(back.location ?? '').searchParams.get('code') ?? '',
    ...{ client_id: clientId, client_secret: clientSecret },
  })
  const tokens = parse(answer.body)
  const jwks = parse((await lab.ask(discovery['jwks_uri'])).body)
  const headers = { authorization: `Bearer ${tokens['access_token']}` }
  return {
    discovery,
    idToken: tokens['id_token'] as string,
    claims: verifiedClaims(tokens['id_token'], jwks as Parameters<typeof verifiedClaims>[1]),
    profile: async (href: string) => parse((await lab.ask(href, { headers })).body),
  }
}

const GOOGLE = 'https://accounts.google.com/.well-known/openid-configuration'
const google = (t: TestContext) =>
  startIdpLab(t, { google: { redirectUris: [CALLBACK] }, accounts: ACCOUNTS }, [APP])

/** `claims` without what describes the token itself. */
function aboutTheAccount(claims: Record<string, unknown>) {
  const token = new Set(['iss', 'aud', 'iat', 'exp', 'nonce', 'auth_time'])
  return Object.fromEntries(Object.entries(claims).filter(([name]) => !token.has(name)))
}

test("Google's ID token and every userinfo carry the documented claims of a Workspace account", async t => {
  const lab = await google(t)
  const login = await signIn(lab, GOOGLE, ADA)
  const { sub, picture } = login.claims
  assert.match(String(sub), /^\d{21}$/)
  const expected = {
    sub,
    email: ADA.email,
    email_verified: true,
    name: 'Ada van Owner',
    given_name: 'Ada',
    family_name: 'van Owner',
    picture,
    locale: 'en',
    hd: 'app-a.test',
  }
  assert.deepEqual(aboutTheAccount(login.claims), expected)
  for (const href of [
    'https://openidconnect.googleapis.com/v1/userinfo',
    'https://www.googleapis.com/oauth2/v3/userinfo',
  ])
    assert.deepEqual(await login.profile(href), expected, href)
  const { sub: id, email_verified: verified_email, ...rest } = expected
  assert.deepEqual(await login.profile('https://www.googleapis.com/oauth2/v2/userinfo'), {
    id,
    verified_email,
    ...rest,
  })
  const checked = await login.profile(
    `https://oauth2.googleapis.com/tokeninfo?id_token=${login.idToken}`,
  )
  assert.equal(checked['picture'], picture)
})

test('a personal Google account has no hd, and a one-word name still has both parts', async t => {
  const { claims } = await signIn(await google(t), GOOGLE, BOB)
  assert.equal('hd' in claims, false)
  assert.deepEqual(
    [claims['name'], claims['given_name'], claims['family_name']],
    ['bob', 'bob', 'Lab'],
  )
})

test("the picture is on Google's own picture host, is served inside the lab and stays the same", async t => {
  const lab = await google(t)
  const [ada, again, bob] = [
    (await signIn(lab, GOOGLE, ADA)).claims['picture'],
    (await signIn(await google(t), GOOGLE, ADA)).claims['picture'],
    (await signIn(lab, GOOGLE, BOB)).claims['picture'],
  ]
  assert.match(String(ada), /^https:\/\/lh3\.googleusercontent\.com\/a\/[0-9a-f]{40}=s96-c$/)
  assert.equal(again, ada, 'the same in another lab')
  assert.notEqual(bob, ada)
  const image = await lab.ask(String(ada))
  assert.equal(image.status, 200)
  assert.match(image.body, /^<svg /)
  assert.equal((await lab.ask('https://lh3.googleusercontent.com/other')).status, 404)
})

test("Google's discovery document names every claim the vendor's own does", async t => {
  const { discovery } = await signIn(await google(t), GOOGLE, ADA)
  // The live document (`scripts/idp-shape-drift.mts` compares them weekly) lists neither `locale` nor `hd`.
  assert.deepEqual([...discovery['claims_supported']].sort(), [
    ...['aud', 'email', 'email_verified', 'exp', 'family_name', 'given_name', 'iat', 'iss'],
    ...['name', 'picture', 'sub'],
  ])
})

test("Microsoft's ID token has no name parts or picture; its userinfo has them and no token-only claim", async t => {
  const lab = await startIdpLab(
    t,
    { microsoft: { redirectUris: [CALLBACK] }, accounts: ACCOUNTS },
    [APP],
  )
  const common = 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration'
  const login = await signIn(lab, common, ADA)
  const { sub, tid, oid } = login.claims
  assert.deepEqual(aboutTheAccount(login.claims), {
    ...{ sub, tid, oid, ver: '2.0' },
    ...{ name: ADA.name, preferred_username: ADA.email, email: ADA.email, roles: ['admin'] },
  })
  const picture = 'https://graph.microsoft.com/v1.0/me/photo/$value'
  assert.deepEqual(await login.profile('https://graph.microsoft.com/oidc/userinfo'), {
    ...{ sub, name: ADA.name, given_name: 'Ada', family_name: 'van Owner' },
    ...{ picture, email: ADA.email },
  })
  assert.equal((await lab.ask(picture)).status, 404, 'as for a real account without a photo')
})
