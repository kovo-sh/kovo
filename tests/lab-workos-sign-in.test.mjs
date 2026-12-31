/**
 * The lab's WorkOS sign-in service (`packages/cli/assets/lab-workos/`): every question of `helpers/lab-workos-questions.mjs` with
 * its answer, then what the questions leave open: the page Kovo's browser answers, a request used once, a change of organization,
 * a restart, the log, and the settings. Loopback only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { proofOf } from '../packages/cli/assets/lab-workos/page.mjs'
import { EVENT_TYPES, parseSettings } from '../packages/cli/assets/lab-workos/settings.mjs'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../src/server/core/auth/lab-idp-challenge.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { partsOf, request, writeTlsFiles } from './helpers/lab-firebase-rig.mjs'
import {
  APP,
  BEN,
  CALLBACK,
  challengeOf,
  CLIENT,
  HOST,
  KEY,
  landing,
  newVerifier,
  ORIGIN,
  QUESTIONS,
  startReceiver,
  startWorkos,
} from './helpers/lab-workos-questions.mjs'

test('every question gets the answer that is written down', async t => {
  assert.deepEqual(
    Object.keys(QUESTIONS).map(name => Number.parseInt(name, 10)),
    Array.from({ length: 34 }, (_, index) => index + 1),
  )
  // One key pair and folder for all: a question makes its own sessions, and the one that restarts the service is asked last.
  const app = await startReceiver(
    t,
    EVENT_TYPES.filter(type => type !== 'user.deleted'),
  )
  await app.up()
  const lab = Object.assign(await startWorkos(t, { events: app.events }), { app })
  await app.until(got => got.length > 0)
  const restarts = '14 the claims of the token, with an organization and without one'
  const names = Object.keys(QUESTIONS).filter(name => name !== restarts)
  for (const name of [...names, restarts]) {
    const { ask, answer, source } = QUESTIONS[name]
    assert.deepEqual(await ask(lab), answer, `${name} (${source})`)
  }
})

test("the page takes the proof of Kovo's browser, and its form is the one that browser looks for", async t => {
  const page = { origin: ORIGIN, request: 'r-1' }
  assert.equal(proofOf('pass word', page, 'a@b.test'), labIdpProof('pass word', page, 'a@b.test'))
  const lab = await startWorkos(t)
  const { headers } = await lab.authorize()
  assert.equal(headers['cache-control'], 'no-store')
  const shown = await lab.ask(headers.location)
  assert.equal(shown.status, 200)
  assert.equal(new URL(headers.location, ORIGIN).pathname, LAB_IDP_SIGN_IN_PATH)
  for (const name of Object.values(LAB_IDP_FIELDS))
    assert.match(shown.text, new RegExp(`<form method="post">[^]*<input name="${name}"`))
  assert.match(shown.text, /<button type="submit">/)
})

test('a sign-in request gives one code, also after a restart, and an address keeps what it had', async t => {
  const lab = await startWorkos(t)
  const state = 'a state/with+signs&=%20'
  const asked = await lab.begin({ state, redirect_uri: 'http://localhost:3000/other?kept=1' })
  const { status, headers } = await lab.prove(asked)
  assert.equal(status, 302)
  const back = new URL(headers.location)
  assert.equal(`${back.origin}${back.pathname}`, 'http://localhost:3000/other')
  assert.deepEqual([...back.searchParams.keys()], ['kept', 'code', 'state'])
  assert.equal(back.searchParams.get('state'), state)

  const isClosed = async () => {
    const { status, to } = landing(await lab.prove(asked))
    assert.deepEqual([status, to], [400, null])
  }
  await isClosed()
  await lab.restart()
  await isClosed()
  // The code the app has is still good, and a request that nobody answered too.
  assert.equal((await lab.redeem(back.searchParams.get('code'))).status, 200)
  const open = await lab.begin()
  // A request the app may not make any more after a change of the settings.
  await lab.restart({ redirectUris: ['http://localhost:4000/callback'] })
  assert.equal((await lab.prove(open)).status, 400)
  await lab.restart()
  assert.equal((await lab.prove(open)).status, 302)
  assert.equal((await lab.prove(`${open.slice(0, -2)}AA`)).status, 400)
})

test('what the lab does not offer is refused on a page, by name in the log', async t => {
  const lab = await startWorkos(t)
  const challenge = challengeOf(newVerifier())
  const cases = [
    [{ response_type: 'token' }, 'response_type'],
    [{ response_type: undefined }, 'response_type'],
    [{ code_challenge: challenge.code_challenge }, 'code_challenge'],
    [{ code_challenge_method: 'S256' }, 'code_challenge'],
    [{ ...challenge, code_challenge: 'short' }, 'code_challenge'],
    [{ provider: 'GoogleOAuth' }, 'provider_not_offered'],
    [{ connection_id: 'conn_1' }, 'provider_not_offered'],
    [{ provider: undefined, organization_id: 'org_alpha' }, 'provider_missing'],
    [{ invitation_token: 'made-up' }, 'invitation_not_offered'],
  ]
  for (const [fields, code] of cases) {
    const { status, to } = landing(await lab.authorize(fields))
    assert.deepEqual([status, to], [400, null], code)
    assert.equal(lab.log.at(-1), `lab-workos call="authorize" status=400 code="${code}"`)
  }
  const good = `client_id=${CLIENT}&response_type=code&redirect_uri=${encodeURIComponent(CALLBACK)}`
  const twice = await lab.ask(`/user_management/authorize?${good}&redirect_uri=https://app-b.test`)
  assert.deepEqual([twice.status, twice.headers.location], [400, undefined])

  const grant = async fields => {
    const { status, body } = await lab.authenticate({ client_secret: KEY, ...fields })
    return [status, body.error ?? body.code, body.errors?.[0].code]
  }
  const field = 'invalid_request_parameters'
  const code = { grant_type: 'authorization_code' }
  const totp = 'urn:workos:oauth:grant-type:mfa-totp'
  assert.deepEqual(await grant({ grant_type: totp }), [400, 'invalid_request', undefined])
  assert.match(
    lab.log.at(-1),
    /call="authenticate" status=400 code="invalid_request urn:.*:mfa-totp"/,
  )
  assert.deepEqual(await grant({}), [422, field, 'grant_type_string_required'])
  assert.deepEqual(await grant({ grant_type: 'other' }), [422, field, 'grant_type_required'])
  assert.deepEqual(await grant(code), [422, field, 'code_string_required'])
  assert.deepEqual(await grant({ ...code, code: 1 }), [422, field, 'code_string_required'])
  assert.equal(
    (await grant({ ...code, code: 'x', invitation_token: 'y' }))[1],
    'invitation_invalid',
  )
  assert.deepEqual(await grant({ grant_type: 'refresh_token' }), [
    400,
    'invalid_request',
    undefined,
  ])
})

test('the organization of a session: asked for, the first one, changed by a renewal, for active members only', async t => {
  const lab = await startWorkos(t)
  const [, { id: beta }] = lab.state().organizations
  const placeIn = ({ access_token: token }) => {
    const { org_id, role, permissions } = partsOf(token).claims
    return [org_id, role, permissions]
  }
  const inAlpha = ['org_alpha', 'admin', ['posts:read', 'posts:write']]
  const inBeta = [beta, 'member', ['posts:read']]

  const ada = await lab.session()
  assert.deepEqual(placeIn(ada), inAlpha)
  const moved = (await lab.renew(ada.refresh_token, { client_secret: KEY, organization_id: beta }))
    .body
  assert.deepEqual([moved.organization_id, ...placeIn(moved)], [beta, ...inBeta])
  assert.deepEqual(placeIn((await lab.renew(ada.refresh_token)).body), inBeta)
  assert.deepEqual(placeIn(await lab.session({ organization_id: beta })), inBeta)

  // Ben was deactivated in the first organization, so his first one is the second.
  assert.deepEqual(placeIn(await lab.session(undefined, BEN)), inBeta)
  for (const organization_id of ['org_alpha', 'org_01KOVOLABNOBODYS']) {
    const asked = await lab.begin({ organization_id })
    const { status, to } = landing(await lab.prove(asked, BEN))
    assert.deepEqual([status, to], [403, null])
  }

  // A replaced token gives the asked organization once, and the session stays where it is (E `routes/auth.ts`).
  const { refresh_token: old } = await lab.session()
  const { refresh_token: newest } = (await lab.renew(old, {})).body
  assert.deepEqual(placeIn((await lab.renew(old, { organization_id: beta })).body), inBeta)
  assert.deepEqual(placeIn((await lab.renew(newest, {})).body), inAlpha)
})

test('a restart keeps sessions, codes and keys; new accounts are added, those there stay', async t => {
  const lab = await startWorkos(t)
  const before = await lab.session()
  const code = await lab.code()
  const keys = (await lab.keys()).body
  const [ada, ben] = APP.accounts
  const cy = { email: 'cy@app-a.test', password: 'made-up password of Cy' }
  await lab.restart({
    accounts: [{ ...ada, email: 'ADA@app-a.test', password: 'another', memberships: [] }, ben, cy],
  })
  assert.deepEqual((await lab.keys()).body, keys)
  const after = (await lab.renew(before.refresh_token)).body
  assert.deepEqual(
    [after.user, after.organization_id],
    [{ ...before.user, last_sign_in_at: after.user.last_sign_in_at }, 'org_alpha'],
  )
  assert.equal((await lab.redeem(code)).status, 200)
  assert.equal((await lab.session()).user.id, before.user.id)
  const { organization_id: none, user } = await lab.session(undefined, cy)
  assert.equal(none, null)

  // The numbers look like WorkOS's, and those of accounts and organizations are the same in every lab.
  const { accounts, organizations, memberships, sessions } = lab.state()
  assert.equal(accounts.length, 3)
  assert.match(sessions[0].id, /^session_[0-7][0-9A-HJKMNP-TV-Z]{25}$/)
  assert.match(user.id, /^user_[0-7][0-9A-HJKMNP-TV-Z]{25}$/)
  assert.match(organizations[1].id, /^org_[0-7][0-9A-HJKMNP-TV-Z]{25}$/)
  assert.match(memberships[0].id, /^om_[0-7][0-9A-HJKMNP-TV-Z]{25}$/)
  const again = parseSettings({ ...APP, dataDir: '/data', listen: LISTEN })
  assert.deepEqual(
    [again.accounts[0].id, again.organizations[1].id],
    [before.user.id, organizations[1].id],
  )

  // A code and a session belong to the client they were made for.
  await lab.restart({ clientId: 'client_01KOVOLABAPPB' })
  const other = { client_secret: KEY, client_id: 'client_01KOVOLABAPPB' }
  assert.equal((await lab.renew(before.refresh_token, other)).body.error, 'invalid_grant')
})

test('a session is over once its account or its place in the organization is gone', async t => {
  const lab = await startWorkos(t)
  const { refresh_token: token } = await lab.session()
  const saved = lab.state()
  const [first, ...others] = saved.memberships
  const states = [
    { ...saved, memberships: [{ ...first, status: 'inactive' }, ...others] },
    { ...saved, accounts: [], memberships: [] },
  ]
  for (const state of states) {
    writeFileSync(join(lab.dir, 'state.json'), JSON.stringify(state))
    await lab.restart({ accounts: [] })
    assert.equal((await lab.renew(token)).body.error, 'invalid_grant')
  }
})

test('other addresses answer 404 and stand in the log; no secret does, and only the owner reads the folder', async t => {
  const lab = await startWorkos(t)
  const verifier = newVerifier()
  const asked = await lab.begin({ ...challengeOf(verifier), state: 'state-of-the-app' })
  await lab.prove(asked, { email: 'ada@app-a.test', password: 'wrong password' })
  const code = new URL((await lab.prove(asked)).headers.location).searchParams.get('code')
  await lab.redeem(code, { client_secret: 'sk_test_wrong', code_verifier: verifier })
  const { access_token, refresh_token } = (await lab.redeem(code, { code_verifier: verifier })).body
  await lab.renew(refresh_token, {})
  const paths = [
    '/user_management/invitations',
    `/user_management/invitations/by_token/${refresh_token}`,
  ]
  for (const path of paths) {
    const { status, body } = await lab.ask(`${path}?token=${refresh_token}`)
    assert.deepEqual([status, body], [404, { message: 'Not Found', code: 'not_found' }])
  }
  assert.equal((await lab.ask('/user_management/authorize', { method: 'POST' })).status, 404)
  assert.equal((await lab.ask('/', { headers: { host: 'app-b.test' } })).status, 404)
  assert.equal(
    (
      await lab.ask('/user_management/authenticate', {
        ...{
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: `{"code":"${code}`,
        },
      })
    ).status,
    400,
  )

  const log = lab.log.join('\n')
  assert.match(log, /call="unknown" method=GET path="\/user_management\/invitations" status=404/)
  assert.match(log, /path="\/user_management\/invitations\/by_token\/\*"/)
  assert.match(log, /call="sign-in" status=403 code="proof_wrong"/)
  assert.match(log, /call="authenticate" status=200 code="OK"/)
  const { signingKey, sealKey } = lab.state()
  const secrets = [KEY, 'sk_test_wrong', APP.accounts[0].password, 'ada@app-a.test', verifier, code]
  for (const secret of [
    ...secrets,
    asked,
    access_token,
    refresh_token,
    signingKey,
    sealKey,
    'state-of',
  ])
    assert.ok(!log.includes(secret))
  if (process.platform !== 'win32')
    for (const file of ['.', ...readdirSync(lab.dir)])
      assert.equal(statSync(join(lab.dir, file)).mode & 0o077, 0, file)
})

test('a page of a listed address may read three calls, with its cookies where the library sends them; no other page any', async t => {
  const own = 'http://web.app-a.localhost:3000'
  const lab = await startWorkos(t, { webOrigins: [own, 'http://localhost:5173'] })
  const PLACES = [
    ['POST', '/user_management/authenticate', true],
    ['GET', '/user_management/sessions/logout?session_id=session_made-up', true],
    ['GET', `/sso/jwks/${CLIENT}`, false],
  ]
  const forPage = ({ headers }) =>
    Object.fromEntries(
      Object.entries(headers).filter(([name]) => /^(vary|access-control-.*)$/.test(name)),
    )
  const ask = (method, path, origin) =>
    lab.ask(path, { method, headers: origin === null ? {} : { origin } })
  for (const [method, path, withCookies] of PLACES) {
    const mayRead = {
      ...{ vary: 'Origin', 'access-control-allow-origin': own },
      ...(withCookies && { 'access-control-allow-credentials': 'true' }),
    }
    const answer = await ask(method, path, own)
    assert.deepEqual(forPage(answer), mayRead, path)
    const first = await ask('OPTIONS', path, own)
    assert.deepEqual([first.status, first.text], [204, ''], path)
    assert.deepEqual(forPage(first), {
      ...mayRead,
      'access-control-allow-methods': method,
      'access-control-allow-headers': 'Content-Type',
    })
    for (const other of ['http://other.app-a.localhost:3000', `${own}0`, 'null', '*', null]) {
      const refused = await ask(method, path, other)
      assert.deepEqual([refused.status, refused.text], [answer.status, answer.text], path)
      assert.deepEqual(forPage(refused), { vary: 'Origin' }, String(other))
    }
    assert.deepEqual(forPage(await ask('OPTIONS', path, 'http://localhost:3000')), {
      vary: 'Origin',
    })
    assert.match(lab.log.at(-1), /call="a page asks first" .* status=204 code="origin_not_listed"$/)
  }
  assert.equal((await ask('OPTIONS', '/user_management/authenticate', null)).status, 404)
  // Everything else is for the browser's own way or for the app's server.
  for (const path of ['/user_management/authorize', '/user_management/users'])
    for (const method of ['GET', 'OPTIONS'])
      assert.deepEqual(forPage(await ask(method, path, own)), {}, path)

  await lab.restart({ webOrigins: [] })
  assert.deepEqual(forPage(await ask('GET', `/sso/jwks/${CLIENT}`, own)), {})
})

const LISTEN = { host: '127.0.0.1', port: 443, certFile: 'c', keyFile: 'k' }

test('settings: a wrong or unknown one stops the start, says where, and never shows its value', () => {
  const right = { ...APP, dataDir: '/data', listen: LISTEN }
  const { roles } = parseSettings({ ...right, roles: undefined, accounts: undefined })
  assert.deepEqual(roles, [{ slug: 'member', permissions: [] }])
  const [ada] = APP.accounts
  const withAda = changes => ({ ...right, accounts: [{ ...ada, ...changes }] })
  const wrong = [
    [{ ...right, clientId: undefined }, 'clientId'],
    [{ ...right, clientID: CLIENT }, 'clientID'],
    [{ ...right, listen: { ...LISTEN, tls: true } }, 'listen.tls'],
    [{ ...right, redirectUris: [CALLBACK, 'javascript:alert(1)'] }, 'redirectUris[1]'],
    [{ ...right, redirectUris: ['http://localhost:*/callback'] }, 'redirectUris[0]'],
    [{ ...right, redirectUris: ['https://*.app-a.test/callback'] }, 'redirectUris[0]'],
    [{ ...right, redirectUris: ['mailto:ada@app-a.test'] }, 'redirectUris[0]'],
    [{ ...right, signOutUris: ['/signed-out'] }, 'signOutUris[0]'],
    [{ ...right, webOrigins: ['*'] }, 'webOrigins[0]'],
    [{ ...right, webOrigins: ['http://localhost:3000', 'https://*.app-a.test'] }, 'webOrigins[1]'],
    [{ ...right, webOrigins: [CALLBACK] }, 'webOrigins[0]'],
    [{ ...right, webOrigins: ['http://localhost:3000/'] }, 'webOrigins[0]'],
    [{ ...right, organizations: [{ name: 'Beta' }, { name: 'Beta' }] }, 'organizations[1]'],
    [withAda({ passwort: 'x' }), 'accounts[0].passwort'],
    [withAda({ memberships: [{ organization: 'Gamma' }] }), 'accounts[0].memberships[0]'],
    [
      withAda({ memberships: [{ organization: 'Beta', role: 'owner' }] }),
      'accounts[0].memberships[0].role',
    ],
    [{ ...right, accounts: [ada, { ...ada, email: ada.email.toUpperCase() }] }, 'accounts[1]'],
  ]
  for (const [given, where] of wrong)
    assert.throws(
      () => parseSettings(given),
      ({ message }) =>
        message.includes(where) && !message.includes(ada.password) && !message.includes(KEY),
      where,
    )
  const app = 'myapp://callback'
  assert.deepEqual(parseSettings({ ...right, redirectUris: [app] }).redirectUris, [app])
})

test('the program starts from a settings file, serves, and stops when asked', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-workos-program-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const listen = { host: '127.0.0.1', port: 0, ...writeTlsFiles(root) }
  const settings = join(root, 'settings.json')
  writeFileSync(settings, JSON.stringify({ ...APP, dataDir: join(root, 'data'), listen }))
  const program = fileURLToPath(
    new URL('../packages/cli/assets/lab-workos/server.mjs', import.meta.url),
  )
  const { child } = spawnDisposable(t, process.execPath, [program, settings], {
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const [ready] = await once(child.stdout, 'data')
  const port = Number(/ready on 127\.0\.0\.1:(\d+)/.exec(String(ready))[1])
  const keys = await request(port, HOST, `/sso/jwks/${CLIENT}`, { method: 'GET' })
  assert.equal(keys.body.keys.length, 1)
  child.kill('SIGTERM')
  const [exitCode, signal] = await once(child, 'exit')
  if (process.platform !== 'win32') assert.deepEqual([exitCode, signal], [0, null])
})
