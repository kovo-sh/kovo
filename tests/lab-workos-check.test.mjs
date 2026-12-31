/**
 * The check a lab's WorkOS sign-in service has to pass at every boot (`packages/cli/assets/lab-workos/check.mjs`): it passes on the
 * service as it is, and a boot fails as soon as one wrong thing is taken, or one answer is not clear. Then the two calls of an app's
 * server it makes its account with; the others are in `lab-workos-administration.test.mjs`. Loopback only.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkService } from '../packages/cli/assets/lab-workos/check.mjs'
import {
  CHECK_ORGANIZATION,
  CHECK_ORGANIZATION_ID,
} from '../packages/cli/assets/lab-workos/organizations.mjs'
import { parseSettings } from '../packages/cli/assets/lab-workos/settings.mjs'
import { CHECK_EMAIL, CHECK_ID } from '../packages/cli/assets/lab-workos/users.mjs'
import { probeSignInService } from '../packages/cli/src/lab-sign-in-checks.mjs'
import { SIGN_IN_SERVICES } from '../packages/cli/src/lab-sign-in-services.mjs'
import {
  APP,
  HOST,
  KEY,
  MEMBERSHIPS,
  startWorkos,
  USERS,
} from './helpers/lab-workos-questions.mjs'

const LISTEN = { host: '127.0.0.1', port: 443, certFile: 'c', keyFile: 'k' }
const asIs = (_question, reply) => reply

/** The check, without the lab's gate. `tamper(question, reply)` may change what comes back. */
const check = (lab, tamper = asIs, changes = {}) =>
  checkService({
    settings: parseSettings({ ...APP, dataDir: '/data', listen: LISTEN, ...changes }),
    ask: async question => {
      assert.equal(question.host, HOST)
      const { path, method, headers, body } = question
      const {
        status,
        body: json,
        headers: answered,
      } = await lab.ask(path, { method, headers, body })
      return tamper(question, { status, body: json ?? null, headers: answered })
    },
  })

/** What a boot makes of a report: the check runs in the service's container. */
const boot = report =>
  probeSignInService(
    { now: () => 0, sleep: async () => {} },
    {
      docker: async args => {
        const stdout = args[0] === 'exec' ? JSON.stringify(report) : 'work0001\n'
        return { code: 0, stdout, stderr: '' }
      },
    },
    SIGN_IN_SERVICES.find(({ name }) => name === 'workos'),
    { project: 'kovo-lab-app-a', deadline: 0 },
  )

/** Everything that a check could leave. */
const kept = lab => {
  const { accounts, organizations, memberships, sessions, codes } = lab.state()
  const emails = accounts.map(({ email }) => email)
  return { accounts: emails, organizations, memberships, sessions, codes }
}

test('the service as it is passes, also in a lab without organizations, and keeps nothing of the check', async t => {
  const lab = await startWorkos(t)
  const before = kept(lab)
  const report = await check(lab)
  assert.deepEqual(
    report.checks.map(({ tried, result }) => [result, tried]),
    [
      "a call of the app's server with a made-up key",
      'a sign-in for an unknown client',
      'a return address on another host',
      'a return address that only begins like a registered one',
      'a wrong proof of an account',
      'a made-up code',
      'a code with a wrong verifier',
      'a code with a made-up key',
      'a code used twice',
      'a made-up renewal token',
      'a change to a foreign organization',
      'a renewal after the sign-out',
    ].map(tried => ['refused', tried]),
  )
  assert.equal((await boot(report)).kind, 'proven')
  assert.deepEqual(kept(lab), before)
  assert.ok(![KEY, CHECK_EMAIL].some(secret => lab.log.join('\n').includes(secret)))

  // One that a stopped check left goes first.
  const broken = { status: 503, body: null, headers: {} }
  const left = await check(lab, ({ method }, real) =>
    method === 'DELETE' && real.status === 200 ? broken : real,
  )
  assert.equal(left.kind, 'account_left')
  assert.equal((await check(lab)).kind, 'asked')
  const orgLeft = await check(lab, ({ method, path }, real) =>
    method === 'DELETE' && path.startsWith('/organizations/') && real.status < 300 ? broken : real,
  )
  assert.deepEqual(
    [orgLeft.kind, orgLeft.said],
    ['account_left', "the removal of Kovo's own organization answered 503"],
  )
  const stopped = await startWorkos(t, { organizations: [], accounts: [] })
  const made = { email: CHECK_EMAIL, password: 'left behind', email_verified: true }
  await call(stopped, 'POST', '', made)
  const madeToo = { name: 'Kovo', external_id: CHECK_ORGANIZATION }
  assert.equal(
    (await stopped.manage('POST /organizations', madeToo)).body.id,
    CHECK_ORGANIZATION_ID,
  )
  const alone = await check(stopped, asIs, { organizations: [], accounts: [] })
  assert.equal((await boot(alone)).kind, 'proven', JSON.stringify(alone))
  assert.deepEqual([kept(stopped).accounts, kept(stopped).organizations], [[], []])
})

test('the check passes after the app removed the first or every organization, account and membership, and brings none back', async t => {
  const lab = await startWorkos(t)
  const removed = async (path, status) =>
    assert.equal((await lab.manage(`DELETE ${path}`)).status, status, path)
  const passes = async () => {
    const before = kept(lab)
    const report = await check(lab)
    assert.equal((await boot(report)).kind, 'proven', JSON.stringify(report))
    assert.deepEqual(kept(lab), before)
  }
  const [organization, second] = lab.state().organizations
  await removed(`/organizations/${organization.id}`, 202)
  await passes()
  assert.deepEqual(
    lab.state().organizations.map(({ id }) => id),
    [second.id],
  )
  await removed(`${MEMBERSHIPS}/${lab.state().memberships[0].id}`, 200)
  await passes()
  for (const { id } of lab.state().accounts) await removed(`${USERS}/${id}`, 200)
  await removed(`/organizations/${second.id}`, 202)
  await passes()
  assert.deepEqual([lab.state().accounts, lab.state().organizations], [[], []])
  // The service starts again, as after a restart of the computer.
  await lab.restart()
  await passes()
})

test('a service that lets the account into the foreign organization fails the check', async t => {
  const lab = await startWorkos(t)
  const before = kept(lab)
  const asks = ({ body }) => body.includes('"organization_id"')
  const report = await check(lab, (question, real) =>
    asks(question)
      ? { status: 200, body: { organization_id: CHECK_ORGANIZATION_ID }, headers: {} }
      : real,
  )
  const failed = await boot(report)
  assert.equal(failed.kind, 'failed')
  assert.match(failed.hint, /did not refuse a change to a foreign organization: it answered 200/)
  assert.deepEqual(kept(lab), before)
})

test('each question that is answered wrongly once fails the boot, and the account goes all the same', async t => {
  const lab = await startWorkos(t)
  const before = kept(lab)
  const { checks } = await check(lab)
  const wrong = [
    [{ status: 200, body: {}, headers: {} }, 'accepted'],
    [{ status: 302, body: null, headers: { location: 'https://app-b.test/' } }, 'accepted'],
    [{ status: 400, body: { error: 'something_else' }, headers: {} }, 'unproven'],
    [{ status: 0, body: null, headers: {} }, 'unproven'],
  ]
  for (const [n, { tried }] of checks.entries())
    for (const [reply, result] of wrong) {
      let refusals = 0
      const report = await check(lab, ({ method }, real) =>
        method !== 'DELETE' && real.status >= 400 && refusals++ === n ? reply : real,
      )
      const odd = report.checks.filter(one => one.result !== 'refused')
      assert.deepEqual(
        odd.map(one => [one.tried, one.result]),
        [[tried, result]],
      )
      const failed = await boot(report)
      assert.equal(failed.kind, 'failed')
      assert.ok(failed.hint.includes(`did not refuse ${tried}`), failed.hint)
    }
  assert.deepEqual(kept(lab), before)
})

test('what has to work and does not fails the boot too', async t => {
  const lab = await startWorkos(t)
  const other = await startWorkos(t)
  const before = kept(lab)
  const no = { status: 503, body: null, headers: {} }
  /** Whether an answer let something happen, by the call. */
  const right =
    (path, method, more = () => true) =>
    (question, { status }) =>
      question.path.startsWith(path) && question.method === method && status < 400 && more(question)
  const grant =
    type =>
    ({ body }) =>
      JSON.parse(body).grant_type === type
  const strangers = (await other.keys()).body
  const cases = [
    [right('/user_management/users', 'POST'), no, "a call of the app's server with the lab's key"],
    [right('/user_management/authorize', 'GET'), no, "the way to the service's sign-in page"],
    [right('/kovo/sign-in', 'POST'), no, 'an account signing in'],
    [
      right('/user_management/authenticate', 'POST', grant('authorization_code')),
      no,
      "the exchange of an account's code",
    ],
    [right('/sso/jwks', 'GET'), no, 'the published token keys'],
    [right('/organizations', 'POST'), no, "a new organization of the app's server"],
    [
      right('/sso/jwks', 'GET'),
      { status: 200, body: strangers, headers: {} },
      'the published token keys',
    ],
    [
      right('/user_management/authenticate', 'POST', grant('refresh_token')),
      no,
      'the renewal of a session',
    ],
    [right('/user_management/sessions/logout', 'GET'), no, 'the sign-out of an account'],
  ]
  for (const [isIt, reply, tried] of cases) {
    const report = await check(lab, (question, real) => (isIt(question, real) ? reply : real))
    assert.deepEqual([report.kind, report.tried], ['not_working', tried])
    const failed = await boot(report)
    assert.equal(failed.kind, 'failed')
    assert.match(failed.hint, /WorkOS sign-in service does not work/)
    assert.deepEqual(kept(lab), before, tried)
  }
})

/** A call of the app's server about users. */
function call(lab, method, path, body, key = KEY) {
  const headers = { authorization: `Bearer ${key}`, 'content-type': 'application/json' }
  return lab.ask(`/user_management/users${path}`, { method, headers, body: JSON.stringify(body) })
}

test("the app's server makes an account that can sign in, and removes one with its sessions", async t => {
  const lab = await startWorkos(t)
  const cy = { email: 'Cy@app-a.test', password: 'made-up password of Cy' }
  const asked = { ...cy, first_name: 'Cy', email_verified: true }
  const made = await call(lab, 'POST', '', asked)
  assert.equal(made.status, 201)
  // WorkOS keeps an address in small letters, and takes it in any.
  assert.deepEqual([made.body.email, made.body.first_name], ['cy@app-a.test', 'Cy'])
  assert.ok(made.body.id !== CHECK_ID && !made.text.includes(cy.password))
  const { user, refresh_token: token } = await lab.session(undefined, cy)
  assert.equal(user.id, made.body.id)

  const said = ({ status, body }) => [status, body.code, body.errors?.[0].code]
  const invalid = 'invalid_request_parameters'
  for (const [body, key, answer] of [
    [asked, 'sk_test_another', [401, 'unauthorized', undefined]],
    [
      { ...asked, email: 'CY@app-a.test' },
      KEY,
      [400, 'user_creation_error', 'email_not_available'],
    ],
    [{ ...asked, email: 'nobody' }, KEY, [422, invalid, 'email_required']],
    [
      { ...asked, email: 'd@app-a.test', password: undefined, password_hash: '$2b$10$x' },
      KEY,
      [422, 'not_in_the_lab password_hash', undefined],
    ],
  ])
    assert.deepEqual(said(await call(lab, 'POST', '', body, key)), answer)
  assert.match(lab.log.at(-1), /call="create user" status=422 code="not_in_the_lab password_hash"/)

  // Without a password, or with an address that is not verified, there is an account, and nobody signs in with it.
  const dee = { email: 'd@app-a.test', password: 'made-up password of Dee' }
  for (const [email, more, tried, code] of [
    ['d@app-a.test', { email_verified: false }, dee, 'email_not_verified'],
    ['e@app-a.test', { password: undefined }, { ...dee, email: 'e@app-a.test' }, 'proof_wrong'],
    ['f@app-a.test', { password: null }, { password: '', email: 'f@app-a.test' }, 'proof_wrong'],
  ]) {
    const { status } = await call(lab, 'POST', '', { ...asked, ...dee, email, ...more })
    assert.equal(status, 201)
    assert.equal((await lab.prove(await lab.begin(), tried)).status, 403)
    assert.match(lab.log.at(-1), new RegExp(`call="sign-in" status=403 code="${code}"`))
  }

  const path = `/${user.id}`
  assert.equal((await call(lab, 'DELETE', path, undefined, 'sk_test_another')).status, 401)
  assert.equal((await lab.renew(token)).status, 200)
  const gone = await call(lab, 'DELETE', path)
  assert.deepEqual([gone.status, gone.text], [200, ''])
  assert.deepEqual(said(await call(lab, 'DELETE', path)), [404, 'entity_not_found', undefined])
  assert.equal((await lab.renew(token)).body.error, 'invalid_grant')
  assert.ok(![cy.email, cy.password, KEY].some(secret => lab.log.join('\n').includes(secret)))
})
