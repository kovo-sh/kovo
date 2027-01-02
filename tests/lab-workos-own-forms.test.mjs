/**
 * The lab's WorkOS sign-in service for an app with forms of its own (`packages/cli/assets/lab-workos/`): the grant `password` and the
 * steps after it (`password.mjs`, `steps.mjs`), codes by mail (`codes.mjs`) and a new password. Questions 35 and 36 of the list in
 * `helpers/lab-workos-questions.mjs` are the first two tests. Then the `workos` block of such an app. Loopback only.
 *
 * What the real `@workos-inc/node` makes of the refusals, and a sign-in by Kovo's own browser: `ui/lab-workos-real-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { SIGN_IN_SERVICES } from '../packages/cli/src/lab-sign-in-services.mjs'
import { partsOf, startMailServer } from './helpers/lab-firebase-rig.mjs'
import { APP, BEN, CLIENT, KEY, landing, startWorkos } from './helpers/lab-workos-questions.mjs'

const CY = { email: 'Cy@app-a.test', password: 'made-up password of Cy' }
const [{ email: ADA, password: ADAS }] = APP.accounts
const accounts = [
  ...APP.accounts,
  {
    ...CY,
    emailVerified: false,
    memberships: [{ organization: 'Alpha' }, { organization: 'Beta' }],
  },
]
const GRANT = 'urn:workos:oauth:grant-type'

/** A lab with a mail catcher, and what an app with its own forms asks it. @param {import('node:test').TestContext} t */
async function start(t, changes = {}) {
  const catcher = await startMailServer(t)
  const lab = await startWorkos(t, { accounts, smtp: catcher.settings, ...changes })
  const grant = (grant_type, fields) =>
    lab.authenticate({ client_secret: KEY, grant_type, ...fields })
  /** A call with the lab's key. */
  const call = (method, path, body, key = KEY) =>
    lab.ask(`/user_management/${path}`, {
      method,
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      ...(body !== undefined && { body: JSON.stringify(body) }),
    })
  return {
    ...lab,
    catcher,
    call,
    password: (email, password, more) => grant('password', { email, password, ...more }),
    byCode: (email, code, more) => grant(`${GRANT}:magic-auth:code`, { email, code, ...more }),
    confirm: (token, code) =>
      grant(`${GRANT}:email-verification:code`, { pending_authentication_token: token, code }),
    choose: (token, organization_id) =>
      grant(`${GRANT}:organization-selection`, {
        pending_authentication_token: token,
        organization_id,
      }),
    /** Ask for a code, and take it out of the mail as Kovo's browser does: it has a line to itself. */
    async mailCode(email) {
      const { status, body } = await call('POST', 'magic_auth', { email })
      assert.equal(status, 201)
      return { ...body, ...(await mailed(catcher)) }
    },
  }
}
async function mailed(catcher) {
  const { to, text } = await catcher.next()
  return { to, text, inMail: /^\d{6}$/m.exec(text.replaceAll('\r', ''))?.[0] }
}
const said = ({ status, body }) => [status, body.code ?? body.error]
/** A code that is not the right one. */
const other = code => (code === '100000' ? '100001' : '100000')

test('35 a wrong password and an unknown address get the same answer; the right one gives a session', async t => {
  const lab = await start(t)
  const wrong = await lab.password(BEN.email, 'another')
  const unknown = await lab.password('nobody@app-a.test', BEN.password)
  assert.deepEqual(said(wrong), [400, 'invalid_credentials'])
  assert.deepEqual([unknown.status, unknown.text], [wrong.status, wrong.text])

  // Ben is active in one organization, so there is nothing to choose.
  const { status, body } = await lab.password('BEN@app-a.test', BEN.password)
  assert.equal(status, 200)
  const [, { id: beta }] = lab.state().organizations
  assert.deepEqual(
    [body.user.email, body.organization_id, body.authentication_method],
    [BEN.email, beta, 'Password'],
  )
  assert.equal(partsOf(body.access_token).claims.role, 'member')
  assert.equal((await lab.renew(body.refresh_token)).status, 200)

  // The key is part of the call, and what the lab does not do is refused by name.
  const keyless = { grant_type: 'password', email: BEN.email, password: BEN.password }
  assert.deepEqual(said(await lab.authenticate(keyless)), [400, 'invalid_client'])
  for (const [fields, answer] of [
    [{ password: undefined }, [422, 'invalid_request_parameters']],
    [{ email: 'ben' }, [422, 'invalid_request_parameters']],
    [{ invitation_token: 'made-up' }, [400, 'invitation_invalid']],
    [
      { pending_authentication_token: 'made-up' },
      [422, 'not_in_the_lab pending_authentication_token'],
    ],
  ])
    assert.deepEqual(said(await lab.password(BEN.email, BEN.password, fields)), answer)
  assert.match(lab.log.at(-1), /call="authenticate" status=422 code="not_in_the_lab pending/)
})

test('36 a mailed code signs in once, in time, only the newest one, and is closed after three misses', async t => {
  const lab = await start(t)
  const first = await lab.mailCode(BEN.email)
  assert.deepEqual([first.to, first.inMail, first.object], [BEN.email, first.code, 'magic_auth'])
  assert.equal(Date.parse(first.expires_at) - Date.parse(first.created_at), 600_000)
  const kept = await lab.call('GET', `magic_auth/${first.id}`)
  assert.deepEqual([kept.status, kept.body.code], [200, first.code])

  const { status, body } = await lab.byCode(BEN.email, first.code)
  assert.deepEqual([status, body.authentication_method], [200, 'MagicAuth'])
  assert.equal((await lab.renew(body.refresh_token)).body.authentication_method, 'MagicAuth')
  const used = [400, 'one_time_code_previously_used']
  assert.deepEqual(said(await lab.byCode(BEN.email, first.code)), used)

  // An older one is a miss for the newest.
  let older = await lab.mailCode(BEN.email)
  let newest = await lab.mailCode(BEN.email)
  while (older.code === newest.code) [older, newest] = [newest, await lab.mailCode(BEN.email)]
  const miss = [400, 'invalid_one_time_code']
  assert.deepEqual(said(await lab.byCode(BEN.email, older.code)), miss)
  assert.equal((await lab.call('GET', `magic_auth/${older.id}`)).status, 404)
  // A restart does not open it again.
  await lab.restart()
  for (let i = 0; i < 2; i++)
    assert.deepEqual(said(await lab.byCode(BEN.email, other(newest.code))), miss)
  const closed = [400, 'one_time_code_too_many_attempts']
  assert.deepEqual(said(await lab.byCode(BEN.email, newest.code)), closed)

  const late = await lab.mailCode(BEN.email)
  lab.pass(599)
  const inTime = await lab.mailCode(ADA)
  lab.pass(1)
  assert.deepEqual(said(await lab.byCode(BEN.email, late.code)), [400, 'one_time_code_expired'])
  // A code is good for its own address alone.
  const stranger = await lab.byCode(BEN.email, inTime.code)
  assert.notEqual(stranger.status, 200)
  assert.deepEqual(said(await lab.byCode('nobody@app-a.test', '123456')), [404, 'entity_not_found'])
})

test('a code for a new address makes an account without a password, whose address the code confirms', async t => {
  const lab = await start(t)
  const { user_id: id, code } = await lab.mailCode('new@app-a.test')
  const account = () => lab.state().accounts.find(own => own.id === id)
  assert.deepEqual([account().emailVerified, account().password], [false, null])
  assert.deepEqual(said(await lab.password('new@app-a.test', 'anything')), [
    400,
    'invalid_credentials',
  ])
  // Nor does the lab's own page take it, whatever stands for the password.
  const onPage = landing(
    await lab.prove(await lab.begin(), { email: 'new@app-a.test', password: '' }),
  )
  assert.deepEqual([onPage.status, onPage.to], [403, null])
  const { body } = await lab.byCode('New@app-a.test', code)
  assert.deepEqual([body.user.id, body.user.email_verified, body.organization_id], [id, true, null])

  // Without the key nothing is made or shown, and nothing goes to an address no mail can have.
  const { id: codeId } = await lab.mailCode('new@app-a.test')
  for (const [method, path, asked] of [
    ['POST', 'magic_auth', { email: 'x@app-a.test' }],
    ['GET', `magic_auth/${codeId}`],
    ['POST', 'password_reset', { email: ADA }],
    ['POST', 'password_reset/confirm', { token: 'x', new_password: 'y' }],
  ])
    assert.equal((await lab.call(method, path, asked, 'sk_test_another')).status, 401, path)
  const count = lab.state().accounts.length
  for (const email of [undefined, 'x', 'a@b.test>\r\nRCPT TO:<c@d.test', 1])
    assert.equal((await lab.call('POST', 'magic_auth', { email })).status, 422)
  const invited = await lab.call('POST', 'magic_auth', {
    email: 'x@app-a.test',
    invitation_token: 'x',
  })
  assert.deepEqual(said(invited), [400, 'invitation_invalid'])
  assert.equal(lab.state().accounts.length, count)
  assert.equal(lab.catcher.mails.length, 0)
})

test('an address to confirm, then an organization to choose: each token fits its own step, once', async t => {
  const lab = await start(t)
  assert.equal((await lab.password(CY.email, 'another')).status, 400)
  const asked = await lab.password(CY.email, CY.password)
  assert.deepEqual(said(asked), [403, 'email_verification_required'])
  const { pending_authentication_token: toConfirm, email_verification_id: id, email } = asked.body
  assert.equal(email, CY.email)
  const { to, inMail: code } = await mailed(lab.catcher)
  assert.equal(to, CY.email)
  assert.equal((await lab.call('GET', `email_verification/${id}`)).body.code, code)
  assert.equal((await lab.call('GET', `magic_auth/${id}`)).status, 404)
  // It does not sign in as a code of the other kind, and the lab's own page takes no such account.
  assert.equal((await lab.byCode(CY.email, code)).status, 404)
  const onPage = landing(await lab.prove(await lab.begin(), CY))
  assert.deepEqual([onPage.status, onPage.to], [403, null])

  const elsewhere = { message: 'The pending_authentication_token is not valid for this request.' }
  const skipped = await lab.choose(toConfirm, 'org_alpha')
  assert.deepEqual([skipped.status, skipped.body], [400, elsewhere])
  assert.deepEqual(said(await lab.confirm(toConfirm, other(code))), [400, 'invalid_one_time_code'])
  assert.deepEqual(lab.state().sessions, [])

  const next = await lab.confirm(toConfirm, code)
  assert.deepEqual(said(next), [403, 'organization_selection_required'])
  const { pending_authentication_token: toChoose, organizations, user } = next.body
  assert.deepEqual(
    [organizations.map(({ name }) => name), user.email_verified],
    [['Alpha', 'Beta'], true],
  )
  const gone = [400, 'invalid_pending_authentication_token']
  assert.deepEqual(said(await lab.confirm(toConfirm, code)), gone)
  assert.deepEqual((await lab.confirm(toChoose, code)).body, elsewhere)
  assert.deepEqual(said(await lab.choose(toChoose, 'org_01KOVOLABNOBODYS')), [
    404,
    'entity_not_found',
  ])

  const { status, body } = await lab.choose(toChoose, 'org_alpha')
  assert.deepEqual(
    [status, body.organization_id, partsOf(body.access_token).claims.org_id],
    [200, 'org_alpha', 'org_alpha'],
  )
  assert.equal(body.authentication_method, 'Password')
  assert.deepEqual(said(await lab.choose(toChoose, 'org_alpha')), gone)
  // The address stays confirmed.
  assert.deepEqual(said(await lab.password(CY.email, CY.password)), [
    403,
    'organization_selection_required',
  ])
})

test('an organization the account is not active in cannot be chosen, and another client cannot go on with a token', async t => {
  const three = { ...APP, organizations: [...APP.organizations, { name: 'Gamma' }] }
  const [ada, ben] = APP.accounts
  const lab = await start(t, {
    organizations: three.organizations,
    accounts: [ada, { ...ben, memberships: [...ben.memberships, { organization: 'Gamma' }] }],
  })
  const { body } = await lab.password(BEN.email, BEN.password)
  const { pending_authentication_token: token, organizations } = body
  assert.deepEqual(
    organizations.map(({ name }) => name),
    ['Beta', 'Gamma'],
  )
  // Ben was deactivated there.
  const notMine = await lab.choose(token, 'org_alpha')
  assert.deepEqual(said(notMine), [400, 'organization_membership_not_found'])
  const next = 'client_01KOVOLABAPPB'
  await lab.restart({ clientId: next })
  const fields = { pending_authentication_token: token, organization_id: organizations[0].id }
  const grant = { client_secret: KEY, grant_type: `${GRANT}:organization-selection`, ...fields }
  const foreign = await lab.authenticate({ ...grant, client_id: next })
  assert.deepEqual(said(foreign), [400, 'invalid_pending_authentication_token'])
  await lab.restart()
  assert.equal((await lab.authenticate(grant)).status, 200)
})

/** Ask for a reset, and take the link out of the mail. */
async function resetOf(lab, email) {
  const { status, body } = await lab.call('POST', 'password_reset', { email })
  assert.equal(status, 201)
  const { to, text } = await lab.catcher.next()
  assert.equal(to, email)
  return { ...body, link: /^https?:\S+$/m.exec(text.replaceAll('\r', ''))[0] }
}

test('a new password ends every session and every open sign-in of the account; its link works once', async t => {
  const lab = await start(t, { passwordResetUrl: 'http://localhost:3000/new-password?lang=en' })
  const session = await lab.session()
  const bens = await lab.session(undefined, BEN)
  const code = await lab.mailCode(ADA)
  const open = await lab.code()
  const { body: half } = await lab.password(ADA, ADAS)

  const older = await resetOf(lab, ADA)
  const {
    id,
    link,
    password_reset_token: token,
    password_reset_url: url,
    ...rest
  } = await resetOf(lab, ADA)
  assert.equal(link, url)
  assert.equal(link, `http://localhost:3000/new-password?lang=en&token=${token}`)
  assert.equal(Date.parse(rest.expires_at) - Date.parse(rest.created_at), 900_000)
  assert.equal((await lab.call('GET', `password_reset/${id}`)).body.password_reset_token, token)
  const confirm = (token, new_password) =>
    lab.call('POST', 'password_reset/confirm', { token, new_password })
  const unknown = [404, 'password_reset_token_not_found']
  assert.deepEqual(said(await confirm(older.password_reset_token, 'a new made-up one')), unknown)
  assert.equal((await confirm(token, '')).status, 422)
  assert.equal((await lab.renew(session.refresh_token)).status, 200)

  const done = await confirm(token, 'a new made-up one')
  assert.deepEqual([done.status, done.body.user.email], [200, ADA])
  assert.deepEqual(said(await confirm(token, 'another')), unknown)
  assert.equal((await lab.call('GET', `password_reset/${id}`)).status, 404)
  assert.equal((await lab.renew(session.refresh_token)).body.error, 'invalid_grant')
  assert.equal((await lab.redeem(open)).body.error, 'invalid_grant')
  const goOn = await lab.choose(half.pending_authentication_token, 'org_alpha')
  assert.deepEqual(said(goOn), [400, 'invalid_pending_authentication_token'])
  assert.equal((await lab.renew(bens.refresh_token)).status, 200)
  assert.deepEqual(said(await lab.password(ADA, ADAS)), [400, 'invalid_credentials'])
  assert.equal((await lab.password(ADA, 'a new made-up one')).status, 403)
  assert.equal((await lab.byCode(ADA, code.code)).status, 403)

  const late = await resetOf(lab, ADA)
  lab.pass(900)
  const { status, body } = await confirm(late.password_reset_token, 'one more')
  assert.deepEqual(
    [status, body.code, body.errors[0].code],
    [400, 'password_reset_error', 'password_reset_token_expired'],
  )
  const nobody = await lab.call('POST', 'password_reset', { email: 'nobody@app-a.test' })
  assert.deepEqual(said(nobody), [404, 'entity_not_found'])
})

test("without the app's page the link leads to one of the service, which takes the password once and confirms the address", async t => {
  const lab = await start(t)
  const { link } = await resetOf(lab, CY.email)
  const { origin, pathname, search } = new URL(link)
  assert.equal(`${origin}${pathname}`, 'https://api.workos.com/kovo/reset-password')
  const send = password =>
    lab.ask(pathname + search, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ new_password: password }).toString(),
    })
  const shown = await lab.ask(pathname + search)
  assert.match(shown.text, /<form method="post">[^]*type="password" name="new_password"/)
  assert.ok(!shown.text.includes(CY.email))
  assert.equal((await send('')).status, 422)
  assert.match((await send('chosen on the page')).text, /Your password is changed/)
  assert.equal((await send('chosen again')).status, 404)
  assert.equal((await lab.ask(pathname + search)).status, 404)
  // The link was in Cy's mailbox, so there is no code to ask for any more.
  assert.deepEqual(said(await lab.password(CY.email, 'chosen on the page')), [
    403,
    'organization_selection_required',
  ])
})

test('a deleted account leaves no code, step or reset; a lab from before keeps its accounts and sessions', async t => {
  const lab = await start(t)
  const { user, refresh_token: token } = await lab.session()
  await lab.mailCode(ADA)
  await lab.password(ADA, ADAS)
  await resetOf(lab, ADA)
  const { steps, mailedCodes, passwordResets, ...kept } = lab.state()
  assert.deepEqual([steps.length, mailedCodes.length, passwordResets.length], [1, 1, 1])

  // The state as the service kept it before it had any of this.
  const before = {
    ...kept,
    accounts: kept.accounts.map(({ emailVerified: _, ...account }) => account),
    sessions: kept.sessions.map(({ method: _, ...session }) => session),
  }
  await lab.restart()
  assert.equal((await lab.call('DELETE', `users/${user.id}`)).status, 200)
  const after = lab.state()
  assert.deepEqual([after.steps, after.mailedCodes, after.passwordResets], [[], [], []])
  writeFileSync(join(lab.dir, 'state.json'), JSON.stringify(before))
  await lab.restart()
  const { body } = await lab.renew(token)
  assert.deepEqual([body.user.email_verified, body.authentication_method], [true, 'Password'])
  assert.equal((await lab.password(BEN.email, BEN.password)).status, 200)
})

test('no password, code, token or address stands in the log, also when the mail cannot be sent', async t => {
  const lab = await start(t)
  const { code } = await lab.mailCode(BEN.email)
  await lab.byCode(BEN.email, other(code))
  const { body } = await lab.password(ADA, ADAS)
  await lab.choose(body.pending_authentication_token, 'org_01KOVOLABNOBODYS')
  const reset = await resetOf(lab, ADA)
  await lab.ask(new URL(reset.link).pathname + new URL(reset.link).search)
  await lab.call('POST', 'password_reset/confirm', { token: 'made-up', new_password: 'n3w-one' })
  // Nobody listens there.
  await lab.restart({ smtp: { host: '127.0.0.1', port: 9 } })
  const { body: lost } = await lab.call('POST', 'magic_auth', { email: BEN.email })
  while (!lab.log.some(line => line.includes('mail=failed')))
    await new Promise(resolve => setImmediate(resolve))
  const log = lab.log.join('\n')
  assert.match(log, /lab-workos mail=failed subject="Your sign-in code" cause=E[A-Z]+/)
  const secrets = [code, lost.code, body.pending_authentication_token, reset.password_reset_token]
  for (const secret of [...secrets, ADA, ADAS, BEN.email, KEY, 'n3w-one', 'made-up'])
    assert.ok(!log.includes(secret))
})

const WORKOS = SIGN_IN_SERVICES.find(({ name }) => name === 'workos')
const BLOCK = {
  redirectUris: ['/callback'],
  accounts: [
    { email: 'ada@app-a.test', password: 'lab-ada' },
    { email: 'cy@app-a.test', password: 'lab-cy', emailVerified: false },
  ],
}

test('`signInPage: "app"` sends the accounts to the form of the app, and the mail leads to its page', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-workos-forms-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const read = changes => {
    const workos = { ...BLOCK, signInPage: 'app', ...changes }
    writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ workos }))
    return WORKOS.read(repo)
  }
  const place = {
    ...{
      appHosts: ['web'],
      appOrigins: ['http://web:3000', 'http://api:4000'],
      signIn: { kind: 'off' },
    },
    ...{
      home: '/home/node',
      listen: { host: '0.0.0.0', port: 443, certFile: '/c', keyFile: '/k' },
    },
  }
  const on = read({ passwordResetUrl: '/new-password' })
  assert.equal(on.kind, 'on', on.reason)
  WORKOS.makeKeys(on)
  const settings = WORKOS.settings(on, place)
  assert.equal(settings.passwordResetUrl, 'http://web:3000/new-password')
  assert.deepEqual(settings.smtp, { host: 'kovo-ext', port: 2525 })
  assert.deepEqual(
    settings.accounts.map(own => own.emailVerified),
    [undefined, false],
  )
  assert.equal(WORKOS.signInVia(repo), 'form')
  // Kovo cannot get past the code with a password, so it does not add Cy by itself.
  assert.deepEqual(
    WORKOS.accounts(repo).accounts.map(({ email }) => email),
    ['ada@app-a.test'],
  )

  const verified = { accounts: BLOCK.accounts.slice(0, 1) }
  const hosted = read({ signInPage: undefined, ...verified })
  assert.equal(WORKOS.signInVia(repo), 'sso')
  // The service does the same either way, so the change needs no new boot.
  assert.deepEqual(hosted.block, read(verified).block)
  assert.equal(WORKOS.settings(hosted, place).passwordResetUrl, undefined)
  for (const [changes, says] of [
    [
      { signInPage: 'own' },
      /workos\.signInPage must be "app" when the app has a sign-in form of its own/,
    ],
    [
      { signInPage: 'workos' },
      /accounts\[1\]\.emailVerified is false, and the lab's own sign-in page cannot/,
    ],
    [
      { passwordResetUrl: 'new-password' },
      /workos\.passwordResetUrl must be the path of the app's page/,
    ],
    [
      { passwordResetUrl: 'mailto:a@app-a.test' },
      /setting passwordResetUrl must be a full address/,
    ],
    [
      { accounts: [{ ...BLOCK.accounts[0], emailVerified: 'no' }] },
      /accounts\[0\]\.emailVerified must be true or false/,
    ],
  ]) {
    const refused = read(changes)
    assert.equal(refused.kind, 'invalid', JSON.stringify(changes))
    assert.match(refused.reason, says)
    assert.ok(!refused.reason.includes('lab-cy'))
  }
})
