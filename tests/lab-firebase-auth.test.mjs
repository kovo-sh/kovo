/**
 * The lab's Firebase sign-in service (`packages/cli/assets/lab-firebase/`) against the recorded answers of the real one
 * (`tests/fixtures/firebase-expected.json`, `firebase-administrator-expected.json`): every question is asked, and status,
 * code, the text after the code, the names and kinds of the fields, and the recorded facts are compared. Then what the
 * record cannot show: mail, a valid Google identity, a restart, and what the log says. Loopback only.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseSettings } from '../packages/cli/assets/lab-firebase/settings.mjs'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  administratorQuestionsFor,
  STAYS_DIFFERENT,
} from './helpers/lab-firebase-administrator-questions.mjs'
import { kindsOf, questionsFor } from './helpers/lab-firebase-questions.mjs'
import {
  PROJECT,
  request,
  startIssuer,
  startMailServer,
  startRig,
  writeTlsFiles,
} from './helpers/lab-firebase-rig.mjs'

const recordedIn = name =>
  JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8')).checks
const checks = {
  ...recordedIn('firebase-expected.json'),
  ...recordedIn('firebase-administrator-expected.json'),
}
const ALL_METHODS = ['password', 'emailLink', 'google']

/** The recorded texts that repeat the request. The lab gives the part before it. */
const REPEATS_THE_REQUEST = [
  'Unable to parse Google id_token',
  'Unsuccessful check authorization response from Google',
  'Invalid IdP response/credential',
  'Not a JSON Object',
  'Not found; Gaia id not found',
]
const withoutTheRequest = text => REPEATS_THE_REQUEST.find(start => text?.startsWith(start)) ?? text

/** An answer in the form of the record. */
function asRecorded({ status = null, body, text, facts }) {
  if (status === null) return { status, code: null, fields: undefined, detail: undefined, facts }
  if (body === null)
    return {
      status,
      code: text.startsWith('<!DOCTYPE html>') ? '(a web page, no JSON)' : text,
      fields: undefined,
      detail: undefined,
      facts,
    }
  if (status === 200) return { status, code: null, fields: kindsOf(body), detail: undefined, facts }
  // An access token's refusal: a code, and an `error_description` that is Kovo's own.
  if (typeof body.error === 'string')
    return { status, code: body.error, fields: undefined, detail: undefined, facts }
  const [code, ...detail] = body.error.message.split(' : ')
  return { status, code, fields: undefined, detail: detail[0], facts }
}

test('every recorded question gets the recorded answer', async t => {
  const issuer = await startIssuer(t)
  const lab = await startRig(t, { signInMethods: ALL_METHODS, google: issuer.settings })
  const open = await startRig(t, { hideAddresses: false })
  const bare = await startRig(t)
  const questions = {
    ...questionsFor({ lab, open, bare, issuer }),
    ...administratorQuestionsFor(await startRig(t)),
  }
  const different = new Set(Object.keys(STAYS_DIFFERENT))
  let asked = 0
  for (const [group, recorded] of Object.entries(checks))
    for (const expected of recorded) {
      const ask = questions[group]?.[expected.question]
      assert.ok(ask, `${group}: nobody asks "${expected.question}"`)
      const answer = asRecorded(await ask())
      const { status, code, fields, detail, facts } = expected
      // Facts the record does not have for a question are extra here, not a difference.
      const recordedAnswer = {
        status,
        code: withoutTheRequest(code),
        fields,
        detail: group === 'Access tokens' ? undefined : withoutTheRequest(detail),
        facts: facts ?? answer.facts,
      }
      const question = `${group}: ${expected.question}`
      if (different.delete(expected.question)) {
        const { reason, ...ours } = STAYS_DIFFERENT[expected.question]
        assert.notDeepEqual(
          answer,
          recordedAnswer,
          `${question} is as recorded: take it off the list`,
        )
        assert.deepEqual(answer, { ...recordedAnswer, ...ours }, `${question} (${reason})`)
      } else assert.deepEqual(answer, recordedAnswer, question)
      asked++
    }
  assert.deepEqual([asked, different.size], [244 + 114, 0])
})

test('the old names of version 3 lead to the same calls', async t => {
  const lab = await startRig(t)
  const old = (name, body) =>
    lab.ask('www.googleapis.com', `/identitytoolkit/v3/relyingparty/${name}?key=${lab.apiKey}`, {
      body: JSON.stringify(body),
    })
  const { email, password } = await lab.person()
  const signedIn = await old('verifyPassword', { email, password, returnSecureToken: true })
  assert.equal(signedIn.status, 200)
  const { idToken, localId } = signedIn.body
  assert.equal((await old('getAccountInfo', { idToken })).body.users[0].localId, localId)
  assert.equal(
    (await old('verifyPassword', { email, password: 'wrong-password' })).body.error.message,
    'INVALID_LOGIN_CREDENTIALS',
  )
  assert.equal((await old('uploadAccount', {})).status, 404)
})

test('other hosts, addresses and methods answer 404', async t => {
  const lab = await startRig(t)
  const asks = [
    ['firestore.googleapis.com', '/v1/projects', 'GET'],
    ['identitytoolkit.googleapis.com', '/', 'GET'],
    ['identitytoolkit.googleapis.com', `/v1/accounts:lookup?key=${lab.apiKey}`, 'GET'],
    ['identitytoolkit.googleapis.com', `/v1/projects/${PROJECT}/accounts:batchCreate`, 'POST'],
    ['identitytoolkit.googleapis.com', `/v1/projects/${PROJECT}/accounts`, 'GET'],
    ['accounts.google.com', '/o/oauth2/v2/auth', 'GET'],
    ['securetoken.google.com', '/another-project/.well-known/openid-configuration', 'GET'],
    ['identitytoolkit.googleapis.com', `/v1/accounts:constructor?key=${lab.apiKey}`, 'POST'],
    ['identitytoolkit.googleapis.com', '/v1/%', 'POST'],
    ['www.googleapis.com', '/robot/v1/metadata/x509/another@system.gserviceaccount.com', 'GET'],
  ]
  for (const [host, path, method] of asks)
    assert.equal((await lab.ask(host, path, { method })).status, 404, `${host}${path}`)
})

test('a page of the app may call the service from the browser', async t => {
  const lab = await startRig(t)
  const preflight = await lab.ask('identitytoolkit.googleapis.com', '/v1/accounts:signUp', {
    method: 'OPTIONS',
  })
  assert.equal(preflight.status, 204)
  assert.equal(preflight.headers['access-control-allow-origin'], '*')
  assert.equal((await lab.lookup('kovo')).headers['access-control-allow-origin'], '*')
})

test('a field the record says nothing about is refused by name, and an unknown one without repeating it', async t => {
  const lab = await startRig(t)
  const { idToken } = await lab.person()
  const known = await lab.call('update', { idToken, photoUrl: 'https://app-a.test/a.png' })
  assert.equal(known.status, 400)
  assert.match(known.body.error.message, /^UNEXPECTED_PARAMETER : photoUrl is not supported/)
  const unknown = await lab.call('update', { idToken, 'kovo-check': 1 })
  assert.equal(unknown.status, 400)
  assert.ok(!unknown.text.includes('kovo-check'))
  assert.equal((await lab.call('lookup', { idToken: { a: 1 } })).status, 400)
  assert.equal((await lab.call('lookup', [])).status, 400)
})

test('codes by mail: reset, confirmation and sign-in, each used once', async t => {
  const mail = await startMailServer(t)
  const lab = await startRig(t, { signInMethods: ALL_METHODS.slice(0, 2), smtp: mail.settings })
  const { email, idToken } = await lab.person()
  const codeIn = ({ text }) => new URL(/https:\S+/.exec(text)[0]).searchParams.get('oobCode')

  const kind = 'identitytoolkit#GetOobConfirmationCodeResponse'
  assert.deepEqual((await lab.call('sendOobCode', { requestType: 'VERIFY_EMAIL', idToken })).body, {
    kind,
    email,
  })
  const confirmation = await mail.next()
  assert.equal(confirmation.to, email)
  const oobCode = codeIn(confirmation)
  assert.equal((await lab.call('update', { oobCode })).body.emailVerified, true)
  assert.equal((await lab.call('update', { oobCode })).body.error.message, 'INVALID_OOB_CODE')

  // An unknown address gets the same answer and no mail: the next mail is the one for the known address.
  assert.deepEqual(
    (await lab.call('sendOobCode', { requestType: 'PASSWORD_RESET', email: 'nobody@app-a.test' }))
      .body,
    {
      kind,
      email: 'nobody@app-a.test',
    },
  )
  assert.deepEqual((await lab.call('sendOobCode', { requestType: 'PASSWORD_RESET', email })).body, {
    kind,
    email,
  })
  const reset = await mail.next()
  assert.equal(reset.to, email)
  assert.equal(
    (await lab.call('resetPassword', { oobCode: codeIn(reset), newPassword: 'new-password' }))
      .status,
    200,
  )
  assert.equal((await lab.signIn(email, 'new-password')).status, 200)

  await lab.call('sendOobCode', {
    requestType: 'EMAIL_SIGNIN',
    email,
    continueUrl: 'http://localhost/in',
    canHandleCodeInApp: true,
  })
  assert.equal(
    (await lab.call('signInWithEmailLink', { email, oobCode: codeIn(await mail.next()) })).body
      .isNewUser,
    false,
  )

  // A visitor never gets the link itself, and a reset code is no sign-in code.
  const link = await lab.call('sendOobCode', {
    requestType: 'PASSWORD_RESET',
    email,
    returnOobLink: true,
  })
  assert.equal(link.body.error.message, 'INSUFFICIENT_PERMISSION')
  const other = (await lab.link('PASSWORD_RESET', email)).body.oobCode
  assert.equal(
    (await lab.call('signInWithEmailLink', { email, oobCode: other })).body.error.message,
    'INVALID_OOB_CODE',
  )
  assert.equal(mail.mails.length, 0)
})

test('a new code, a new password, a new address and a deleted account end the reset codes before them', async t => {
  const lab = await startRig(t)
  const use = oobCode => lab.call('resetPassword', { oobCode, newPassword: 'taken-over' })
  const { email, localId } = await lab.person()
  const codes = [
    (await lab.link('PASSWORD_RESET', email)).body.oobCode,
    (await lab.link('PASSWORD_RESET', email)).body.oobCode,
  ]
  assert.equal((await use(codes[0])).status, 400)
  await lab.admin('accounts:update', { localId, password: 'new-password' })
  assert.equal((await use(codes[1])).status, 400)
  const { oobCode } = (await lab.link('PASSWORD_RESET', email)).body
  await lab.admin('accounts:delete', { localId })
  const next = (await lab.call('signUp', { email, password: 'right-password' })).body
  assert.equal((await use(oobCode)).status, 400)
  // A code sent to an address that was changed since does not reach whoever gets that address next.
  const sent = (await lab.link('PASSWORD_RESET', email)).body.oobCode
  const elsewhere = { localId: next.localId, email: 'elsewhere@app-a.test' }
  assert.equal((await lab.admin('accounts:update', elsewhere)).status, 200)
  assert.equal((await lab.create({ email, password: 'right-password' })).status, 200)
  assert.equal((await use(sent)).status, 400)
})

test('a sign-in link ends a password set by someone who never confirmed the address', async t => {
  const lab = await startRig(t, { signInMethods: ALL_METHODS.slice(0, 2) })
  const { email, password, refreshToken } = await lab.person()
  lab.pass(4)
  const { oobCode } = (await lab.link('EMAIL_SIGNIN', email, 'http://localhost/in')).body
  assert.equal((await lab.call('signInWithEmailLink', { email, oobCode })).status, 200)
  assert.equal((await lab.signIn(email, password)).body.error.message, 'INVALID_LOGIN_CREDENTIALS')
  assert.equal((await lab.renew(refreshToken)).body.error.message, 'TOKEN_EXPIRED')
})

test("a valid identity of the lab's Google issuer signs in; one with a wrong claim does not", async t => {
  const issuer = await startIssuer(t)
  const lab = await startRig(t, { signInMethods: ALL_METHODS, google: issuer.settings })
  const signIn = (idToken, more = {}) =>
    lab.call('signInWithIdp', {
      postBody: new URLSearchParams({
        id_token: idToken,
        providerId: 'google.com',
        ...more,
      }).toString(),
      requestUri: 'http://localhost',
      returnSecureToken: true,
    })
  const at = lab.seconds()
  const first = await signIn(issuer.idToken(at))
  assert.equal(first.status, 200, first.text)
  assert.equal(first.body.isNewUser, true)
  assert.equal(first.body.emailVerified, true)
  const again = await signIn(issuer.idToken(at))
  assert.deepEqual([again.body.isNewUser, again.body.localId], [false, first.body.localId])
  const [user] = (await lab.lookup(again.body.idToken)).body.users
  assert.deepEqual(
    user.providerUserInfo.map(({ providerId }) => providerId),
    ['google.com'],
  )

  const wrong = [
    { iss: 'https://accounts.google.com' },
    { aud: 'another-client' },
    { exp: at - 1 },
    { iat: at + 3600, exp: at + 7200 },
    { sub: undefined },
    { nonce: 'kovo-check' },
  ]
  for (const change of wrong)
    assert.equal((await signIn(issuer.idToken(at, change))).status, 400, JSON.stringify(change))
  assert.equal((await signIn(issuer.idToken(at), { access_token: 'ya29.kovo-check' })).status, 400)

  // An address that has an account already is not handed to the Google identity that names it.
  const { email } = await lab.person()
  assert.equal(
    (await signIn(issuer.idToken(at, { sub: '42', email }))).body.error.message,
    'EMAIL_EXISTS',
  )
})

test('a restart keeps users, sessions, codes and keys; first accounts are not made twice', async t => {
  const accounts = [
    {
      localId: 'admin-1',
      email: 'Admin@app-a.test',
      password: 'first-password',
      emailVerified: true,
      claims: { role: 'admin' },
    },
    { email: 'gone@app-a.test', password: 'first-password' },
  ]
  const lab = await startRig(t, { accounts })
  const admin = (await lab.signIn('admin@app-a.test', 'first-password')).body
  assert.equal(admin.localId, 'admin-1')
  const gone = (await lab.signIn('gone@app-a.test', 'first-password')).body
  assert.equal((await lab.call('delete', { idToken: gone.idToken })).status, 200)
  const person = await lab.person()
  const { oobCode } = (await lab.link('PASSWORD_RESET', person.email)).body
  // As a folder from before accounts had pictures.
  const file = join(lab.dir, 'users.json')
  const saved = JSON.parse(readFileSync(file, 'utf8'))
  const users = saved.users.map(({ photoUrl, ...user }) => user)
  writeFileSync(file, JSON.stringify({ ...saved, users }))
  await lab.restart()
  assert.equal((await lab.lookup(admin.idToken)).body.users[0].customAttributes, '{"role":"admin"}')
  assert.equal((await lab.renew(person.refreshToken)).status, 200)
  assert.equal((await lab.signIn(person.email, person.password)).status, 200)
  assert.equal((await lab.signIn('gone@app-a.test', 'first-password')).status, 400)
  assert.equal(
    (await lab.call('resetPassword', { oobCode, newPassword: 'new-password' })).status,
    200,
  )
})

test('neither the log nor the users on disk hold a key, a password or a token, and only the owner reads the folder', async t => {
  const lab = await startRig(t)
  const { email, password, idToken, refreshToken } = await lab.person()
  await lab.signIn(email, 'wrong-password')
  await lab.renew(refreshToken)
  await lab.lookup(idToken)
  const { oobCode } = (await lab.link('PASSWORD_RESET', email)).body
  await lab.call(idToken, {})
  const secrets = [
    password,
    'wrong-password',
    idToken,
    refreshToken,
    oobCode,
    lab.apiKey,
    lab.account.private_key,
  ]
  const log = lab.log.join('\n')
  assert.match(
    log,
    /call="accounts:signInWithPassword" status=400 code="INVALID_LOGIN_CREDENTIALS"/,
  )
  const users = readFileSync(join(lab.dir, 'users.json'), 'utf8')
  for (const secret of secrets) assert.ok(!log.includes(secret) && !users.includes(secret))
  assert.ok(!log.includes(email))
  if (process.platform !== 'win32')
    for (const file of readdirSync(lab.dir))
      assert.equal(statSync(join(lab.dir, file)).mode & 0o077, 0, file)
})

test('settings: a wrong or unknown one stops the start and never shows its value', () => {
  const listen = { host: '127.0.0.1', port: 443, certFile: 'c', keyFile: 'k' }
  const right = { project: PROJECT, dataDir: '/data', listen }
  assert.deepEqual(parseSettings(right).allowedDomains, [
    'localhost',
    `${PROJECT}.firebaseapp.com`,
    `${PROJECT}.web.app`,
  ])
  assert.equal(parseSettings(right).hideAddresses, true)
  const wrong = [
    { ...right, project: undefined },
    { ...right, hideAddreses: false },
    { ...right, hideAddresses: 'no' },
    { ...right, signInMethods: ['anonymous'] },
    { ...right, signInMethods: ['google'] },
    { ...right, allowedDomains: ['localhost:3000'] },
    { ...right, listen: { ...listen, tls: true } },
    {
      ...right,
      accounts: [{ email: 'ada@app-a.test', password: 'right-password', role: 'admin' }],
    },
  ]
  for (const given of wrong)
    assert.throws(
      () => parseSettings(given),
      error => !error.message.includes('right-password'),
      JSON.stringify(given),
    )
})

test('the program starts from a settings file, serves, and stops when asked', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lab-firebase-program-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const listen = { host: '127.0.0.1', port: 0, ...writeTlsFiles(root) }
  const settings = join(root, 'settings.json')
  writeFileSync(settings, JSON.stringify({ project: PROJECT, dataDir: join(root, 'data'), listen }))
  const program = fileURLToPath(
    new URL('../packages/cli/assets/lab-firebase/server.mjs', import.meta.url),
  )
  const { child } = spawnDisposable(t, process.execPath, [program, settings], {
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const [ready] = await once(child.stdout, 'data')
  const port = Number(/ready on 127\.0\.0\.1:(\d+)/.exec(String(ready))[1])
  const keys = await request(
    port,
    'www.googleapis.com',
    '/identitytoolkit/v3/relyingparty/publicKeys',
    { method: 'GET' },
  )
  assert.match(Object.values(keys.body)[0], /^-----BEGIN CERTIFICATE-----/)
  child.kill('SIGTERM')
  assert.deepEqual(await once(child, 'exit'), [0, null])
})

test('the service makes its stand-in password hash when it loads, and no kovo command makes one', t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-lab-firebase-load-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const reportHashes = `
    import crypto from 'node:crypto'
    import { syncBuiltinESMExports } from 'node:module'
    const { scryptSync } = crypto
    crypto.scryptSync = (...given) => {
      console.error('password hash made')
      return scryptSync(...given)
    }
    syncBuiltinESMExports()`
  const hashesMadeBy = (file, ...args) => {
    const path = fileURLToPath(new URL(`../packages/cli/${file}`, import.meta.url))
    const preload = `data:text/javascript,${encodeURIComponent(reportHashes)}`
    const { status, stderr } = spawnSync(process.execPath, ['--import', preload, path, ...args], {
      encoding: 'utf8',
      env: { ...process.env, HOME: home, USERPROFILE: home },
    })
    assert.equal(status, 0, stderr)
    return stderr.split('password hash made').length - 1
  }
  assert.equal(hashesMadeBy('assets/lab-firebase/accounts.mjs'), 1)
  // Running the entry file loads everything it reaches by its static imports.
  assert.equal(hashesMadeBy('bin/kovo.mjs', '--version'), 0)
})
