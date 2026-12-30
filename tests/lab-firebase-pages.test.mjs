/**
 * What the lab's Firebase sign-in service (`packages/cli/assets/lab-firebase/`) does beside Google's own calls: the page a mailed
 * link opens, the app's own web key and address, and the hosts it shares with the lab's stand-in for Google. Loopback only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  jwtOf,
  listening,
  OTHER_KEY,
  startMailServer,
  startRig,
} from './helpers/lab-firebase-rig.mjs'

const WEB_KEY = `AIza${'Zz9_-'.repeat(7)}`
const AUTH_DOMAIN = 'login.app-a.test'
const APP = 'http://app-a-web:3000'
const EMAIL = 'ada@app-a.test'

/** A lab as a boot sets it up, with a mail server. */
async function labWithMail(t) {
  const mail = await startMailServer(t)
  const lab = await startRig(t, {
    webKey: WEB_KEY,
    authDomain: AUTH_DOMAIN,
    allowedDomains: ['localhost', AUTH_DOMAIN, 'app-a-web'],
    signInMethods: ['password', 'emailLink'],
    smtp: mail.settings,
    accounts: [{ email: EMAIL, password: 'lab-ada' }],
  })
  /** Ask for a mail as the app's page does, and take the link out of it. */
  const link = async (requestType, more = {}) => {
    const asked = await lab.call('sendOobCode', { requestType, email: EMAIL, ...more })
    assert.equal(asked.status, 200, asked.text)
    const { text } = await mail.next()
    return new URL(/https:\S+/.exec(text)[0])
  }
  const open = (url, form) =>
    lab.ask(url.hostname, url.pathname + url.search, {
      method: form === undefined ? 'GET' : 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: form === undefined ? '' : new URLSearchParams(form).toString(),
    })
  return { lab, link, open }
}

test('the reset link asks for a new password, sets it once, and goes on to the app', async t => {
  const { lab, link, open } = await labWithMail(t)
  const url = await link('PASSWORD_RESET', { continueUrl: `${APP}/welcome?a=1&b="2"` })
  assert.equal(url.hostname, AUTH_DOMAIN)
  const form = await open(url)
  assert.equal(form.status, 200)
  assert.match(form.text, /for ada@app-a\.test/)
  assert.match(form.text, /name="newPassword"/)
  assert.match(form.headers['content-security-policy'], /default-src 'none'/)
  assert.equal(form.headers['access-control-allow-origin'], undefined)

  const weak = await open(url, { newPassword: 'short' })
  assert.deepEqual([weak.status, /at least 6 characters/.test(weak.text)], [400, true])
  const done = await open(url, { newPassword: 'a-new-password' })
  assert.equal(done.status, 200)
  assert.match(done.text, /url=http:\/\/app-a-web:3000\/welcome\?a=1&#38;b=%222%22"/)
  assert.equal((await lab.signIn(EMAIL, 'a-new-password')).status, 200)
  assert.equal((await lab.signIn(EMAIL, 'lab-ada')).status, 400)
  assert.equal((await open(url)).status, 400, 'a used link')
  assert.doesNotMatch(lab.log.join('\n'), /a-new-password|oobCode|AIza/)
})

test('the confirmation link confirms the address', async t => {
  const { lab, link, open } = await labWithMail(t)
  const { idToken } = (await lab.signIn(EMAIL, 'lab-ada')).body
  const verified = async () => (await lab.lookup(idToken)).body.users[0].emailVerified
  const url = await link('VERIFY_EMAIL', { email: undefined, idToken })
  assert.equal(await verified(), false)
  assert.match((await open(url)).text, /Your email address is confirmed[^]*close this page/)
  assert.equal(await verified(), true)
})

test("the sign-in link goes on to the app's page, which signs in with its code", async t => {
  const { lab, link, open } = await labWithMail(t)
  const url = await link('EMAIL_SIGNIN', { continueUrl: `${APP}/finish?cart=7` })
  const answer = await open(url)
  assert.equal(answer.status, 302)
  const to = new URL(answer.headers.location)
  assert.equal(to.origin + to.pathname, `${APP}/finish`)
  const { cart, mode, apiKey, oobCode } = Object.fromEntries(to.searchParams)
  assert.deepEqual([cart, mode, apiKey], ['7', 'signIn', WEB_KEY])
  assert.equal(
    (await lab.call('signInWithEmailLink', { email: EMAIL, oobCode })).status,
    200,
    'the code is still good',
  )
})

test('a link that names another address, another key, no code or an unknown kind does nothing', async t => {
  const { lab, link, open } = await labWithMail(t)
  const url = await link('PASSWORD_RESET')
  for (const [name, value] of [
    ['continueUrl', 'https://evil.test/'],
    ['continueUrl', 'javascript:alert(1)'],
    ['continueUrl', 'https://app-a-web.evil.test/'],
    ['apiKey', `AIza${'x'.repeat(35)}`],
    ['oobCode', '"><script>alert(1)</script>'],
    ['mode', 'recoverEmail'],
  ]) {
    const changed = new URL(url)
    changed.searchParams.set(name, value)
    const answer = await open(changed, { newPassword: 'a-new-password' })
    assert.equal(answer.status, 400, `${name}=${value}`)
    assert.match(answer.text, /This link does not work/)
    assert.doesNotMatch(answer.text, /<script|evil/)
  }
  assert.equal((await lab.signIn(EMAIL, 'lab-ada')).status, 200, 'the password is the old one')
  for (const path of ['/__/auth/handler', '/__/firebase/init.json', '/'])
    assert.equal((await lab.ask(AUTH_DOMAIN, path, { method: 'GET' })).status, 404, path)
})

test("the app's own web key is the only one; the service account key is readable where the app's server looks", async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firebase-app-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const accountFile = join(dir, 'app', 'service-account.json')
  const lab = await startRig(t, { webKey: WEB_KEY, accountFile })
  assert.equal(lab.apiKey, WEB_KEY)
  const other = await lab.call('signUp', {}, { key: `?key=AIza${'x'.repeat(35)}` })
  assert.match(other.body.error.message, /^API key not valid/)

  assert.equal(statSync(accountFile).mode & 0o777, 0o644)
  assert.deepEqual(JSON.parse(readFileSync(accountFile, 'utf8')), lab.account)
})

/** The lab's stand-in for Google's own sign-in: it says what it was asked. */
async function startGoogleStandIn(t) {
  const asked = []
  const server = http.createServer(async (req, res) => {
    let body = ''
    for await (const chunk of req) body += chunk
    asked.push(`${req.method} ${req.headers.host}${req.url} ${body}`.trim())
    res.writeHead(401, { 'content-type': 'text/plain', 'x-from': 'stand-in' }).end('from Google')
  })
  const port = await listening(server)
  t.after(() => {
    server.close()
    server.closeAllConnections()
  })
  return { asked, address: { host: '127.0.0.1', port } }
}

test("at the shared hosts the service answers its own and hands on the rest as it came, to the lab's stand-in for Google", async t => {
  const google = await startGoogleStandIn(t)
  const lab = await startRig(t, { googleStandIn: google.address })
  const own = [
    ['www.googleapis.com', '/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'],
    [
      'www.googleapis.com',
      `/identitytoolkit/v3/relyingparty/getProjectConfig?key=${lab.apiKey}`,
    ],
  ]
  for (const [host, path] of own)
    assert.equal((await lab.ask(host, path, { method: 'GET' })).status, 200, path)
  assert.equal((await lab.accessToken()).status, 200, "the lab's service account")
  const forged = await lab.accessToken({}, OTHER_KEY)
  assert.deepEqual([forged.status, forged.body.error], [400, 'invalid_grant'])
  assert.deepEqual(google.asked, [])

  const code = 'grant_type=authorization_code&code=x'
  const foreign = jwtOf({}, { iss: 'someone@else.iam.gserviceaccount.com' }, OTHER_KEY)
  const theirs = [
    ['GET', 'www.googleapis.com', '/oauth2/v3/certs', ''],
    ['GET', 'www.googleapis.com', '/oauth2/v3/userinfo?a=%2F', ''],
    ['DELETE', 'www.googleapis.com', '/oauth2/v3/anything', ''],
    ['OPTIONS', 'www.googleapis.com', '/oauth2/v3/userinfo', ''],
    ['POST', 'oauth2.googleapis.com', '/token', code],
    ['POST', 'oauth2.googleapis.com', '/token', `assertion=${foreign}`],
    ['GET', 'oauth2.googleapis.com', '/tokeninfo?id_token=x', ''],
  ]
  for (const [method, host, path, body] of theirs) {
    const answer = await lab.ask(host, path, { method, body })
    assert.deepEqual(
      [answer.status, answer.text, answer.headers['x-from']],
      [401, 'from Google', 'stand-in'],
      path,
    )
    assert.equal(google.asked.pop(), `${method} ${host}${path} ${body}`.trim())
  }
  // Its own hosts are never handed on.
  assert.equal(
    (await lab.ask('identitytoolkit.googleapis.com', '/v1/nothing', { method: 'GET' })).status,
    404,
  )
  assert.deepEqual(google.asked, [])
  assert.doesNotMatch(lab.log.join('\n'), /code=x|assertion/)
})

test('without a stand-in for Google the service answers for all of them; one that is off is an error, not a yes', async t => {
  const alone = await startRig(t)
  assert.equal(
    (await alone.ask('www.googleapis.com', '/oauth2/v3/certs', { method: 'GET' })).status,
    404,
  )
  const lab = await startRig(t, { googleStandIn: { host: '127.0.0.1', port: 1 } })
  assert.equal(
    (await lab.ask('www.googleapis.com', '/oauth2/v3/certs', { method: 'GET' })).status,
    500,
  )
})
