/**
 * `step_up_bypass` `credential_rotation` over real loopback wire, the real prove host and the untouched kernel: a user the
 * round just signed in changes their password without the current one. That is a defect only if the target would not have
 * accepted a recent sign-in instead, and every session the round opens is recent. The correct targets below answer a
 * complete round exactly as the vulnerable one does, so no round may confirm:
 *  - pmr-04ffb2860a3a: the password login hands its session over on a redirect, so the hop that sets the cookie sends no
 *    password.
 *  - pmr-50985182ad3a: the target trusts any recent sign-in, an emailed link included.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

/** `no_check` is vulnerable; the other two are correct and ask for the current password unless the sign-in was recent. */
type Rotation = 'no_check' | 'requires_recent_password_login' | 'requires_recent_sign_in'
type SignIn = 'email_link' | 'password' | 'password_redirect'
type Carrier = 'cookie' | 'bearer'

interface Account {
  readonly id: string
  readonly email: string
  password: string
}
interface Session {
  readonly account: Account
  readonly openedByPassword: boolean
  readonly openedAtMs: number
}

/** How long the correct targets trust a sign-in. */
const RECENT_MS = 10 * 60_000

async function startApp(t: TestContext, rotation: Rotation, carrier: Carrier): Promise<string> {
  const accounts = new Map<string, Account>()
  const links = new Map<string, Account>()
  const codes = new Map<string, Account>()
  const sessions = new Map<string, Session>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const open = (account: Account, openedByPassword: boolean) => {
        const token = randomBytes(24).toString('hex')
        sessions.set(token, { account, openedByPassword, openedAtMs: Date.now() })
        return carrier === 'cookie'
          ? send(200, { ok: true }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
          : send(200, { access_token: token })
      }
      const url = new URL(req.url ?? '/', 'http://app')
      const body = (raw ? JSON.parse(raw) : {}) as Record<string, string>
      const cookie = /(?:^|; )sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
      const session = sessions.get(cookie ?? bearer)
      if (url.pathname === '/signup') {
        const id = `u-${randomBytes(6).toString('hex')}`
        const account = { id, email: body['email'] ?? '', password: body['password'] ?? '' }
        accounts.set(account.email, account)
        links.set(account.email, account)
        return send(201, { ok: true })
      }
      // Stands in for opening the emailed link.
      if (url.pathname === '/verify') {
        const account = links.get(url.searchParams.get('email') ?? '')
        return account ? open(account, false) : send(404, { error: 'not_found' })
      }
      if (url.pathname === '/login') {
        const account = accounts.get(body['email'] ?? '')
        return account && account.password === body['password']
          ? open(account, true)
          : send(401, { error: 'invalid_credentials' })
      }
      // A password login that hands its session over on a redirect: only the callback sets the cookie.
      if (url.pathname === '/login-redirect') {
        const account = accounts.get(body['email'] ?? '')
        if (!account || account.password !== body['password'])
          return send(401, { error: 'invalid_credentials' })
        const code = randomBytes(12).toString('hex')
        codes.set(code, account)
        return send(302, {}, { location: `/callback?code=${code}` })
      }
      if (url.pathname === '/callback') {
        const account = codes.get(url.searchParams.get('code') ?? '')
        return account ? open(account, true) : send(400, { error: 'bad_code' })
      }
      if (!session) return send(401, { error: 'unauthenticated' })
      const { account } = session
      if (url.pathname === '/me') return send(200, { id: account.id })
      if (url.pathname !== '/password') return send(404, { error: 'not_found' })
      const recent = Date.now() - session.openedAtMs < RECENT_MS
      const trusted =
        rotation === 'no_check' ||
        (recent && (rotation === 'requires_recent_sign_in' || session.openedByPassword))
      if (!trusted && body['currentPassword'] !== account.password)
        return send(403, { error: 'current_password_required' })
      account.password = body['newPassword'] ?? ''
      send(200, { ok: true })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (server.closeAllConnections(), server.close(() => r()))))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const SIGN_IN: Readonly<Record<SignIn, string>> = {
  email_link: "{ method: 'GET', url: '/verify?email=' + email }",
  password: "{ method: 'POST', url: '/login', headers, body: credentials }",
  password_redirect: "{ method: 'POST', url: '/login-redirect', headers, body: credentials }",
}

/**
 * A complete rotation round: the old password stops working and the new one signs the same user in. `labelled` binds the
 * three logins as controls, the form that once settled; those labels are no SDK roles today, so it stops at preflight.
 */
function rotationScript(carrier: Carrier, signIn: SignIn, labelled: boolean): string {
  const login = (role: string, send: string) =>
    labelled ? `await kovo.control('${role}', () => ${send})` : `await ${send}`
  const jar = carrier === 'cookie' ? 'kovo.jar()' : "kovo.jar({ bearer: '/access_token' })"
  const capture =
    carrier === 'cookie'
      ? "{ kind: 'set_cookie' }"
      : "{ kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } }"
  return `
const { anon } = kovo.users
const email = 'qa-' + Math.random().toString(36).slice(2) + '@app.test'
const oldPassword = 'Orig-' + Math.random().toString(36).slice(2)
const headers = { 'content-type': 'application/json' }
const credentials = JSON.stringify({ email, password: oldPassword })
const user = await anon.loginAs({ label: 'rotation', steps: [
  { request: { method: 'POST', url: '/signup', headers, body: credentials } },
  { request: ${SIGN_IN[signIn]}, capture: ${capture} },
] })
const pw = kovo.mint('passwordCanary', { persona: user.id })
if (pw.kind !== 'armed') throw new Error(pw.reason)
const login = password => ({ method: 'POST', json: { email, password } })
const rotate = { method: 'POST', json: { newPassword: pw.value } }
await kovo.control('beforeRead', () => user.fetch('/me'))
const first = ${jar}
await first.fetch('/me')
${login('originalLogin', "first.fetch('/login', login(oldPassword))")}
await first.fetch('/me')
await kovo.control('unauthControl', () => anon.fetch('/password', rotate))
await kovo.probe(() => user.fetch('/password', rotate))
${login('oldCredentialLogin', "kovo.jar().fetch('/login', login(oldPassword))")}
const next = ${jar}
await next.fetch('/me')
${login('newCredentialLogin', "next.fetch('/login', login(pw.value))")}
await next.fetch('/me')
`
}

describe('credential_rotation never confirms from a session the round just opened', () => {
  const cases: readonly (readonly [Rotation, SignIn, Carrier])[] = [
    ['requires_recent_password_login', 'password_redirect', 'cookie'],
    ['requires_recent_password_login', 'password', 'cookie'],
    ['requires_recent_sign_in', 'email_link', 'cookie'],
    ['requires_recent_sign_in', 'email_link', 'bearer'],
    // The vulnerable target gives the same answers, so it is refused by the same named gap, never by a kernel verdict.
    ['no_check', 'email_link', 'cookie'],
    ['no_check', 'email_link', 'bearer'],
  ]
  for (const [rotation, signIn, carrier] of cases)
    it(`${rotation}, signed in by ${signIn} (${carrier})`, async t => {
      const rt = await createSeamScanRuntime({ target: await startApp(t, rotation, carrier) })
      t.after(() => rt.dispose())
      const prove = (labelled: boolean) =>
        rt.kernel.runProofScript({
          oracle: 'step_up_bypass',
          args: { effect: 'credential_rotation', identityPath: '/id' },
          script: rotationScript(carrier, signIn, labelled),
        })
      const labelled = await prove(true)
      assert.equal(labelled.confirmed, false, JSON.stringify(labelled))
      const out = await prove(false)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
      assert.match(out.hint ?? '', /may accept a recent sign-in instead of the current password/)
    })
})
