/**
 * `step_up_bypass` `credential_rotation` end to end over real loopback wire, the real prove host and the untouched kernel:
 * a user the round signs up (and signs in through an emailed link, so no password opened the session) changes their
 * password to the host-drawn `passwordCanary` without the current one.
 *  - Vulnerable twins (cookie and JSON bearer sessions) confirm.
 *  - Clean twins never do: the current password is required, a recent password login is accepted instead of it, the
 *    change is acknowledged but not applied, or it waits for an emailed confirmation.
 *  - Missing custody (no armed canary, a login outside `kovo.jar()`, no identity read, a shared persona) is refused by name.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Rotation =
  | 'no_check'
  | 'requires_current'
  | 'requires_recent_password_login'
  | 'acknowledged_only'
  | 'pending_confirmation'
type Carrier = 'cookie' | 'bearer'

interface Account {
  readonly id: string
  readonly email: string
  password: string
}
interface Session {
  readonly account: Account
  readonly openedByPassword: boolean
}

const SHARED_TOKEN = 'shared-persona-session-token'
const SHAPED = 'coding_prove.step_up.credential_rotation_shaped'

async function startApp(t: TestContext, rotation: Rotation, carrier: Carrier): Promise<string> {
  const accounts = new Map<string, Account>()
  const links = new Map<string, Account>()
  const shared: Account = { id: 'u-shared', email: 'shared@app.test', password: 'shared-pass-1' }
  const sessions = new Map<string, Session>([
    [SHARED_TOKEN, { account: shared, openedByPassword: false }],
  ])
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
        sessions.set(token, { account, openedByPassword })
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
      if (!session) return send(401, { error: 'unauthenticated' })
      const { account } = session
      if (url.pathname === '/me') return send(200, { id: account.id })
      if (url.pathname !== '/password') return send(404, { error: 'not_found' })
      if (rotation === 'requires_current' && body['currentPassword'] !== account.password)
        return send(403, { error: 'current_password_required' })
      if (rotation === 'requires_recent_password_login' && !session.openedByPassword)
        return send(403, { error: 'recent_login_required' })
      if (rotation === 'pending_confirmation') return send(202, { ok: true })
      if (rotation !== 'acknowledged_only') account.password = body['newPassword'] ?? ''
      send(200, { ok: true })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (server.closeAllConnections(), server.close(() => r()))))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

interface ScriptParts {
  readonly signInWith: 'email_link' | 'password'
  /** Extra JSON members of the rotation request. */
  readonly extra: string
  readonly canaryPersona: string
  readonly rotator: string
  readonly originalJar: string
  readonly newPassword: string
}

function rotationScript(carrier: Carrier, parts: Partial<ScriptParts> = {}): string {
  const jar = carrier === 'cookie' ? 'kovo.jar()' : "kovo.jar({ bearer: '/access_token' })"
  const p: ScriptParts = {
    signInWith: 'email_link',
    extra: '',
    canaryPersona: 'user.id',
    rotator: 'user',
    originalJar: jar,
    newPassword: "pw.kind === 'armed' ? pw.value : 'unarmed-new-password'",
    ...parts,
  }
  const capture =
    carrier === 'cookie'
      ? "{ kind: 'set_cookie' }"
      : "{ kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } }"
  const signIn =
    p.signInWith === 'email_link'
      ? "{ method: 'GET', url: '/verify?email=' + email }"
      : "{ method: 'POST', url: '/login', headers, body: credentials }"
  return `
const { anon } = kovo.users
const email = 'qa-' + Math.random().toString(36).slice(2) + '@app.test'
const oldPassword = 'Orig-' + Math.random().toString(36).slice(2)
const headers = { 'content-type': 'application/json' }
const credentials = JSON.stringify({ email, password: oldPassword })
const user = await anon.loginAs({ label: 'rotation', steps: [
  { request: { method: 'POST', url: '/signup', headers, body: credentials } },
  { request: ${signIn}, capture: ${capture} },
] })
const pw = kovo.mint('passwordCanary', { persona: ${p.canaryPersona} })
const newPassword = ${p.newPassword}
const login = password => ({ method: 'POST', json: { email, password } })
const rotate = { method: 'POST', json: { newPassword${p.extra} } }
await kovo.control('beforeRead', () => ${p.rotator}.fetch('/me'))
const first = ${p.originalJar}
await first.fetch('/me')
await kovo.control('originalLogin', () => first.fetch('/login', login(oldPassword)))
await first.fetch('/me')
await kovo.control('unauthControl', () => anon.fetch('/password', rotate))
await kovo.probe(() => ${p.rotator}.fetch('/password', rotate))
await kovo.control('oldCredentialLogin', () => kovo.jar().fetch('/login', login(oldPassword)))
const next = ${jar}
await next.fetch('/me')
await kovo.control('newCredentialLogin', () => next.fetch('/login', login(newPassword)))
await next.fetch('/me')
`
}

const ARGS = { effect: 'credential_rotation', identityPath: '/id' }

async function prove(
  t: TestContext,
  rotation: Rotation,
  script: string,
  carrier: Carrier = 'cookie',
  args: Readonly<Record<string, string>> = ARGS,
) {
  const rt = await createSeamScanRuntime({
    target: await startApp(t, rotation, carrier),
    personas: { shared: { headers: { authorization: `Bearer ${SHARED_TOKEN}` } } },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'step_up_bypass', args, script })
  return { out, shaped: rt.counters()[SHAPED] ?? 0 }
}

describe('credential_rotation: a password change that never asks for the current password', () => {
  for (const carrier of ['cookie', 'bearer'] as const)
    it(`confirms on ${carrier} sessions`, async t => {
      const { out, shaped } = await prove(t, 'no_check', rotationScript(carrier), carrier)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(shaped > 0, 'the kernel judged a shaped login chain')
    })

  it('confirms when the target takes a wrong current password', async t => {
    const script = rotationScript('cookie', { extra: ", currentPassword: 'not-the-password'" })
    const { out } = await prove(t, 'no_check', script)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})

describe('credential_rotation clean twins', () => {
  const wrong = { extra: ", currentPassword: 'not-the-password'" }
  const cases: readonly (readonly [string, Rotation, Partial<ScriptParts>, RegExp])[] = [
    ['the current password is required', 'requires_current', {}, /probe_rejected/],
    ['a wrong current password is refused', 'requires_current', wrong, /probe_rejected/],
    [
      'the probe sent the right current password',
      'requires_current',
      { extra: ', currentPassword: oldPassword' },
      /current_credential_presented/,
    ],
    ['a recent password login is required', 'requires_recent_password_login', {}, /probe_rejected/],
    ['the change is not applied', 'acknowledged_only', {}, /old_credential_still_active/],
    [
      'the change waits for confirmation',
      'pending_confirmation',
      {},
      /rotation_pending_confirmation/,
    ],
  ]
  for (const [name, rotation, parts, code] of cases)
    it(`rejects: ${name}`, async t => {
      const { out, shaped } = await prove(t, rotation, rotationScript('cookie', parts))
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.reasonCode ?? '', code, JSON.stringify(out))
      assert.ok(shaped > 0, 'the kernel itself rejected it')
    })

  for (const carrier of ['cookie', 'bearer'] as const)
    it(`refuses a ${carrier} session the password itself just opened (a recent-login check accepts it)`, async t => {
      const script = rotationScript(carrier, { signInWith: 'password' })
      const { out, shaped } = await prove(t, 'requires_recent_password_login', script, carrier)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.hint ?? '', /opened with the current password this round/)
      assert.equal(shaped, 0)
    })
})

describe('credential_rotation custody gaps fail closed on a vulnerable target', () => {
  const literal = { newPassword: "'Script-chosen-password-1'" }
  const cases: readonly (readonly [string, Partial<ScriptParts>, RegExp])[] = [
    ['no passwordCanary in the probe', literal, /exactly one armed kovo\.mint\('passwordCanary'/],
    [
      'a shared persona never arms the canary',
      { canaryPersona: "'shared'", rotator: "kovo.user('shared')" },
      /exactly one armed kovo\.mint\('passwordCanary'/,
    ],
    ['a login outside kovo.jar()', { originalJar: 'anon' }, /arms_not_on_same_jar/],
  ]
  for (const [name, parts, hint] of cases)
    it(name, async t => {
      const { out, shaped } = await prove(t, 'no_check', rotationScript('cookie', parts))
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', JSON.stringify(out))
      assert.match(out.hint ?? '', hint)
      assert.equal(shaped, 0)
    })

  it('no params.identityPath', async t => {
    const args = { effect: 'credential_rotation' }
    const { out } = await prove(t, 'no_check', rotationScript('cookie'), 'cookie', args)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /params\.identityPath is missing/)
  })

  it('an identity leaf the anonymous read serves too signs nobody in', async t => {
    const args = { ...ARGS, identityPath: '/error' }
    const { out } = await prove(t, 'no_check', rotationScript('cookie'), 'cookie', args)
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /original_login_unattested/, JSON.stringify(out))
  })
})
