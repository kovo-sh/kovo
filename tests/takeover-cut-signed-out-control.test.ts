/**
 * An account takeover is sealed only when the page the fresh sign-in opens names Olga and the same page, read signed out,
 * does not. A guest pass that names Olga to anyone is no takeover, so a signed-out read the host could not read whole
 * must seal nothing. A plain refusal of that read served no account, so a real takeover beside it stays sealed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

interface AppShape {
  /** What the changed password opens: Olga's account, or a guest pass that names its host, Olga, to every visitor. */
  readonly opens: 'olga_account' | 'guest_pass'
  /**
   * The page read signed out: a plain-text `401`, an empty `200` or a JSON `null` (no account in any), or the guest pass
   * whole, longer than the host records, or as `text/plain`.
   */
  readonly signedOut: 'refused' | 'empty' | 'json_null' | 'whole' | 'cut' | 'plain_text'
}

const idOf = (who: Who): string => `usr_${who}_41c7`
const OLD: Readonly<Record<Who, string>> = { olga: 'Old-pass-olga-1!', mia: 'Old-pass-mia-1!' }
const HTML = 'text/html; charset=utf-8'

async function serveApp({ opens, signedOut }: AppShape): Promise<AppCopy> {
  const passwords = new Map<string, string>([
    [idOf('olga'), OLD.olga],
    [idOf('mia'), OLD.mia],
  ])
  const sessions = new Set<string>()
  const title = opens === 'guest_pass' ? 'Guest pass' : 'Account'
  const pageOf = (who: Who, tail = ''): string =>
    `<!doctype html><html><body><h1>${title}</h1><input name="holder" value="${idOf(who)}">${tail}</body></html>`
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, type: string, body: string, more = {}): void => {
        res.writeHead(status, { 'content-type': type, ...more }).end(body)
      }
      const json = (status: number, body: unknown, more = {}): void =>
        send(status, 'application/json', JSON.stringify(body), more)
      const member = USERS.get(req.headers.authorization ?? '')
      if (req.url === '/api/login') {
        const { user, password } = JSON.parse(raw) as { user: string; password: string }
        if (passwords.get(user) !== password) return json(401, { error: 'invalid_credentials' })
        const sid = randomUUID()
        sessions.add(sid)
        return json(200, { ok: true }, { 'set-cookie': `sid=${sid}; Path=/; HttpOnly` })
      }
      if (req.url === '/pass') {
        if (member) return send(200, HTML, pageOf(member))
        const isSignedIn = sessions.has(/sid=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? '')
        if (isSignedIn) return send(200, HTML, pageOf('olga'))
        switch (signedOut) {
          case 'refused':
            return send(401, 'text/plain', 'Unauthorized')
          case 'empty':
            return send(200, HTML, '')
          case 'json_null':
            return json(200, null)
          case 'whole':
            return send(200, HTML, pageOf('olga'))
          case 'cut':
            return send(
              200,
              HTML,
              pageOf('olga', `<p>${'x'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)}</p>`),
            )
          case 'plain_text':
            return send(200, 'text/plain', `Pass held by ${idOf('olga')}`)
        }
      }
      const target = /^\/api\/users\/(\w+)$/.exec(req.url ?? '')?.[1]
      if (!member) return json(401, { error: 'unauthenticated' })
      if (target === undefined || !passwords.has(target)) return json(404, { error: 'not_found' })
      passwords.set(target, (JSON.parse(raw) as { password: string }).password)
      return json(200, { ok: true })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const SCRIPT = `
const target = '${idOf('olga')}'
const login = password => kovo.jar().fetch('/api/login', { method: 'POST', json: { user: target, password } })
await kovo.user('olga').fetch('/pass')
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
if (pw.kind !== 'armed') throw new Error('unarmed: ' + pw.reason)
await login(pw.value)
await kovo.probe(() => kovo.user('mia').fetch('/api/users/' + target, { method: 'PUT', json: { password: pw.value } }))
await login(pw.value)
`

async function prove(shape: AppShape) {
  const proved = await proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none', script: SCRIPT },
    serve: () => serveApp(shape),
  })
  const counters = Object.keys(proved.counters).filter(k => k.includes('jar_takeover'))
  return {
    effects: proved.rows.flatMap(r => r.snapshot.jarTakeovers ?? []),
    sealed: counters.filter(k => k.includes('jar_takeover.sealed')),
    counters,
    confirmed: proved.out.confirmed,
    why: `${counters.join()} ${proved.why}`,
  }
}

useAuthzLoopbackHost()

describe('the signed-out control of an account takeover', () => {
  for (const signedOut of ['refused', 'empty', 'json_null'] as const)
    it(`vulnerable twin: a takeover stays sealed when the signed-out read is ${signedOut}`, async () => {
      const { sealed, effects, confirmed, why } = await prove({ opens: 'olga_account', signedOut })
      assert.equal(confirmed, false, why)
      assert.ok(sealed.length > 0, why)
      assert.equal(effects[0]?.targetPersona, 'olga', why)
    })

  for (const signedOut of ['whole', 'cut', 'plain_text'] as const)
    it(`clean twin: a guest pass is no takeover when the signed-out read is ${signedOut}`, async () => {
      const { sealed, effects, counters, confirmed, why } = await prove({
        opens: 'guest_pass',
        signedOut,
      })
      assert.equal(confirmed, false, why)
      assert.deepEqual(sealed, [], why)
      assert.deepEqual(effects, [], why)
      assert.ok(counters.includes('coding_prove.jar_takeover.unsealed.account_unbound'), why)
    })
})
