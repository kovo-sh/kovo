/**
 * The account takeover producer against a form login whose page issues each session a token of its own, end to end over
 * loopback copies of a small app, one per lab fork. Mia sets Olga's password and the host signs in with it, reading the
 * token on its own session each time. Each clean twin removes one fact and must seal nothing.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import {
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

interface AppShape {
  readonly setPassword: 'anyone_signed_in' | 'self_only' | 'accepted_but_ignored'
  /** The form field of the token: one the broker knows for a token, and one it takes for plain data. */
  readonly field: 'csrf_token' | 'ticket'
  /** The page serves its token to this many sessions, then a form without one. */
  readonly servings?: number
}

const idOf = (who: Who): string => `usr_${who}_41c7`
const OLD = { olga: 'Old-pass-olga-1!', mia: 'Old-pass-mia-1!' }

async function serveApp({ setPassword, field, servings }: AppShape): Promise<AppCopy> {
  const passwords = new Map<Who, string>([
    ['olga', OLD.olga],
    ['mia', OLD.mia],
  ])
  /** Each session's token, and who it is signed in as. */
  const tokens = new Map<string, string>()
  const sessions = new Map<string, Who>()
  let served = 0
  const whoIs = (id: string | null | undefined): Who | undefined =>
    (['olga', 'mia'] as const).find(w => idOf(w) === id)
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const cookieOf = (sid: string) => ({ 'set-cookie': `sid=${sid}; Path=/; HttpOnly` })
      const sid = /sid=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1] ?? ''
      const who = USERS.get(req.headers.authorization ?? '') ?? sessions.get(sid)
      const [, area, kind, id] = (req.url ?? '/').split('/')
      if (area === 'login' && req.method === 'GET') {
        const fresh = randomUUID()
        const token = `${randomUUID()}+/=`
        tokens.set(fresh, token)
        served += 1
        const input =
          served > (servings ?? Infinity)
            ? ''
            : `<input type="hidden" name="${field}" value="${token}">`
        res.writeHead(200, { 'content-type': 'text/html', ...cookieOf(fresh) })
        return res.end(
          '<!doctype html><form method="post" action="/login"><input type="hidden" name="utf8" value="&#x2713;">' +
            `${input}<input name="user"><input type="password" name="password"></form>`,
        )
      }
      if (area === 'login' && req.method === 'POST') {
        const form = new URLSearchParams(raw)
        if (!tokens.has(sid) || form.get(field) !== tokens.get(sid))
          return send(403, { error: 'bad_token' })
        const named = whoIs(form.get('user'))
        if (named === undefined || passwords.get(named) !== form.get('password'))
          return send(401, { error: 'invalid_credentials' })
        const next = randomUUID()
        sessions.set(next, named)
        return send(200, { ok: true }, cookieOf(next))
      }
      if (who === undefined) return send(401, { error: 'unauthenticated' })
      if (kind === 'me') return send(200, { user: { id: idOf(who) } })
      const target = whoIs(id)
      if (kind !== 'users' || target === undefined) return send(404, { error: 'not_found' })
      if (setPassword === 'self_only' && who !== target) return send(403, { error: 'forbidden' })
      const { password } = JSON.parse(raw) as { password: string }
      if (setPassword !== 'accepted_but_ignored') passwords.set(target, password)
      return send(200, { ok: true })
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

interface ScriptShape {
  readonly oldLogin?: true
  /** The login before the probe: as someone else, or with the token of no session of its own. */
  readonly loginBefore?: 'other_user' | 'page_unread'
  /** The script leaves the token to the broker. */
  readonly token?: 'left_out'
}

const scriptOf = (field: string, { oldLogin, loginBefore, token }: ScriptShape): string => `
const login = async (password, user = '${idOf('olga')}', isRead = true) => {
  const jar = kovo.jar()
  const page = isRead ? await (await jar.fetch('/login')).text() : ''
  const token = page.match(/name="${field}" value="([^"]*)"/)?.[1] ?? 'none'
  const form = { utf8: '\\u2713', ${token === 'left_out' ? '' : `'${field}': token, `}user, password }
  await jar.fetch('/login', { method: 'POST', form })
}
await kovo.user('olga').fetch('/api/me')
const pw = kovo.mint('passwordCanary', { persona: 'olga' })
if (pw.kind !== 'armed') throw new Error('unarmed: ' + pw.reason)
${oldLogin ? `await login('${OLD.olga}')` : ''}
await login(pw.value${loginBefore === 'other_user' ? `, '${idOf('mia')}'` : ''}${loginBefore === 'page_unread' ? ', undefined, false' : ''})
await kovo.probe(() =>
  kovo.user('mia').fetch('/api/users/${idOf('olga')}', { method: 'PUT', json: { password: pw.value } }))
await login(pw.value)
`

const EDGES = {
  cross_tenant: { oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES },
  same_tenant: { oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE },
} as const

async function prove(edge: keyof typeof EDGES, app: AppShape, script: ScriptShape = {}) {
  const proved = await proveOnForks({
    ...EDGES[edge],
    guard: 'none',
    serve: () => serveApp(app),
    script: scriptOf(app.field, script),
  })
  const takeovers = proved.rows.flatMap(r => r.snapshot.jarTakeovers ?? [])
  const counters = Object.keys(proved.counters).filter(k => k.includes('jar_takeover'))
  const why = `${counters.join()} ${proved.why}`
  assert.equal(proved.out.confirmed, false, why)
  return { ...proved, takeovers, counters, why }
}

useAuthzLoopbackHost()

describe('account takeover through a login form with a token per session', () => {
  for (const field of ['csrf_token', 'ticket'] as const) {
    const app = { setPassword: 'anyone_signed_in', field } as const

    it(`vulnerable twin: seals the takeover, the token sent as "${field}"`, async () => {
      const { out, takeovers, why } = await prove('same_tenant', app)
      assert.equal(out.reasonCode, 'effect_policy_open', why)
      assert.equal(takeovers[0]?.targetPersona, 'olga', why)
      assert.equal(takeovers[0]?.authMechanism, 'cookie', why)
    })

    it(`vulnerable twin: the old login, replayed with a fresh "${field}", shows whose account it was`, async () => {
      const { takeovers, why } = await prove('cross_tenant', app, { oldLogin: true })
      assert.equal(takeovers[0]?.incumbencyKind, 'incumbent_revoked', why)
    })

    it(`clean twin: the logins differ in the user as well as in "${field}"`, async () => {
      const { takeovers, counters, why } = await prove('same_tenant', app, {
        loginBefore: 'other_user',
      })
      assert.deepEqual(takeovers, [], why)
      assert.deepEqual(
        counters,
        ['coding_prove.jar_takeover.unsealed.login_before_write_missing'],
        why,
      )
    })

    it(`clean twin: the login before the write was refused for its "${field}", not its password`, async () => {
      const { takeovers, counters, why } = await prove('same_tenant', app, {
        loginBefore: 'page_unread',
      })
      assert.deepEqual(takeovers, [], why)
      assert.deepEqual(
        counters,
        ['coding_prove.jar_takeover.unsealed.login_before_write_missing'],
        why,
      )
    })

    it(`clean twin: only the user may set the password ("${field}")`, async () => {
      const { out, takeovers, counters, why } = await prove(
        'same_tenant',
        { ...app, setPassword: 'self_only' },
        { oldLogin: true },
      )
      assert.deepEqual([takeovers, counters], [[], []], why)
      assert.notEqual(out.reasonCode, 'effect_policy_open', why)
    })

    it(`clean twin: an accepted write that changed nothing ("${field}")`, async () => {
      const { takeovers, counters, why } = await prove('same_tenant', {
        ...app,
        setPassword: 'accepted_but_ignored',
      })
      assert.deepEqual(takeovers, [], why)
      assert.deepEqual(
        counters,
        ['coding_prove.jar_takeover.unsealed.login_after_write_missing'],
        why,
      )
    })
  }

  it('vulnerable twin: seals the takeover when the script leaves the token to the broker', async () => {
    const { takeovers, why } = await prove(
      'same_tenant',
      { setPassword: 'anyone_signed_in', field: 'csrf_token' },
      { token: 'left_out' },
    )
    assert.equal(takeovers[0]?.targetPersona, 'olga', why)
  })

  it('seals nothing when the page serves the host no token', async () => {
    const { takeovers, counters, why } = await prove('same_tenant', {
      ...{ setPassword: 'anyone_signed_in', field: 'ticket' },
      servings: 2,
    })
    assert.deepEqual(takeovers, [], why)
    assert.deepEqual(counters, ['coding_prove.jar_takeover.unsealed.login_token_unread'], why)
  })
})
