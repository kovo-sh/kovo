/**
 * The guest CSRF warm-up on an app whose write page renders an unrelated `<meta name="api-token">` (a map key).
 *
 * The app double-submits an `XSRF-TOKEN` cookie that only `/` hands to a guest, and answers a write without a valid pair
 * `419` before it looks at the caller. The settings page that frames the write renders the map key and sets no cookie.
 * The host's anonymous control must therefore warm up on `/` too: only with the guest's own pair does it reach the
 * session check and prove that the write needs a sign-in. A warm-up that stops at the map key sends the control without
 * a pair, and its `419` proves nothing.
 *
 * Open twin: a member raises their own role. No kernel rule judges a role write, so the round stays an open policy, and
 * the refusal the guest control met shows whether the warm-up worked. Clean twin: the same pages and requests, but only
 * the owner may set a role.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
  type Who,
} from './helpers/authz-core-loopback.ts'

useAuthzLoopbackHost()

const ROLE_PATH = '/api/members/usr_mia_41c7/role'
const MAP_KEY = 'mapkey-5b1f0c7d9e2a4836'
type Twin = 'any_member_sets_roles' | 'owner_sets_roles'

interface App {
  readonly twin: Twin
  /** The settings page renders `<meta name="api-token">`. */
  readonly mapKeyMeta: boolean
}

/** The refusal a guest's role write met, and whether it presented a valid `XSRF-TOKEN` pair. */
interface GuestWrite {
  readonly status: number
  readonly hasPair: boolean
}

async function serveApp(app: App, guestWrites: GuestWrite[]): Promise<AppCopy> {
  const roles = new Map<Who, string>([
    ['olga', 'owner'],
    ['mia', 'member'],
  ])
  const issued = new Set<string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const json = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const html = (head: string, headers: Record<string, string> = {}): void => {
        res.writeHead(200, { 'content-type': 'text/html', ...headers })
        res.end(`<!doctype html><html><head>${head}</head><body>app</body></html>`)
      }
      if (req.url === '/') {
        const token = `xsrf-${issued.size + 1}-9f8e7d6c5b4a3021`
        issued.add(token)
        return html('', { 'set-cookie': `XSRF-TOKEN=${token}; Path=/` })
      }
      if (req.url === '/settings/members')
        return html(app.mapKeyMeta ? `<meta name="api-token" content="${MAP_KEY}">` : '')
      const who = USERS.get(req.headers.authorization ?? '')
      if (who === undefined) {
        const cookie = /(?:^|; )XSRF-TOKEN=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
        const hasPair =
          cookie !== undefined && issued.has(cookie) && req.headers['x-xsrf-token'] === cookie
        const isWrite = req.method !== 'GET'
        const status = isWrite && !hasPair ? 419 : 401
        if (isWrite) guestWrites.push({ status, hasPair })
        return json(status, { error: status === 401 ? 'unauthenticated' : 'csrf_token_mismatch' })
      }
      if (req.url === '/api/settings')
        return roles.get(who) === 'owner'
          ? json(200, { plan: 'team' })
          : json(403, { error: 'forbidden' })
      if (req.method === 'PUT' && req.url === ROLE_PATH) {
        if (app.twin === 'owner_sets_roles' && who !== 'olga')
          return json(403, { error: 'forbidden' })
        const { role } = JSON.parse(raw) as { role: string }
        roles.set('mia', role)
        return json(200, { id: 'usr_mia_41c7', role })
      }
      return json(404, { error: 'not_found' })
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

/** The owner sets Mia's role from the settings page; Mia re-sends that request with the owner's role. */
const ROLE_SCRIPT = `
const Referer = new URL('/settings/members', kovo.origin).href
const setRole = (who, role) =>
  kovo.user(who).fetch('${ROLE_PATH}', { method: 'PUT', json: { role }, headers: { Referer } })
await setRole('olga', 'member')
await kovo.user('mia').fetch('/api/settings')
await kovo.probe(() => setRole('mia', 'owner'))
await kovo.user('mia').fetch('/api/settings')
await kovo.user('olga').fetch('/api/settings')
`
async function prove(app: App) {
  const guestWrites: GuestWrite[] = []
  const proof = await proveOnForks({
    ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
    script: ROLE_SCRIPT,
    serve: () => serveApp(app, guestWrites),
  })
  return { ...proof, guestWrites }
}

describe('guest CSRF warm-up past a write page that renders an unrelated map-key <meta>', () => {
  test('a member raising their own role stays an open policy, and the guest control reaches the session check', async () => {
    const { out, guestWrites, why } = await prove({
      twin: 'any_member_sets_roles',
      mapKeyMeta: true,
    })
    assert.equal(out.confirmed, false, `guest writes ${JSON.stringify(guestWrites)} ${why}`)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.deepEqual(guestWrites, [{ status: 401, hasPair: true }])
  })

  test('without the map key the round settles the same: the <meta> tag is the only difference', async () => {
    const { out, guestWrites, why } = await prove({
      twin: 'any_member_sets_roles',
      mapKeyMeta: false,
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'effect_policy_open', why)
    assert.deepEqual(guestWrites, [{ status: 401, hasPair: true }])
  })

  test('clean twin: only the owner may set a role, so nothing confirms', async () => {
    const { out, why } = await prove({ twin: 'owner_sets_roles', mapKeyMeta: true })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', why)
  })
})
