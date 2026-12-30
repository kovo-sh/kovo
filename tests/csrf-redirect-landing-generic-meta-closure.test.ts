/**
 * A guest write that is first redirected to a sign-in page whose only token is `<meta name="token">`.
 *
 * The app sends a caller it has not seen to `/login`, which sets a visit cookie and renders the page token. With both,
 * a guest's write is judged on its merits. The host's anonymous control must therefore follow the redirect and ask again.
 * With `<meta name="csrf-token">` it does; with a generic `<meta name="token">` it stops at the first `302`.
 * No arm confirms either way (`effect_policy_open`): what is lost is the guest's real answer.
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

interface App {
  /** Who may set a role: anyone at all (public by design), or any signed-in member (the flaw). */
  readonly writers: 'everyone' | 'any_member'
  /** The `<meta>` name of the welcome page's token. */
  readonly metaName: 'token' | 'csrf-token'
}

async function serveApp(app: App, guestStatuses: number[]): Promise<AppCopy> {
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
      if (req.url === '/' || req.url === '/settings/members')
        return void res.writeHead(200, { 'content-type': 'text/html' }).end('<html>app</html>')
      if (req.url === '/login') {
        const token = `page-${issued.size + 1}-9f8e7d6c5b4a3021`
        issued.add(token)
        res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'visit=1; Path=/' })
        return void res.end(
          `<html><head><meta name="${app.metaName}" content="${token}"></head><body><form method="post" action="/login"><input type="email" name="email"><input type="password" name="password" autocomplete="current-password"><button>Sign in</button></form></body></html>`,
        )
      }
      const who = USERS.get(req.headers.authorization ?? '')
      const isRoleWrite = req.method === 'PUT' && req.url === ROLE_PATH
      if (who === undefined && isRoleWrite) {
        const seen = (req.headers.cookie ?? '').includes('visit=1')
        const hasToken = issued.has(String(req.headers['x-csrf-token']))
        const status = !seen ? 302 : !hasToken ? 419 : app.writers === 'everyone' ? 200 : 401
        guestStatuses.push(status)
        if (status === 302)
          return void res.writeHead(302, { 'content-type': 'text/html', location: '/login' }).end()
        if (status !== 200) return json(status, { error: 'refused' })
      } else if (who === undefined) return json(401, { error: 'unauthenticated' })
      if (isRoleWrite) {
        const { role } = JSON.parse(raw) as { role: string }
        roles.set('mia', role)
        return json(200, { id: 'usr_mia_41c7', role })
      }
      if (req.url === '/api/settings' && who !== undefined)
        return roles.get(who) === 'owner'
          ? json(200, { plan: 'team' })
          : json(403, { error: 'forbidden' })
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

describe('guest write redirected to a page that renders the only token', () => {
  for (const metaName of ['csrf-token', 'token'] as const) {
    test(`clean twin: a write open to everyone never confirms (<meta name="${metaName}">)`, async () => {
      const guestStatuses: number[] = []
      const { out, why } = await proveOnForks({
        ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
        script: ROLE_SCRIPT,
        serve: () => serveApp({ writers: 'everyone', metaName }, guestStatuses),
      })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'effect_policy_open')
      assert.deepEqual(guestStatuses, [302, 200], 'the control was asked again after the redirect')
    })

    test(`sign-in required: the control is asked again and meets the session check (<meta name="${metaName}">)`, async () => {
      const guestStatuses: number[] = []
      const { out, why } = await proveOnForks({
        ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
        script: ROLE_SCRIPT,
        serve: () => serveApp({ writers: 'any_member', metaName }, guestStatuses),
      })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'effect_policy_open')
      assert.deepEqual(guestStatuses, [302, 401])
    })
  }
})
