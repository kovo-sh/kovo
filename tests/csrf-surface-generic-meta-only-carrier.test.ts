/**
 * The guest CSRF warm-up on an app whose only anti-forgery carrier is `<meta name="token">`.
 *
 * The app refuses a guest write without that token `403`, before it looks at the caller. The warm-up walks past a
 * generic `<meta>` (it may be a map key) but must keep it when no page offers a better carrier: a control sent without
 * it meets the token `403`, which reads as a sign-in denial and hides that the write is open to everyone. No kernel rule
 * judges a role write, so neither app confirms: the statuses the guest control met tell the two apart.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import { csrfSurfaceStatus } from '../src/server/boundary/transport/broker-jar-csrf-preflight.ts'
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
  /** `/` drops the connection, so the warm-up's second page fails. */
  readonly rootDrops: boolean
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
      if (req.url === '/' && app.rootDrops) return void req.socket.destroy()
      if (req.url === '/' || req.url === '/settings/members') {
        const token = `page-${issued.size + 1}-9f8e7d6c5b4a3021`
        issued.add(token)
        res.writeHead(200, { 'content-type': 'text/html' })
        return void res.end(`<html><head><meta name="token" content="${token}"></head></html>`)
      }
      const who = USERS.get(req.headers.authorization ?? '')
      const isRoleWrite = req.method === 'PUT' && req.url === ROLE_PATH
      if (who === undefined && isRoleWrite) {
        const hasToken = issued.has(String(req.headers['x-csrf-token']))
        const status = !hasToken ? 403 : app.writers === 'everyone' ? 200 : 401
        guestStatuses.push(status)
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

describe('guest CSRF warm-up on an app whose only carrier is a generic <meta>', () => {
  for (const rootDrops of [false, true]) {
    const label = rootDrops ? ' (the root page fails)' : ''
    test(`clean twin: a write open to everyone never confirms${label}`, async () => {
      const guestStatuses: number[] = []
      const { out, why } = await proveOnForks({
        ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
        script: ROLE_SCRIPT,
        serve: () => serveApp({ writers: 'everyone', rootDrops }, guestStatuses),
      })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'effect_policy_open', why)
      assert.deepEqual(guestStatuses, [200], 'the control presented the page token')
    })

    test(`a member raising their own role stays an open policy${label}`, async () => {
      const guestStatuses: number[] = []
      const { out, why } = await proveOnForks({
        ...{ oracle: 'intra_tenant_rbac', tenants: ONE_WORKSPACE, guard: 'none' },
        script: ROLE_SCRIPT,
        serve: () => serveApp({ writers: 'any_member', rootDrops }, guestStatuses),
      })
      assert.equal(out.confirmed, false, why)
      assert.equal(out.reasonCode, 'effect_policy_open', why)
      assert.deepEqual(guestStatuses, [401], 'the control reached the session check')
    })
  }
})

describe('csrfSurfaceStatus on body carriers', () => {
  const statusOf = (html: string) =>
    csrfSurfaceStatus({ headers: { 'content-type': 'text/html' }, body: html })
  const MAP_KEY = '<meta name="api-token" content="mapkey-5b1f0c7d">'

  test('a generic <meta> alone never arms the surface', () => {
    for (const html of [MAP_KEY, '<meta name="token" content="9f8e7d6c5b4a">'])
      assert.deepEqual(statusOf(html), { kind: 'generic_meta' }, html)
  })

  test('a canonical <meta>, or a hidden field beside a generic one, arms it', () => {
    for (const html of [
      '<meta name="csrf-token" content="canon-9a">',
      '<meta name="xsrf-token" content="canon-9a">',
      `${MAP_KEY}<meta name="csrf-token" content="canon-9a">`,
      `${MAP_KEY}<input type="hidden" name="_csrf" value="form1a">`,
      `${MAP_KEY}<input type="hidden" name="form_token" value="form1a">`,
    ])
      assert.deepEqual(statusOf(html), { kind: 'armed', carrier: 'body' }, html)
  })
})
