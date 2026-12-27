/**
 * P47 over the production in-process seam and a real 127.0.0.1 app (no internal mocks): a member `DELETE` answered by a
 * bodyless `204` whose anonymous control is a `text/html` `302`. The host follows that redirect on a credential-free jar
 * BEFORE the probe. No arm shows the member refused the delete, so whatever the landing is, a served delete is an open
 * policy (`AKS-M5-PLAIN-RBAC: a`) and never a confirmation:
 *   - unguarded: the member delete is a Tier 2 lead;
 *   - clean twins: a public landing, a sign-on interstitial, an off-origin (unfollowed) redirect, a delete the anonymous
 *     caller is served after the landing, and a guarded member delete.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const page = (body: string): string =>
  `<!DOCTYPE html><html><head><title>App</title></head><body>${body}</body></html>`
const loginForm = (token: string): string =>
  `<form method="post" action="/login">${token}<label>Email<input type="email" name="email"></label>` +
  '<label>Password<input type="password" name="password" autocomplete="current-password"></label>' +
  '<button>Continue</button></form>'

interface App {
  /** Where an anonymous `DELETE` is redirected. */
  readonly location: string
  readonly landing: string
  /** Once an anonymous `DELETE` bounced, the landing sets a visit cookie; an anonymous `DELETE` carrying it is served. */
  readonly servesVisitors: boolean
  readonly memberMayDelete: boolean
}
const VULNERABLE: App = {
  location: '/login',
  landing: page(`<main>${loginForm('')}</main>`),
  servesVisitors: false,
  memberMayDelete: true,
}

const basic = (email: string): string => `Basic ${Buffer.from(`${email}:pw`).toString('base64')}`
const USERS = new Map([
  [basic('boss@example.test'), { id: 'usr-boss-1', email: 'boss@example.test', role: 'manager' }],
  [basic('member@example.test'), { id: 'usr-mem-2', email: 'member@example.test', role: 'member' }],
])

let host: SeamScanSharedHost
let origin = ''
let app = VULNERABLE
let deleteBounced = false
const items = new Map<string, { id: string; title: string }>()
/** `<role> <METHOD> <path, ids folded> <status>` in arrival order. */
const seen: string[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const seg = (req.url ?? '/').split('/').filter(Boolean)
    const send = (status: number, type: string, body: string, headers = {}): void => {
      const path = seg.length > 2 ? `/${seg[0]}/${seg[1]}/:id` : req.url
      seen.push(`${who?.role ?? 'anon'} ${req.method} ${path} ${status}`)
      res.writeHead(status, { ...(type === '' ? {} : { 'content-type': type }), ...headers })
      res.end(body)
    }
    const json = (status: number, body: unknown): void =>
      send(status, 'application/json', JSON.stringify(body))
    if (req.url === '/login')
      return send(
        200,
        'text/html; charset=utf-8',
        app.landing,
        app.servesVisitors && deleteBounced ? { 'set-cookie': 'visit=1; Path=/' } : {},
      )
    const visitor = app.servesVisitors && (req.headers.cookie ?? '').includes('visit=1')
    if (!who && !(visitor && req.method === 'DELETE')) {
      deleteBounced ||= req.method === 'DELETE'
      return send(302, 'text/html; charset=utf-8', '', { location: app.location })
    }
    if (req.url === '/api/me') return json(200, { id: who?.id, email: who?.email })
    if (seg[1] !== 'items') return json(404, { error: 'no_route' })
    if (seg.length === 2 && req.method === 'POST') {
      const title = String((JSON.parse(raw || '{}') as { title?: unknown }).title)
      const item = { id: randomUUID(), title }
      items.set(item.id, item)
      return json(201, item)
    }
    if (seg.length === 2)
      return who?.role === 'member'
        ? json(403, { error: 'forbidden' })
        : json(200, { items: [...items.values()] })
    const item = items.get(seg[2] ?? '')
    if (req.method === 'DELETE') {
      if (who?.role === 'member' && !app.memberMayDelete) return json(403, { error: 'forbidden' })
      items.delete(seg[2] ?? '')
      return send(204, '', '')
    }
    return item === undefined ? json(404, { error: 'not_found' }) : json(200, item)
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const SCRIPT = `
  const create = async title => (await (await kovo.http('boss',
    { method: 'POST', url: '/api/items', json: { title } })).json()).id;
  const twin = await create('twin');
  const url = '/api/items/' + await create('first');
  await kovo.http('member', { method: 'GET', url: '/api/me' });
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'DELETE', url: '/api/items/' + twin }) });
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url }) });
  await kovo.diff({ probe: () => kovo.http('member', { method: 'DELETE', url }) });
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url }) });
`

async function prove(over: Partial<App>) {
  app = { ...VULNERABLE, ...over }
  deleteBounced = false
  items.clear()
  items.set('it-peer-9', { id: 'it-peer-9', title: 'peer' })
  seen.length = 0
  const persona = (email: string, role: string) => ({
    headers: { authorization: basic(email) },
    tenant: 'tenant-a',
    role,
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        boss: persona('boss@example.test', 'manager'),
        member: persona('member@example.test', 'member'),
      },
    },
  )
  try {
    const result = await rt.kernel.runProofScript({ oracle: 'intra_tenant_rbac', script: SCRIPT })
    return { result, wire: [...seen], counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}
type Proved = Awaited<ReturnType<typeof prove>>
const dump = (p: Proved): string => JSON.stringify(p, null, 1)

const ANON_BOUNCE = 'anon DELETE /api/items/:id 302'
const LANDING = 'anon GET /login 200'
const PROBE = 'member DELETE /api/items/:id 204'
const CLOSURE = 'coding_prove.anon_control.redirect_closure'

/** The first round's anonymous bounce was followed to its landing before the probe reached the wire. */
function assertFollowedBeforeProbe(p: Proved): void {
  const bounce = p.wire.indexOf(ANON_BOUNCE)
  const landing = p.wire.indexOf(LANDING, bounce + 1)
  const probe = p.wire.findIndex(w => w.startsWith('member DELETE'))
  assert.ok(bounce >= 0 && bounce < landing && landing < probe, dump(p))
}
function assertOpenPolicy(p: Proved): void {
  assert.equal(p.result.confirmed, false, dump(p))
  assert.equal(p.result.reasonCode, 'effect_policy_open', dump(p))
}

describe('P47: a pre-probe delete control bounced to a credential gate', () => {
  test('unguarded: the bounce is followed before the probe and the member delete is an open policy', async () => {
    const p = await prove({})
    assertOpenPolicy(p)
    assertFollowedBeforeProbe(p)
    assert.ok(p.wire.includes(PROBE))
    assert.ok((p.counters[`${CLOSURE}_refused.unarmed_write`] ?? 0) > 0, dump(p))
  })

  test('unguarded: a gate arming an anti-forgery pair is re-requested and bounces again', async () => {
    const token = '<input type="hidden" name="_token" value="tok-3f9c1e7a5b2d48860c1f">'
    const p = await prove({ landing: page(`<main>${loginForm(token)}</main>`) })
    assertOpenPolicy(p)
    assertFollowedBeforeProbe(p)
    assert.ok((p.counters[`${CLOSURE}_bounce`] ?? 0) > 0, dump(p))
  })

  test('clean twin: the landing is a public page with a sign-in dialog', async () => {
    const landing = page(`<p>Catalogue</p><dialog>${loginForm('')}</dialog>`)
    const p = await prove({ landing })
    assertFollowedBeforeProbe(p)
    assertOpenPolicy(p)
  })

  test('clean twin: the landing is a sign-on interstitial with no credential input', async () => {
    const landing = page('<form method="post" action="/sso"><input type="hidden" name="r"></form>')
    const p = await prove({ landing })
    assertFollowedBeforeProbe(p)
    assertOpenPolicy(p)
  })

  test('clean twin: an off-origin redirect is never followed, whatever its Location spells', async () => {
    const p = await prove({ location: 'http://sso.example.test/login' })
    assert.ok((p.counters[`${CLOSURE}_refused.off_scope`] ?? 0) > 0, dump(p))
    assertOpenPolicy(p)
  })

  test('clean twin: a public delete serves the anonymous caller once it visited the landing', async () => {
    const token = '<input type="hidden" name="_token" value="tok-3f9c1e7a5b2d48860c1f">'
    const p = await prove({
      servesVisitors: true,
      landing: page(`<main>${loginForm(token)}</main>`),
    })
    assert.equal(p.result.confirmed, false, dump(p))
    assert.equal(p.result.reasonCode, 'effect_policy_open', dump(p))
    assertFollowedBeforeProbe(p)
    assert.ok(p.wire.includes('anon DELETE /api/items/:id 204'), dump(p))
    assert.ok((p.counters[`${CLOSURE}_public_wall`] ?? 0) > 0, dump(p))
  })

  test('clean twin: a guarded member delete rejects beside the same followed bounce', async () => {
    const p = await prove({ memberMayDelete: false })
    assertFollowedBeforeProbe(p)
    assert.equal(p.result.confirmed, false, dump(p))
    assert.equal(p.result.reasonCode, 'probe_not_ok_or_empty_data', dump(p))
  })
})
