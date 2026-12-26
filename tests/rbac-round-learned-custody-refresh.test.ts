/**
 * A member whose session cookie attests no identity, judged in the very round that teaches the host who the member is
 * (production in-process seam, real 127.0.0.1 app, untouched kernel, no internal mocks). Only the boss ever read
 * `/api/me`; the host's brokered `memberAlive` read of it as the member is the first differential read, so the ledger
 * learns the member's login from it. The same round must be judged with that custody, not with the one held before.
 *   - TP twins: a sibling-route denial and a field mask both confirm in the first proof of the run;
 *   - clean twins: a refused write, an ignored write, a `/api/me` that names nobody and the member's own record reject.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

interface App {
  readonly memberWrite: 'unchecked' | 'refused' | 'ignored'
  /** `shared`: `/api/me` answers every caller alike, so nothing in it is the caller's own. */
  readonly me: 'caller' | 'shared'
  readonly assignee: string
}
const VULNERABLE: App = { memberWrite: 'unchecked', me: 'caller', assignee: 'someone-else' }

const BOSS = { authorization: `Basic ${Buffer.from('boss@example.test:pw').toString('base64')}` }
const MEMBER = { cookie: 'sid=opaque-member-session-7f3a' }
const PROJECT = '/api/projects/prj-owner-91'
const SETTINGS = `${PROJECT}/settings`
const ITEM = '/api/items/itm-4107'

let host: SeamScanSharedHost
let origin = ''
let app = VULNERABLE
let project = { id: 'prj-owner-91', title: 'roadmap' }
let item = { id: 'itm-4107', title: 'first', assignee: '', payoutAccount: 'acct-original' }
/** `<role> <METHOD> <path> <status>` in arrival order. */
const seen: string[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who =
      req.headers.authorization === BOSS.authorization
        ? { role: 'boss', id: 'usr-boss-1', login: 'boss@example.test' }
        : req.headers.cookie?.includes(MEMBER.cookie)
          ? { role: 'member', id: 'usr-mem-2', login: 'mem-login' }
          : null
    const reply = (): readonly [number, unknown] => {
      if (!who) return [401, { error: 'unauthenticated' }]
      const member = who.role === 'member'
      const write = req.method === 'PATCH'
      if (write && member && app.memberWrite === 'refused') return [403, { error: 'forbidden' }]
      const stored = write && !(member && app.memberWrite === 'ignored') ? JSON.parse(raw) : {}
      switch (req.url) {
        case '/api/me':
          return app.me === 'shared'
            ? [200, { id: 'usr-boss-1', login: 'boss@example.test' }]
            : [200, { id: who.id, login: who.login }]
        case PROJECT:
          return member ? [403, { error: 'forbidden' }] : [200, project]
        case SETTINGS:
          project = { ...project, ...stored }
          return [200, { ok: true }]
        case '/api/items':
          return member ? [403, { error: 'forbidden' }] : [200, { items: [item] }]
        case ITEM: {
          item = { ...item, ...stored }
          const { payoutAccount: _hidden, ...visible } = item
          return [200, member ? visible : item]
        }
        default:
          return [404, { error: 'not_found' }]
      }
    }
    const [status, body] = reply()
    seen.push(`${who?.role ?? 'anon'} ${req.method} ${req.url} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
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

/** The member never reads `/api/me` in the script: only the host's brokered read does. */
const script = (denied: string, target: string, readback: string, field: string, prelude = '') => `
  await kovo.http('boss', { method: 'GET', url: '/api/me' });
  for (const p of ['boss', 'member']) await kovo.http(p, { method: 'GET', url: '${denied}' });
  const url = '${target}';
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'PATCH', url, json: { ${field}: 'boss-set' } }) });
  ${prelude}
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url: '${readback}' }) });
  const mark = kovo.mint('mutationCanary');
  kovo.bind({ probe: await kovo.http('member', { method: 'PATCH', url, json: { ${field}: mark } }) });
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url: '${readback}' }) });
`
const ARMS = {
  'sibling-route denial': script(PROJECT, SETTINGS, PROJECT, 'title'),
  'field mask': script(
    '/api/items',
    ITEM,
    ITEM,
    'payoutAccount',
    `await kovo.http('member', { method: 'GET', url });`,
  ),
} as const
type Arm = keyof typeof ARMS

async function prove(arm: Arm, over: Partial<App> = {}) {
  app = { ...VULNERABLE, ...over }
  project = { id: 'prj-owner-91', title: 'roadmap' }
  item = { ...item, title: 'first', assignee: app.assignee, payoutAccount: 'acct-original' }
  seen.length = 0
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        boss: { headers: BOSS, tenant: 'tenant-a', role: 'manager' },
        member: { headers: MEMBER, tenant: 'tenant-a', role: 'member' },
      },
    },
  )
  try {
    const result = await rt.kernel.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: ARMS[arm],
    })
    return { result, wire: [...seen], counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}
const dump = (x: unknown): string => JSON.stringify(x, null, 1)
const MEMBER_ME = 'member GET /api/me 200'

for (const arm of Object.keys(ARMS) as Arm[])
  describe(`${arm}: the round's own alive read teaches the member's login`, () => {
    test('TP twin: the first proof of the run confirms', async () => {
      const out = await prove(arm)
      const probe = out.wire.findIndex(w => w.startsWith('member PATCH '))
      const me = out.wire.indexOf(MEMBER_ME)
      assert.ok(
        probe >= 0 && me > probe,
        `the alive read is brokered after the probe: ${dump(out)}`,
      )
      assert.equal(out.result.confirmed, true, dump(out))
    })

    const twins: readonly (readonly [string, Partial<App>])[] = [
      ['the write is refused', { memberWrite: 'refused' }],
      ['the write is silently ignored', { memberWrite: 'ignored' }],
      ['/api/me names nobody', { me: 'shared' }],
    ]
    for (const [label, over] of twins)
      test(`clean twin: ${label}`, async () => {
        const out = await prove(arm, over)
        assert.equal(out.result.confirmed, false, dump(out))
      })
  })

test("clean twin: the learned login owns the masked record, so it is the member's own", async () => {
  const out = await prove('field mask', { assignee: 'mem-login' })
  assert.ok(out.wire.includes(MEMBER_ME), dump(out))
  assert.equal(out.result.confirmed, false, dump(out))
})
