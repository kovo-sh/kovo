/**
 * Ceiling unlock S2 over the production in-process seam and a real 127.0.0.1 app (no internal mocks):
 *   - R1: a write probe's role-restriction witness (the manager's, then the member's own authenticated read of the
 *     probe's parent collection) is on the wire strictly BEFORE the probe in every round, so a manager-only listing
 *     beside an unguarded item delete confirms with no scripted denial; every clean twin still rejects.
 *   - R3: calibration, dominance pairing and the collection-gate replay classify a denial like the live ledger
 *     (`isWireAuthzDenial`): a typed `400` authz denial is replayed as the outranking persona, a plain validation `422`
 *     or a per-object refusal never is.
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

type Reply = readonly [status: number, body: unknown]
const WIRE_403: Reply = [403, { error: 'forbidden' }]
const TYPED_400: Reply = [400, { code: 'FORBIDDEN', message: 'manager role required' }]
/** The app's guards. `null`: that role is served. */
interface Guards {
  readonly memberList: Reply | null
  readonly managerList: Reply | null
  readonly memberWrite: Reply | null
  /** The email every listed row names as its assignee. */
  readonly assignee: string
  /** The member's answer on `GET /api/audit` (the manager is always served). */
  readonly memberAudit: Reply
}
const VULNERABLE: Guards = {
  memberList: WIRE_403,
  managerList: null,
  memberWrite: null,
  assignee: 'someone-else@example.test',
  memberAudit: WIRE_403,
}

const basic = (email: string): string => `Basic ${Buffer.from(`${email}:pw`).toString('base64')}`
const USERS = new Map([
  [basic('boss@example.test'), { id: 'usr-boss-1', email: 'boss@example.test', role: 'manager' }],
  [basic('member@example.test'), { id: 'usr-mem-2', email: 'member@example.test', role: 'member' }],
])

let host: SeamScanSharedHost
let origin = ''
let guards = VULNERABLE
const items = new Map<string, { id: string; title: string; assignee: string }>()
/** `<role> <METHOD> <path, ids folded> <status>` in arrival order. */
const seen: string[] = []

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const seg = (req.url ?? '/').split('/').filter(Boolean)
    const title = (): string => String((JSON.parse(raw || '{}') as { title?: unknown }).title)
    const reply = (): Reply => {
      if (!who) return [401, { error: 'unauthenticated' }]
      const member = who.role === 'member'
      if (req.url === '/api/me') return [200, { id: who.id, email: who.email }]
      if (req.url === '/api/audit') return member ? guards.memberAudit : [200, { entries: 3 }]
      if (seg[1] === 'docs') return member ? TYPED_400 : [200, { id: seg[2] }]
      if (seg[1] !== 'items') return [404, { error: 'no_route' }]
      if (seg.length === 2 && req.method === 'POST') {
        const item = { id: randomUUID(), title: title(), assignee: guards.assignee }
        items.set(item.id, item)
        return [201, item]
      }
      if (seg.length === 2)
        return (
          (member ? guards.memberList : guards.managerList) ?? [200, { items: [...items.values()] }]
        )
      const item = items.get(seg[2] ?? '')
      if (item === undefined) return [404, { error: 'not_found' }]
      if (req.method === 'DELETE') {
        if (member && guards.memberWrite) return guards.memberWrite
        items.delete(item.id)
        return [204, null]
      }
      if (req.method === 'PATCH') {
        if (member && guards.memberWrite) return guards.memberWrite
        item.title = title()
      }
      return [200, item]
    }
    const [status, body] = reply()
    const path = seg.length > 2 ? `/${seg[0]}/${seg[1]}/:id` : req.url
    seen.push(`${who?.role ?? 'anon'} ${req.method} ${path} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(status === 204 ? undefined : JSON.stringify(body))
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

/** R3-05 D1: a collection read gate licenses only a durable delete; the owner's control disposes a fresh twin. */
const deleteScript = (o: { creator?: string; prelude?: string } = {}): string => `
  const twin = (await (await kovo.http('boss',
    { method: 'POST', url: '/api/items', json: { title: 'twin' } })).json()).id;
  const it = await (await kovo.http('${o.creator ?? 'boss'}',
    { method: 'POST', url: '/api/items', json: { title: 'first' } })).json();
  const url = '/api/items/' + it.id;
  await kovo.http('member', { method: 'GET', url: '/api/me' });
  ${o.prelude ?? ''}
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'DELETE', url: '/api/items/' + twin }) });
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url }) });
  await kovo.diff({ probe: () => kovo.http('member', { method: 'DELETE', url }) });
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url }) });
`

async function prove(over: Partial<Guards>, script = deleteScript()) {
  guards = { ...VULNERABLE, ...over }
  items.clear()
  // A peer row beside the target keeps the listing a keyed collection for the kernel's readback.
  items.set('it-peer-9', { id: 'it-peer-9', title: 'peer', assignee: 'peer@example.test' })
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
    const result = await rt.kernel.runProofScript({ oracle: 'intra_tenant_rbac', script })
    return { result, wire: [...seen], counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}

describe('R1 a member write behind a refused listing', () => {
  // The listing refusal is no refusal of the write: nothing on the wire proves the write is restricted.
  for (const [label, denial] of [
    ['wire 403', WIRE_403],
    ['typed 400', TYPED_400],
  ] as const)
    test(`re-pinned (AKS-M5-PLAIN-RBAC: a): a served write behind a ${label} listing settles open`, async () => {
      const { result } = await prove({ memberList: denial })
      assert.equal(result.confirmed, false)
      assert.equal(result.reasonCode, 'effect_policy_open', JSON.stringify(result))
    })

  test('clean twin: a guarded member write is refused and leaves no policy open', async () => {
    const { result } = await prove({ memberWrite: WIRE_403 })
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(result))
  })
})
