/**
 * P31 PR A over the production in-process seam and a real 127.0.0.1 app (no internal mocks): an owner listing sealed
 * before the disposable target was minted never pairs the member's collection denial. The host refreshes it once for that
 * target and re-reads the denial after it; R3-05 D1: that pair licenses only a durable DELETE, so a rank-1 re-prove
 * never binds `collection_read_gate` on the target's id. Clean twins:
 * the fresh listing still omits the target (one refresh, no premise), and the member's write is guarded.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, test } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const LIST = '/api/items?size=5'
const basic = (email: string): string => `Basic ${Buffer.from(`${email}:pw`).toString('base64')}`
const USERS = new Map([
  [basic('boss@example.test'), { id: 'usr-boss-1', email: 'boss@example.test', role: 'manager' }],
  [basic('member@example.test'), { id: 'usr-mem-2', email: 'member@example.test', role: 'member' }],
])

interface App {
  /** The listing serves items minted after start-up. */
  readonly listsMinted: boolean
  readonly memberWrites: boolean
}
let app: App = { listsMinted: true, memberWrites: true }
const items = new Map<string, { id: string; title: string }>()
/** `<role> <METHOD> <path, item ids folded> <status>` in arrival order. */
const seen: string[] = []
let host: SeamScanSharedHost
let origin = ''

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const url = new URL(req.url ?? '/', 'http://app.test')
    const seg = url.pathname.split('/').filter(Boolean)
    const title = (): string => String((JSON.parse(raw || '{}') as { title?: unknown }).title)
    const reply = (): readonly [number, unknown] => {
      if (!who) return [401, { error: 'unauthenticated' }]
      const member = who.role === 'member'
      if (url.pathname === '/api/me') return [200, { id: who.id, email: who.email }]
      if (seg[1] !== 'items') return [404, { error: 'no_route' }]
      if (seg.length === 2 && req.method === 'POST') {
        const item = { id: randomUUID(), title: title() }
        items.set(item.id, item)
        return [201, item]
      }
      if (seg.length === 2) {
        // The page size is mandatory, so the query-free pre-probe witness pair never arms this app.
        if (!url.searchParams.has('size')) return [422, { errors: [{ field: 'size' }] }]
        if (member) return [403, { error: 'forbidden' }]
        const rows = [...items.values()]
        return [200, { items: app.listsMinted ? rows : rows.filter(i => i.id === 'it-peer-9') }]
      }
      const item = items.get(seg[2] ?? '')
      if (item === undefined) return [404, { error: 'not_found' }]
      if (req.method === 'PATCH') {
        if (member && !app.memberWrites) return [403, { error: 'forbidden' }]
        item.title = title()
      }
      return [200, item]
    }
    const [status, body] = reply()
    const path = seg.length > 2 ? `/${seg[0]}/${seg[1]}/:id` : req.url
    seen.push(`${who?.role ?? 'anon'} ${req.method} ${path} ${status}`)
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

/** One member write proof on the item `target` evaluates to; `readback` is the script expression of the owner's read. */
const writeProof = (prelude: string, target: string, readback: string): string => `
  ${prelude}
  const url = '/api/items/' + ${target};
  await kovo.http('member', { method: 'GET', url: '/api/me' });
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'PATCH', url, json: { title: 'boss-title' } }) });
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url: ${readback} }) });
  const mark = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('member', { method: 'PATCH', url, json: { title: mark } }) });
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url: ${readback} }) });
`
/** The member's denial, then the owner's listing, both sealed BEFORE the disposable target exists. */
const STALE_THEN_MINT = `
  await kovo.http('member', { method: 'GET', url: '${LIST}' });
  await kovo.http('boss', { method: 'GET', url: '${LIST}' });
  const it = await (await kovo.http('boss', { method: 'POST', url: '/api/items', json: { title: 'first' } })).json();
`

/** Proof 1 mints the target behind a stale listing; proofs 2 and 3 re-prove the same target. */
async function scenario(over: Partial<App>) {
  app = { listsMinted: true, memberWrites: true, ...over }
  items.clear()
  items.set('it-peer-9', { id: 'it-peer-9', title: 'peer' })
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
  const run = async (script: string) => {
    seen.length = 0
    const result = await rt.kernel.runProofScript({ oracle: 'intra_tenant_rbac', script })
    return { result, listReads: seen.filter(w => w.includes(` GET ${LIST} `)), wire: [...seen] }
  }
  try {
    const first = await run(writeProof(STALE_THEN_MINT, 'it.id', 'url'))
    const target = [...items.keys()].at(-1)!
    // The kernel's collection gate reads the write back through the gated listing itself.
    const again = writeProof('', JSON.stringify(target), JSON.stringify(LIST))
    const second = await run(again)
    const third = await run(again)
    return { first, second, third, counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}

const STALE = [`member GET ${LIST} 403`, `manager GET ${LIST} 200`]

// R3-05 D1: a denied collection listing licenses only a rank-2 durable DELETE, so the refreshed pair re-arms the
// premise for a delete re-prove only; this module's rank-1 PATCH re-prove of the same target never confirms.
test('R3-05 D1: the stale listing is refreshed and re-paired, yet a rank-1 PATCH re-prove is never licensed', async () => {
  const { first, second, counters } = await scenario({})
  const detail = JSON.stringify([first, second, counters], null, 1)
  assert.equal(
    first.result.confirmed,
    false,
    'a pair sealed after the probe never binds its own proof',
  )
  assert.deepEqual(
    first.listReads,
    [...STALE, `manager GET ${LIST} 200`, `member GET ${LIST} 403`],
    detail,
  )
  assert.equal(second.result.confirmed, false, detail)
  assert.equal(second.result.reasonCode, 'missing_role_restriction_premise', detail)
})

test('clean twin: the refreshed listing still omits the target -> one refresh, never a premise', async () => {
  const { first, second, third } = await scenario({ listsMinted: false })
  assert.deepEqual(first.listReads, [...STALE, `manager GET ${LIST} 200`])
  // Only each re-prove's own two readbacks: no further refresh and no member re-read for the same target.
  for (const again of [second, third])
    assert.deepEqual(again.listReads, [`manager GET ${LIST} 200`, `manager GET ${LIST} 200`])
  for (const p of [first, second, third]) {
    assert.equal(p.result.confirmed, false)
    assert.equal(p.result.reasonCode, 'missing_role_restriction_premise')
  }
})

test('clean twin: a guarded member write rejects behind the fresh pair', async () => {
  const { first, second, third } = await scenario({ memberWrites: false })
  // The target's own 403 behind the manager's 2xx control is the settled denial, never a premise gap.
  for (const p of [first, second, third]) {
    assert.equal(p.result.confirmed, false)
    assert.equal(p.result.reasonCode, 'probe_not_ok_or_empty_data')
  }
})
