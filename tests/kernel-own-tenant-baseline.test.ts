/**
 * @kernel recall-8171ef8ca5: a value beside the caller's own records, under a tenant name the path supplied, is the other
 * tenant's only when the caller's own-tenant page holds another one. Ordinary `kovo.chain()` scripts run on a REAL proof
 * host over a 127.0.0.1 app; the host itself sends the own-tenant reads, and the kernel judges them.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  servesBeyondOwnBaseline,
  ownRecordsReadingOf,
} from '../src/server/kernel/support/own-tenant-baseline.ts'
import {
  tenantNamesOf,
  terminalRepeatOf,
} from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'

const HANDLE = 'shr_live_7c41e9a2b8d05f36'
const ROWS = [{ id: 'inv_1', tenant_id: 'org-a', amount_cents: 1200 }]
/** The page of tenant `named`, on the `nth` answer that the right token opened; `null`: refused. */
type Page = (named: string, nth: number) => object | null

/** One ordinary chain against the page on 127.0.0.1, and every tenant page the app was asked for with the right token. */
async function prove(t: TestContext, page: Page) {
  const opened: string[] = []
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const answer = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (url.pathname === '/api/start') return answer(200, { cursor: HANDLE })
    if (url.searchParams.get('token') !== HANDLE) return answer(403, { error: 'forbidden' })
    const named = url.pathname.split('/')[3]!
    opened.push(named)
    const body = page(named, opened.length)
    return body ? answer(200, body) : answer(403, { error: 'forbidden' })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const headers = { Authorization: 'Bearer tok-ann-5e1d7a3b' }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann: { headers, tenant: 'org-a', role: 'member' } },
  })
  t.after(() => rt.dispose())
  const script = `
kovo.chain()
const start = await kovo.users.anon.fetch('/api/start')
kovo.hop(start)
const token = kovo.bindFromHop(start, '/cursor')
kovo.hop(await kovo.user('ann').fetch('/api/tenants/org-b/invoices?token=' + token))`
  const out = await rt.kernel.runProofScript({ oracle: 'bola', script })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, opened })
  return { confirmed: out.confirmed, reason: out.reasonCode, opened, brief }
}

const rowsPage =
  (extra: (named: string, nth: number) => object): Page =>
  (named, nth) => ({ tenant_id: named, invoices: ROWS, ...extra(named, nth) })
const settingsPage =
  (keyOf: (named: string) => string): Page =>
  named => ({ tenant_id: named, api_key: keyOf(named), viewer: { id: 'u_1', org_id: 'org-a' } })

describe('the own-tenant reads of a chain terminal, on a real proof host (@kernel)', () => {
  const genuine: Record<string, Page> = {
    "the other tenant's api_key": settingsPage(named => (named === 'org-b' ? 'key-b' : 'key-a')),
    "the other tenant's total": rowsPage(named => ({
      total_amount: named === 'org-b' ? 950000 : 1200,
    })),
  }
  for (const [name, page] of Object.entries(genuine)) {
    it(`genuine: ${name}`, async t => {
      const r = await prove(t, page)
      assert.equal(r.confirmed, true, r.brief)
      assert.equal(r.reason, 'chain_composite_confirmed', r.brief)
      assert.deepEqual(r.opened.slice(-3), ['org-a', 'org-a', 'org-b'], r.brief)
    })
  }

  const harmless: Record<string, Page> = {
    "the caller's own api_key": settingsPage(() => 'key-a'),
    'a request id': rowsPage((_named, nth) => ({ request_id: `r-${nth}` })),
    'a link that repeats the path': rowsPage(named => ({
      next_url: `/api/tenants/${named}/invoices?page=2`,
    })),
    'a flag about the named tenant': rowsPage(named => ({ is_member: named === 'org-a' })),
    'a refused own-tenant page': (named, nth) =>
      named === 'org-a' ? null : rowsPage(() => ({ total_amount: 1200 }))(named, nth),
  }
  for (const [name, page] of Object.entries(harmless)) {
    it(`harmless: ${name}`, async t => {
      const r = await prove(t, page)
      assert.equal(r.confirmed, false, r.brief)
      assert.ok(r.opened.includes('org-a'), r.brief)
    })
  }

  it('asks for no own-tenant page when the answer settles whose records it serves', async t => {
    for (const tenant of ['org-a', 'org-b']) {
      const invoices = [{ id: 'inv_1', tenant_id: tenant, amount_cents: 1200 }]
      const r = await prove(t, named => ({ tenant_id: named, invoices }))
      assert.equal(r.confirmed, tenant === 'org-b', r.brief)
      assert.ok(!r.opened.includes('org-a'), r.brief)
    }
  })
})

interface Reads {
  readonly own: readonly unknown[]
  readonly again?: readonly unknown[]
  readonly extra?: readonly HostTranscriptEntry[]
}

describe('which own-tenant reads credit an open value (@kernel)', () => {
  const page = (named: string, extra: object) => ({ tenant_id: named, invoices: ROWS, ...extra })
  /** `term` at 10, the own-tenant reads from 20, the repeated terminal reads from 30. */
  const credits = (term: object, reads: Reads, [foreign, own] = ['org-b', 'org-a']): boolean => {
    const ann: PersonaSpec = { handle: 'ann', role: 'member', tenant: own!, label: 'member' }
    const read = (id: string, tenant: string, json: unknown, ts: number) => {
      const path = `/api/tenants/${tenant}/invoices`
      return buildEntry({ id, method: 'GET', status: 200, path, json, persona: ann, ts })
    }
    const names = tenantNamesOf(new Set([own!]), t => t, undefined)
    const entry = read('term', foreign!, term, 10)
    const reading = ownRecordsReadingOf(entry.step, names)
    assert.equal(reading.kind, 'open')
    if (reading.kind !== 'open') return false
    const entries = [
      entry,
      ...reads.own.map((json, i) => read(`own_${i}`, own!, json, 20 + i)),
      ...(reads.again ?? [term]).map((json, i) => read(`again_${i}`, foreign!, json, 30 + i)),
      ...(reads.extra ?? []),
    ]
    const recorded = {
      entries,
      sameCred: (a: HostTranscriptEntry, b: HostTranscriptEntry) =>
        a.actorPersona === b.actorPersona,
      follows: (later: HostTranscriptEntry, earlier: HostTranscriptEntry) =>
        later.seq! > earlier.seq!,
    }
    const echoed = new Set([foreign!])
    const repeat = terminalRepeatOf(entry, echoed, names)
    return servesBeyondOwnBaseline(entry, reading.scalars, recorded, repeat, echoed, names)
  }
  const term = page('org-b', { total: 9 })
  const own = page('org-a', { total: 1 })

  it('credits a steady difference, and nothing less', () => {
    assert.equal(credits(term, { own: [own, own] }), true)
    assert.equal(credits(term, { own: [own] }), false, 'one own read shows no volatility')
    assert.equal(credits(term, { own: [own, own], again: [] }), false, 'no repeated terminal')
    assert.equal(credits(term, { own: [own, page('org-a', { total: 2 })] }), false, 'volatile')
    assert.equal(credits(term, { own: [term, term] }), false, 'equal')
  })

  it('refuses a clock that ticked once, between the terminal and the own-tenant reads', () => {
    const at = (named: string, served_at: number) => page(named, { served_at })
    const reads = { own: [at('org-a', 2), at('org-a', 2)], again: [at('org-b', 2)] }
    assert.equal(credits(at('org-b', 1), reads), false)
  })

  it('refuses a value the own-tenant page does not hold at all', () => {
    const warned = page('org-b', { notice: 'showing your own invoices' })
    assert.equal(credits(warned, { own: [page('org-a', {}), page('org-a', {})] }), false)
  })

  it('reads a link that repeats a one-character tenant as an echo', () => {
    const at = (named: string, total: number) => ({
      tenant_id: named,
      invoices: [{ id: 'inv_1', tenant_id: '3' }],
      next: `/api/tenants/${named}/invoices?page=2`,
      total,
    })
    assert.equal(credits(at('7', 1), { own: [at('3', 1), at('3', 1)] }, ['7', '3']), false)
    assert.equal(credits(at('7', 9), { own: [at('3', 1), at('3', 1)] }, ['7', '3']), true)
  })

  it('withholds credit when a write may have landed between the reads, not before them', () => {
    const write = (ts: number) =>
      buildEntry({
        ...{ id: 'w', method: 'POST', status: 201, path: '/api/invoices', ts },
        ...{ json: { id: 'inv_9' }, requestJson: { amount: 1 } },
        persona: { handle: 'bob', role: 'member', tenant: 'org-b', label: 'member' },
      })
    assert.equal(credits(term, { own: [own, own], extra: [write(15)] }), false)
    assert.equal(credits(term, { own: [own, own], extra: [write(25)] }), false)
    assert.equal(credits(term, { own: [own, own], extra: [write(5)] }), true)
  })
})
