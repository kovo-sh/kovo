/**
 * @kernel recall-8171ef8ca5: a value beside the caller's own records, under a tenant name the path supplied, is the page's
 * own only when the caller's own-tenant page explains it. Ordinary multi-step scripts run on a REAL proof
 * host over a 127.0.0.1 app; the host itself sends the own-tenant reads, and the kernel judges them.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import {
  explainedByOwnPage,
  ownRecordsReadingOf,
} from '../src/server/kernel/support/own-tenant-baseline.ts'
import { tenantNamesOf } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'

const HANDLE = 'shr_live_7c41e9a2b8d05f36'
const ROWS = [{ id: 'inv_1', tenant_id: 'org-a', amount_cents: 1200 }]
/** The page of tenant `named`, on the `nth` answer that the right token opened; `null`: refused. */
type Page = (named: string, nth: number) => object | null

/** One ordinary chain against the page on 127.0.0.1, and every tenant page the app was asked for with the right token. */
async function prove(
  t: TestContext,
  page: Page,
  send = `fetch('/api/tenants/org-b/invoices?token=' + token)`,
) {
  const opened: string[] = []
  const headers = { Authorization: 'Bearer tok-ann-5e1d7a3b' }
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    const answer = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (url.pathname === '/api/start') return answer(200, { cursor: HANDLE })
    if (url.searchParams.get('token') !== HANDLE) return answer(403, { error: 'forbidden' })
    if (req.headers.authorization !== headers.Authorization)
      return answer(401, { error: 'sign in' })
    const named = url.pathname.split('/')[3]!
    opened.push(named)
    const body = page(named, opened.length)
    return body ? answer(200, body) : answer(403, { error: 'forbidden' })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann: { headers, tenant: 'org-a', role: 'member' } },
  })
  t.after(() => rt.dispose())
  const script = `
const start = await kovo.users.anon.fetch('/api/start')
const token = (await start.json()).cursor
await kovo.user('ann').fetch('/api/tenants/org-b/invoices?token=' + token)`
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
  const viewer = { id: 'u_1', org_id: 'org-a' }
  const foreignRow = { id: 'inv_2', tenant_id: 'org-b', amount_cents: 91000 }
  const genuine: Record<string, Page> = {
    'rows where the caller has none': named => ({
      ...{ tenant_id: named, viewer },
      invoices: named === 'org-b' ? [{ id: 'inv_2', amount_cents: 91000 }] : [],
    }),
    'a key the caller never set': named => ({
      ...{ tenant_id: named, viewer },
      api_key: named === 'org-b' ? 'key-b' : null,
    }),
    'a map keyed by account id': rowsPage(named => ({
      accounts: { [named === 'org-b' ? 'acct_2' : 'acct_1']: { balance: 1200 } },
    })),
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
  }
  for (const [name, page] of Object.entries(harmless)) {
    it(`harmless: ${name}`, async t => {
      const r = await prove(t, page)
      assert.equal(r.confirmed, false, r.brief)
      assert.ok(r.opened.includes('org-a'), r.brief)
    })
  }

  // A refusal shows none of the caller's own page, so nothing tells the other tenant's total from the page's own noise.
  it('unproven: a page the caller may not open in its own tenant', async t => {
    const r = await prove(t, (named, nth) =>
      named === 'org-a' ? null : rowsPage(() => ({ total_amount: 950000 }))(named, nth),
    )
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.brief, /chain receipt not settled.*undecided\.http_403/, r.brief)
    assert.ok(r.opened.includes('org-a'), r.brief)
  })

  it("genuine: the other tenant's row, last viewed by the caller", async t => {
    const row = { ...foreignRow, last_viewed_by: viewer }
    const r = await prove(t, named => ({ tenant_id: named, invoices: [row] }))
    assert.equal(r.confirmed, true, r.brief)
  })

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
  /** Whether the open values of `term` stay credited. `term` at 10, the own-tenant reads from 20, the repeated terminal reads from 30. */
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
    return !explainedByOwnPage(entry, reading.scalars, recorded, echoed, names)
  }
  const term = page('org-b', { total: 9 })
  const own = page('org-a', { total: 1 })

  it('withdraws credit for an equal or a moving value only', () => {
    assert.equal(credits(term, { own: [own, own] }), true)
    const moving = { own: [own, page('org-a', { total: 2 })] }
    assert.equal(credits(term, { ...moving, again: [] }), false, 'volatile')
    assert.equal(
      credits(term, { ...moving, again: [page('org-b', { total: 7 })] }),
      false,
      'volatile',
    )
    assert.equal(credits(page('org-b', { total: 1 }), { own: [own, own] }), false, 'equal')
  })

  it('withdraws nothing without an answered own-tenant page', () => {
    assert.equal(credits(term, { own: [] }), true, 'no own-tenant page')
    assert.equal(credits(term, { own: [], again: [] }), true, 'no read at all')
  })

  it('refuses a clock that ticked once, between the terminal and the own-tenant reads', () => {
    const at = (named: string, served_at: number) => page(named, { served_at })
    const reads = { own: [at('org-a', 2), at('org-a', 2)], again: [at('org-b', 2)] }
    assert.equal(credits(at('org-b', 1), reads), false)
  })

  it('credits a live total: only a clock moves one way through all three pages', () => {
    const sum = (named: string, total: unknown) => page(named, { total })
    const live = (v: unknown, a: unknown, b: unknown, later: unknown) =>
      credits(sum('org-b', v), {
        own: [sum('org-a', a), sum('org-a', b)],
        again: [sum('org-b', later)],
      })
    assert.equal(live(9000, 12, 12, 9001), true, "the other tenant's total grew")
    assert.equal(live(12, 9000, 9000, 13), true, "the other tenant's smaller total grew")
    assert.equal(live(9000, 12, 13, 9000), true, "the caller's own total grew")
    assert.equal(live(9000, 12, 9000, 9000), false, 'the own-tenant page holds the value too')
    const time = (s: number) => `2027-01-01T00:00:${String(s).padStart(2, '0')}Z`
    assert.equal(live(time(1), time(2), time(2), time(3)), false, 'a time')
    assert.equal(live('9', '10', '10', '11'), false, 'a counter in a text')
    const link = (named: string, s: number) => `/t/${named}?at=${s}`
    assert.equal(
      live(link('org-b', 9), link('org-a', 10), link('org-a', 10), link('org-b', 11)),
      false,
    )
  })

  it('credits a value whose place the own-tenant page lacks or leaves unset', () => {
    const key = page('org-b', { api_key: 'key-b' })
    for (const unset of [{}, { api_key: null }, { api_key: '' }, { api_key: {} }])
      assert.equal(credits(key, { own: [page('org-a', unset), page('org-a', unset)] }), true)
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
    // The digit of a tenant name inside a longer number is no name: 1700 and 1300 differ.
    assert.equal(credits(at('7', 1700), { own: [at('3', 1300), at('3', 1300)] }, ['7', '3']), true)
  })

  it('reads a one-digit tenant inside a decimal, an amount or a time as no name', () => {
    const rows = (named: string, total: unknown) => ({
      ...{ tenant_id: named, total },
      invoices: [{ id: 'inv_1', tenant_id: '1' }],
    })
    for (const [b, a] of [
      [2.5, 1.5],
      [-2, -1],
      ['2.50', '1.50'],
      ['$2,500', '$1,500'],
      ['5.2', '5.1'],
      ['2:30', '1:30'],
    ])
      assert.equal(
        credits(rows('2', b), { own: [rows('1', a), rows('1', a)] }, ['2', '1']),
        true,
        `${b}`,
      )
    for (const [b, a] of [
      [2, 1],
      ['org 2.', 'org 1.'],
      ['/t/2/14', '/t/1/14'],
    ])
      assert.equal(
        credits(rows('2', b), { own: [rows('1', a), rows('1', a)] }, ['2', '1']),
        false,
        `${b}`,
      )
  })

  it('blames a write only for a difference across it', () => {
    const write = (ts: number) =>
      buildEntry({
        ...{ id: `w_${ts}`, method: 'POST', status: 201, path: '/api/invoices', ts },
        ...{ json: { id: 'inv_9' }, requestJson: { amount: 1 } },
        persona: { handle: 'bob', role: 'member', tenant: 'org-b', label: 'member' },
      })
    const reads = (ts: number, more: readonly number[] = []) => ({
      own: [own, own],
      extra: [ts, ...more].map(write),
    })
    const before = 'between the terminal and the own-tenant page'
    assert.equal(
      credits(term, reads(15)),
      true,
      `${before}; the terminal page repeats its value after it`,
    )
    assert.equal(credits(term, { ...reads(15), again: [] }), false, `${before}; never repeated`)
    assert.equal(credits(term, reads(15, [25])), false, `${before}; another one before the repeat`)
    assert.equal(credits(term, reads(5)), true, 'before both')
    assert.equal(credits(term, reads(25)), true, 'after both')
    assert.equal(credits(term, reads(35)), true, 'after every read')
    const grown = [own, page('org-a', { total: 2 })]
    assert.equal(
      credits(term, { own: grown, extra: [write(20.5)] }),
      true,
      'own total grew across it',
    )
    assert.equal(
      credits(term, { own: grown, extra: [write(20.5)], again: [] }),
      false,
      'never repeated',
    )
    const back = { own: [page('org-a', { total: 8 }), term], extra: [write(15), write(20.5)] }
    assert.equal(credits(term, back), false, 'the later own-tenant page holds the value too')
    const bare = page('org-a', {})
    assert.equal(credits(term, { ...reads(15), own: [bare, bare] }), true, 'no value to change')
  })
})
