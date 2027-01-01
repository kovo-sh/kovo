/**
 * @kernel The answer repeats the tenant name from the request path above the caller's own rows. No other tenant's row is
 * ever served, so nothing was disclosed, whether or not the request also names the caller's own tenant.
 *
 * Ordinary `kovo.chain()` scripts run on a REAL proof host over a 127.0.0.1 app; the response shapes below them are judged
 * by the disclosure invariant itself. Every refused shape sits beside a twin that serves the other tenant's record.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import type { RecordedReads } from '../src/server/kernel/support/own-tenant-baseline.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Reply = readonly [status: number, body: unknown]
type App = (method: string, url: URL, target: string) => Reply

/** One ordinary proof script against `app` on 127.0.0.1: what the host concluded and every target the app received. */
async function prove(t: TestContext, app: App, oracle: string, script: string) {
  const targets: string[] = []
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const target = req.url ?? '/'
      targets.push(target)
      const [status, body] = app(req.method ?? 'GET', new URL(target, 'http://x'), target)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const ann = {
    headers: { Authorization: 'Bearer tok-ann-5e1d7a3b' },
    tenant: 'org-a',
    role: 'member',
  }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { ann },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle, script })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return {
    confirmed: out.confirmed,
    reason: out.reasonCode,
    hint: String(out.hint ?? ''),
    targets,
    brief,
  }
}

const HANDLE = 'shr_live_7c41e9a2b8d05f36'
const DENIED: Reply = [403, { error: 'forbidden' }]
const invoice = (tenant: string) => ({ id: 'inv_1', tenant_id: tenant, amount_cents: 1200 })

describe("the tenant name of the path above the caller's own rows (@kernel)", () => {
  const app =
    (rowsOf: (path: string) => string): App =>
    (_method, url) => {
      if (url.pathname === '/api/start') return [200, { cursor: HANDLE }]
      if (url.searchParams.get('token') !== HANDLE) return DENIED
      const named = url.pathname.split('/')[3]!
      return [200, { tenant_id: named, invoices: [invoice(rowsOf(named))] }]
    }
  const own = app(() => 'org-a')
  const foreign = app(named => named)
  const chain = (query: string) => `
kovo.chain()
const start = await kovo.users.anon.fetch('/api/start')
kovo.hop(start)
const token = kovo.bindFromHop(start, '/cursor')
kovo.hop(await kovo.user('ann').fetch('/api/tenants/org-b/invoices?${query}token=' + token))`

  it("genuine: the other tenant's rows confirm", async t => {
    const r = await prove(t, foreign, 'bola', chain(''))
    assert.equal(r.confirmed, true, r.brief)
  })

  it("harmless: only the caller's own rows, and the request names the caller's tenant too", async t => {
    const r = await prove(t, own, 'bola', chain('tenant=org-a&'))
    assert.equal(r.confirmed, false, r.brief)
  })

  it("harmless: only the caller's own rows, and the request names no tenant but the path's", async t => {
    const r = await prove(t, own, 'bola', chain(''))
    assert.equal(r.confirmed, false, r.brief)
  })
})

const ANN: PersonaSpec = { handle: 'ann', role: 'member', tenant: 'org-a', label: 'member (org-a)' }
const read = (id: string, path: string, json: unknown, ts: number): HostTranscriptEntry =>
  buildEntry({ id, method: 'GET', status: 200, path, json, persona: ANN, ts })
/** An earlier hop whose directory names org-b: it must not stand in for a disclosure the terminal never made. */
const DIRECTORY = read('dir', '/api/directory', { orgs: [{ id: 'o_7', tenant_id: 'org-b' }] }, 1)
const PATH = '/api/tenants/org-b/invoices'
/** The reads the host sends after the terminal: the own-tenant page twice, then the terminal's request again. */
const readsOf = (own: unknown, json: unknown, path: string): RecordedReads<HostTranscriptEntry> => {
  const ownPath = path.replace('org-b', 'org-a')
  return {
    entries: [
      read('own_1', ownPath, own, 3),
      read('own_2', ownPath, own, 4),
      read('again', path, json, 5),
    ],
    sameCred: (a, b) => a.actorPersona === b.actorPersona,
    follows: (later, earlier) => later.seq! > earlier.seq!,
  }
}
const judge = (
  json: unknown,
  upstream: readonly HostTranscriptEntry[] = [DIRECTORY],
  path = PATH,
  reads?: RecordedReads<HostTranscriptEntry>,
) =>
  analyzeCrossTenantTerminalEvidence(
    read('term', path, json, 2),
    new Set(['org-a']),
    false,
    true,
    upstream,
    false,
    upstream.length > 0,
    undefined,
    false,
    [],
    reads,
  )
const refused = (name: string, json: unknown, path = PATH): void => {
  const r = judge(json, [DIRECTORY], path)
  assert.equal(r.crossTenantSatisfied, false, name)
  assert.equal(r.ownTenantOnly, true, name)
}
const confirmed = (name: string, json: unknown, path = PATH): void => {
  const r = judge(json, [], path)
  assert.equal(r.crossTenantSatisfied, true, name)
  assert.equal(r.ownTenantOnly, false, name)
}
/** The same page of the caller's own tenant, holding other values. */
const ownPage = (v: unknown): unknown => {
  if (Array.isArray(v)) return v.map(ownPage)
  if (v && typeof v === 'object')
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, ownPage(x)]))
  if (v === 'org-a' || v === 'org-b') return 'org-a'
  return typeof v === 'string' ? `${v}-own` : typeof v === 'number' ? v + 1 : v
}
/** The response alone is open: it confirms beside a differing own-tenant page, never without one or beside an equal one. */
const confirmedBesideOwnPage = (name: string, json: unknown): void => {
  const verdict = (reads?: RecordedReads<HostTranscriptEntry>) => {
    const r = judge(json, [DIRECTORY], PATH, reads)
    return [r.ownTenantOnly, r.crossTenantSatisfied]
  }
  assert.deepEqual(verdict(readsOf(ownPage(json), json, PATH)), [false, true], name)
  assert.deepEqual(verdict(), [true, false], `${name}: no own-tenant page`)
  assert.deepEqual(verdict(readsOf(json, json, PATH)), [true, false], `${name}: equal own page`)
}
const A = invoice('org-a')
const B = { ...invoice('org-b'), id: 'inv_2' }
const PAD = Array.from({ length: 4200 }, () => [])

describe('which object carries the tenant name of the path (@kernel)', () => {
  it("refuses an echoed envelope over the caller's own rows, with and without an own query parameter", () => {
    const echoed = { tenant_id: 'org-b', invoices: [A] }
    refused('path only', echoed)
    refused('own tenant in the query too', echoed, `${PATH}?tenant=org-a`)
  })

  it('refuses a summary, meta or filter object that repeats the path beside own rows', () => {
    refused('meta', { meta: { tenant_id: 'org-b' }, invoices: [A] })
    refused('one-key row', { scopes: [{ tenant_id: 'org-b' }], invoices: [A] })
    refused('tenant names are no content', {
      filters: [{ owner_tenant_id: 'org-b', org_id: 'org-b' }],
      invoices: [A],
    })
  })

  it('refuses the echoed name when the walk is clipped, and still counts a name the request never sent', () => {
    refused('clipped', { tenant_id: 'org-b', pad: PAD, invoices: [A] })
    confirmed(
      'clipped, not echoed',
      { tenant_id: 'org-b', pad: PAD, invoices: [A] },
      '/api/invoices',
    )
  })

  it("confirms the other tenant's rows", () => {
    confirmed('mixed rows', { invoices: [A, B] })
    confirmed('mixed rows at the root', [A, B])
    confirmed('mixed rows under an echoed envelope', { tenant_id: 'org-b', invoices: [A, B] })
    const note = (tenant: string) => ({ id: `n_${tenant}`, tenant_id: tenant, body: 'secret' })
    confirmed('mixed rows, no sensitive key', {
      tenant_id: 'org-b',
      notes: [note('org-a'), note('org-b')],
    })
    confirmed('foreign rows only', { invoices: [B] })
    confirmed('unmarked rows under the envelope', {
      tenant_id: 'org-b',
      invoices: [{ id: 'inv_2', amount_cents: 5 }],
    })
    const titled = { id: 'rec_881', title: 'quarterly-ledger' }
    confirmed('unmarked catalog rows, no own marker', { tenant_id: 'org-b', items: [titled] })
    confirmed('marked catalog rows, no own marker', { items: [{ ...titled, tenant_id: 'org-b' }] })
    confirmed('a third tenant the request never named', { tenant_id: 'org-c', invoices: [A] })
  })

  it('withdraws credit only: an empty list under the echoed name stays unproven', () => {
    const empty = (name: string, json: unknown) =>
      assert.equal(judge(json, []).crossTenantSatisfied, false, name)
    empty('nested zero total', { tenant_id: 'org-b', invoices: [], summary: { total_amount: 0 } })
    empty('sort options', {
      tenant_id: 'org-b',
      invoices: [],
      meta: { sort_options: [{ field: 'amount', direction: 'desc' }] },
    })
    empty('data wrapper', { data: { tenant_id: 'org-b', invoices: [], amount_due: 0 } })
  })

  it('refuses own rows under the echoed name however the page holds them', () => {
    const page = { tenant_id: 'org-b', invoices: [A] }
    refused('data wrapper', { data: page })
    refused('id-keyed map', { tenant_id: 'org-b', invoices: { inv_1: A } })
    refused('one own record', { tenant_id: 'org-b', invoice: A })
    refused('group row', { groups: [{ tenant_id: 'org-b', invoices: [A] }] })
    const many = Array.from({ length: 1200 }, (_, i) => ({ ...A, id: `inv_${i}` }))
    refused('past the walk ceiling', { tenant_id: 'org-b', invoices: many })
    refused('named in the query', page, '/api/invoices?tenant_id=org-b')
  })

  it('confirms foreign rows past the walk ceiling', () => {
    const many = Array.from({ length: 1200 }, (_, i) => ({ ...B, id: `inv_${i + 2}` }))
    const bare = many.map(({ id, amount_cents }) => ({ id, amount_cents }))
    confirmed('all foreign', { invoices: many })
    confirmed('mixed', { invoices: [A, ...many] })
    confirmed('unmarked', { tenant_id: 'org-b', invoices: bare })
    confirmedBesideOwnPage('unmarked beside a viewer', {
      tenant_id: 'org-b',
      viewer: { org_id: 'org-a' },
      invoices: bare,
    })
    const titled = many.map(({ id }) => ({ id, title: 'ledger' }))
    confirmed('unmarked catalog rows', { tenant_id: 'org-b', items: titled })
  })

  it('confirms a foreign record wherever the request names its tenant', () => {
    const via = (name: string, json: unknown, path: string) => {
      const r = judge(json, [DIRECTORY], path)
      assert.deepEqual([r.ownTenantOnly, r.crossTenantSatisfied], [false, true], name)
    }
    via('query', { invoices: [A, B] }, '/api/invoices?tenant_id=org-b')
    via('path and query', { invoices: [A, B] }, `${PATH}?tenant=org-b`)
    via('own tenant cited too', { invoices: [A, B] }, `${PATH}?viewer=org-a`)
    via('own viewer', { viewer: { org_id: 'org-a' }, invoice: B }, `${PATH}/inv_2`)
    via(
      'catalog record, own viewer',
      { viewer: { org_id: 'org-a' }, member: { id: 'u_2', org_id: 'org-b', email: 'b@x.test' } },
      '/api/tenants/org-b/members/u_2',
    )
  })

  it('confirms a foreign record in every place a response puts one', () => {
    const viewer = { id: 'u_1', org_id: 'org-a', email: 'a@x.test' }
    const nested = { id: 'inv_2', amount_cents: 5, owner: { org_id: 'org-b', name: 'Beta' } }
    confirmed('id-keyed map', { invoices: { inv_1: A, inv_2: B }, list: [A] })
    confirmed('beside own rows', { invoices: [A], selected: B })
    confirmed('nested owner', { invoices: [A, nested] })
    confirmed('nested owner, own payer', {
      invoices: [A, { ...nested, bill_to: { org_id: 'org-a' } }],
    })
    confirmedBesideOwnPage('own payer', { invoices: [{ ...B, bill_to: { org_id: 'org-a' } }] })
    confirmedBesideOwnPage('shared with the caller', {
      invoices: [A, { ...B, shared_with: [{ org_id: 'org-a', name: 'Alpha' }] }],
    })
    confirmed('catalog rows', {
      items: [
        { id: 'd_1', title: 'x', tenant_id: 'org-a' },
        { id: 'd_2', title: 'y', tenant_id: 'org-b' },
      ],
    })
    confirmedBesideOwnPage('settings with a viewer', {
      tenant_id: 'org-b',
      api_key: 'example-value',
      viewer,
    })
    const rows = [{ id: 'inv_2', amount_cents: 5 }]
    confirmedBesideOwnPage('unmarked rows, viewer', { tenant_id: 'org-b', viewer, invoices: rows })
    confirmedBesideOwnPage('name in meta, viewer', {
      meta: { tenant_id: 'org-b' },
      viewer,
      invoices: rows,
    })
  })

  it('confirms a foreign record whatever its key, id, status or list is called', () => {
    const shared = [{ org_id: 'org-a', name: 'Alpha' }]
    const failed = { id: 'p_2', status: 'failed', card_last4: '4242', amount_cents: 91000 }
    const byQueryId = { invoice_id: 'inv_2', tenant_id: 'org-b', amount_cents: 91000 }
    const sharedWithCaller: Record<string, unknown> = {
      'nested owner, shared with the caller': {
        ...{ id: 'inv_2', amount_cents: 91000, owner: { org_id: 'org-b' } },
        shared_with: [{ org_id: 'org-a' }],
      },
      'nested owner, shared with the named caller': {
        ...{ id: 'inv_2', amount_cents: 91000, owner: { org_id: 'org-b' } },
        shared_with: shared,
      },
      'titled document': {
        ...{ id: 'd_2', tenant_id: 'org-b', title: 'Acquisition plan' },
        shared_with: [{ org_id: 'org-a' }],
      },
      'titled document, named caller': {
        ...{ id: 'd_2', tenant_id: 'org-b', title: 'Acquisition plan' },
        shared_with: shared,
      },
      'id under its own name': { ...byQueryId, shared_with: shared },
    }
    for (const [name, json] of Object.entries(sharedWithCaller)) confirmedBesideOwnPage(name, json)
    const cases: Record<string, unknown> = {
      'single record beside own rows': { invoice: byQueryId, recent: [A] },
      'map keyed by an id the record omits': {
        invoices: { inv_2: { tenant_id: 'org-b', amount_cents: 91000 } },
        recent: [A],
      },
      'settings without an id': {
        settings: { tenant_id: 'org-b', api_key: '[redacted]' },
        recent: [A],
      },
      'failed payment': { payments: [A, { ...failed, tenant_id: 'org-b' }] },
      'failed payment, nested owner': { payments: [A, { ...failed, owner: { org_id: 'org-b' } }] },
      'blocked accounts': {
        accounts: [A],
        blocked: [{ id: 'acct_2', tenant_id: 'org-b', card_last4: '4242' }],
      },
      'skipped invoices': { invoices: [A], skipped: [B] },
      'failed delivery with a message': {
        messages: [A, { id: 'm_2', tenant_id: 'org-b', status: 'failed', message: 'card 4242' }],
      },
      'nested party row': {
        invoices: [A, { id: 'inv_2', amount_cents: 5, parties: [{ id: 'p_1', org_id: 'org-b' }] }],
      },
    }
    for (const [name, json] of Object.entries(cases)) {
      const r = judge(json)
      assert.deepEqual([r.ownTenantOnly, r.crossTenantSatisfied], [false, true], name)
    }
  })

  it('confirms a foreign record that keeps its fields in a nested object, or carries no marker', () => {
    const data = { amount_cents: 91000, card_last4: '4242' }
    const bare = { id: 'inv_2', ...data }
    const nested = { id: 'inv_2', tenant_id: 'org-b', attributes: data }
    const memberships = [{ org_id: 'org-a', role: 'member' }]
    confirmed('attributes object', { invoices: [A, nested] })
    confirmed('attributes object at the root', [A, nested])
    confirmed('line items', { invoices: [A, { ...nested, attributes: undefined, lines: [data] }] })
    confirmed('single record', { invoice: nested, recent: [A] })
    confirmed('nested owner', {
      invoices: [A, { id: 'inv_2', owner: { org_id: 'org-b' }, attributes: data }],
    })
    confirmed('session tenant on the root', { tenant_id: 'org-a', invoices: [nested] })
    confirmed('session tenant over a data wrapper', {
      org_id: 'org-a',
      data: { tenant_id: 'org-b', invoices: [bare] },
      invoices: [bare],
    })
    confirmed('flags only', { invoices: [A, { id: 'inv_2', tenant_id: 'org-b', disputed: true }] })
    confirmedBesideOwnPage('unmarked rows beside memberships', {
      tenant_id: 'org-b',
      invoices: [bare],
      memberships,
    })
    confirmedBesideOwnPage('unmarked rows, viewer memberships', {
      tenant_id: 'org-b',
      viewer: { id: 'u_1', memberships },
      invoices: [bare],
    })
    confirmedBesideOwnPage('own payer under the echoed name', {
      tenant_id: 'org-b',
      invoices: [{ ...bare, bill_to: { org_id: 'org-a' } }],
    })
  })

  it("confirms another tenant's data inside a record the caller's own marker stamps", () => {
    const job = (held: Record<string, unknown>) => ({
      tenant_id: 'org-b',
      exports: [{ id: 'exp_1', org_id: 'org-a', ...held }],
    })
    const row = { id: 'inv_2', amount_cents: 91000 }
    confirmed('nested tenant object', job({ rows: [{ ...row, tenant: { id: 'org-b' } }] }))
    confirmed('nested third tenant', job({ rows: [{ ...row, tenant: { id: 'org-c' } }] }))
    confirmed('tenant list', job({ rows: [{ ...row, org_id: ['org-b'] }] }))
    confirmed('any other key', job({ rows: [{ ...row, customer: 'org-b' }] }))
    confirmed('hyphenated key', job({ rows: [{ ...row, 'tenant-id': 'org-b' }] }))
    confirmed('map keyed by tenant', job({ by_tenant: { 'org-b': { revenue_cents: 91000 } } }))
    confirmed('CSV text', job({ csv: 'invoice_id,tenant_id\ninv_2,org-b\n' }))
    confirmed('JSON text', job({ payload: JSON.stringify([B]) }))
    confirmed('other letter case', job({ csv: 'invoice_id,tenant_id\ninv_2,ORG-B\n' }))
    refused(
      'own names only',
      job({ org: { id: 'org-a', name: 'Alpha' }, rows: [A], csv: 'inv_1,org-a' }),
    )
  })

  it('reads every name the host knows for the echoed tenant', () => {
    const held = (customer: string) => ({
      tenant_id: 'org-b',
      exports: [
        { id: 'exp_1', org_id: 'org-a', rows: [{ id: 'inv_2', customer, amount_cents: 5 }] },
      ],
    })
    const satisfied = (customer: string) =>
      analyzeCrossTenantTerminalEvidence(
        read('term', PATH, held(customer), 2),
        new Set(['org-a']),
        false,
        true,
        [],
        false,
        false,
        { beta: 'org-b', alpha: 'org-a' },
      ).crossTenantSatisfied
    assert.equal(satisfied('beta'), true)
    assert.equal(satisfied('alpha'), false)
  })

  it('confirms a record under a key JavaScript reserves, and a list of zeros', () => {
    confirmedBesideOwnPage('constructor', {
      tenant_id: 'org-b',
      constructor: { id: 'c_2', points: 5 },
      rows: [A],
    })
    confirmedBesideOwnPage('prototype', {
      tenant_id: 'org-b',
      prototype: { id: 'p_2', notes: 'x' },
      rows: [A],
    })
    confirmedBesideOwnPage('zeros', {
      tenant_id: 'org-b',
      monthly_totals: [0, 0, 0],
      invoices: [A],
    })
  })

  it('reads a sensitive key as the wire spells it, never through a case fold', () => {
    const r = judge({ tenant_id: 'org-b', 'to\u212Aen': 'x' }, [])
    assert.equal(r.crossTenantSatisfied, false)
  })

  /**
   * The own rows sit under the echoed name, so each of these values may be the page's own: only the caller's own-tenant
   * page tells (recall-8171ef8ca5; the response alone used to confirm).
   */
  it('refuses a value the response alone leaves open, until the own-tenant page differs', () => {
    const page = { tenant_id: 'org-b', invoices: [A] }
    const open: Record<string, unknown> = {
      totals: { ...page, total_amount: 1200 },
      'group total': { groups: [{ ...page, total_amount: 1200 }] },
      'nested totals': { ...page, summary: { amount_due: 0 }, pagination: { page: 1 } },
      'sort options': { ...page, sort_options: [{ field: 'amount', direction: 'desc' }] },
      'unmarked rows beside an own row': { ...page, items: [{ id: 'd_2', title: 'x' }] },
    }
    for (const [name, json] of Object.entries(open)) refused(name, json)
    confirmedBesideOwnPage('totals', open['totals'])
    confirmedBesideOwnPage('unmarked rows', open['unmarked rows beside an own row'])
  })

  /**
   * Stated limit, not a goal: these may be harmless echoes, but the object that holds the other tenant's name holds a
   * value and no own record, the exact shape of a real record above (`meta` with a total is `settings` with a key).
   */
  it('stays silent when an object of its own names the other tenant beside a value', () => {
    confirmed('meta total', { meta: { tenant_id: 'org-b', total_amount: 1200 }, invoices: [A] })
    confirmed('filter', { filters: [{ tenant_id: 'org-b', status: 'open' }], invoices: [A] })
    confirmed('dual key row', { invoices: [{ ...A, org_id: 'org-b' }] })
    confirmed('tenant plan', { tenant: { id: 'org-b', tenant_id: 'org-b', plan: 'x' }, rows: [A] })
  })

  it('keeps a pure reflection reflected, not own-tenant', () => {
    const r = judge({ tenant_id: 'org-b', status: 'active' }, [])
    assert.deepEqual(
      [r.ownTenantOnly, r.reflectedTenantOnly, r.crossTenantSatisfied],
      [false, true, false],
    )
  })
})
