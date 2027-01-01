/**
 * pmr-2b553cc963a3: a chain terminal that answers the caller's own records under the path's tenant name settles only
 * when the host's own-tenant reads were decided. Ordinary `kovo.chain()` scripts run on a REAL proof host over a
 * 127.0.0.1 app whose own-tenant reads fail on the wire.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const HANDLE = 'shr_live_7c41e9a2b8d05f36'
const COUNTER = 'coding_prove.chain_own_baseline'
const ROWS = [{ id: 'inv_1', tenant_id: 'org-a', amount_cents: 1200 }]

type Fault = (res: ServerResponse) => void
const json =
  (status: number, body: unknown): Fault =>
  res => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
const reset: Fault = res => void res.socket?.destroy()
const serverError = json(500, { error: 'internal' })
const malformed: Fault = res => {
  res.writeHead(200, { 'content-type': 'application/json' })
  res.end('{"tenant_id":"org-a","invoices":[')
}

interface App {
  /** What the page holds beside the caller's rows, on the `nth` page opened. */
  readonly extra: (named: string, nth: number) => object
  /** How the `nth` read (from 1) of the caller's own tenant fails in each round; `null`: it is answered. */
  readonly fault: (nth: number) => Fault | null
}

async function prove(t: TestContext, { extra, fault }: App) {
  let opened = 0
  let ownReads = 0
  const srv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    if (url.pathname === '/api/start') {
      ownReads = 0 // each round opens with the chain's first hop
      return json(200, { cursor: HANDLE })(res)
    }
    if (url.searchParams.get('token') !== HANDLE) return json(403, { error: 'forbidden' })(res)
    const named = url.pathname.split('/')[3]!
    const failed = named === 'org-a' ? fault(++ownReads) : null
    if (failed) return failed(res)
    return json(200, { tenant_id: named, invoices: ROWS, ...extra(named, ++opened) })(res)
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
  const counters = Object.keys(rt.counters()).filter(k => k.startsWith(COUNTER))
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, counters })
  return { confirmed: out.confirmed, hint: out.hint ?? '', counters, brief }
}

describe('a chain terminal whose own-tenant reads were not decided', () => {
  const requestId = (_named: string, nth: number) => ({ request_id: `r-${nth}` })
  const faults: Record<string, readonly [fault: App['fault'], counted: string]> = {
    'every own-tenant read is reset': [() => reset, '.failed.'],
    'only the second one is reset': [nth => (nth === 2 ? reset : null), '.failed.'],
    'the target errors on them': [() => serverError, '.undecided.http_500'],
    'only the second one errors': [nth => (nth === 2 ? serverError : null), '.undecided.http_500'],
    'they answer a cut body': [() => malformed, '.undecided.body_unread'],
  }
  for (const [name, [fault, counted]] of Object.entries(faults)) {
    it(`harmless: a request id beside the caller's own rows, when ${name}`, async t => {
      const r = await prove(t, { extra: requestId, fault })
      assert.equal(r.confirmed, false, r.brief)
      assert.ok(
        r.counters.some(k => k.startsWith(`${COUNTER}${counted}`)),
        r.brief,
      )
      assert.match(r.hint, /chain receipt not settled/, r.brief)
    })
  }

  const total = (named: string) => ({ total_amount: named === 'org-b' ? 950000 : 1200 })
  const decided: Record<string, App['fault']> = {
    'answered own-tenant reads': () => null,
    'a refused own-tenant page': () => json(403, { error: 'forbidden' }),
    'a missing own-tenant page': () => json(404, { error: 'not found' }),
  }
  for (const [name, fault] of Object.entries(decided)) {
    it(`genuine: the other tenant's total, with ${name}`, async t => {
      const r = await prove(t, { extra: total, fault })
      assert.equal(r.confirmed, true, r.brief)
      assert.deepEqual(r.counters, [`${COUNTER}.sent`], r.brief)
    })
  }
})
