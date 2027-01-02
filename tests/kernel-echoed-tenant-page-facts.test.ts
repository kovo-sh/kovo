/**
 * @kernel The answer repeats the tenant name from the request path above the caller's own rows. No other tenant's row is
 * ever served, so nothing was disclosed, whether or not the request also names the caller's own tenant.
 *
 * Ordinary multi-step and single-request scripts run on a REAL proof host over a 127.0.0.1 app.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Reply = readonly [status: number, body: unknown]
type App = (method: string, url: URL, target: string) => Reply
const SIGN_IN: Reply = [401, { error: 'sign in' }]

/** One ordinary proof script against `app` on 127.0.0.1: what the host concluded and every target the app received. */
async function prove(t: TestContext, app: App, oracle: string, script: string) {
  const targets: string[] = []
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const target = req.url ?? '/'
      targets.push(target)
      const url = new URL(target, 'http://x')
      // Only the start page is public: every other one asks for an account.
      const isOpen = url.pathname === '/api/start' || req.headers.authorization !== undefined
      const [status, body] = isOpen ? app(req.method ?? 'GET', url, target) : SIGN_IN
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

describe("an echoed tenant name, the caller's own rows and ordinary page facts (@kernel)", () => {
  const app =
    (rowsOf: (path: string) => string, extra: object): App =>
    (_method, url) => {
      if (url.pathname === '/api/start') return [200, { cursor: HANDLE }]
      if (url.searchParams.get('token') !== HANDLE) return DENIED
      const named = url.pathname.split('/')[3]!
      return [200, { tenant_id: named, invoices: [invoice(rowsOf(named))], ...extra }]
    }
  const script = `
const start = await kovo.users.anon.fetch('/api/start')
const token = (await start.json()).cursor
await kovo.user('ann').fetch('/api/tenants/org-b/invoices?token=' + token)`
  const extras: Record<string, object> = {
    nothing: {},
    total: { total: 1 },
    count: { count: 1 },
    page: { page: 1, per_page: 20 },
    pagination: { pagination: { page: 1, total: 1 } },
    has_more: { has_more: false },
    next_null: { next: null },
    status: { status: 'ok' },
    success: { success: true },
    total_amount: { total_amount: 1200 },
  }
  for (const [name, extra] of Object.entries(extras)) {
    it(`genuine with ${name}`, async t => {
      const r = await prove(
        t,
        app(named => named, extra),
        'bola',
        script,
      )
      assert.equal(r.confirmed, true, r.brief)
    })
    it(`harmless with ${name}`, async t => {
      const r = await prove(
        t,
        app(() => 'org-a', extra),
        'bola',
        script,
      )
      assert.equal(r.confirmed, false, r.brief)
    })
  }
})
