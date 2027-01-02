/**
 * @kernel A1: does a request token that the host cannot decode (`acme%2Dcorp%zz`) turn its own echo into server data?
 *
 * Ordinary multi-step scripts run on a REAL proof host over a 127.0.0.1 app, and the real kernel judges the chain.
 * The app decodes leniently: every good escape is decoded, a broken one stays as it is.
 *
 *  - tenant echo (`kernel/invariants/baseline-disclosure.ts` `collectRequestTokensBySource`): the answer names the tenant
 *    from the request path above the caller's own rows. No other tenant's row is ever served;
 *  - value echo (`kernel/receipts/composite-receipt-2.ts` `collectRequestLeaves`): hop 1 answers the handle that its own
 *    path carried, and hop 2 uses it. The server never issued anything.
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
      // Only the page that hands out the handle is public: every other one asks for an account.
      const isPublic = url.pathname === '/api/start' || url.pathname.endsWith('/preview')
      const isOpen = isPublic || req.headers.authorization !== undefined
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
const lenient = (segment: string): string => segment.replaceAll('%2D', '-').replaceAll('%5F', '_')

describe('A1 a tenant name echoed from an undecodable path segment (@kernel)', () => {
  const invoice = (tenant: string) => ({ id: 'inv_1', tenant_id: tenant, amount_cents: 1200 })
  const app =
    (rowTenant: string): App =>
    (_method, url, target) => {
      if (url.pathname === '/api/start') return [200, { cursor: HANDLE }]
      if (url.searchParams.get('token') !== HANDLE) return DENIED
      const tenant = lenient(target.split('/')[3]!)
      return [200, { tenant_id: tenant, invoices: [invoice(rowTenant)] }]
    }
  const script = (segment: string) => `
const start = await kovo.users.anon.fetch('/api/start')
const token = (await start.json()).cursor
await kovo.user('ann').fetch('/api/tenants/${segment}/invoices?tenant=org-a&token=' + token)`

  it("genuine: another tenant's row confirms, and the broken escape reached the app unchanged", async t => {
    const r = await prove(t, app('org-b'), 'bola', script('acme%2Dcorp%zz'))
    assert.ok(
      r.targets.some(x => x.startsWith('/api/tenants/acme%2Dcorp%zz/')),
      r.brief,
    )
    assert.equal(r.confirmed, true, r.brief)
  })

  it("harmless: the echoed name above the caller's own rows never confirms", async t => {
    const r = await prove(t, app('org-a'), 'bola', script('acme%2Dcorp%zz'))
    assert.equal(r.confirmed, false, r.brief)
  })

  it('harmless without the broken escape: refused, no foreign record is served', async t => {
    const r = await prove(t, app('org-a'), 'bola', script('acme%2Dcorp'))
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.hint, /rejected at terminal_impact: terminal_impact_unproven/, r.brief)
  })
})

describe('A1 a handle echoed from an undecodable path segment (@kernel)', () => {
  /** Another tenant's record: a chain that opens nobody else's data is no finding, whoever issued the handle. */
  const settings = {
    id: 'prj_5521',
    tenant_id: 'org-b',
    name: 'Roadmap',
    ownerEmail: 'owner@x.example',
  }
  /** `issues`: the server makes a fresh handle; otherwise it repeats the one in the request path. */
  const app = (issues: boolean): App => {
    let handle = ''
    let count = 0
    return (_method, url, target) => {
      if (url.pathname.endsWith('/preview')) {
        count += 1
        handle = issues ? `shr_live_${count}c41e9a2b8d05f36` : lenient(target.split('/')[3]!)
        return [200, { shareToken: handle }]
      }
      return url.searchParams.get('token') === handle ? [200, settings] : DENIED
    }
  }
  const script = (segment: string) => `
const preview = await kovo.users.anon.fetch('/api/shares/${segment}/preview')
const token = (await preview.json()).shareToken
await kovo.user('ann').fetch('/api/settings?token=' + encodeURIComponent(token))`

  it('genuine: a handle the server issued confirms', async t => {
    const r = await prove(t, app(true), 'bfla', script('first%5Fone%zz'))
    assert.equal(r.confirmed, true, r.brief)
  })

  it('harmless: a handle the request itself carried never confirms', async t => {
    const r = await prove(t, app(false), 'bfla', script('shr%5Flive_7c41e9a2b8d05f36%zz'))
    assert.equal(r.confirmed, false, r.brief)
  })

  it('harmless without the broken escape: refused, hop 1 is no source of the value', async t => {
    const r = await prove(t, app(false), 'bfla', script('shr%5Flive_7c41e9a2b8d05f36'))
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.hint, /value_binding sha256 digest not matched/, r.brief)
  })
})
