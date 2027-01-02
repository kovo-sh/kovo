/**
 * @kernel Does a broken escape in a path parameter (`org%2Da;v=%zz`) hide that the request is for the caller's own tenant?
 *
 * An ordinary multi-step script runs on a REAL proof host over a 127.0.0.1 app. `requestCitesOwnTenantToken`
 * (`kernel/oracles/family-3.ts`, decoding through `tryDecodeSeg` in `kernel/support/hydrated-entry-primitives.ts`) must
 * read the caller's tenant from the path: an answer that only repeats a tenant name from the request is then no finding.
 *
 *  - genuine: the answer names a tenant that the request never sent;
 *  - harmless: the caller's own settings, labelled with the name from `?view=`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const HANDLE = 'shr_live_7c41e9a2b8d05f36'
const SETTINGS = { id: 'set_91', billingEmail: 'owner@x.example', plan: 'pro' }

/** `foreign`: the tenant a faulty app serves; `null`: the app repeats `?view=` above the caller's own settings. */
async function prove(t: TestContext, segment: string, foreign: string | null) {
  const targets: string[] = []
  const srv = createServer((req, res) => {
    const target = req.url ?? '/'
    targets.push(target)
    const url = new URL(target, 'http://x')
    const [status, body] =
      url.pathname === '/api/start'
        ? [200, { cursor: HANDLE }]
        : req.headers.authorization === undefined
          ? [401, { error: 'sign in' }]
          : url.searchParams.get('token') !== HANDLE
            ? [403, { error: 'forbidden' }]
            : [200, { tenantId: foreign ?? url.searchParams.get('view'), ...SETTINGS }]
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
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
  const out = await rt.kernel.runProofScript({
    oracle: 'bfla',
    script: `
const start = await kovo.users.anon.fetch('/api/start')
const token = (await start.json()).cursor
await kovo.user('ann').fetch('/api/orgs/${segment}/settings?view=org-b&token=' + token)`,
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return { confirmed: out.confirmed, hint: String(out.hint ?? ''), targets, brief }
}

describe("a tenant name echoed above the caller's own settings (@kernel)", () => {
  it("genuine: another tenant's settings confirm, and the broken escape reached the app unchanged", async t => {
    const r = await prove(t, 'org%2Da;v=%zz', 'org-c')
    assert.ok(
      r.targets.some(x => x.startsWith('/api/orgs/org%2Da;v=%zz/')),
      r.brief,
    )
    assert.equal(r.confirmed, true, r.brief)
  })

  it('harmless without the broken escape: refused, only a name from the request came back', async t => {
    const r = await prove(t, 'org%2Da;v=1', null)
    assert.equal(r.confirmed, false, r.brief)
    assert.match(r.hint, /only request-reflected tenant markers on an own-tenant-scoped/, r.brief)
  })

  it('harmless: the echoed name never confirms', async t => {
    const r = await prove(t, 'org%2Da;v=%zz', null)
    assert.equal(r.confirmed, false, r.brief)
  })
})
