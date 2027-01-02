/** Zero-account auth_bypass differential over the real coding-prove runtime and loopback wire. */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

for (const [name, acceptsForwardedIdentity] of [
  ['forwarded identity bypass', true],
  ['clean twin', false],
] as const) {
  test(`auth_bypass with zero configured accounts: ${name}`, async t => {
    const seen: boolean[] = []
    const server = createServer((req, res) => {
      if (req.method !== 'GET' || req.url !== '/admin') {
        res.writeHead(404).end()
        return
      }
      const forwarded = req.headers['x-forwarded-user'] === 'qa-reviewer'
      seen.push(forwarded)
      if (acceptsForwardedIdentity && forwarded) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(
          JSON.stringify({ admin: true, records: [{ id: 'review-record', state: 'visible' }] }),
        )
      } else {
        res.writeHead(403).end()
      }
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${address.port}`,
      personas: {},
    })
    t.after(() => rt.dispose())

    const out = await rt.kernel.runProofScript({
      oracle: 'auth_bypass',
      mode: 'client_supplied_identity',
      script: `
        await kovo.control(() => kovo.users.anon.fetch('/admin'));
        await kovo.probe(() => kovo.users.anon.fetch('/admin', { headers: { 'x-forwarded-user': 'qa-reviewer' } }));
      `,
    })
    assert.ok(seen.includes(false), 'anonymous control reached the loopback target')
    assert.ok(seen.includes(true), 'forwarded-identity variant reached the loopback target')
    // With no account, no wire fact shows whose data the bypass reached: the vulnerable build is a Tier 2 lead (its
    // admission is `auth-bypass-wire-content.test.ts`), and the clean twin is refused before that question.
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(
      out.reasonCode,
      acceptsForwardedIdentity ? 'auth_bypass_content_unproven' : 'auth_bypass_probe_not_served',
      JSON.stringify(out),
    )
    assert.equal(out.receiptId, undefined, 'no confirmed receipt')
  })
}
