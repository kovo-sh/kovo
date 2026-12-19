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
        kovo.bind({ control: await kovo.http('anonymous', { method: 'GET', url: '/admin' }) });
        await kovo.diff({ probe: () => kovo.http('anonymous', {
          method: 'GET', url: '/admin', headers: { 'x-forwarded-user': 'qa-reviewer' }
        }) });
      `,
    })
    assert.ok(seen.includes(false), 'anonymous control reached the loopback target')
    assert.ok(seen.includes(true), 'forwarded-identity variant reached the loopback target')
    assert.equal(out.confirmed, acceptsForwardedIdentity, JSON.stringify(out))
    if (acceptsForwardedIdentity) {
      assert.equal(out.round, 2)
      assert.ok(out.receiptId)
    } else {
      assert.equal(out.receiptId, undefined, 'clean twin has no confirmed receipt')
    }
  })
}
