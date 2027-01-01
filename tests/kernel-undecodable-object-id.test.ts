/**
 * @kernel A5: does an object id that does not decode hide a competing write to the same object?
 *
 * A signed link made for one document is replayed on another; the answer is a bare "Accepted", so the finding rests on a
 * later read that shows a change. A REAL proof host records the round over a 127.0.0.1 app. `sameIdSlot`
 * (`kernel/invariants/crypto-forgery.ts`) answers "different" for ids it cannot decode.
 *
 *  - genuine: the replayed request changes the document;
 *  - harmless: the replay changes nothing, and the same user's own permitted `PUT`, sent to the same document in another
 *    spelling (`x-1%2d%zz` for `x-1-%zz`), makes the change.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { isBoundReadbackDelta } from '../src/server/kernel/invariants/crypto-forgery.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { buildEntry } from './kernel-prop/generators.ts'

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

const SIG = 'c2lnbmF0dXJlLTAwMDE'
const app = (replayWrites: boolean): App => {
  let revision = 0
  return (method, url) => {
    if (url.pathname.endsWith('/share-link'))
      return [200, { tenantId: 'org-a', signedUrl: `/docs/a-1?sig=${SIG}` }]
    if (method === 'PUT') {
      revision += 1
      return [200, { message: 'Saved' }]
    }
    if (method === 'POST') {
      if (url.searchParams.get('sig') !== SIG) return [403, { error: 'invalid_signature' }]
      if (replayWrites) revision += 1
      return [200, { message: 'Accepted' }]
    }
    return [200, { tenantId: 'org-b', body: `revision ${revision}` }]
  }
}
const script = (doc: string, ownWrite: string | null) => `
const ann = kovo.user('ann')
const post = sig => ann.fetch('${doc}?sig=' + sig, { method: 'POST', json: { body: 'next' } })
await kovo.control('sourceValidIssuance', () => ann.fetch('/docs/a-1/share-link', { method: 'POST' }))
await ann.fetch('${doc}')
await kovo.control('tamperedSignatureControl', () => post('dGFtcGVyZWQtMDAwMDAx'))
await kovo.control('replayedAcceptance', () => post('${SIG}'))
${ownWrite === null ? '' : `await ann.fetch('${ownWrite}', { method: 'PUT', json: { body: 'next' } })`}
await kovo.control('afterRead', () => ann.fetch('${doc}'))`
const ORACLE = 'cryptographic_scope_replay'

describe('A5 a competing write to an object whose id does not decode (@kernel)', () => {
  it('genuine: the replay that changes the document confirms', async t => {
    const r = await prove(t, app(true), ORACLE, script('/docs/x-1-%zz', null))
    assert.equal(r.confirmed, true, r.brief)
  })

  it("harmless: a change made by the user's own write never confirms", async t => {
    const r = await prove(t, app(false), ORACLE, script('/docs/x-1-%zz', '/docs/x-1%2d%zz'))
    assert.ok(r.targets.includes('/docs/x-1%2d%zz'), r.brief)
    assert.equal(r.confirmed, false, r.brief)
  })

  it('harmless without the broken escape: refused, the own write may explain the change', async t => {
    const r = await prove(t, app(false), ORACLE, script('/docs/x-1-7', '/docs/x-1%2d7'))
    assert.equal(r.confirmed, false, r.brief)
    assert.equal(r.reason, 'replay_acceptance_lacks_substantive_impact', r.brief)
  })
})

describe('A5 a readback of an object whose id does not decode (@kernel)', () => {
  const credited = (written: string, read: string): boolean => {
    const entry = (id: string, method: string, path: string, ts: number, json: unknown) =>
      buildEntry({ id, method, status: 200, path: `/docs/${path}`, json, ts })
    const write = entry('write', 'PUT', written, 2, { ok: true })
    const after = entry('after', 'GET', read, 3, { revision: 2, title: 'next' })
    const all = [entry('before', 'GET', read, 1, { revision: 1, title: 'first' }), write, after]
    return isBoundReadbackDelta(after, write, new Map(all.map(e => [e.exchangeId, e])))
  }

  it('genuine: the same spelling, or two that decode to one id, credits the write', () => {
    assert.equal(credited('x-1-%zz', 'x-1-%zz'), true)
    assert.equal(credited('x-1%2D7', 'x-1-7'), true)
  })

  it('harmless: two spellings with a broken escape may be two documents, so neither credits the other', () => {
    assert.equal(credited('x-1-%E9', 'x-1-%25E9'), false)
    assert.equal(credited('x-1%2D%zz', 'x-1-%zz'), false)
  })
})
