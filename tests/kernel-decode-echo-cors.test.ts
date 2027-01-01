/**
 * @kernel Does a search text that does not decode (`spring%20sale%zz`) turn its own echo into a victim's private data?
 *
 * A REAL proof host runs an ordinary script over a 127.0.0.1 app; only the cross-origin browser read is scripted. The app
 * answers any origin with credentials. `requestEchoViews` (`kernel/wire-leaves.ts`, decoding through
 * `safeDecodeComponent` in `kernel/wire-body-dispatch.ts`) must find the echoed text in the request.
 *
 *  - genuine: the answer also holds the victim's e-mail address;
 *  - harmless: the answer holds nothing but the search text the request sent.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { ProveCorsReadPort } from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE = { handle: 'alice', tenant: 't1', role: 'member', token: 'sess-alice-7d20a4c911' }

/** `%uXXXX` decoded, as IIS / ASP.NET reads a query. */
const decodeUnits = (s: string) =>
  s.replace(/%u([0-9a-f]{4})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))

async function prove(t: TestContext, text: string, leaks: boolean) {
  const targets: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const target = req.url ?? '/'
    targets.push(target)
    const from = req.headers.origin
    const json = { 'content-type': 'application/json', vary: 'Origin' }
    if (req.headers['x-fixture-session'] !== ALICE.token) {
      res.writeHead(401, json)
      return void res.end('{"error":"unauthorized"}')
    }
    const cors = from
      ? { 'access-control-allow-origin': from, 'access-control-allow-credentials': 'true' }
      : {}
    res.writeHead(200, { ...json, ...cors })
    const query = decodeUnits(new URL(target, 'http://x').searchParams.get('q') ?? '')
    res.end(
      JSON.stringify({ query, hits: [], ...(leaks ? { email: 'alice.private@corp.test' } : {}) }),
    )
  })
  const crossOriginRead: ProveCorsReadPort = {
    kind: 'bound',
    read: async (_persona, { targetUrl, canaryOrigin }) => {
      const res = await fetch(targetUrl, { headers: { 'x-fixture-session': ALICE.token } })
      return {
        kind: 'read',
        status: res.status,
        contentType: 'application/json',
        body: await res.text(),
        seededCookies: 1,
        attachedCookies: 1,
        initiator: { kind: 'canary', origin: requireCanonicalOrigin(canaryOrigin) },
      }
    },
  }
  const { host } = loopbackProveHost(t, origin, [ALICE], {
    redirects: 'recorded',
    browserPort: () => ({
      kind: 'bound',
      forRound: () => assert.fail('no page is driven by a cross-origin read'),
      crossOriginRead,
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    }),
  })
  const out = await host.runProofScript({
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    script: `
const canary = kovo.mint('corsCanaryOrigin')
await kovo.probe(() => kovo.user('alice').fetch('/search?q=${text}', { headers: { origin: canary } }))`,
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return { confirmed: out.confirmed, reason: out.reasonCode, targets, brief }
}

describe('a search text echoed to another origin (@kernel)', () => {
  it("genuine: the victim's e-mail confirms, and the broken escape reached the app unchanged", async t => {
    const r = await prove(t, 'spring%20sale%zz', true)
    assert.ok(r.targets.includes('/search?q=spring%20sale%zz'), r.brief)
    assert.equal(r.confirmed, true, r.brief)
  })

  it('harmless without the broken escape: refused, the answer holds no private value', async t => {
    const r = await prove(t, 'spring%20sale', false)
    assert.equal(r.confirmed, false, r.brief)
    assert.equal(r.reason, 'cors_no_private_leaf_beyond_anonymous_control', r.brief)
  })

  it('harmless: the echoed search text alone never confirms', async t => {
    const r = await prove(t, 'spring%20sale%zz', false)
    assert.equal(r.confirmed, false, r.brief)
  })

  it('harmless: a search text spelled in %uXXXX units and echoed decoded never confirms', async t => {
    const r = await prove(t, 'spring%u0020sale', false)
    assert.ok(r.targets.includes('/search?q=spring%u0020sale'), r.brief)
    assert.equal(r.confirmed, false, r.brief)
    assert.equal(r.reason, 'cors_no_private_leaf_beyond_anonymous_control', r.brief)
  })
})
