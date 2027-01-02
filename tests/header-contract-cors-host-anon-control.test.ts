/**
 * The host's own anonymous control of a `cors_credentialed_read` round may record several `anon` exchanges (a login
 * redirect's landing page and re-request, a gateway-flap resend); they are one control, never an over-filled slot
 * (pmr-5fd36534d757). Real prove host, broker and kernel against a loopback target; the Chromium read is the scripted
 * process edge.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import type { ProveCorsReadPort } from '../src/server/verify/coding-prove/prove-cors-browser-witness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE = { handle: 'alice', tenant: 't1', role: 'member', token: 'sess-alice-7d20a4c911' }
const PROFILE = { email: 'alice.private@corp.test', plan: 'enterprise-annual' }

/**
 * `/account` bounces an anonymous caller to `/login`; `/flap-account` does so after one 503 and `/flap-denied` answers
 * one 503, then 401; `/walled` bounces to `/consent`, which opens it to everyone (the harness keeps no
 * cookie jar, so the fixture remembers the visit). `anonymous` lists every
 * anonymous request as `path status`, in arrival order.
 */
async function serveTarget(t: TestContext): Promise<{ origin: string; anonymous: string[] }> {
  const anonymous: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://loopback')
    const known = req.headers['x-fixture-session'] === ALICE.token
    const reply = (status: number, headers: Record<string, string>, body = ''): void => {
      if (!known) anonymous.push(`${pathname} ${status}`)
      res.writeHead(status, headers)
      res.end(body)
    }
    const html = { 'content-type': 'text/html' }
    if (pathname === '/login') return reply(200, html, '<h1>Sign in</h1>')
    if (pathname === '/consent') return reply(200, html, '<h1>Welcome</h1>')
    const json = { 'content-type': 'application/json', vary: 'Origin' }
    const consented = pathname === '/walled' && anonymous.includes('/consent 200')
    if (known || consented) {
      const from = req.headers.origin
      const cors: Record<string, string> = from
        ? { 'access-control-allow-origin': from, 'access-control-allow-credentials': 'true' }
        : {}
      return reply(200, { ...json, ...cors }, JSON.stringify(PROFILE))
    }
    if (pathname.startsWith('/flap-') && anonymous.length === 0) return reply(503, {})
    if (pathname === '/flap-denied') return reply(401, json, '{"error":"unauthorized"}')
    return reply(302, { location: pathname === '/walled' ? '/consent' : '/login' })
  })
  return { origin, anonymous }
}

/** `control` runs before the probe, `bindings` after it. */
async function proveCors(t: TestContext, path: string, bindings = '', control = '') {
  const { origin, anonymous } = await serveTarget(t)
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
      forRound: () => assert.fail('no page is driven by CORS settlement'),
      crossOriginRead,
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    }),
  })
  const out = await host.runProofScript({
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    script: `
      const canary = kovo.mint('corsCanaryOrigin')
      ${control}
      await kovo.probe(() => kovo.user('alice').fetch('${path}', { headers: { origin: canary } }))
      ${bindings}`,
  })
  return { out, anonymous }
}

describe('cors_credentialed_read host anonymous control', () => {
  for (const { path, round } of [
    { path: '/account', round: ['/account 302', '/login 200', '/account 302'] },
    { path: '/flap-denied', round: ['/flap-denied 503', '/flap-denied 401'] },
    {
      path: '/flap-account',
      round: ['/flap-account 503', '/flap-account 302', '/login 200', '/flap-account 302'],
    },
  ]) {
    it(`TP twin: ${round.join(', ')} is one control and the finding confirms`, async t => {
      const { out, anonymous } = await proveCors(t, path)
      assert.deepEqual(anonymous.slice(0, round.length), round)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
  }

  it('clean twin: a wall that opens to everyone after its redirect rejects as public', async t => {
    const { out, anonymous } = await proveCors(t, '/walled')
    assert.deepEqual(anonymous, ['/walled 302', '/consent 200', '/walled 200'])
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /^cors_.*private/, JSON.stringify(out))
  })

  const signedInControl = (path: string) =>
    `await kovo.control(() => kovo.user('alice').fetch('${path}'))`

  it('TP twin: a signed-in scripted control leaves the slot to the host control and the finding confirms', async t => {
    const { out, anonymous } = await proveCors(t, '/account', '', signedInControl('/account'))
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(anonymous[0], '/account 302')
  })

  it('clean twin: a signed-in scripted control never hides that everyone is served', async t => {
    const { out, anonymous } = await proveCors(t, '/walled', '', signedInControl('/walled'))
    assert.deepEqual(anonymous, ['/walled 302', '/consent 200', '/walled 200'])
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /^cors_.*private/, JSON.stringify(out))
  })

  it('a script never fills the anon slot, so several anon exchanges are always the host control', async t => {
    const { out } = await proveCors(
      t,
      '/account',
      `await kovo.control(['anon'].join(), () => kovo.users.anon.fetch('/account'))`,
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(out.hint ?? '', /"anon" is not a slot a control fills/)
  })
})
