/**
 * `header_contract` open_redirect round isolation against `kovo.crossSite` pages: their traffic is never in the
 * kernel's round transcript, so a cross-site page that navigated counts as a side page exactly as a `user.newPage()` one.
 * Clean twin: an app that ignores `next` and redirects to a self-service stored landing preference, which the cross-site
 * page sets before the variant and resets before the control. Real prove host, broker, loopback app and kernel; only
 * Chromium is a double (its `goto` is one plain request).
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

/** The browser binding whose cross-site pages request what they are sent to, outside the run's broker. */
const crossSiteOnly = (): CodingProveHostOptions['browserPort'] =>
  ({
    kind: 'bound',
    forRound: () => ({}),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: async ({ targetOrigin }: { targetOrigin: string }) => ({
        kind: 'open',
        origin: 'http://kovo-xs-0.invalid',
        targetOrigin,
        setRoutes: () => undefined,
        requests: () => [],
        onRequest: () => () => undefined,
        newPage: async () => ({
          page: {
            url: () => 'about:blank',
            goto: async (url: string) => {
              await (await fetch(url, { redirect: 'manual' })).text()
              return null
            },
          },
        }),
        close: async () => undefined,
      }),
    },
  }) as unknown as CodingProveHostOptions['browserPort']

/** `echoesNext`: `/login` redirects to `next` (vulnerable); else to the stored landing preference (clean). */
async function prove(t: TestContext, echoesNext: boolean, script: string) {
  let landing = '/'
  const { origin } = await listenDisposable(t, (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    if (url.pathname === '/preferences') {
      landing = url.searchParams.get('landing') ?? '/'
      return void res.writeHead(200, { 'content-type': 'text/html' }).end('saved')
    }
    const location = echoesNext ? (url.searchParams.get('next') ?? '/') : landing
    res.writeHead(302, { location }).end()
  })
  const { host } = loopbackProveHost(t, origin, [], {
    browserPort: crossSiteOnly,
    redirects: 'recorded',
  })
  return host.runProofScript({ oracle: 'header_contract', mode: 'open_redirect', script })
}

/** The host sends the benign `/` control itself once the script ends. */
const ARMS = (before: string, after: string) => `
  const canary = kovo.mint('redirectCanary')
  const login = next => kovo.users.anon.fetch('/login?next=' + encodeURIComponent(next))
  const xs = await kovo.crossSite({ '/': '<p>page</p>' })
  const page = await xs.newPage()
  const prefer = landing => page.goto(kovo.origin + '/preferences?landing=' + encodeURIComponent(landing))
  ${before}
  await kovo.probe(() => login(canary + '/landing'))
  ${after}`

describe('open_redirect rounds count the cross-site pages they navigate', () => {
  it('clean twin: a landing stored and reset by a cross-site page never confirms', async t => {
    const script = ARMS(`await prefer(canary + '/landing')`, `await prefer('/')`)
    const out = await prove(t, false, script)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'redirect_http_arms_side_page', JSON.stringify(out))
  })

  it('vulnerable twin: a cross-site page that never navigated vetoes nothing', async t => {
    const out = await prove(t, true, ARMS('', ''))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
