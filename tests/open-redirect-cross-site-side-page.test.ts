/**
 * `header_contract` open_redirect round isolation against `kovo.crossSite` pages: their traffic is never in the
 * kernel's round transcript, so a cross-site page that navigated counts as a side page exactly as a `user.newPage()` one.
 * Clean twin: an app that ignores `next` and redirects to a self-service stored landing preference, which the cross-site
 * page sets before the variant and resets before the control. Real seam runtime, prove host, kernel and Chromium over a
 * loopback app; skips on a node without Playwright Chromium.
 */
import assert from 'node:assert/strict'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

let chromiumGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

/** `echoesNext`: `/login` redirects to `next` (vulnerable); else to the stored landing preference (clean). */
async function prove(t: TestContext, echoesNext: boolean, script: string) {
  const app = { landing: '/', saves: 0 }
  const { origin } = await listenDisposable(t, (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    if (url.pathname === '/preferences') {
      app.landing = url.searchParams.get('landing') ?? '/'
      app.saves += 1
      return void res.writeHead(200, { 'content-type': 'text/html' }).end('saved')
    }
    const location = echoesNext ? (url.searchParams.get('next') ?? '/') : app.landing
    res.writeHead(302, { location }).end()
  })
  const rt = await createSeamScanRuntime({ target: origin, browser: true })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'header_contract', mode: 'open_redirect', script },
  })
  return { out, saves: app.saves, detail: JSON.stringify(out) }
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
    if (chromiumGap) return t.skip(chromiumGap)
    const script = ARMS(`await prefer(canary + '/landing')`, `await prefer('/')`)
    const { out, saves, detail } = await prove(t, false, script)
    assert.equal(out.confirmed, false, detail)
    assert.equal(out.reasonCode, 'redirect_http_arms_side_page', detail)
    assert.equal(saves, 2, 'the cross-site page reached the app before the variant and after it')
  })

  it('vulnerable twin: a cross-site page that never navigated vetoes nothing', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, detail } = await prove(t, true, ARMS('', ''))
    assert.equal(out.confirmed, true, detail)
  })
})
