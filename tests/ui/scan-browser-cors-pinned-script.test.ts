/**
 * A script of a CDN outside the scan's scope, loaded in several modes, against the same Chromium without interception.
 * The scan browser pins the bytes of such a script for the whole run, and must still let each page run what the CDN
 * answers to that page's own kind of request.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type { Browser, Page } from 'playwright-core'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker, type Grant } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { PLAIN_LIVE_PAGE } from '../helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

async function serve(t: TestContext, app: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(app)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/**
 * An app whose pages load one CDN script each, and that CDN. It answers a request that names an `Origin` with a
 * permission (never for `closed.js`) and with bytes of their own; every answer is numbered.
 */
async function appAndCdn(t: TestContext) {
  const fetched: string[] = []
  const cdn = await serve(t, (req, res) => {
    const kind = req.headers.origin === undefined ? 'plain' : 'cors'
    const permits = kind === 'cors' && req.url !== '/closed.js'
    const allow = permits ? { 'access-control-allow-origin': req.headers.origin } : {}
    fetched.push(`${req.url} ${kind}`)
    res
      .writeHead(200, { 'content-type': 'text/javascript', vary: 'Origin', ...allow })
      .end(`globalThis.ran = { kind: '${kind}', answer: ${fetched.length} }`)
  })
  const app = await serve(t, (req, res) => {
    const [, mode, script] = (req.url ?? '').split('/')
    const src = `${cdn}/${script}`
    const tag = {
      plain: `<script src="${src}"></script>`,
      crossorigin: `<script crossorigin src="${src}"></script>`,
      module: `<script type="module" src="${src}"></script>`,
      // The document names another script of that CDN only; a module of the page imports this one.
      imported:
        `<script src="${cdn}/first.js"></script><script>delete globalThis.ran</script>` +
        `<script type="module">import '${src}'</script>`,
    }[mode ?? '']
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><body>${tag}<script type="module">
      const p = document.createElement('p'); p.id = 'done'
      p.textContent = JSON.stringify(globalThis.ran ?? null); document.body.append(p)</script></body>`,
    )
  })
  return { app, fetched }
}

const VISITS = [
  ...['/plain/lib.js', '/crossorigin/lib.js', '/module/lib.js', '/imported/lib.js'],
  ...['/plain/closed.js', '/crossorigin/closed.js', '/module/closed.js'],
  ...['/crossorigin/other.js', '/plain/other.js'],
]
const KINDS = {
  ...{ '/plain/lib.js': 'plain', '/crossorigin/lib.js': 'cors', '/module/lib.js': 'cors' },
  ...{ '/imported/lib.js': 'cors', '/plain/closed.js': 'plain', '/crossorigin/closed.js': null },
  ...{ '/module/closed.js': null, '/crossorigin/other.js': 'cors', '/plain/other.js': 'plain' },
}

interface Ran {
  readonly kind: string
  readonly answer: number
}

const ranOn = async (page: Page, url: string): Promise<Ran | null> => {
  await page.goto(url)
  await page.locator('#done').waitFor({ state: 'attached' })
  return JSON.parse((await page.locator('#done').textContent()) ?? 'null')
}

const kindsOf = (ran: ReadonlyMap<string, Ran | null>) =>
  Object.fromEntries([...ran].map(([visit, r]) => [visit, r?.kind ?? null]))

describe('a CDN script loaded in two modes, from a CDN that permits only a request naming an Origin', () => {
  test('plain Chromium runs the answer to each request', async t => {
    const { app } = await appAndCdn(t)
    const browser = await launchPlaywrightChromium<Browser>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    t.after(() => browser.close())
    const page = await browser.newPage()
    const ran = new Map<string, Ran | null>()
    for (const visit of VISITS) ran.set(visit, await ranOn(page, app + visit))
    assert.deepEqual(kindsOf(ran), KINDS)
  })

  test('the scan browser runs the same, and the same bytes in every round', async t => {
    const { app, fetched } = await appAndCdn(t)
    const grant = makeLabGrant(app, { tier: 3 }) as unknown as Grant
    const scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    t.after(() => scoped.close())
    const runtime = bindLiveSeamBrowser(scoped, grant, [app], () => 'ex')
    assert.ok(runtime !== null)
    const round = async () => {
      const ran = new Map<string, Ran | null>()
      for (const visit of VISITS) {
        const page = await runtime.openLivePage('anonymous', {
          signal: new AbortController().signal,
          universe: CANONICAL_LOGIN,
          quiesceOf: HOP_LEASE_ONLY,
          requestGuard: UNGUARDED_REQUESTS,
          dialogNonces: () => ['passivePinCorsNonce0123456789abcdefABCD'],
          entry: { kind: 'navigate' },
          jar: { jar: 'lease' },
          ...PLAIN_LIVE_PAGE,
        })
        ran.set(visit, await ranOn(page as unknown as Page, app + visit))
        await page.close()
      }
      return ran
    }
    const first = await round()
    assert.deepEqual(kindsOf(first), KINDS)
    assert.deepEqual(await round(), first)
    assert.deepEqual(first.get('/module/lib.js'), first.get('/crossorigin/lib.js'))
    assert.equal(new Set(fetched).size, fetched.length, 'the CDN is asked once for each kind')
  })
})
