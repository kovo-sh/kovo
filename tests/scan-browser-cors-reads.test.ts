/**
 * What a page may read across origins in the scan browser, against the same Chromium without interception. No answer of
 * either app carries an `Access-Control-Allow-*` header, so a browser lets the page read nothing it did not serve itself.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REFUSED = 'refused'
const BLOCKED = {
  foreignOmit: REFUSED,
  foreignInclude: REFUSED,
  foreignDelete: REFUSED,
  sandboxedFrame: REFUSED,
}

async function serve(t: TestContext, app: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(app)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

async function twoApps(t: TestContext) {
  const deletes: string[] = []
  const data = (req: IncomingMessage, res: ServerResponse) => {
    if (req.method === 'OPTIONS') return void res.writeHead(405).end()
    if (req.method === 'DELETE') deletes.push(req.headers.origin ?? 'none')
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"secret":"s-1"}')
  }
  const other = await serve(t, data)
  const reader = `const read = (url, init) => fetch(url, init).then(r => r.text()).then(x => 'read ' + x, () => '${REFUSED}')`
  const own = await serve(t, (req, res) => {
    if (req.url !== '/') return data(req, res)
    const self = `http://${req.headers.host}`
    const frame =
      `<script>${reader};read('${self}/private',{credentials:'include'})` +
      `.then(x => parent.postMessage(x, '*'))</script>`
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><iframe sandbox="allow-scripts" srcdoc="${frame.replaceAll('"', '&quot;')}"></iframe><script>${reader}
      const sandboxed = new Promise(r => addEventListener('message', e => r(e.data)))
      const all = [read('${other}/a',{credentials:'omit'}), read('${other}/b',{credentials:'include'}),
        read('${other}/c',{method:'DELETE',headers:{'x-app':'1'}}), sandboxed]
      Promise.all(all).then(([foreignOmit, foreignInclude, foreignDelete, sandboxedFrame]) => {
        const p = document.createElement('p'); p.id = 'done'
        p.textContent = JSON.stringify({foreignOmit, foreignInclude, foreignDelete, sandboxedFrame})
        document.body.append(p)
      })</script>`,
    )
  })
  return { own, other, deletes }
}

interface Page {
  goto(url: string): Promise<unknown>
  locator(s: string): { textContent(): Promise<string | null>; waitFor(o: object): Promise<void> }
}
const readsOf = async (page: Page, origin: string) => {
  await page.goto(`${origin}/`)
  await page.locator('#done').waitFor({ state: 'attached' })
  return JSON.parse((await page.locator('#done').textContent()) ?? 'null')
}

describe('reads across origins without permission', () => {
  test('plain Chromium refuses them', async t => {
    const { own, deletes } = await twoApps(t)
    const browser = await launchPlaywrightChromium<{
      close(): Promise<void>
      newPage(): Promise<Page>
    }>(buildPlaywrightChromiumLaunchOptions({ env: process.env }))
    t.after(() => browser.close())
    assert.deepEqual(await readsOf(await browser.newPage(), own), BLOCKED)
    assert.deepEqual(deletes, [])
  })

  test('the scan browser refuses them too', async t => {
    const { own, other, deletes } = await twoApps(t)
    const viewer = {
      ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
      ...{ privilege: 'member', originAllowlist: [own, other], canaryMarkers: [] },
      ...{ authKind: 'cookie', headerName: 'Cookie', secret: 'sid=scanBrowserCorsViewer42' },
    } as unknown as ResolvedPersona
    const grant = {
      ...makeLabGrant(own, { tier: 3, personas: new Map([['viewer', viewer]]) }),
      canRead: (o: string) => o === own || o === other,
      isStateChangeApproved: () => ({ kind: 'approved' }),
    } as unknown as Grant
    const scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    t.after(() => scoped.close())
    const runtime = bindLiveSeamBrowser(scoped, grant, [own, other], () => 'ex')
    assert.ok(runtime !== null)
    const page = await runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => ['scanBrowserCorsNonce0123456789abcdefABCD'],
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
    t.after(() => page.close())
    const seen = await readsOf(page as unknown as Page, own)
    assert.deepEqual({ ...seen, deletes }, { ...BLOCKED, deletes: [] })
  })
})
