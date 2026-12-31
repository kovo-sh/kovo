/**
 * What a page may read through redirects in the scan browser, against the same Chromium without interception: every hop
 * must permit the read, the redirect itself included, and a redirect from the page's own app to another one is no
 * same-origin answer.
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
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { PLAIN_LIVE_PAGE } from '../helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REFUSED = 'refused'
const BLOCKED = {
  ownToOther: REFUSED,
  otherHopSilent: REFUSED,
  otherToOwn: REFUSED,
  ownToOtherPermitted: 'read {"secret":"s-1"}',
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
  let own = ''
  const body = (res: ServerResponse, headers: Record<string, string> = {}) =>
    void res
      .writeHead(200, { 'content-type': 'application/json', ...headers })
      .end('{"secret":"s-1"}')
  const other = await serve(t, (req, res) => {
    const star = { 'access-control-allow-origin': '*' }
    switch (req.url) {
      case '/silent-hop':
        return void res.writeHead(302, { location: '/permitted' }).end()
      case '/back':
        return void res.writeHead(302, { location: `${own}/private`, ...star }).end()
      case '/permitted':
        return body(res, star)
      default:
        return body(res)
    }
  })
  own = await serve(t, (req, res) => {
    if (req.url === '/to-other')
      return void res.writeHead(302, { location: `${other}/plain` }).end()
    if (req.url === '/to-permitted')
      return void res.writeHead(302, { location: `${other}/permitted` }).end()
    if (req.url !== '/') return body(res)
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><script>
      const read = (url) => fetch(url, {credentials:'omit'}).then(r => r.text()).then(x => 'read ' + x, () => '${REFUSED}')
      Promise.all([read('/to-other'), read('${other}/silent-hop'), read('${other}/back'), read('/to-permitted')])
        .then(([ownToOther, otherHopSilent, otherToOwn, ownToOtherPermitted]) => {
        const p = document.createElement('p'); p.id = 'done'
        p.textContent = JSON.stringify({ownToOther, otherHopSilent, otherToOwn, ownToOtherPermitted})
        document.body.append(p)
      })</script>`,
    )
  })
  return { own, other, deletes }
}

const readsOf = async (page: Page, origin: string) => {
  await page.goto(`${origin}/`)
  await page.locator('#done').waitFor({ state: 'attached' })
  return JSON.parse((await page.locator('#done').textContent()) ?? 'null')
}

/** A live page of the scan browser, signed in as a viewer whose grant covers `origins` (the first is its own app). */
async function scanPage(t: TestContext, origins: readonly [string, ...string[]]): Promise<Page> {
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: [...origins], canaryMarkers: [] },
    ...{ authKind: 'cookie', headerName: 'Cookie', secret: 'sid=scanBrowserCorsViewer42' },
  } as unknown as ResolvedPersona
  const grant = {
    ...makeLabGrant(origins[0], { tier: 3, personas: new Map([['viewer', viewer]]) }),
    canRead: (o: string) => origins.includes(o),
    isStateChangeApproved: () => ({ kind: 'approved' }),
  } as unknown as Grant
  const scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
  t.after(() => scoped.close())
  const runtime = bindLiveSeamBrowser(scoped, grant, [...origins], () => 'ex')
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
  return page as unknown as Page
}

describe('reads through redirects without permission', () => {
  test('plain Chromium refuses them', async t => {
    const { own, deletes } = await twoApps(t)
    const browser = await launchPlaywrightChromium<Browser>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    t.after(() => browser.close())
    assert.deepEqual(await readsOf(await browser.newPage(), own), BLOCKED)
    assert.deepEqual(deletes, [])
  })

  test('the scan browser refuses them too', async t => {
    const { own, other, deletes } = await twoApps(t)
    const seen = await readsOf(await scanPage(t, [own, other]), own)
    assert.deepEqual({ ...seen, deletes }, { ...BLOCKED, deletes: [] })
  })
})

/**
 * Redirects by request kind. `/r/<app>/<status>/<allow>/<path>` redirects to `<path>` of `<app>`, `/end/<allow>/<name>`
 * answers; `<allow>` names the `Access-Control-Allow-Origin` of that answer (`exact`: the page's app, with credentials).
 */
const HOP_CASES: Readonly<Record<string, { readonly run: string; readonly seen: string }>> = {
  put_permitted: { run: `read('/r/b/307/none/end/exact/put_permitted', PUT)`, seen: 'read' },
  put_refused: { run: `read('/r/b/307/none/end/none/put_refused', PUT)`, seen: 'refused' },
  put_third_exact: {
    run: `read(B + '/r/c/307/exact/end/exact/put_third_exact', PUT)`,
    seen: 'refused',
  },
  put_third_null: { run: `read(B + '/r/c/307/exact/end/null/put_third_null', PUT)`, seen: 'read' },
  put_silent_hop: {
    run: `read(B + '/r/b/307/none/end/exact/put_silent_hop', PUT)`,
    seen: 'refused',
  },
  get_third_exact: { run: `read(B + '/r/c/302/exact/end/exact/get_third_exact')`, seen: 'refused' },
  get_third_null: { run: `read(B + '/r/c/302/any/end/null/get_third_null')`, seen: 'read' },
  post_own_307: { run: `read('/r/a/307/none/end/none/post_own_307', POST)`, seen: 'read' },
  post_own_303: { run: `read('/r/a/303/none/end/none/post_own_303', POST)`, seen: 'read' },
  own_chain: { run: `read('/r/a/302/none/r/a/301/none/end/none/own_chain')`, seen: 'read' },
  xhr_refused: { run: `xhr('/r/b/302/none/end/none/xhr_refused')`, seen: 'refused' },
  xhr_permitted: { run: `xhr('/r/b/302/none/end/any/xhr_permitted')`, seen: 'read' },
  worker_refused: { run: `worker('/r/b/302/none/end/none/worker_refused')`, seen: 'refused' },
  worker_permitted: { run: `worker('/r/b/302/none/end/any/worker_permitted')`, seen: 'read' },
  manual: {
    run: `fetch('/r/a/302/none/end/none/manual', { redirect: 'manual' }).then(r => r.type)`,
    seen: 'opaqueredirect',
  },
  error: { run: `read('/r/a/302/none/end/none/error', { redirect: 'error' })`, seen: 'refused' },
  no_cors_fetch: {
    run: `fetch('/r/b/302/none/end/none/no_cors_fetch', { mode: 'no-cors' }).then(r => r.type)`,
    seen: 'opaque',
  },
  no_cors_script: {
    run: `load('script', '/r/b/302/none/end/none/no_cors_script')`,
    seen: 'loaded',
  },
  cors_script_refused: {
    run: `load('script', '/r/b/302/none/end/none/cors_script_refused', true)`,
    seen: 'failed',
  },
  cors_script_permitted: {
    run: `load('script', '/r/b/302/none/end/any/cors_script_permitted', true)`,
    seen: 'loaded',
  },
  image: { run: `load('img', '/r/b/302/none/end/none/image')`, seen: 'loaded' },
}
const SEEN = Object.fromEntries(Object.entries(HOP_CASES).map(([name, c]) => [name, c.seen]))
const PIXEL = '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'

/** Three apps, and what reached them: `<method> <app> <case> <Origin, by app> <body>`, never a preflight. */
async function threeApps(t: TestContext) {
  const origins: Record<string, string> = {}
  const arrived: string[] = []
  const nameOf = (origin: string | undefined) =>
    Object.keys(origins).find(app => origins[app] === origin) ?? origin ?? '-'
  const allowing = (kind: string): Record<string, string> => {
    if (kind === 'none') return {}
    const named = kind === 'exact' ? origins.a! : kind === 'any' ? '*' : 'null'
    return {
      'access-control-allow-origin': named,
      'access-control-allow-credentials': 'true',
      'access-control-allow-methods': 'PUT',
      'access-control-allow-headers': 'x-app',
    }
  }
  const app = (self: string) => (req: IncomingMessage, res: ServerResponse) => {
    const parts = (req.url ?? '/').split('/').slice(1)
    const redirects = parts[0] === 'r'
    const allow = allowing((redirects ? parts[3] : parts[1]) ?? 'none')
    if (req.method === 'OPTIONS') return void res.writeHead(204, allow).end()
    if (redirects) {
      const location = `${origins[parts[1]!]}/${parts.slice(4).join('/')}`
      return void res.writeHead(Number(parts[2]), { location, ...allow }).end()
    }
    if (parts[0] === 'worker.js') {
      const type = { 'content-type': 'text/javascript' }
      return void res
        .writeHead(200, type)
        .end(
          `onmessage = e => fetch(e.data).then(r => r.text()).then(() => postMessage('read'), () => postMessage('refused'))`,
        )
    }
    if (parts[0] === 'end') {
      const name = parts[2] ?? ''
      let body = ''
      req.on('data', chunk => (body += String(chunk)))
      return void req.on('end', () => {
        arrived.push([req.method, self, name, nameOf(req.headers.origin), body].join(' ').trim())
        const type = name === 'image' ? 'image/svg+xml' : 'text/javascript'
        res
          .writeHead(200, { 'content-type': type, ...allow })
          .end(name === 'image' ? PIXEL : 'void 0')
      })
    }
    if (parts[0] !== '') return void res.writeHead(404).end()
    const cases = Object.entries(HOP_CASES).map(
      ([name, c]) => `[${JSON.stringify(name)}, () => ${c.run}]`,
    )
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><script>
      const B = '${origins.b}', PUT = { method: 'PUT', headers: { 'x-app': '1' }, body: 'put-body' }
      const POST = { method: 'POST', body: 'post-body' }
      const read = (url, init) => fetch(url, init).then(r => r.text()).then(() => 'read', () => 'refused')
      const xhr = url => new Promise(done => {
        const x = new XMLHttpRequest(); x.open('GET', url)
        x.onload = () => done('read'); x.onerror = () => done('refused'); x.send()
      })
      const worker = url => new Promise(done => {
        const w = new Worker('/worker.js'); w.onmessage = e => done(e.data); w.postMessage(new URL(url, location).href)
      })
      const load = (tag, src, cors) => new Promise(done => {
        const e = document.createElement(tag); if (cors) e.crossOrigin = 'anonymous'
        e.onload = () => done('loaded'); e.onerror = () => done('failed'); e.src = src; document.body.append(e)
      })
      addEventListener('load', async () => {
        const seen = {}
        for (const [name, run] of [${cases.join(',')}]) seen[name] = await run()
        const p = document.createElement('p'); p.id = 'done'; p.textContent = JSON.stringify(seen)
        document.body.append(p)
      })</script>`,
    )
  }
  for (const self of ['a', 'b', 'c']) origins[self] = await serve(t, app(self))
  return { a: origins.a!, b: origins.b!, c: origins.c!, arrived }
}

describe('every kind of request through redirects', () => {
  test('the scan browser reads, sends and refuses what plain Chromium does', async t => {
    const plain = await threeApps(t)
    const browser = await launchPlaywrightChromium<Browser>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    t.after(() => browser.close())
    assert.deepEqual(await readsOf(await browser.newPage(), plain.a), SEEN)
    const scan = await threeApps(t)
    assert.deepEqual(await readsOf(await scanPage(t, [scan.a, scan.b, scan.c]), scan.a), SEEN)
    assert.deepEqual(scan.arrived, plain.arrived)
    assert.ok(
      plain.arrived.includes('PUT c put_third_null null put-body'),
      plain.arrived.join('\n'),
    )
    assert.ok(!plain.arrived.some(line => line.includes('put_refused')), 'refused by its preflight')
  })

  test('a script outside the scope still loads through a redirect on its own host', async t => {
    const cdn = await serve(t, (req, res) => {
      if (req.url === '/lib.js') return void res.writeHead(302, { location: '/lib@1.js' }).end()
      res.writeHead(200, { 'content-type': 'text/javascript' }).end(`globalThis.lib = 'ran'`)
    })
    const own = await serve(t, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' }).end(
        `<!doctype html><body><script src="${cdn}/lib.js"></script><script>
        const p = document.createElement('p'); p.id = 'done'
        p.textContent = JSON.stringify(globalThis.lib ?? 'missing'); document.body.append(p)</script>`,
      )
    })
    const page = await scanPage(t, [own])
    assert.equal(await readsOf(page, own), 'ran')
    assert.equal(await readsOf(page, own), 'ran', 'and again, from the pinned bytes')
  })
})
