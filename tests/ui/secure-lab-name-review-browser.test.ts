/**
 * UI tier (real Chromium): a review of a lab's secure address, `http://<service>.<app>-<8 hex digits>.localhost:<port>`, by
 * somebody who did not write it. Chromium says where a cookie of such a name goes, and Kovo's own jar is held against it; a
 * page tries to get past a stopped service; a page that worked at `localhost` still has to. Chromium takes every such name
 * for this computer by itself, so a request that went round Kovo's proxy would arrive at the server of the test, which counts.
 * Without a browser: `tests/secure-lab-name-review*.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, test } from 'node:test'
import type { Browser } from 'playwright-core'
import { startInteractiveLoginCapture } from '../../src/server/boundary/auth/browser-session-auth.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { defaultResolveHost } from '../../src/server/boundary/egress/gateway-address.ts'
import { refreshBrowserSessionForTest } from '../helpers/browser-session-test-factory.ts'
import { FORM, signInAt } from '../helpers/form-login-driver.ts'
import {
  API,
  brokerOf,
  grantFor,
  nameService,
  OTHER,
  receiver,
  sendAs,
  WEB,
} from '../helpers/secure-lab-name-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const HERE = ['127.0.0.1']
const page = (res: ServerResponse, body: string, headers: Record<string, string> = {}) =>
  void res.writeHead(200, { 'content-type': 'text/html', ...headers }).end(body)

describe('a cookie of a lab', () => {
  let chromium: Browser
  // A missing browser fails here, by name.
  before(async () => {
    chromium = await launchPlaywrightChromium<Browser>(buildPlaywrightChromiumLaunchOptions())
  })
  after(() => chromium.close())

  /** The name of a service's container, which is a lab's address too. */
  const CONTAINER = 'shop-0123abcd-web'
  const HOSTS = [WEB, API, OTHER, CONTAINER, 'localhost']
  /** `/set?<line>` answers with that `Set-Cookie` line. */
  const setter = (req: IncomingMessage, res: ServerResponse) => {
    const { pathname, search } = new URL(req.url ?? '/', 'http://app')
    const line = decodeURIComponent(search.slice(1))
    page(res, '<p>Page</p>', pathname === '/set' ? { 'set-cookie': line } : {})
  }

  /** Who sends it, the line, and the hosts Chromium sends it back to. */
  const LINES: readonly (readonly [string, string, readonly string[]])[] = [
    [WEB, 'k=1', [WEB]],
    [WEB, 'k=1; Secure; SameSite=None', [WEB]],
    [WEB, '__Host-k=1; Secure; Path=/', [WEB]],
    [WEB, '__Host-k=1; Secure; Path=/; Domain=shop-0123abcd.localhost', []],
    [WEB, 'k=1; Domain=shop-0123abcd.localhost', [WEB, API]],
    [WEB, 'k=1; Secure; Domain=.Shop-0123ABCD.localhost', [WEB, API]],
    [WEB, `k=1; Domain=${WEB}`, [WEB]],
    [WEB, `k=1; Domain=${API}`, []],
    [WEB, 'k=1; Domain=other-89abcdef.localhost', []],
    ['localhost', 'k=1; Secure', ['localhost']],
    ['localhost', 'k=1; Domain=shop-0123abcd.localhost', []],
    [WEB, 'k=1; Domain=localhost', []],
    [WEB, 'k=1; Secure; Domain=.localhost', []],
    ['localhost', 'k=1; Domain=localhost', ['localhost']],
    [CONTAINER, `k=1; Domain=${CONTAINER}`, [CONTAINER]],
    [CONTAINER, 'k=1; Domain=localhost', []],
    ['localhost', `k=1; Domain=${CONTAINER}`, []],
  ]
  type App = Awaited<ReturnType<typeof receiver>>
  /** The hosts that heard the cookie since it was last asked. */
  const heardAt = (app: App) =>
    app.came
      .splice(0)
      .filter(({ asked, cookie }) => asked.endsWith('/read') && cookie.includes('k=1'))
      .map(({ asked }) => asked.slice('GET '.length, -'/read'.length))
  const setAt = (line: string) => `/set?${encodeURIComponent(line)}`

  test('goes back to these hosts in Chromium', async t => {
    const app = await receiver(t, setter)
    for (const [from, line, to] of LINES) {
      // The server is its own proxy: every name leads to it.
      const context = await chromium.newContext({
        proxy: { server: `http://127.0.0.1:${app.port}` },
      })
      const tab = await context.newPage()
      await tab.goto(`http://${from}${setAt(line)}`)
      for (const host of HOSTS) await tab.goto(`http://${host}/read`)
      await context.close()
      assert.deepEqual(heardAt(app), to, `${line} from ${from}`)
    }
  })

  for (const [from, line, to] of LINES)
    test(`goes back to the same hosts in Kovo's requests: \`${line}\` from ${from}`, async t => {
      const app = await receiver(t, setter)
      const broker = brokerOf(t, async () => HERE)
      const grant = grantFor(HOSTS.map(app.at))
      await sendAs(broker, grant, app.at(from), setAt(line))
      for (const host of HOSTS) await sendAs(broker, grant, app.at(host), '/read')
      assert.deepEqual(heardAt(app), to)
    })
})

describe('a stopped service, whose name leads here', () => {
  /** Everything a page can ask of another address, tried at once. */
  const everyWay = (origin: string) => `
    const at = '${origin}'
    const tried = [
      fetch(at + '/fetch', { mode: 'no-cors', credentials: 'include' }),
      fetch(at + '/post', { mode: 'no-cors', method: 'POST', body: 'a=1' }),
      new Promise(done => Object.assign(new Image(), { onload: done, onerror: done, src: at + '/image' })),
      new Promise(done => Object.assign(new WebSocket(at.replace('http', 'ws') + '/socket'), { onclose: done })),
      new Promise(done => document.head.append(Object.assign(document.createElement('script'),
        { onload: done, onerror: done, src: at + '/script' }))),
    ]
    for (const rel of ['preconnect', 'prefetch', 'dns-prefetch'])
      document.head.append(Object.assign(document.createElement('link'), { rel, href: at + '/' + rel }))
    navigator.sendBeacon(at + '/beacon', 'a=1')
    document.body.append(Object.assign(document.createElement('iframe'), { src: at + '/frame' }))
  `
  test('gets nothing from the sign-in page of a service that runs', async t => {
    nameService(t).says(API, HERE)
    const app = await receiver(t, (req, res) => {
      if (req.method === 'POST')
        return void res
          .writeHead(303, { location: '/home', 'set-cookie': 'sid=of-web; Secure' })
          .end()
      if (req.url === '/home') return page(res, '<p>Signed in</p>')
      page(
        res,
        `${FORM}<script>${everyWay(app.at(API))}
          const form = document.getElementById('login')
          form.addEventListener('submit', async event => {
            event.preventDefault()
            await Promise.allSettled(tried)
            form.submit()
          })</script>`,
      )
    })
    const session = await signInAt(app.at(WEB), {
      gateway: { origin: app.at(API), publicHeaders: [] },
      resolveHost: async host => (host === WEB ? HERE : await defaultResolveHost(host)),
    })
    assert.ok(!(session instanceof Error), String(session))
    assert.deepEqual(
      app.asked().filter(asked => !asked.includes(` ${WEB}/`)),
      [],
    )
    assert.equal(app.came.find(({ asked }) => asked === `GET ${WEB}/home`)?.cookie, 'sid=of-web')
  })

  test('gets nothing from the window a person signs in with, nor from a session that is renewed', async t => {
    nameService(t).says(WEB, HERE)
    const app = await receiver(t, (_req, res) => page(res, FORM))
    const origin = app.at(WEB)
    const capture = await startInteractiveLoginCapture({
      ...{ projectId: 'project', targetOrigin: origin, allowLocalLab: true },
    })
    t.after(() => capture.dispose())
    await capture.navigate(`${origin}/login`).catch(() => undefined)
    assert.deepEqual(app.came, [])

    const cookie = {
      ...{ name: 'sid', value: 'session-of-ann', domain: WEB, path: '/', expires: -1 },
      ...{ httpOnly: true, secure: true, sameSite: 'Lax' as const },
    }
    await assert.rejects(
      refreshBrowserSessionForTest({
        ...{ storageState: { cookies: [cookie], origins: [] }, targetOrigin: origin },
        ...{ originAllowlist: [origin], verifyPath: '/home', loginUrl: `${origin}/login` },
        ...{ allowLocalLab: true, settleMs: 200 },
      }),
    )
    assert.deepEqual(app.came, [])
  })
})

test('only a page at the secure address of a lab finds no service worker, each frame by its own address', async t => {
  const chromium = await launchPlaywrightChromium<Browser>(buildPlaywrightChromiumLaunchOptions())
  t.after(() => chromium.close())
  const { port } = await receiver(t, (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app')
    const frames = [
      ...['localhost', WEB].map(host => `<iframe name="${host}" src="http://${host}/in"></iframe>`),
      ...[
        '<iframe name="empty"></iframe>',
        '<iframe name="written" srcdoc="<p>Page</p>"></iframe>',
      ],
    ]
    page(res, pathname === '/' ? frames.join('') : '<p>Page</p>')
  })
  const context = await chromium.newContext({
    ...{ proxy: { server: `http://127.0.0.1:${port}` }, serviceWorkers: 'block' },
  })
  await installBrowserContextEgressGuards(context as never, {
    ...{ blockedReason: 'none here', allowWebSocket: () => false },
    wsRelay: { dial: { kind: 'open' } } as never,
  })
  const tab = await context.newPage()
  for (const [host, own] of [
    ['localhost', true],
    [WEB, false],
  ] as const) {
    await tab.goto(`http://${host}/`)
    const found = await Promise.all(
      tab
        .frames()
        .map(async frame => [frame.name(), await frame.evaluate("'serviceWorker' in navigator")]),
    )
    assert.deepEqual(
      Object.fromEntries(found),
      { '': own, localhost: true, [WEB]: false, empty: own, written: own },
      host,
    )
  }
})

describe('a page that uses its service worker without asking whether there is one', () => {
  /** The form works once the script ran to its end, as it does in a person's own browser. */
  const app = (t: Parameters<typeof receiver>[0]) =>
    receiver(t, (req, res) => {
      if (req.method === 'POST')
        return void res.writeHead(303, { location: '/home', 'set-cookie': 'sid=of-ann' }).end()
      if (req.url === '/home') return page(res, '<p>Signed in</p>')
      page(
        res,
        `${FORM.replace('<form ', '<form onsubmit="return window.ready === true" ')}<script>
          navigator.serviceWorker.register('/worker.js')
          window.ready = true</script>`,
      )
    })
  test('is signed in to at `localhost`, as before', async t => {
    const { at, asked } = await app(t)
    const session = await signInAt(at('localhost'))
    assert.ok(!(session instanceof Error), `${String(session)}; arrived: ${asked().join(', ')}`)
  })
})

/** What the guide gives as reasons for `secureAddress` (`docs/llms-install/lab-file.md`). A lab's other address is its container's name. */
describe('at the secure address of a lab, and not at its other one', () => {
  const PLAIN = 'shop-0123abcd-web'
  let chromium: Browser
  before(async () => {
    chromium = await launchPlaywrightChromium<Browser>(buildPlaywrightChromiumLaunchOptions())
  })
  after(() => chromium.close())

  const UPGRADE = 'upgrade-insecure-requests'
  const SCRIPT = '<script src="/app.js"></script>'
  const PAGES: Record<string, readonly [string, Record<string, string>]> = {
    '/header': [SCRIPT, { 'content-security-policy': UPGRADE }],
    '/meta': [`<meta http-equiv="Content-Security-Policy" content="${UPGRADE}">${SCRIPT}`, {}],
    '/server': ['<p>Page</p>', { 'set-cookie': 'server=1; Secure' }],
    '/page': ["<script>document.cookie = 'page=1; Secure'</script>", {}],
  }

  test("a person's browser keeps a `Secure` cookie, and loads the scripts of a page that asks for https", async t => {
    const app = await receiver(t, (req, res) => {
      const { pathname } = new URL(req.url ?? '/', 'http://app')
      const [body, headers] = PAGES[pathname] ?? ['window.ran = true', {}]
      page(res, body, pathname === '/app.js' ? { 'content-type': 'text/javascript' } : headers)
    })
    for (const [host, works] of [
      [PLAIN, false],
      [WEB, true],
    ] as const) {
      const context = await chromium.newContext({
        proxy: { server: `http://127.0.0.1:${app.port}` },
      })
      const tab = await context.newPage()
      for (const path of ['/header', '/meta']) {
        await tab.goto(`http://${host}${path}`)
        assert.equal(await tab.evaluate('window.ran === true'), works, `${host}${path}`)
      }
      for (const path of ['/server', '/page']) await tab.goto(`http://${host}${path}`)
      const kept = (await context.cookies()).map(({ name }) => name).sort()
      assert.deepEqual(kept, works ? ['page', 'server'] : [], host)
      await context.close()
    }
  })

  for (const [what, landed, form] of [
    ['whose page sets the session as a `Secure` cookie', PAGES['/page']![0], FORM],
    [
      'whose page asks for https in a `<meta>`',
      "<script>document.cookie = 'page=1'</script>",
      `${PAGES['/meta']![0]}${FORM.replace('<form ', '<form onsubmit="return window.ran === true" ')}`,
    ],
  ] as const)
    test(`Kovo's own browser signs in to an app ${what}`, async t => {
      const names = nameService(t)
      const app = await receiver(t, (req, res) => {
        const { pathname } = new URL(req.url ?? '/', 'http://app')
        if (pathname === '/app.js')
          return page(res, 'window.ran = true', { 'content-type': 'text/javascript' })
        if (req.method === 'POST') return void res.writeHead(303, { location: '/home' }).end()
        page(res, pathname === '/home' ? landed : form)
      })
      for (const [host, works] of [
        [PLAIN, false],
        [WEB, true],
      ] as const) {
        names.says(host, HERE)
        const session = await signInAt(app.at(host), {
          ...{ timeoutMs: 3_000, resolveHost: async () => HERE },
        })
        assert.equal(!(session instanceof Error), works, `${host}: ${String(session)}`)
      }
    })
})
