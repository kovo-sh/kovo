/**
 * UI tier (real Chromium): a review of a lab's secure address, `http://<service>.<app>-<8 hex digits>.localhost:<port>`, by
 * somebody who did not write it. Chromium says where a cookie of such a name goes, and Kovo's own jar is held against it; a
 * page tries to get past a stopped service; a page that worked at `localhost` still has to. Chromium takes every such name
 * for this computer by itself, so a request that went round Kovo's proxy would arrive at the server of the test, which counts.
 * A test marked `expectFailure` shows a point that does not hold today. Without a browser: `tests/secure-lab-name-review*.ts`.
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

  const HOSTS = [WEB, API, OTHER, 'localhost']
  /** `/set?<line>` answers with that `Set-Cookie` line. */
  const setter = (req: IncomingMessage, res: ServerResponse) => {
    const { pathname, search } = new URL(req.url ?? '/', 'http://app')
    const line = decodeURIComponent(search.slice(1))
    page(res, '<p>Page</p>', pathname === '/set' ? { 'set-cookie': line } : {})
  }
  const OF_LOCALHOST =
    'a cookie for `localhost` is kept for every name that ends in it, and Chromium keeps it for no other host ' +
    '(src/server/boundary/auth/auth-credential-codec.ts, `parseSetCookie`)'

  /** Who sends it, the line, the hosts Chromium sends it back to, and why Kovo's jar does not do the same. */
  const LINES: readonly (readonly [string, string, readonly string[], string | null])[] = [
    [WEB, 'k=1', [WEB], null],
    [WEB, 'k=1; Secure; SameSite=None', [WEB], null],
    [WEB, '__Host-k=1; Secure; Path=/', [WEB], null],
    [WEB, '__Host-k=1; Secure; Path=/; Domain=shop-0123abcd.localhost', [], null],
    [WEB, 'k=1; Domain=shop-0123abcd.localhost', [WEB, API], null],
    [WEB, 'k=1; Secure; Domain=.Shop-0123ABCD.localhost', [WEB, API], null],
    [WEB, `k=1; Domain=${WEB}`, [WEB], null],
    [WEB, `k=1; Domain=${API}`, [], null],
    [WEB, 'k=1; Domain=other-89abcdef.localhost', [], null],
    ['localhost', 'k=1; Secure', ['localhost'], null],
    ['localhost', 'k=1; Domain=shop-0123abcd.localhost', [], null],
    [WEB, 'k=1; Domain=localhost', [], OF_LOCALHOST],
    [WEB, 'k=1; Secure; Domain=.localhost', [], OF_LOCALHOST],
    ['localhost', 'k=1; Domain=localhost', ['localhost'], OF_LOCALHOST],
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

  for (const [from, line, to, wrong] of LINES)
    test(
      `goes back to the same hosts in Kovo's requests: \`${line}\` from ${from}`,
      wrong === null ? {} : { expectFailure: wrong },
      async t => {
        const app = await receiver(t, setter)
        const broker = brokerOf(t, async () => HERE)
        const grant = grantFor(HOSTS.map(app.at))
        await sendAs(broker, grant, app.at(from), setAt(line))
        for (const host of HOSTS) await sendAs(broker, grant, app.at(host), '/read')
        assert.deepEqual(heardAt(app), to)
      },
    )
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
  const GONE =
    '`navigator.serviceWorker` is taken from the pages of every address, so the script ends there; before, it was found ' +
    'and only registered nothing (src/server/boundary/browser/launch.ts, `WEBRTC_GUARD_SCRIPT`)'
  test('is signed in to at `localhost`, as before', { expectFailure: GONE }, async t => {
    const { at, asked } = await app(t)
    const session = await signInAt(at('localhost'))
    assert.ok(!(session instanceof Error), `${String(session)}; arrived: ${asked().join(', ')}`)
  })
})
