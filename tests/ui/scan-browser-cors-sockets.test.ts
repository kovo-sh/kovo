/**
 * What a page's `wss:` socket does to the cookies of its other requests in the scan browser: nothing. The host takes its
 * marker cookies out of the browser while such a socket dials (`browser-credentials-mode.ts`), so a request of that
 * moment shows none; and a socket may end before it ever dials.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { describe, test, type TestContext } from 'node:test'
import type { Page } from 'playwright-core'
import { trustedLoopbackCert } from '../helpers/loopback-tls-cert.ts'
import { acceptWsUpgrade } from '../helpers/quirk-kit/quirks-wire.ts'
import {
  cookieNames,
  heldMarkers,
  plainPage,
  scanPage,
  serveApp,
  setCookieLines,
  type TlsIdentity,
} from '../helpers/scan-beside-chromium.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** What the page asks the other app while its socket to it dials. `document` ones replace the page or load a frame. */
const ASKED = {
  link: `go('a', { href: OTHER + '/landed/link' })`,
  link_through_redirect: `go('a', { href: '/to/link_through_redirect' })`,
  form: `post(OTHER + '/landed/form')`,
  form_through_redirect: `post('/to/form_through_redirect')`,
  frame: `frame(OTHER + '/landed/frame')`,
  frame_through_redirect: `frame('/to/frame_through_redirect')`,
  fetch: `fetch(OTHER + '/landed/fetch', { credentials: 'include' }).then(landed)`,
  fetch_through_redirect: `fetch('/to/fetch_through_redirect', { credentials: 'include' }).then(landed)`,
  fetch_omitting: `fetch('/to/fetch_omitting', { credentials: 'omit' }).then(landed)`,
  image: `load('img', '/to/image')`,
} as const
type Asked = keyof typeof ASKED

/** How a socket ends while it waits to dial: what the page does to open it, and to end it (`null`: it navigates away). */
const ENDINGS = {
  'its document navigates': { opens: `dial()`, ends: null },
  'its frame is removed': {
    opens: `inner = frame('/'); inner.onload = () => inner.contentWindow.dial()`,
    ends: `inner.remove()`,
  },
  'its page closes': {
    opens: `popup = open('/'); popup.onload = () => popup.dial()`,
    ends: `popup.close()`,
  },
  'the page closes it': { opens: `socket = dial()`, ends: `socket.close()` },
} as const
type Ending = keyof typeof ENDINGS

/** What a test has the page do, each behind a button of that name. */
const STEPS: Readonly<Record<string, string>> = {
  ...ASKED,
  dial: 'dial()',
  next: `go('a', { href: OTHER + '/next' })`,
  script_and_fetch: `go('script', { src: '/script.js', onload: () => fetch('/data', { credentials: 'include' }).then(landed) })`,
  ...Object.fromEntries(
    Object.values(ENDINGS).flatMap(({ opens, ends }, i) => [
      [`opens_${i}`, opens],
      [`ends_${i}`, ends ?? ''],
    ]),
  ),
}

async function apps(t: TestContext, tls: TlsIdentity) {
  const arrivals: string[] = []
  const sockets: string[] = []
  let otherOrigin = ''
  const page = (script: string) => `<!doctype html><body><script>
    const OTHER = '${otherOrigin}'
    const landed = () => document.body.append(Object.assign(document.createElement('p'), { id: 'landed' }))
    const go = (tag, props) => { const e = Object.assign(document.createElement(tag), props); document.body.append(e); e.click() }
    const load = (tag, src) => {
      const e = Object.assign(document.createElement(tag), { src, onload: landed, onerror: landed }); document.body.append(e); return e
    }
    const frame = src => load('iframe', src)
    const post = action => {
      const f = Object.assign(document.createElement('form'), { method: 'post', action })
      f.append(Object.assign(document.createElement('input'), { name: 'token', value: 't' })); document.body.append(f); f.submit()
    }
    var dial = () => new WebSocket(OTHER.replace('https', 'wss') + '/live')
    let inner, popup, socket
    const STEPS = { ${Object.entries(STEPS).map(([name, run]) => `${name}: () => { ${run} }`)} }
    // Not within the click, which the page would answer only after it.
    for (const [id, run] of Object.entries(STEPS))
      document.body.append(Object.assign(document.createElement('button'), { id, textContent: id, onclick: () => setTimeout(run) }))
    ${script}</script>`
  const other = await serveApp(
    t,
    (req, res) => {
      const [, step = '', name = ''] = (req.url ?? '').split('/')
      const cookies = cookieNames(req.headers.cookie)
      if (step === 'favicon.ico') return void res.writeHead(404).end()
      let body = ''
      req.on('data', chunk => (body += String(chunk)))
      req.on('end', () => {
        arrivals.push([req.method, step, name, body, `[${cookies}]`].join(' '))
        const cors = {
          'access-control-allow-origin': req.headers.origin ?? '*',
          'access-control-allow-credentials': 'true',
        }
        if (step === 'script.js')
          return void res.writeHead(200, { 'content-type': 'text/javascript' }).end('ran = true')
        const sets = step === 'landed' ? { 'set-cookie': setCookieLines(name) } : {}
        res
          .writeHead(200, { ...cors, ...sets, 'content-type': 'text/html' })
          .end(page(step === 'next' ? `document.title = 'next'` : 'landed()'))
      })
    },
    tls,
  )
  other.server.on('upgrade', (req, socket) => {
    sockets.push(cookieNames(req.headers.cookie))
    acceptWsUpgrade(req, socket, null)
  })
  otherOrigin = `https://localhost:${other.port}`
  const own = await serveApp(
    t,
    (req, res) => {
      const [, step = '', name = ''] = (req.url ?? '').split('/')
      if (step === 'to') {
        const status = name.startsWith('form') ? 307 : 302
        const cors = { 'access-control-allow-origin': '*' }
        return void res
          .writeHead(status, { location: `${otherOrigin}/landed/${name}`, ...cors })
          .end()
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end(page(''))
    },
    tls,
  )
  return { own: `https://127.0.0.1:${own.port}`, other: otherOrigin, arrivals, sockets }
}

const press = (page: Page, step: string) => page.locator(`#${step}`).click()
const landed = (page: Page) =>
  page.locator('#landed').waitFor({ state: 'attached', timeout: 10_000 })

/** The page dials, asks, and the app is then visited: what it received, the cookies it had set among them. */
async function askBesideSocket(
  page: Page,
  at: Awaited<ReturnType<typeof apps>>,
  asked: Asked,
  whileDialing: (ask: () => Promise<void>) => Promise<void>,
) {
  await page.goto(`${at.own}/`)
  await press(page, 'dial')
  await whileDialing(() => press(page, asked))
  await landed(page)
  await page.goto(`${at.other}/visited/${asked}`)
  await landed(page)
  return at.arrivals
}

describe('a request paused while a socket dials its host', () => {
  for (const asked of Object.keys(ASKED) as Asked[])
    test(`${asked}: carries, and its answer sets, what it does in plain Chromium`, async t => {
      const tls = trustedLoopbackCert(t, 'DNS:localhost,IP:127.0.0.1')
      const inPlain = async () => {
        const at = await apps(t, tls)
        const page = await plainPage(t, { origins: [at.own, at.other], cert: tls.cert })
        return await askBesideSocket(page, at, asked, ask => ask())
      }
      const inScan = async () => {
        const at = await apps(t, tls)
        const { hook, reached, release } = heldMarkers('before_returned')
        const paused = Promise.withResolvers<void>()
        let answered: Promise<unknown> | null = null
        const page = await scanPage(t, { origins: [at.own, at.other], cert: tls.cert }, context => {
          context.on('request', r => {
            if (r.url().endsWith(`/landed/${asked}`)) paused.resolve()
          })
          hook(context)
        })
        const arrivals = await askBesideSocket(page, at, asked, async ask => {
          await reached
          answered = page.waitForResponse(`${at.other}/landed/${asked}`).then(r => r.status)
          const pressed = ask() // may last as long as the navigation it starts
          await paused.promise
          await delay(200) // Chromium shows the request to the host's own gate right after
          assert.deepEqual(at.arrivals, [], 'nothing is sent before its cookies are known')
          release()
          await pressed
        })
        assert.deepEqual(at.sockets, [''], 'the socket leaves without a marker')
        assert.equal(await answered, 200, "a script waits for the app's answer alone")
        return arrivals
      }
      const [plain, scan] = await Promise.all([inPlain(), inScan()])
      assert.deepEqual(scan, plain)
      assert.equal(plain[0]?.endsWith('[]'), asked === 'fetch_omitting', plain[0])
    })
})

describe('a socket that ends before it dials', () => {
  for (const [i, name] of (Object.keys(ENDINGS) as Ending[]).entries())
    test(`${name}: the next document's script and fetch to that host are answered`, async t => {
      const tls = trustedLoopbackCert(t, 'DNS:localhost,IP:127.0.0.1')
      const at = await apps(t, tls)
      const { hook, reached, release, taken } = heldMarkers('before_taken')
      const page = await scanPage(t, { origins: [at.own, at.other], cert: tls.cert }, hook)
      await page.goto(`${at.own}/`)
      await press(page, `opens_${i}`)
      await reached
      if (ENDINGS[name].ends !== null) await press(page, `ends_${i}`)
      const pressed = press(page, 'next')
      while ((await page.title()) !== 'next') await delay(20)
      await pressed
      release()
      await taken
      await press(page, 'script_and_fetch')
      await landed(page)
      const carried = (cookies: string) => `[${cookies}]`
      assert.deepEqual(at.arrivals, [
        `GET next   ${carried('held_Lax held_None')}`,
        `GET script.js   ${carried('held_Lax held_None held_Strict')}`,
        `GET data   ${carried('held_Lax held_None held_Strict')}`,
      ])
      assert.deepEqual(at.sockets, [], 'a socket that is gone is not dialed')
    })
})
