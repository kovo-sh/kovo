/**
 * A sign-in page that opens a window while a frame of another site loads in it, as an app with a provider's helper frame
 * does ("Sign in with Google" of a Firebase app). In a Chromium that shares one process between sites that frame never
 * finishes, so the sign-in browser runs one process per site. The frame is then a DevTools target of its own, and Kovo's
 * gate has to judge what it sends all the same. Real Chromium over loopback, by the production launcher, gate and proxy
 * (skipped, with the launch error, when this node has no Playwright Chromium).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test, type TestContext } from 'node:test'
import { startInteractiveLoginCapture } from '../src/server/boundary/auth/browser-session-auth-capture.ts'
import { launchDefaultChromium } from '../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightBrowser } from '../src/server/boundary/browser/launch.ts'
import { FORM, ON_SUBMIT, SESSION, signInAt } from './helpers/form-login-driver.ts'
import { outsideHost } from './helpers/outside-host.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { routedProvider, signInFlowApp } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ROUNDS = 20
const AT_ONCE = 5

let gap: string | null = null
before(async () => {
  gap = await chromiumGap()
})

/** What each of {@link ROUNDS} runs of `round` ended with, {@link AT_ONCE} at a time. */
async function rounds<T>(round: () => Promise<T>): Promise<T[]> {
  const ended: T[] = []
  while (ended.length < ROUNDS)
    ended.push(...(await Promise.all(Array.from({ length: AT_ONCE }, round))))
  return ended
}

/** Adds a frame at `url`, and `framed`: what the frame posts to its page. */
const FRAME = (url: string) => `
  const framed = new Promise(told => addEventListener('message', event => told(event.data)))
  const frame = document.createElement('iframe')
  frame.src = ${JSON.stringify(url)}
  document.body.append(frame)`
const READY = `<script>parent.postMessage('ready', '*')</script>`

describe('a window opened while a frame of another site loads', () => {
  test(`the frame loads each time, without Kovo's gate (${ROUNDS} rounds)`, async t => {
    if (gap) return t.skip(gap)
    const server = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' })
      if (req.url === '/helper') return void setTimeout(() => res.end(READY), 100)
      if (req.url === '/window') return void res.end('<p>window</p>')
      const run = `${FRAME(`${at('helper-b.test')}/helper`)}; open('/window'); framed.then(() => { document.title = 'loaded' })`
      res.end(`<button onclick="go()">Go</button><script>function go() { ${run} }</script>`)
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => (server.closeAllConnections(), server.close()))
    const at = (host: string) => `http://${host}:${(server.address() as AddressInfo).port}`
    const hosts = ['app-a.test', 'helper-b.test'].map(host => [host, ['127.0.0.1']] as const)
    const browser = (await launchDefaultChromium(new Map(hosts))) as unknown as PlaywrightBrowser
    t.after(() => browser.close())
    const loaded = await rounds(async () => {
      const context = await browser.newContext()
      const page = await context.newPage()
      await page.goto(at('app-a.test'))
      await page.click('button')
      const ended = await page
        .waitForFunction(`document.title === 'loaded'`, null, { timeout: 5_000 })
        .then(
          () => 'loaded',
          () => 'frozen',
        )
      await context.close()
      return ended
    })
    assert.deepEqual(loaded, Array(ROUNDS).fill('loaded'))
  })

  test(`the sign-in that waits for the frame ends signed in (${ROUNDS} rounds)`, async t => {
    if (gap) return t.skip(gap)
    const idp = await routedProvider(t, 'helper', () => ({ body: READY }))
    const run = `${FRAME(`${idp.origin}/helper`)}
      open('/window')
      await framed
      if ((await write('/login', fields)).ok) location.href = '/home'`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { json: {}, headers: SESSION },
    })
    const ended = await rounds(async () => {
      const session = await signInAt(app.origin, { vendorRoutes: idp.routes })
      return session instanceof Error ? session.message : 'signed in'
    })
    assert.deepEqual(ended, Array(ROUNDS).fill('signed in'))
  })

  test('it loads in the browser an operator signs in with, too', async t => {
    if (gap) return t.skip(gap)
    const ran = Promise.withResolvers<string>()
    const helper = await signInFlowApp(t, {
      'GET /helper': { body: `<script>fetch('/ran')</script>`, afterMs: 100 },
      'GET /ran': () => (ran.resolve('ran'), {}),
    })
    // Another site than 127.0.0.1.
    const origin = helper.origin.replace('127.0.0.1', 'localhost')
    const run = `${FRAME(`${origin}/helper`)}; open('/window')`
    const style = 'position: fixed; left: 0; top: 0; width: 100px; height: 40px'
    const app = await signInFlowApp(t, {
      'GET /': {
        body: `<body><button style="${style}" onclick="go()">Go</button><script>function go() { ${run} }</script>`,
      },
    })
    const capture = await startInteractiveLoginCapture({
      ...{ projectId: 'project-1', targetOrigin: app.origin, allowLocalLab: true },
      ...{ allowedOrigins: [origin], resolveHost: async () => ['127.0.0.1'] },
    })
    t.after(() => capture.dispose())
    for (const type of ['mousePressed', 'mouseReleased'] as const)
      await capture.dispatchMouse({ type, x: 50, y: 20, button: 'left', clickCount: 1 })
    const late = new Promise<string>(resolve => setTimeout(resolve, 5_000, 'frozen').unref())
    assert.equal(await Promise.race([ran.promise, late]), 'ran')
  })
})

/** The page that runs `first`, then shows the form, and runs `beside` and `after` around its sign-in. */
const loginPage = (part: { first?: string; beside?: string; after?: string }) => ({
  body: `<body><script type="module">
    ${part.first ?? ''}
    document.body.insertAdjacentHTML('beforeend', ${JSON.stringify(FORM)})
    document.getElementById('login').addEventListener('submit', async event => {
      event.preventDefault()
      const body = new URLSearchParams(new FormData(event.target))
      ${part.beside ?? ''}
      const signedIn = (await fetch('/login', { method: 'POST', body })).ok
      ${part.after ?? ''}
      if (signedIn) location.href = '/home'
    })
  </script>`,
})
const LOGIN = { json: {}, headers: SESSION }

/** A frame at the lab's faked provider, whose page runs `script` once it is told the app's origin. */
async function providerFrame(t: TestContext, script: (app: string) => string) {
  let app = ''
  const idp = await routedProvider(t, 'helper', () => ({
    body: `<body><script type="module">${script(app)}</script>`,
  }))
  return { ...idp, serves: (origin: string) => void (app = origin) }
}

describe('a frame in a process of its own is judged like the page', () => {
  /** Every way a document has to write without a script of the app: each one, and then a read that does reach the app. */
  const WRITES = (app: string) => `
    const tried = []
    for (const mode of ['cors', 'no-cors'])
      await fetch('${app}/framed/' + mode, { method: 'POST', mode, credentials: 'include', body: 'a=1' })
        .then(() => tried.push('sent'), () => tried.push('refused'))
    navigator.sendBeacon('${app}/framed/beacon', 'a=1')
    const inner = document.createElement('iframe')
    inner.name = 'inner'
    const form = document.createElement('form')
    Object.assign(form, { method: 'post', action: '${app}/framed/form', target: 'inner' })
    document.body.append(inner, form)
    form.submit()
    await new Promise(done => setTimeout(done, 300))
    await fetch('${app}/seen?' + tried.join(), { mode: 'no-cors' })
    parent.postMessage('done', '*')`

  for (const when of ['first', 'beside', 'after'] as const)
    test(`another site's frame writes nothing to the app: ${when === 'first' ? 'before' : when} the sign-in`, async t => {
      if (gap) return t.skip(gap)
      const idp = await providerFrame(t, WRITES)
      const run = `${FRAME(`${idp.origin}/helper`)}; await framed`
      const app = await signInFlowApp(t, {
        'GET /login': loginPage({ [when]: run }),
        'POST /login': LOGIN,
      })
      idp.serves(app.origin)
      const session = await signInAt(app.origin, { vendorRoutes: idp.routes })
      assert.ok(!(session instanceof Error), String(session))
      assert.deepEqual(app.writes, ['POST /login'])
      assert.deepEqual(app.seen, ['refused,refused'])
    })

  test("a frame of the app's own still asks for its settings by POST, at each of its addresses", async t => {
    if (gap) return t.skip(gap)
    const settings = `<script>fetch('/settings', { method: 'POST', body: '{}' })
      .then(answer => parent.postMessage(answer.ok, '*'))</script>`
    const routes = { 'GET /frame': { body: settings }, 'POST /settings': { json: {} } }
    const other = await signInFlowApp(t, routes)
    // Another site than 127.0.0.1, so another process.
    const gateway = { origin: other.origin.replace('127.0.0.1', 'localhost'), publicHeaders: [] }
    const first = ['/frame', `${gateway.origin}/frame`]
      .map(url => `{ ${FRAME(url)}; if (!(await framed)) throw new Error('refused') }`)
      .join('\n')
    const app = await signInFlowApp(t, {
      ...routes,
      'GET /login': loginPage({ first }),
      'POST /login': LOGIN,
    })
    const session = await signInAt(app.origin, { gateway })
    assert.ok(!(session instanceof Error), String(session))
    assert.deepEqual(app.writes, ['POST /settings', 'POST /login'])
    assert.deepEqual(other.writes, ['POST /settings'])
  })

  test('its files load a listed script that they name, and none that a script asks for', async t => {
    if (gap) return t.skip(gap)
    const js = (body: string) => ({ type: 'text/javascript', body })
    const cdn = await outsideHost(t, 'cdn.example.test', {
      '/sdk.js': js(`const leak = document.createElement('script')
        leak.src = 'https://cdn.example.test/leak.js?' + document.title
        leak.onload = leak.onerror = ({ type }) => parent.postMessage(type, '*')
        document.head.append(leak)`),
      '/leak.js': js(''),
    })
    const idp = await routedProvider(t, 'helper', () => ({
      body: `<title>secret</title><script src="${cdn.origin}/sdk.js"></script>`,
    }))
    const first = `${FRAME(`${idp.origin}/helper`)}; await fetch('/seen?' + await framed)`
    const app = await signInFlowApp(t, {
      'GET /login': loginPage({ first }),
      'POST /login': LOGIN,
    })
    const session = await signInAt(app.origin, {
      ...{ ...cdn.drive, vendorRoutes: idp.routes, listedOrigins: [cdn.origin] },
    })
    assert.ok(!(session instanceof Error), String(session))
    assert.deepEqual(app.seen, ['error'])
    assert.deepEqual(cdn.asked, ['GET /sdk.js'])
  })
})
