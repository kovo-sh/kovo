/**
 * Real Chromium on a machine that is busy, as one is while a lab starts: its page is still computing, or the browser tells
 * Kovo late what the page did, when Kovo's own clock already says that the page fell silent. Kovo must wait for the page and
 * the browser, never take their silence for an answer. The delays are made here and are longer than that silence, so no load
 * is needed and the order is the same on every machine.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { SignInPageActivity } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import { LISTENS_NOWHERE } from '../src/server/boundary/egress/lab-firestore-service.ts'
import { ListedHostGate } from '../src/server/boundary/auth/sign-in-listed-hosts.ts'
import { SIGN_IN_STEP_BUDGET } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'
import { launchDefaultChromium } from '../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightCdpSession } from '../src/server/boundary/browser/launch.ts'
import {
  ACCOUNT,
  FORM,
  LANDED,
  SESSION,
  signInAt,
  type DriveOptions,
} from './helpers/form-login-driver.ts'
import { mailSignInApp } from './helpers/mail-sign-in-app.ts'
import { outsideHost } from './helpers/outside-host.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()
const { quietSettleMs, formSettleMs } = SIGN_IN_STEP_BUDGET
const LATE_MS = quietSettleMs + 700

/** A page script that runs `then` once the page has computed for {@link LATE_MS}, from shortly after a press on. */
const COMPUTES = (then: string) => `setTimeout(() => {
  const endMs = performance.now() + ${LATE_MS}
  while (performance.now() < endMs);
  ${then}
}, 100)`

type Listener = (value: never) => void
interface PageSession {
  send(method: string, params?: object): Promise<unknown>
  on(event: string, listener: Listener): unknown
}

/**
 * The browser of `launch`, whose page's own DevTools session tells everything late, in its order: an answer to a question
 * never comes before what the page did earlier.
 */
function tellsLate(
  launch: NonNullable<DriveOptions['launchBrowser']>,
): NonNullable<DriveOptions['launchBrowser']> {
  const late = async (): Promise<void> => await new Promise(done => setTimeout(done, LATE_MS))
  return async (...args) => {
    const browser: AuthBrowserDriver = await launch(...args)
    const newContext = browser.newContext.bind(browser)
    browser.newContext = async options => {
      const context = await newContext(options)
      const { newCDPSession } = context as unknown as {
        newCDPSession(page: AuthBrowserPage): Promise<PageSession>
      }
      const open = async (page: AuthBrowserPage): Promise<PageSession> => {
        const session = await newCDPSession.call(context, page)
        const [send, on] = [session.send.bind(session), session.on.bind(session)]
        return Object.assign(session, {
          send: async (method: string, params?: object) => await send(method, params).finally(late),
          on: (event: string, listener: Listener) =>
            on(event, value => void late().then(() => listener(value))),
        })
      }
      return Object.assign(context, { newCDPSession: open })
    }
    return browser
  }
}

test('a page that computes before it asks for the mail still sends its request', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const ask = `fetch('/request', { method: 'POST',
    body: new URLSearchParams({ email: document.getElementById('mail').value }) })`
  const app = await mailSignInApp(
    ...([t, 'link', undefined] as const),
    `<input id="mail" type="email" name="email"><button id="go">Mail me a link</button>
      <script>document.getElementById('go').onclick = () => ${COMPUTES(ask)}</script>`,
  )
  const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 15_000 })
  assert.ok(!(ended instanceof Error), String(ended))
  assert.deepEqual(app.writes, ['POST /request'])
})

test('a control that computes before it fetches its form is seen to open it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const show = `fetch('/form').then(answer => answer.text())
    .then(form => { document.getElementById('app').innerHTML = form })`
  const app = await signInFlowApp(t, {
    'GET /login': {
      body: `<button id="in" type="button">Sign in</button><div id="app"></div>
        <script>document.getElementById('in').onclick = () => ${COMPUTES(show)}</script>`,
    },
    'GET /form': { body: FORM },
    'POST /login': LANDED,
  })
  const ended = await signInAt(app.origin, { timeoutMs: 15_000 })
  assert.ok(!(ended instanceof Error), String(ended))
  assert.deepEqual(app.writes, ['POST /login'])
})

/** Its password field comes only once `shows` happened, and moves no button; an app counts each form it gets as a try. */
const showsPassword = (shows: string, button: string) => `
  <form id="login"><input name="username" autocomplete="username">${button}<span id="rest"></span></form>
  <script>
    const form = document.getElementById('login')
    const show = event => {
      if (form.password) return
      if (event.type === 'click') event.preventDefault()
      document.getElementById('rest').innerHTML = '<input name="password" type="password">'
    }
    form.onsubmit = event => {
      event.preventDefault()
      if (form.password) fetch('/login', { method: 'POST', body: new URLSearchParams(new FormData(form)) })
        .then(() => { location.href = '/home' })
    }
    ${shows}
  </script>`
const GO = '<button type="submit">Go</button>'
for (const [what, page] of [
  [
    'a password field that comes just as Kovo presses the button is never sent empty',
    showsPassword("form.querySelector('button').onpointerdown = show", GO),
  ],
  [
    'a password field that comes just as Kovo presses Enter is never sent empty',
    showsPassword('form.username.onkeydown = show', GO.replace('>', ' hidden>')),
  ],
  [
    'a page that shows its password field because of the press gets that press',
    showsPassword("form.querySelector('button').onclick = show", GO),
  ],
] as const)
  test(what, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const bodies: string[] = []
    const app = await signInFlowApp(t, {
      'GET /login': { body: page },
      'POST /login': (_req, body) => (bodies.push(body), { json: {}, headers: SESSION }),
    })
    const ended = await signInAt(app.origin, { timeoutMs: 15_000 })
    assert.ok(!(ended instanceof Error), String(ended))
    const typed = new URLSearchParams({ username: ACCOUNT.email, password: ACCOUNT.password })
    assert.deepEqual(bodies, [typed.toString()])
  })

test('a script of a listed host loads although the browser tells late what asked for it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const cdn = await outsideHost(t, 'cdn.example.test', {
    '/sdk.js': { type: 'text/javascript', body: `window.form = ${JSON.stringify(FORM)}` },
  })
  const app = await signInFlowApp(t, {
    'GET /login': {
      body: `<body><script src="${cdn.origin}/sdk.js"></script>
        <script>document.body.innerHTML = window.form ?? 'no script'</script>`,
    },
    'POST /login': LANDED,
  })
  const { launchBrowser } = cdn.drive
  assert.ok(launchBrowser)
  const ended = await signInAt(app.origin, {
    ...{ ...cdn.drive, listedOrigins: [cdn.origin], timeoutMs: 15_000 },
    launchBrowser: tellsLate(launchBrowser),
  })
  assert.ok(!(ended instanceof Error), String(ended))
  assert.deepEqual(cdn.asked, ['GET /sdk.js'])
})

test('a wait for silence that nobody waits for any more does not end the next one', async () => {
  const clock = virtualHostRuntime()
  const listeners = new Map<string, (value: never) => void>()
  const activity = new SignInPageActivity(clock, LISTENS_NOWHERE)
  activity.attach({
    on: (event: string, listener: (value: never) => void) => void listeners.set(event, listener),
  } as unknown as AuthBrowserContext)
  const never = new AbortController().signal
  const settling = async (ms: number) => {
    await clock.advance(ms)
    await new Promise(done => setImmediate(done))
  }
  void activity.quiet(never, 60_000, formSettleMs)
  await settling(formSettleMs - 100)
  let ended = false
  const step = activity.quiet(never, 60_000).then(() => (ended = true))
  // The first wait ends here, and then the step's own request leaves.
  await settling(200)
  const request = { url: () => 'http://app-a.test/request' }
  listeners.get('request')?.(request as never)
  await settling(quietSettleMs)
  assert.equal(ended, false, 'its request is still under way')
  listeners.get('requestfinished')?.(request as never)
  await settling(quietSettleMs)
  await step
})

test('a password counts as kept only when the page had its turn and nobody told of a request with it', async () => {
  const [EMAIL, PASSWORD, LIMIT_MS] = [ACCOUNT.email, ACCOUNT.password, 60_000]
  /** The body of a request, as one of the two tells it. */
  type Body = string | 'not_shown'
  /** `browser` stays silent for as long as its network process gets no processor. */
  const kept = async (told: {
    readonly page?: Body
    readonly browser?: Body
    readonly turn?: 'never'
  }): Promise<boolean> => {
    const clock = virtualHostRuntime()
    const listeners = new Map<string, (value: unknown) => void>()
    const on = (event: string, listener: (value: unknown) => void) => listeners.set(event, listener)
    const activity = new SignInPageActivity(clock, LISTENS_NOWHERE)
    activity.attach({ on } as unknown as AuthBrowserContext)
    await activity.followSession({
      on,
      send: async (method: string) =>
        await (method === 'Runtime.evaluate' && told.turn === 'never' ? new Promise(() => {}) : {}),
    } as unknown as PlaywrightCdpSession)
    activity.typesPassword({ typed: PASSWORD, account: EMAIL })
    const [url, method] = ['http://app-a.test/login', 'POST']
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    const { page, browser } = told
    if (page !== undefined) {
      const postData = page === 'not_shown' ? {} : { postData: page }
      const request = { url, method, headers, ...postData }
      listeners.get('Network.requestWillBeSent')?.({ requestId: 'sent', type: 'Fetch', request })
    }
    if (browser !== undefined)
      listeners.get('request')?.({
        ...{ url: () => url, method: () => method, headers: () => headers },
        postDataBuffer: () => (browser === 'not_shown' ? null : Buffer.from(browser)),
      })
    const answer = activity.keptPassword(new AbortController().signal, LIMIT_MS)
    for (const ms of [0, quietSettleMs, LIMIT_MS]) {
      await clock.advance(ms)
      await new Promise(done => setImmediate(done))
    }
    return await answer
  }
  const [ADDRESS, BOTH] = [`email=${EMAIL}`, `email=${EMAIL}&password=${PASSWORD}`]
  for (const [told, expected] of [
    [{}, true],
    [{ page: ADDRESS }, true],
    // A form that opens a page: only the browser shows what is in it.
    [{ page: 'not_shown', browser: ADDRESS }, true],
    [{ page: BOTH }, false],
    [{ page: 'not_shown' }, false],
    [{ page: 'not_shown', browser: BOTH }, false],
    [{ browser: BOTH }, false],
    [{ turn: 'never' }, false],
  ] as const)
    assert.equal(await kept(told), expected, JSON.stringify(told))
})

/** What never yields: the page itself, or only a frame of another site, which has a process of its own. */
const NEVER_YIELDS = {
  'a page whose setTimeout never fires': () => ({
    body: `<script>window.setTimeout = () => 0; fetch('/ready')</script>`,
  }),
  'a frame of another site that computes without a pause': (frameOrigin: string) => ({
    body: `<iframe src="${frameOrigin}/frame"></iframe>`,
  }),
}
for (const [what, login] of Object.entries(NEVER_YIELDS))
  test(`${what} does not keep back the refusal of a request nobody told of`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const ready = Promise.withResolvers<void>()
    const routes = { 'GET /ready': () => (ready.resolve(), {}) }
    const other = await signInFlowApp(t, {
      ...routes,
      // One task: once the app has been asked, the frame gives up its main thread no more.
      'GET /frame': {
        body: `<script>
          const ask = new XMLHttpRequest()
          ask.open('GET', '/ready', false)
          ask.send()
          for (;;);
        </script>`,
      },
    })
    // Another site than 127.0.0.1.
    const page = login(other.origin.replace('127.0.0.1', 'localhost'))
    const app = await signInFlowApp(t, { ...routes, 'GET /login': page })
    const browser = await launchDefaultChromium(new Map([['localhost', ['127.0.0.1']]]))
    t.after(() => browser.close())
    const context = await browser.newContext({})
    const tab = await context.newPage()
    assert.ok(context.newCDPSession)
    const session: Pick<PlaywrightCdpSession, 'send' | 'on'> = await context.newCDPSession(tab)
    const limitMs = 1_000
    const cdn = new URL('https://cdn.example.test/sdk.js')
    const gate = new ListedHostGate(new Set([cdn.origin]), limitMs)
    await gate.attachPage(session)
    await session.send('Network.enable')
    await tab.goto(`${app.origin}/login`, { waitUntil: 'domcontentloaded' })
    await ready.promise
    const refused = gate.refuses({
      ...{ requestId: 'hop', networkId: 'of-a-popup', resourceType: 'Script', method: 'GET' },
      ...{ url: cdn, headers: toLosslessHeaderList([]), hasBody: false },
    })
    // Set after the gate's own timer and longer, so that it never comes first.
    const held = new Promise<string>(done => setTimeout(done, 3 * limitMs, 'still kept back'))
    assert.match((await Promise.race([refused, held])) ?? 'let through', /nothing shows what/)
  })
