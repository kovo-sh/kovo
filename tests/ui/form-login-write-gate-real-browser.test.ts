/**
 * UI tier (real Chromium): what a form login's page may write to the app it signs in to, by the production driver, CDP
 * gate and egress proxy. Every app here keeps a ledger: a write that is refused must never have reached it. The gate's
 * own transitions: `tests/form-login-custody-gate.test.ts`.
 */
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { createHash, X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import type { IncomingMessage } from 'node:http'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { buildPlaywrightChromiumLaunchOptions } from '../../src/server/boundary/browser/launch.ts'
import {
  ACCOUNT,
  FORM,
  LANDED,
  ON_SUBMIT,
  SESSION,
  signInAt,
  type DriveOptions,
} from '../helpers/form-login-driver.ts'
import { trustedLoopbackCert } from '../helpers/loopback-tls-cert.ts'
import {
  formPostIdp,
  ON_LOAD_WRITE,
  signInFlowApp,
  type FlowAnswer,
  type FlowRoute,
} from '../helpers/sign-in-flow-app.ts'

before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

type Routes = Readonly<Record<string, FlowRoute>>
/** The sign-in page whose submit handler runs `run`, and the routes of one case. */
const page = (run: string, routes: Routes = {}): Routes => ({
  'GET /login': { body: FORM + ON_SUBMIT(run) },
  'POST /login': LANDED,
  'GET /home': { body: ON_LOAD_WRITE },
  ...routes,
})
const JSON_LOGIN = `const { username, password } = Object.fromEntries(fields)
  const json = { 'content-type': 'application/json' }
  const login = () => write('/api/login', JSON.stringify({ username, password }), json)`

async function session(origin: string, options: DriveOptions = {}): Promise<string> {
  const result = await signInAt(origin, options)
  return result instanceof Error ? `${result.name}: ${result.message}` : JSON.stringify(result)
}
const SIGNED_IN = /sid=loopback_session_/

describe('what a page does before its sign-in leaves is nobody’s', () => {
  test('a single-page app that posts for its configuration before it shows the form', async t => {
    const load = `<main></main><script>
      const read = path => fetch(path, { method: 'POST', body: '{}' }).then(answer => answer.json())
      Promise.all([read('/api/auth.info'), read('/api/auth.config')])
        .then(() => { document.querySelector('main').innerHTML = ${JSON.stringify(FORM)} })
    </script>`
    const app = await signInFlowApp(t, {
      'GET /login': { body: load },
      'POST /api/auth.info': { json: { user: null } },
      'POST /api/auth.config': { json: { providers: [] }, afterMs: 300 },
      'POST /login': LANDED,
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(await session(app.origin), SIGNED_IN)
    const [login, ...reads] = app.writes.toReversed()
    assert.equal(login, 'POST /login')
    assert.deepEqual(reads.sort(), ['POST /api/auth.config', 'POST /api/auth.info'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('UI-A: a framework that rotates its cookies on every answer (Laravel)', async t => {
    let version = 0
    const seen: string[] = []
    const rotating =
      (answer: FlowAnswer): FlowRoute =>
      (req: IncomingMessage) => {
        seen.push(
          `${req.method} ${req.url} ${req.headers.cookie ?? '-'} ${req.headers['x-xsrf-token'] ?? '-'}`,
        )
        version += 1
        const cookies = [
          `XSRF-TOKEN=v${version}; Path=/`,
          `laravel_session=s${version}; Path=/; HttpOnly`,
        ]
        const own = [answer.headers?.['set-cookie'] ?? []].flat()
        return { ...answer, headers: { ...answer.headers, 'set-cookie': [...cookies, ...own] } }
      }
    const run = `await write('/telemetry', '{"ev":"click"}')
      const token = document.cookie.match(/XSRF-TOKEN=(v\\d+)/)[1]
      if ((await write('/login', fields, { 'x-xsrf-token': token })).ok) location.href = '/home'`
    const app = await signInFlowApp(t, {
      'GET /login': rotating({ body: FORM + ON_SUBMIT(run) }),
      'POST /telemetry': rotating({ json: {} }),
      'POST /login': rotating({ json: {}, headers: SESSION }),
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /telemetry', 'POST /login'])
    assert.equal(seen.at(-1), 'POST /login XSRF-TOKEN=v2; laravel_session=s2 v2')
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('UI-B: a CSRF read and a large one between a beacon and the callback (NextAuth)', async t => {
    const run = `await write('/ingest', '{}')
      const { csrfToken } = await (await fetch('/api/auth/csrf')).json()
      const i18n = await (await fetch('/i18n.json')).text()
      fields.set('csrfToken', csrfToken)
      await fetch('/seen?read=' + i18n.length)
      if ((await write('/api/auth/callback/credentials', fields)).ok) location.href = '/home'`
    const large = JSON.stringify({ text: 'x'.repeat(512 * 1024) })
    const app = await signInFlowApp(
      t,
      page(run, {
        'GET /api/auth/csrf': { json: { csrfToken: 'f'.repeat(64) } },
        'GET /i18n.json': { json: { text: 'x'.repeat(512 * 1024) } },
        'POST /api/auth/callback/credentials': { json: {}, headers: SESSION },
      }),
    )
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /api/auth/callback/credentials'])
    assert.deepEqual(app.seen, [`read=${large.length}`, 'landing=refused'])
  })

  test('UI-C: a cookie its own script set', async t => {
    let cookie: string | undefined
    const run = `await write('/telemetry', '{}'); document.cookie = '_ga_XYZ=GS1.1.17; Path=/'; form.submit()`
    const app = await signInFlowApp(
      t,
      page(run, { 'POST /login': req => ((cookie = req.headers.cookie), LANDED) }),
    )
    assert.match(await session(app.origin), SIGNED_IN)
    assert.equal(cookie, '_ga_XYZ=GS1.1.17')
    assert.deepEqual(app.writes, ['POST /telemetry', 'POST /login'])
  })

  test('UI-G: a credentialless Blob leaves as the page made it, and the sign-in with its cookie', async t => {
    const got: Record<string, unknown> = {}
    const record =
      (answer: FlowAnswer): FlowRoute =>
      req => {
        got[req.url ?? ''] = [req.headers.cookie, req.headers['content-length']]
        return answer
      }
    const run = `await fetch('/omit', { method: 'POST', credentials: 'omit', body: new Blob(['x\\u0000yz']) })
      await fetch('/login', { method: 'POST', credentials: 'include', body: fields })
      location.href = '/home'`
    const app = await signInFlowApp(
      t,
      page(run, {
        'GET /login': {
          body: FORM + ON_SUBMIT(run),
          headers: { 'set-cookie': 'csrftoken=A; Path=/' },
        },
        ...{
          'POST /omit': record({ status: 204 }),
          'POST /login': record({ json: {}, headers: SESSION }),
        },
      }),
    )
    assert.match(await session(app.origin), SIGNED_IN)
    const length = String(
      new URLSearchParams({ username: ACCOUNT.email, password: ACCOUNT.password }),
    ).length
    assert.deepEqual(got, { '/omit': [undefined, '4'], '/login': ['csrftoken=A', String(length)] })
  })

  test('UI-PRE-NAV: a form the page itself submits before the press does not end the step', async t => {
    // The button is covered until the page has changed its language by a navigation of its own. It does so once Kovo's step
    // is under way: a write before that is no step's, and is refused.
    const stepStarted = Promise.withResolvers<void>()
    const info = console.info.bind(console)
    t.mock.method(console, 'info', (line: string) => {
      info(line)
      if (line.includes('"auth.sign_in_submit"')) stepStarted.resolve()
    })
    const script = `<div id="cover" hidden style="position:fixed;inset:0;background:#fff"></div>
      <form id="locale" method="post" action="/locale"><input type="hidden" name="to" value="de"></form><script>
      const inputs = [...document.querySelectorAll('#login input')]
      const kept = JSON.parse(sessionStorage.getItem('kept') ?? 'null')
      if (kept) inputs.forEach((input, i) => { input.value = kept[i] })
      else inputs[1].addEventListener('input', () => {
        document.getElementById('cover').hidden = false
        fetch('/step-started').then(() => {
          sessionStorage.setItem('kept', JSON.stringify(inputs.map(input => input.value)))
          document.getElementById('locale').submit()
        })
      })
    </script>`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + script },
      'GET /step-started': async () => (await stepStarted.promise, {}),
      'POST /locale': {
        status: 302,
        headers: { location: '/login', 'set-cookie': 'lang=de; Path=/' },
      },
      'POST /login': LANDED,
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /locale', 'POST /login'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })
})

describe('UI-D: a token the sign-in answered with signs no write, and is still captured', () => {
  const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0In0.c2lnbmF0dXJlLW9mLWFkYQ'
  const OPAQUE = 't0k3nabc9876'
  const BASIC = 'Basic YWRhOmlzc3VlZC1rZXk='
  const parse = `JSON.parse(text.slice(text.indexOf('{'))).token`
  for (const [name, answer, header, value] of [
    [
      'a scheme-prefixed Bearer',
      { json: { token: `Bearer ${JWT}` } },
      'Authorization',
      `Bearer ${JWT}`,
    ],
    [
      'JSON behind an XSSI prefix',
      { body: Buffer.from(`)]}',\n${JSON.stringify({ token: `Bearer ${JWT}` })}`) },
      ...(['Authorization', `Bearer ${JWT}`] as const),
    ],
    ['a token of 12 letters', { json: { token: 'abcdefghijkl' } }, 'X-Auth-Token', 'abcdefghijkl'],
    ['the part behind its scheme', { json: { token: `Bearer ${JWT}` } }, 'X-Auth-Token', JWT],
    ['Basic', { json: { token: BASIC } }, 'Authorization', BASIC],
    [
      ...(['Q2c: a header of the app’s own', { json: { token: OPAQUE } }] as const),
      ...(['X-Custom-Auth', OPAQUE] as const),
    ],
    [
      ...(['Q2c: and behind a scheme', { json: { token: OPAQUE } }] as const),
      ...(['X-Custom-Auth', `Token ${OPAQUE}`] as const),
    ],
    [
      ...(['Authorization by another scheme', { json: { token: OPAQUE } }] as const),
      ...(['Authorization', `Token ${OPAQUE}`] as const),
    ],
  ] as const satisfies readonly (readonly [string, FlowAnswer, string, string])[])
    test(name, async t => {
      const run = `${JSON_LOGIN}
        const text = await (await login()).text()
        const token = ${parse}
        const value = ${JSON.stringify(value)}.replace(${JSON.stringify(value.split(' ').at(-1))}, token.split(' ').at(-1))
        await say('orders', write('/api/orders', '{}', { ...json, '${header}': value }))
        form.remove()`
      // A session token changes from one sign-in to the next: a second one is what proves the header.
      const issued = value.split(' ').at(-1)!
      const again = `${issued.slice(0, -4)}wxyz`
      const reissued = value.replace(issued, again)
      let signIns = 0
      const mint = ({ json: body, body: raw, ...rest }: FlowAnswer): FlowAnswer => {
        const swap = (text: string) => (signIns === 1 ? text : text.replaceAll(issued, again))
        return raw === undefined
          ? { ...rest, json: JSON.parse(swap(JSON.stringify(body))) }
          : { ...rest, body: Buffer.from(swap(raw.toString())) }
      }
      const app = await signInFlowApp(
        t,
        page(run, {
          'POST /api/login': () => (signIns++, mint(answer)),
          'GET /api/profile': req => {
            const sent = req.headers[header.toLowerCase()]
            if (sent === value || sent === reissued) return { json: { email: ACCOUNT.email } }
            return { status: 401, json: {} }
          },
        }),
      )
      const captured = await session(app.origin, { verifyPath: '/api/profile' })
      assert.ok(app.writes.length > 0 && app.writes.every(write => write === 'POST /api/login'))
      assert.ok(app.seen.length > 0 && app.seen.every(seen => seen === 'orders=refused'))
      // A Bearer is a session after one sign-in; any other header after the pair, as the second one issued it.
      const held = signIns === 1 ? value : reissued
      assert.ok(captured.includes(held.replace('Bearer ', '')), captured)
    })
})

describe('a nonce an earlier write fetched is part of the sign-in', () => {
  const NONCE = `const { nonce } = await (await write('/api/session/init', '{}')).json()`
  for (const [name, run, path] of [
    [
      'Q5: in a header beside the password',
      `const { username, password } = Object.fromEntries(fields); ${NONCE}
        const headers = { 'content-type': 'application/json', 'X-Login-Nonce': nonce }
        if ((await write('/api/login', JSON.stringify({ username, password }), headers)).ok) location.href = '/home'`,
      '/api/login',
    ],
    [
      'Q5b: in a hidden field of the native form',
      `${NONCE}; const hidden = document.createElement('input')
        hidden.type = 'hidden'; hidden.name = 'nonce'; hidden.value = nonce
        form.append(hidden); form.submit()`,
      '/login',
    ],
  ] as const)
    test(name, async t => {
      const app = await signInFlowApp(
        t,
        page(run, {
          'POST /api/session/init': { json: { nonce: 'n0nce1234567890ab' } },
          'POST /api/login': { json: {}, headers: SESSION },
        }),
      )
      assert.match(await session(app.origin), SIGNED_IN)
      assert.deepEqual(app.writes, ['POST /api/session/init', `POST ${path}`])
      assert.deepEqual(app.seen, ['landing=refused'])
    })
})

describe('the answer to the sign-in ends the step before the page has it', () => {
  test('UI-CE4: a session the app upgraded in place, without a word', async t => {
    const run = `${JSON_LOGIN}; await login()
      await say('orders', write('/api/orders', '{}')); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, {
        'GET /login': { body: FORM + ON_SUBMIT(run), headers: { 'set-cookie': 'sid=abc; Path=/' } },
        'POST /api/login': { json: { ok: true } },
      }),
    )
    assert.match(await session(app.origin), /sid=abc|"abc"/)
    assert.deepEqual(app.writes, ['POST /api/login'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })

  test('UI-CE4-RACE: a write sent beside it is held, and refused once it signed in', async t => {
    const run = `${JSON_LOGIN}; const signedIn = login()
      await Promise.all([say('orders', write('/api/orders', '{}')), signedIn]); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, {
        'GET /login': { body: FORM + ON_SUBMIT(run), headers: { 'set-cookie': 'sid=abc; Path=/' } },
        'POST /api/login': { json: { ok: true }, afterMs: 400 },
      }),
    )
    assert.match(await session(app.origin), /sid=abc|"abc"/)
    assert.deepEqual(app.writes, ['POST /api/login'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })

  test('UI-CE4-RACE: and let go when it did not', async t => {
    let attempts = 0
    const run = `${JSON_LOGIN}; const first = login()
      await Promise.all([say('stats', write('/ingest', '{}')), first])
      if ((await login()).ok) location.href = '/home'`
    const app = await signInFlowApp(
      t,
      page(run, {
        'POST /ingest': { json: {} },
        'POST /api/login': () =>
          ++attempts === 1
            ? { status: 409, json: {}, afterMs: 400 }
            : { json: { ok: true }, headers: SESSION },
      }),
    )
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /api/login', 'POST /ingest', 'POST /api/login'])
    assert.deepEqual(app.seen, ['stats=sent', 'landing=refused'])
  })

  test('UI-F: a native form answered with the signed-in page itself', async t => {
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM },
      'POST /login': { headers: SESSION, body: ON_LOAD_WRITE },
    })
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })
})

describe('a write let go before the sign-in never leaves with its session', () => {
  // Chromium has six connections per origin and takes the cookies when a request gets one: six slow reads hold back the
  // write the page sends first, and without the barrier it would come out after the sign-in was answered.
  const HELD_BACK = `for (let i = 0; i < 6; i++) fetch('/hold?i=' + i)
    await new Promise(done => setTimeout(done, 100))
    say('transfer', fetch('/api/transfer', { method: 'POST', priority: 'low', body: 'x' }))
    await new Promise(done => setTimeout(done, 100))`
  for (const [name, submit, path] of [
    ['Q12: a native form', 'form.submit()', '/login'],
    [
      'Q13: a script',
      `${JSON_LOGIN}; if ((await login()).ok) { await new Promise(done => setTimeout(done, 1200)); form.remove() }`,
      '/api/login',
    ],
  ] as const)
    for (const round of [1, 2, 3, 4])
      test(`${name}, round ${round}`, async t => {
        const order: string[] = []
        const app = await signInFlowApp(
          t,
          page(`${HELD_BACK}; ${submit}`, {
            'GET /hold': req => ({ afterMs: 500 + 100 * Number(req.url?.at(-1)), body: 'h' }),
            'POST /api/transfer': req => {
              order.push(`transfer ${req.headers.cookie ?? '-'}`)
              return { body: 'moved' }
            },
            ...{ 'POST /login': () => (order.push('login'), LANDED) },
            'POST /api/login': () => (order.push('login'), { json: {}, headers: SESSION }),
            'GET /home': { body: '<p>home</p>' },
          }),
        )
        assert.match(await session(app.origin, { timeoutMs: 12_000 }), SIGNED_IN)
        assert.deepEqual(order, ['transfer -', 'login'])
        assert.deepEqual(app.writes, ['POST /api/transfer', `POST ${path}`])
      })

  for (const [name, end] of [
    ['aborted', 'stop.abort()'],
    ['gone with its popup', 'popup.close()'],
  ] as const)
    test(`a popup's write that is ${name} holds no sign-in up`, async t => {
      const arrived = Promise.withResolvers<void>()
      const run = `const opened = new Promise(done => addEventListener('popup-opened', done, { once: true }))
        const popup = window.open('/popup')
        await opened
        const stop = new popup.AbortController()
        popup.fetch('/api/hang', { method: 'POST', body: 'x', signal: stop.signal }).catch(() => {})
        await fetch('/hang-arrived')
        ${end}
        form.submit()`
      const app = await signInFlowApp(
        t,
        page(run, {
          'GET /popup': {
            body: `<p>popup</p><script>opener.dispatchEvent(new Event('popup-opened'))</script>`,
          },
          'POST /api/hang': () => (arrived.resolve(), { afterMs: 9_000 }),
          'GET /hang-arrived': async () => (await arrived.promise, {}),
        }),
      )
      assert.match(await session(app.origin), SIGNED_IN)
      assert.deepEqual(app.writes, ['POST /api/hang', 'POST /login'])
    })
})

describe('a login that never sends the password itself', () => {
  const HASHED = `const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(fields.get('password')))
    const hash = [...new Uint8Array(digest)].map(b => b.toString(16)).join('')
    const answer = await write('/api/login', JSON.stringify({ hash }), { 'content-type': 'application/json' })`

  test('UI-SRP-JSON: a value its answer gave signs no later write, whatever the header', async t => {
    const run = `${HASHED}; const { token } = await answer.json()
      await say('orders', write('/api/orders', '{}', { 'X-Custom-Auth': token })); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, { 'POST /api/login': { json: { token: 't0k3nabc' } } }),
    )
    await session(app.origin)
    assert.deepEqual(app.writes, ['POST /api/login'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })

  const TOKEN = 't0k3nabc9876'
  const send = (body: string, headers = '{}') =>
    `await say('orders', write('/api/orders', ${body}, ${headers}))`
  for (const [name, sends] of [
    ['Q1: in a JSON body', send('JSON.stringify({ auth: token, item: 1 })')],
    ['Q1f: in a form body (RFC 6750)', send('new URLSearchParams({ access_token: token })')],
    ['Q1n: three times over', send('JSON.stringify({ auth: token })').concat('\n').repeat(3)],
    ['Q2a: behind a scheme', send("'{}'", `{ 'X-Custom-Auth': 'Token ' + token }`)],
    ['Q2b: in Base64', send("'{}'", `{ 'X-Custom-Auth': btoa('u:' + token) }`)],
  ] as const)
    test(`${name} its token signs no write either`, async t => {
      const run = `${HASHED}; const { token } = await answer.json(); ${sends}; form.remove()`
      const app = await signInFlowApp(
        t,
        page(run, { 'POST /api/login': { json: { token: TOKEN } } }),
      )
      await session(app.origin)
      assert.deepEqual(app.writes, ['POST /api/login'])
      assert.deepEqual([...new Set(app.seen)], ['orders=refused'])
    })

  test('Q1n: nor does it write twice where nothing gives it away', async t => {
    const run = `${HASHED}; for (let i = 0; i < 3; i++) await say('orders', write('/api/orders', '{}'))
      form.remove()`
    const app = await signInFlowApp(t, page(run, { 'POST /api/login': { json: {} } }))
    await session(app.origin)
    assert.deepEqual(app.writes, ['POST /api/login'])
  })

  test('UI-P2: nor does a cookie it set, and the session is kept', async t => {
    const run = `${HASHED}; await say('orders', write('/api/orders', '{}')); form.remove()`
    const app = await signInFlowApp(
      t,
      page(run, { 'POST /api/login': { json: {}, headers: SESSION } }),
    )
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /api/login'])
    assert.deepEqual(app.seen, ['orders=refused'])
  })
})

describe('a cross-origin identity provider', () => {
  const open = { headers: { 'access-control-allow-origin': '*' } }
  const START = `<form method="post" action="/start"><button type="submit">Weiter</button></form>`

  test('UI-E1: its token goes to the app once, in a body, beside a header of the app’s own', async t => {
    const idp = await formPostIdp(t, () => ({
      ...open,
      json: { idToken: 'id-1', expiresIn: 3600 },
    }))
    const run = `const { idToken } = await (await write('${idp.signInUrl}', fields.get('username'))).json()
      const headers = { 'content-type': 'application/json', 'X-Client-Version': '1.2' }
      const left = await write('/api/sessionLogin', JSON.stringify({ idToken }), headers)
      if (left.ok) await say('orders', write('/api/orders', '{}'))
      location.href = '/home'`
    const app = await signInFlowApp(
      t,
      page(run, { 'POST /api/sessionLogin': { json: {}, headers: SESSION } }),
    )
    assert.match(await session(app.origin, { vendorRoutes: idp.routes }), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /api/sessionLogin'])
    assert.deepEqual(app.seen, ['orders=refused', 'landing=refused'])
  })

  test('UI-E2: its token signs no write, by Bearer or by another header', async t => {
    const token = 'k7Qp2xV9mB4tR8wZ1cN6'
    const idp = await formPostIdp(t, () => ({ ...open, json: { access_token: token } }))
    const run = `const { access_token } = await (await write('${idp.signInUrl}', fields.get('username'))).json()
      await say('bearer', write('/graphql', '{}', { Authorization: 'Bearer ' + access_token }))
      await say('custom', write('/graphql', '{}', { 'X-Custom-Auth': access_token }))
      form.remove()`
    const app = await signInFlowApp(t, page(run))
    const captured = await session(app.origin, { vendorRoutes: idp.routes })
    assert.deepEqual(app.writes, [])
    assert.deepEqual(app.seen, ['bearer=refused', 'custom=refused'])
    assert.ok(captured.includes(token), captured)
  })

  test('UI-E3a: a form_post callback signs in', async t => {
    const idp = await formPostIdp(t, origin => ({
      body: `<form id="back" method="post" action="${origin}/callback"><input name="code" value="c-1"></form>
        <script>document.getElementById('back').submit()</script>`,
    }))
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'POST /callback': LANDED,
      'GET /home': { body: ON_LOAD_WRITE },
    })
    idp.returnTo(app.origin)
    assert.match(await session(app.origin, { vendorRoutes: idp.routes }), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /start', 'POST /callback'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('UI-E3b: a token behind the # signs no write, in a header or a cookie', async t => {
    const token = 'k7Qp2xV9mB4tR8wZ1cN6'
    const idp = await formPostIdp(t, origin => ({
      ...{
        status: 302,
        headers: { location: `${origin}/cb#access_token=${token}&token_type=bearer` },
      },
    }))
    const script = `<script type="module">
      const token = new URLSearchParams(location.hash.slice(1)).get('access_token')
      history.replaceState(null, '', '/cb')
      const say = (name, headers) => fetch('/api/orders', { method: 'POST', body: '{}', headers })
        .then(() => 'sent', () => 'refused').then(how => fetch('/seen?' + name + '=' + how))
      await say('bearer', { Authorization: 'Bearer ' + token })
      await say('custom', { 'X-Custom-Auth': token })
      document.cookie = 'tok=' + token
      await say('cookie', {})
    </script>`
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'GET /cb': { body: script },
    })
    idp.returnTo(app.origin)
    const captured = await session(app.origin, { vendorRoutes: idp.routes })
    assert.deepEqual(app.writes, ['POST /start'])
    assert.deepEqual(app.seen, ['bearer=refused', 'custom=refused', 'cookie=refused'])
    assert.ok(captured.includes(token), captured)
  })
})

/** Chromium as production launches it, except that it also trusts the one key of `cert`. */
const trusting =
  (cert: string, extra: readonly string[] = []) =>
  async (pinnedHosts?: ReadonlyMap<string, readonly string[]>) => {
    const options = buildPlaywrightChromiumLaunchOptions({ pinnedHosts })
    const key = new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' })
    const pin = createHash('sha256').update(key).digest('base64')
    const args = [...options.args, `--ignore-certificate-errors-spki-list=${pin}`, ...extra]
    return (await chromium.launch({ ...options, args })) as unknown as AuthBrowserDriver
  }

describe('UI-H: a redirect that would repeat the sign-in’s write', () => {
  const SCRIPTED = `await write('/login', fields).catch(() => {}); await fetch('/seen?done')`
  for (const scheme of ['http', 'https'] as const)
    for (const [how, status, html] of [
      ['fetch', 307, FORM + ON_SUBMIT(SCRIPTED)],
      ['a form', 308, FORM],
    ] as const)
      test(`${status} to ${how} over ${scheme}: is not followed`, async t => {
        const writes: string[] = []
        const { key, cert } = trustedLoopbackCert(t, 'IP:127.0.0.1')
        const serve = (req: IncomingMessage): FlowAnswer => {
          if (req.method === 'POST') writes.push(`POST ${req.url}`)
          if (req.url === '/login' && req.method === 'POST')
            return { status, headers: { location: '/api/mutate' } }
          return { body: html }
        }
        let origin: string
        if (scheme === 'http')
          origin = (
            await signInFlowApp(t, {
              'GET /login': serve,
              'POST /login': serve,
              'POST /api/mutate': serve,
            })
          ).origin
        else {
          const server = createServer({ key, cert }, (req, res) => {
            const { status: code = 200, headers, body } = serve(req)
            res.writeHead(code, { 'content-type': 'text/html', ...headers }).end(body)
          })
          server.listen(0, '127.0.0.1')
          await once(server, 'listening')
          t.after(() => (server.closeAllConnections(), server.close()))
          origin = `https://127.0.0.1:${(server.address() as AddressInfo).port}`
        }
        const result = await signInAt(origin, { timeoutMs: 2_000, launchBrowser: trusting(cert) })
        assert.ok(result instanceof Error)
        assert.match(
          result.message,
          new RegExp(`/login \\(a ${status} would have repeated the write at .*/api/mutate`),
        )
        assert.deepEqual(writes, ['POST /login'])
      })
})

describe('UI-I: a sign-in in steps', () => {
  test('a late first answer, a code that submits itself beside a decoy, and cookies on a redirect', async t => {
    const steps = `<form id="login"><input name="username" autocomplete="username"><button type="submit">Go</button></form>
      <script>
        const form = document.getElementById('login')
        const post = (path, fields) => fetch(path, { method: 'POST', body: new URLSearchParams(fields) })
        const show = html => { form.innerHTML = html }
        form.addEventListener('submit', async event => {
          event.preventDefault()
          const fields = Object.fromEntries(new FormData(form))
          if ('username' in fields) {
            const identified = post('/identify', fields)
            show('<input name="password" type="password"><button type="submit">Go</button>')
            await identified
          } else if ('password' in fields) {
            await post('/challenge/answer', fields)
            show('<input name="otp" autocomplete="one-time-code">')
            form.elements.otp.addEventListener('input', async ({ target }) => {
              if (target.value.length < 6) return
              const decoy = post('/dashboard/widgets', { open: 1 }).then(() => 'sent', () => 'refused')
              await fetch('/seen?decoy=' + await decoy)
              const real = document.createElement('form')
              real.method = 'post'; real.action = '/verify'
              real.innerHTML = '<input name="otp" value="' + target.value + '">'
              document.body.append(real); real.submit()
            })
          }
        })
      </script>`
    const cookies = ['sid=loopback_session_1; Path=/; HttpOnly', 'device=d-1; Path=/; HttpOnly']
    const app = await signInFlowApp(t, {
      'GET /login': { body: steps },
      'POST /identify': { json: {}, afterMs: 500, headers: { 'set-cookie': 'flow=f-1; Path=/' } },
      'POST /challenge/answer': { json: { next: 'otp' } },
      'POST /verify': { status: 302, headers: { location: '/home', 'set-cookie': cookies } },
      'GET /home': { body: ON_LOAD_WRITE },
    })
    const result = await signInAt(app.origin)
    assert.ok(!(result instanceof Error), String(result))
    assert.match(result.value, /sid=loopback_session_1/)
    assert.match(result.value, /device=d-1/)
    assert.deepEqual(app.writes, ['POST /identify', 'POST /challenge/answer', 'POST /verify'])
    assert.deepEqual(app.seen, ['decoy=refused', 'landing=refused'])
    // The browser told what the app set and what the page then sent of it.
    assert.ok(result.custodyManifest, 'the exchange is on record')
  })
})

describe('UI-P2: writes from beside the page', () => {
  test('there is no SharedWorker, and a popup’s write is refused with the page’s own', async t => {
    const worker = `fetch('/api/sw-leak', { method: 'POST' })`
    const run = `const tried = ['/sw.js', URL.createObjectURL(new Blob([${JSON.stringify(worker)}]))].map(url => {
        try { new SharedWorker(url); return 'started' } catch { return 'none' }
      })
      await fetch('/seen?' + [typeof SharedWorker, ...tried].join())
      await write('/login', fields)
      const popup = window.open('/popup')
      await new Promise(done => setTimeout(done, 700))
      location.href = '/home'`
    const js = { headers: { 'content-type': 'text/javascript' }, body: Buffer.from(worker) }
    const app = await signInFlowApp(
      t,
      page(run, {
        ...{ 'GET /sw.js': js, 'GET /popup': { body: ON_LOAD_WRITE } },
        'POST /login': { json: {}, headers: SESSION },
      }),
    )
    assert.match(await session(app.origin), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.equal(app.seen[0], 'undefined,none,none')
    assert.ok(!app.seen.includes('landing=sent'), String(app.seen))
  })

  test('nor does an out-of-process frame of another site write', async t => {
    const idp = await formPostIdp(t, () => ({ json: {} }))
    const { cert } = trustedLoopbackCert(t, 'IP:127.0.0.1')
    const run = `const frame = document.createElement('iframe'); frame.name = 'other'
      frame.src = '${idp.signInUrl}'; document.body.append(frame)
      await new Promise(done => { frame.onload = done })
      const extra = document.createElement('form')
      extra.method = 'post'; extra.action = '/api/framed'; extra.target = 'other'
      document.body.append(extra); extra.submit()
      await new Promise(done => setTimeout(done, 400))
      form.submit()`
    const app = await signInFlowApp(t, page(run))
    const launchBrowser = trusting(cert, ['--site-per-process'])
    assert.match(await session(app.origin, { vendorRoutes: idp.routes, launchBrowser }), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /login'])
  })

  test('a navigation answered 204 is not waited for', { timeout: 30_000 }, async t => {
    const run = `form.remove(); await write('/login', fields); location.href = '/nothing'`
    const app = await signInFlowApp(
      t,
      page(run, {
        'POST /login': { json: {}, headers: SESSION, afterMs: 200 },
        'GET /nothing': { status: 204 },
      }),
    )
    // A step that waited for the document would last this long, and the test would not.
    const timeoutMs = 60_000
    assert.match(await session(app.origin, { timeoutMs }), SIGNED_IN)
  })
})
