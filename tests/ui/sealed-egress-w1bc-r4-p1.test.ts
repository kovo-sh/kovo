/**
 * UI tier (real Chromium): a form login in a page that writes in the background, over a real loopback app, the real
 * sign-in driver and its egress proxy. Once the host types, only the sign-in itself reaches the app; what its scripts sent
 * before that is nobody's. What reached the app is read off the app.
 * The proxy and the judge without a browser: `tests/sealed-egress-w1bc-r4-p1.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, describe, test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import { chromium } from 'playwright-core'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import {
  chattyLoginApp,
  codeLoginApp,
  POLL,
  PRESENCE,
  steppedLoginApp,
  type SteppedLoginOptions,
} from '../helpers/chatty-login-app.ts'
import { ACCOUNT, drive, FORM, LANDED, ON_SUBMIT, SESSION } from '../helpers/form-login-driver.ts'
import { loopbackLoginProject } from '../helpers/persona-loopback-login-lab.ts'
import {
  formPostIdp,
  ON_LOAD_WRITE,
  signInFlowApp,
  type FlowAnswer,
  type FlowRoute,
} from '../helpers/sign-in-flow-app.ts'
import { succeeded } from '../helpers/sign-in-result.ts'

/** The sign-in form, posted by the page's own script instead of the browser. */
const SCRIPTED = `<script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const body = JSON.stringify(Object.fromEntries(new FormData(event.target)))
    const headers = { 'content-type': 'application/json' }
    const answer = await fetch('/login', { method: 'POST', headers, body })
    if (answer.ok) location.href = '/home'
  })
</script>`

/** The same after a read of its own (a CSRF token, say): the write comes long after the click returned. */
const READ_FIRST = SCRIPTED.replace(
  'const answer =',
  `await fetch('/csrf?slow').then(() => new Promise(done => setTimeout(done, 300)))
    const answer =`,
)

/** A beacon the form sends ahead of its own submit, and a read that says it did. */
const BEACON = `<script>
  document.getElementById('login').addEventListener('submit', () => {
    const queued = navigator.sendBeacon('/ingest', 'submit')
    const say = new XMLHttpRequest()
    say.open('GET', '/seen?beacon=' + queued, false)
    say.send()
  })
</script>`

/** What reached the app, but for the page's note that somebody is typing: sent before the press, it is nobody's yet. */
const beyondTyping = (writes: readonly string[]) => writes.filter(w => w !== `POST ${PRESENCE}`)

before(async () => {
  // A headless launch may use the headless shell alone, so only a launch tells whether there is a browser.
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

describe('a form login in a page that writes in the background', () => {
  for (const [kind, extra] of [
    ['a submitted form', ''],
    ["the page's own script", SCRIPTED],
    ['a script that reads before it posts', READ_FIRST],
  ] as const) {
    test(`signs in by ${kind}, and nothing the page writes after the host typed reaches the app`, async t => {
      const app = await chattyLoginApp(t, extra)
      const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
      const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
      const result = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
      assert.match(result.session?.value ?? '', /sid=loopback_session_/)
      // Its scripts' first writes are nobody's. The form that polls into a frame never leaves.
      assert.deepEqual(beyondTyping(app.writes), [`POST ${POLL}`, 'POST /login'])
      assert.equal(app.writes.at(-1), 'POST /login', 'nothing follows it')
      assert.deepEqual(app.seen, ['sent,sent'])
    })
  }

  test('a beacon sent ahead of the form submit takes nothing from the sign-in', async t => {
    const app = await chattyLoginApp(t, BEACON)
    const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
    const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
    const result = succeeded(await manager.authenticatePersona(storage, projectId, personaId))
    assert.match(result.session?.value ?? '', /sid=loopback_session_/)
    // One write that is not the sign-in leaves in a step: the note that somebody is typing, or this beacon.
    assert.equal(app.writes.at(-1), 'POST /login')
    assert.equal(app.writes.length, 4, 'and the two the page sent as it loaded')
    assert.ok(app.seen.includes('beacon=true'), 'the page did send it')
  })
})

describe('a one-time code that submits itself on its last digit', () => {
  for (const autoSubmit of ['navigation', 'fetch', 'slow fetch beside a button'] as const)
    test(`completes the sign-in by ${autoSubmit}, once`, async t => {
      const app = await codeLoginApp(t, autoSubmit)
      assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
      assert.deepEqual(app.writes, ['POST /login', 'POST /verify'])
    })
})

const TOKEN = 'k7Qp2xV9mB4tR8wZ1cN6'

describe('what a page may write while the host drives a sign-in step', () => {
  test('telemetry sent before the form submits itself: the sign-in goes through', async t => {
    const run = `await write('/ingest', 'submit'); form.submit()`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /ingest': { status: 204 },
      'POST /login': LANDED,
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('a token the sign-in answered with signs no later write', async t => {
    const run = `const { token } = await (await write('/login', fields)).json()
      await say('graphql', write('/graphql', '{}', { authorization: 'Bearer ' + token }))`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { json: { token: TOKEN } },
    })
    await drive(app.origin)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['graphql=refused'])
  })

  test('nor does one it answered with in a header', async t => {
    const run = `const token = (await write('/login', fields)).headers.get('x-any')
      await say('plain', write('/ingest', '{}'))
      await say('graphql', write('/graphql', '{}', { authorization: 'Bearer ' + token }))`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { headers: { 'x-any': TOKEN }, json: { ok: true } },
    })
    await drive(app.origin)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['plain=refused', 'graphql=refused'])
  })

  test('nor does a cookie, however short', async t => {
    const run = `await write('/login', fields); await say('graphql', write('/graphql', '{}'))`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { headers: { 'set-cookie': 'sid=1; Path=/; HttpOnly' }, json: { ok: true } },
    })
    await drive(app.origin)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['graphql=refused'])
  })

  test('a framed or popup form submit never leaves, and the sign-in does', async t => {
    const run = `const extra = document.getElementById('extra')
      window.open('about:blank', 'popup')
      for (extra.target of ['frame', 'popup']) { extra.submit(); await new Promise(done => setTimeout(done, 300)) }
      form.submit()`
    const app = await signInFlowApp(t, {
      'GET /login': {
        body: `${FORM}<iframe name="frame"></iframe>
          <form id="extra" method="post" action="/poll"><input name="d" value="40"></form>${ON_SUBMIT(run)}`,
      },
      'POST /login': LANDED,
      'GET /home': {},
    })
    assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /login'])
  })

  test('a form hidden before it posts still signs in', async t => {
    const run = `form.hidden = true
      await fetch('/csrf'); await new Promise(done => setTimeout(done, 300))
      if ((await write('/login', fields)).ok) location.href = '/home'`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { headers: SESSION, json: { ok: true } },
      'GET /home': {},
    })
    assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /login'])
  })

  test('a 307 back to the sign-in itself is not followed', async t => {
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM },
      'POST /login': { status: 307, headers: { location: '/login' } },
    })
    await drive(app.origin, { kind: 'none' }, 2_000)
    assert.deepEqual(app.writes, ['POST /login'])
  })
})

/** The sign-in page whose submit handler runs `run`, a login that lands on `/home`, and the routes of one case. */
const flow = (run: string, routes: Readonly<Record<string, FlowRoute>> = {}) => ({
  'GET /login': { body: FORM + ON_SUBMIT(run) },
  'POST /login': LANDED,
  'GET /home': { body: ON_LOAD_WRITE },
  ...routes,
})
const UUID = '3b241101-e2bb-4255-8caf-4136c566a962'
const SIGNED_IN = /sid=loopback_session_/

describe('what an answer gives the page before its sign-in goes out', () => {
  const json = { 'content-type': 'application/json' }
  for (const [name, answer] of [
    ['a JSON acknowledgement', { json: { ok: true } }],
    ['plain text', { headers: { 'content-type': 'text/plain' }, body: Buffer.from('ok') }],
    ['an event id', { json: { eventId: UUID } }],
    [
      'gzip-encoded JSON',
      {
        headers: { ...json, 'content-encoding': 'gzip' },
        body: gzipSync(JSON.stringify({ eventId: UUID })),
      },
    ],
  ] as const satisfies readonly (readonly [string, FlowAnswer])[])
    test(`telemetry answered with ${name} takes nothing from the sign-in`, async t => {
      const run = `const text = await (await write('/ingest', 'submit')).text()
        await fetch('/seen?read=' + text.length); form.submit()`
      const app = await signInFlowApp(t, flow(run, { 'POST /ingest': answer }))
      assert.match(String(await drive(app.origin)), SIGNED_IN)
      assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
      const { length } = 'json' in answer ? JSON.stringify(answer.json) : 'ok'
      const read = name === 'gzip-encoded JSON' ? JSON.stringify({ eventId: UUID }).length : length
      assert.deepEqual(app.seen, [`read=${read}`, 'landing=refused'])
    })

  /** Every answer sets the balancer's cookie; `at` names the backend it says. */
  const balanced = (at: (path: string) => string, routes: Readonly<Record<string, FlowRoute>>) =>
    Object.fromEntries(
      Object.entries(routes).map(([path, route]): [string, FlowRoute] => [
        path,
        async (req, body) => {
          const answer = typeof route === 'function' ? await route(req, body) : route
          const cookies = [answer.headers?.['set-cookie'] ?? []].flat()
          const lb = `lb=${at(path)}; Path=/`
          return { ...answer, headers: { ...answer.headers, 'set-cookie': [...cookies, lb] } }
        },
      ]),
    )

  test('a cookie every answer sets again to the same value signs nobody in', async t => {
    const run = `await write('/ingest', 'submit'); form.submit()`
    const routes = balanced(() => 'backend-1', flow(run, { 'POST /ingest': { status: 204 } }))
    const app = await signInFlowApp(t, routes)
    assert.match(String(await drive(app.origin)), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
  })

  test('nor does one a read rotated before the first write', async t => {
    const run = `await fetch('/csrf'); await write('/ingest', 'submit'); form.submit()`
    const app = await signInFlowApp(
      t,
      flow(run, {
        'GET /csrf': { headers: { 'set-cookie': `csrf=${TOKEN}; Path=/` } },
        'POST /ingest': { status: 204 },
      }),
    )
    assert.match(String(await drive(app.origin)), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
  })

  test('nor does one the telemetry rotated', async t => {
    const run = `await write('/ingest', 'submit'); form.submit()`
    const at = (path: string) => (path === 'POST /ingest' ? 'backend-2' : 'backend-1')
    const app = await signInFlowApp(t, balanced(at, flow(run, { 'POST /ingest': { status: 204 } })))
    assert.match(String(await drive(app.origin)), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
  })

  const LATE = `await write('/ingest', 'submit')`
  const cookie = { 'set-cookie': `sid=${TOKEN}; Path=/; HttpOnly` }
  const read = `const { token } = await (await fetch('/session')).json()`
  for (const [name, run, minting, leaves] of [
    ['a cookie a read set', `await fetch('/session')`, { headers: cookie }, true],
    [
      'a cookie a frame set',
      `const frame = document.createElement('iframe'); frame.src = '/session'
        await new Promise(done => { frame.onload = done; document.body.append(frame) })`,
      { headers: cookie },
      true,
    ],
    ['one in the query', `${read}; path += '?t=' + token`, { json: { token: TOKEN } }, true],
    [
      'one in a JSON body',
      `${read}; body = JSON.stringify({ token })`,
      { json: { token: TOKEN } },
      true,
    ],
    ['nothing of anybody, after another write', LATE, { status: 204 }, false],
    [
      'a token a read answered with, in a credential header',
      `${read}; headers.authorization = token`,
      { json: { token: TOKEN } },
      false,
    ],
  ] as const satisfies readonly (readonly [string, string, FlowAnswer, boolean])[])
    test(`before anything typed left, a write with ${name} ${leaves ? 'is nobody’s' : 'is refused'}`, async t => {
      const app = await signInFlowApp(
        t,
        flow(
          `let [path, body, headers] = ['/graphql', '{}', {}]; ${run}
            await say('graphql', write(path, body, headers))`,
          { 'POST /ingest': { status: 204 }, 'GET /session': minting },
        ),
      )
      await drive(app.origin, { kind: 'none' }, 2_000)
      const before = run === LATE ? ['POST /ingest'] : []
      const reached = app.writes.map(w => w.split('?')[0])
      assert.deepEqual(reached, [...before, ...(leaves ? ['POST /graphql'] : [])])
      assert.deepEqual(app.seen, [`graphql=${leaves ? 'sent' : 'refused'}`])
    })

  test('a form submit does not wait for telemetry, whatever cookie its answer sets', async t => {
    const run = `write('/ingest', 'submit'); form.submit()`
    const slow = { headers: { 'set-cookie': 'sid=1; Path=/; HttpOnly' }, afterMs: 200 }
    const app = await signInFlowApp(t, flow(run, { 'POST /ingest': slow }))
    assert.match(String(await drive(app.origin)), SIGNED_IN)
    assert.deepEqual([...app.writes].sort(), ['POST /ingest', 'POST /login'])
  })

  test('a read held open after a write does not hold the sign-in up', async t => {
    const run = `await write('/ingest', 'submit'); fetch('/poll').catch(() => {}); form.submit()`
    const slow = { 'POST /ingest': { status: 204 }, 'GET /poll': { afterMs: 4_000 } }
    const app = await signInFlowApp(t, flow(run, slow))
    assert.match(String(await drive(app.origin)), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
  })
})

describe('a write of the page', () => {
  const two = ['one=1; Path=/', 'two=2; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT']
  for (const [name, init, cookie, answer, after] of [
    ['carries the cookies of the page', `{ method: 'POST', body: 'a' }`, 'lab=1', {}, 'lab=1'],
    [
      'that leaves them out carries none',
      `{ method: 'POST', credentials: 'omit' }`,
      ...([undefined, {}, 'lab=1'] as const),
    ],
    [
      'has the cookies of its answer reach the browser',
      `{ method: 'POST', body: 'b' }`,
      ...(['lab=1', { 'set-cookie': two }, 'lab=1; one=1; two=2'] as const),
    ],
  ] as const satisfies readonly (readonly [
    string,
    string,
    string | undefined,
    Record<string, string[]>,
    string,
  ])[])
    test(name, async t => {
      const cookies: (string | undefined)[] = []
      const run = `const answer = await fetch('/own', ${init})
        await fetch('/seen?' + new URLSearchParams({ jar: document.cookie, own: answer.headers.get('x-own') }))`
      const app = await signInFlowApp(
        t,
        flow(run, {
          'GET /login': {
            headers: { 'set-cookie': 'lab=1; Path=/' },
            body: FORM + ON_SUBMIT(run),
          },
          'POST /own': req => {
            cookies.push(req.headers.cookie)
            return { headers: { ...answer, 'x-own': 'kept' }, json: {} }
          },
        }),
      )
      await drive(app.origin, { kind: 'none' }, 2_000)
      assert.deepEqual(app.writes, ['POST /own'])
      assert.deepEqual(cookies, [cookie])
      const [seen] = app.seen.map(query => Object.fromEntries(new URLSearchParams(query)))
      assert.deepEqual(seen, { jar: after, own: 'kept' })
    })

  test('is not repeated where a 307 sends it: the browser never follows', async t => {
    const run = `await say('repeated', write('/r', 'a'))`
    const moved = { status: 307, headers: { location: '/elsewhere' } }
    const app = await signInFlowApp(t, flow(run, { 'POST /r': moved }))
    await drive(app.origin, { kind: 'none' }, 2_000)
    assert.deepEqual(app.writes, ['POST /r'])
    assert.deepEqual(app.seen, ['repeated=refused'])
  })

  test('a redirect to a read is followed by the browser, which says so', async t => {
    const run = `const answer = await write('/r', 'a')
      await fetch('/seen?' + answer.redirected + new URL(answer.url).pathname)`
    const moved = { status: 303, headers: { location: '/read' } }
    const app = await signInFlowApp(t, flow(run, { 'POST /r': moved, 'GET /read': { json: {} } }))
    await drive(app.origin, { kind: 'none' }, 2_000)
    assert.deepEqual(app.seen, ['true/read'])
  })

  test('its answer is part of the sign-in record, the cookie it set included', async t => {
    const app = await signInFlowApp(
      t,
      flow(`if ((await write('/login', fields)).ok) location.href = '/home'`, {
        'POST /login': { headers: { 'set-cookie': `sid=${TOKEN}; Path=/` }, json: { ok: true } },
      }),
    )
    const lines = t.mock.method(console, 'info', () => undefined)
    await drive(app.origin)
    const logged = lines.mock.calls.map(call => String(call.arguments[0]))
    lines.mock.restore()
    const derived = logged.find(line => line.includes('auth.sign_in_operation.derived')) ?? ''
    assert.match(derived, /"target":.*\/login/)
  })
})

describe('a form submit answered with the signed-in page itself', () => {
  test('ends the step: that page writes nothing', async t => {
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM },
      'POST /login': { headers: SESSION, body: ON_LOAD_WRITE },
    })
    assert.match(String(await drive(app.origin)), SIGNED_IN)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })
})

describe('a sign-in through an identity provider that hands back by a write', () => {
  const START = `<form method="post" action="/start"><button type="submit">Weiter</button></form>`
  const EXCHANGE = `<script>
    const query = new URLSearchParams(location.search)
    fetch('/api/sessionLogin', { method: 'POST', body: query })
      .then(answer => { if (answer.ok) location.href = '/home' })
  </script>`

  test('an OpenID Connect form_post callback signs in', async t => {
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
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(idp.signIns, [ACCOUNT.email])
    assert.deepEqual(app.writes, ['POST /start', 'POST /callback'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('a redirect back to a page that exchanges the code signs in, and then writes nothing', async t => {
    const idp = await formPostIdp(t, origin => ({
      ...{ status: 302, headers: { location: `${origin}/callback?code=c-1` } },
    }))
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'GET /callback': { body: EXCHANGE },
      'POST /api/sessionLogin': { headers: SESSION, json: { ok: true } },
      'GET /home': { body: ON_LOAD_WRITE },
    })
    idp.returnTo(app.origin)
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /start', 'POST /api/sessionLogin'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('a callback that signs in by itself writes nothing more', async t => {
    const idp = await formPostIdp(t, origin => ({
      ...{ status: 302, headers: { location: `${origin}/callback?code=c-1` } },
    }))
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'GET /callback': { headers: SESSION, body: ON_LOAD_WRITE },
    })
    idp.returnTo(app.origin)
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /start'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('a callback page whose script is slow to load still exchanges the code', async t => {
    const idp = await formPostIdp(t, origin => ({
      ...{ status: 302, headers: { location: `${origin}/callback?code=c-1` } },
    }))
    const script = EXCHANGE.replaceAll(/<\/?script>/g, '')
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'GET /callback': { body: '<script src="/bundle.js"></script>' },
      'GET /bundle.js': {
        ...{ headers: { 'content-type': 'text/javascript' }, body: Buffer.from(script) },
        afterMs: 1_200,
      },
      'POST /api/sessionLogin': { headers: SESSION, json: { ok: true } },
      'GET /home': { body: ON_LOAD_WRITE },
    })
    idp.returnTo(app.origin)
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /start', 'POST /api/sessionLogin'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test("a page script's own write to the provider, then the app's session exchange, signs in", async t => {
    const idp = await formPostIdp(t, () => ({
      headers: { 'access-control-allow-origin': '*' },
      json: { idToken: TOKEN },
    }))
    const run = `const { idToken } = await (await write('${idp.signInUrl}', fields.get('username'))).json()
      if ((await write('/api/sessionLogin', idToken)).ok) location.href = '/home'`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /api/sessionLogin': { headers: SESSION, json: { ok: true } },
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /api/sessionLogin'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })
})

/** A form nobody sees that submits itself, as the page's own main-frame navigation. */
const hiddenSubmit = (action: string, when: 'parsing' | 'loaded') => {
  const submit = `document.getElementById('hidden').submit()`
  const run = when === 'parsing' ? submit : `addEventListener('load', () => ${submit})`
  return `<form id="hidden" method="post" action="${action}"></form><script>${run}</script>`
}

const HOME = { status: 303, location: '/home' } as const

async function signIn(t: TestContext, options: SteppedLoginOptions, timeoutMs = 15_000) {
  const app = await steppedLoginApp(t, options)
  const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'], timeoutMs })
  const session = await manager
    .authenticatePersona(storage, projectId, personaId)
    .then(succeeded)
    .then(
      result => result.session?.value ?? '',
      (error: unknown) => error,
    )
  return { session, writes: app.writes }
}

describe('a sign-in in steps', () => {
  const plain = { identifierExtra: '', landingExtra: '', answer: HOME }
  for (const [passwordSubmit, how] of [
    ['button', 'a click'],
    ['none', 'Enter'],
  ] as const) {
    test(`the identifier by a click, the password by ${how}`, async t => {
      const { session, writes } = await signIn(t, { ...plain, passwordSubmit })
      assert.match(String(session), /sid=loopback_session_/)
      assert.deepEqual(writes, ['POST /identify', 'POST /login'])
    })
  }

  test('a hidden form that submits itself never reaches the app, before or after the sign-in', async t => {
    const { session, writes } = await signIn(t, {
      ...{ passwordSubmit: 'button', answer: HOME },
      identifierExtra: hiddenSubmit('/logout', 'loaded'),
      landingExtra: hiddenSubmit('/account/terms/accept', 'loaded'),
    })
    assert.match(String(session), /sid=loopback_session_/)
    assert.deepEqual(writes, ['POST /identify', 'POST /login'])
  })

  test('one that submits itself while the page still parses writes nothing either', async t => {
    // Playwright never sees that page finish loading, so the sign-in ends there.
    const identifierExtra = hiddenSubmit('/logout', 'parsing')
    const options = { ...plain, passwordSubmit: 'button', identifierExtra } as const
    const { writes } = await signIn(t, options, 3_000)
    assert.ok(!writes.includes('POST /logout'), String(writes))
  })

  for (const status of [307, 308] as const) {
    test(`a ${status} that repeats the sign-in's write elsewhere is refused`, async t => {
      const { writes } = await signIn(t, {
        ...{ ...plain, passwordSubmit: 'button' },
        answer: { status, location: '/account/terms/accept' },
      })
      assert.deepEqual(writes, ['POST /identify', 'POST /login'])
    })
  }
})
