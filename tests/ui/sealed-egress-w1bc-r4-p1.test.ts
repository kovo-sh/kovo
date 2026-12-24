/**
 * UI tier (real Chromium): a form login in a page that writes in the background, over a real loopback app, the real
 * sign-in driver and its egress proxy. Only the sign-in itself reaches the app; what reached it is read off the app.
 * The proxy and the judge without a browser: `tests/sealed-egress-w1bc-r4-p1.test.ts`.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { browserLoginStrategy } from '../../src/server/boundary/auth/persona-auth-login.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import {
  chattyLoginApp,
  codeLoginApp,
  steppedLoginApp,
  type SteppedLoginOptions,
} from '../helpers/chatty-login-app.ts'
import { loopbackLoginProject } from '../helpers/persona-loopback-login-lab.ts'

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

before(() => {
  const executable = chromium.executablePath()
  assert.ok(existsSync(executable), `Playwright chromium not installed at ${executable}`)
})

describe('a form login in a page that writes in the background', () => {
  for (const [kind, extra] of [
    ['a submitted form', ''],
    ["the page's own script", SCRIPTED],
    ['a script that reads before it posts', READ_FIRST],
  ] as const) {
    test(`signs in by ${kind}, and nothing else the page writes reaches the app`, async t => {
      const app = await chattyLoginApp(t, extra)
      const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
      const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
      const result = await manager.authenticatePersona(storage, projectId, personaId)
      assert.match(result.session?.value ?? '', /sid=loopback_session_/)
      assert.deepEqual(app.writes, ['POST /login'])
      assert.deepEqual(app.seen, ['refused,refused'], 'the page did try')
    })
  }

  test('a beacon sent ahead of the form submit is refused, and the sign-in goes through', async t => {
    const app = await chattyLoginApp(t, BEACON)
    const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
    const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
    const result = await manager.authenticatePersona(storage, projectId, personaId)
    assert.match(result.session?.value ?? '', /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.ok(app.seen.includes('beacon=true'), 'the page did send it')
  })
})

/** The production manager's strategy dependencies (launcher, egress proxy, credential-target checks). */
class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDeps
  }
}

describe('a one-time code that submits itself on its last digit', () => {
  for (const autoSubmit of ['navigation', 'fetch'] as const)
    test(`completes the sign-in by ${autoSubmit}, once`, async t => {
      const app = await codeLoginApp(t, autoSubmit)
      const account = { email: 'alice@lab.test', password: 'loopback-pass-1' }
      const persona = {
        ...{ id: 'persona-code', handle: 'ada', roleLabel: 'User A', authKind: 'login' },
        ...{ originAllowlist: [app.origin], headerName: null, canaryMarkers: [] },
        secret: account.password,
      } as unknown as ResolvedPersona
      const deps = new LabManager({ resolveHost: async () => ['127.0.0.1'] }).deps()
      const result = await browserLoginStrategy(
        deps,
        persona,
        { adapter: 'browser_session', email: account.email, loginUrl: `${app.origin}/login` },
        account.email,
        account.password,
        app.origin,
        'local_lab',
        {
          ...{ idpOrigins: [], assetOrigins: [], vendorRoutes: { kind: 'none' } },
          emailCode: { kind: 'vendor_test_code', code: '424242' },
        },
        { issuedOn: () => [], withdraw: () => {} },
        undefined,
        null,
        false,
      )
      assert.match(result.session?.value ?? '', /sid=loopback_session_/)
      assert.deepEqual(app.writes, ['POST /login', 'POST /verify'])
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
  const session = await manager.authenticatePersona(storage, projectId, personaId).then(
    result => result.session?.value ?? '',
    (error: unknown) => error,
  )
  return { session, writes: app.writes }
}

describe('a sign-in in steps, one write per submit', () => {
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
    test(`a ${status} that repeats the sign-in's write elsewhere is refused at the proxy`, async t => {
      const { writes } = await signIn(t, {
        ...{ ...plain, passwordSubmit: 'button' },
        answer: { status, location: '/account/terms/accept' },
      })
      assert.deepEqual(writes, ['POST /identify', 'POST /login'])
    })
  }
})
