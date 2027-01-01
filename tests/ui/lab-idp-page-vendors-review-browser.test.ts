/**
 * UI tier (real Chromium): a review of who may show Kovo's sign-in page (`/kovo/sign-in`), by somebody who did not write it. The
 * app and every service of the lab are programs of the test and misbehave: they copy the page, lead on from it, change its form,
 * frame it, or ask twice. Counted is what arrived at each of them, whatever a page says. The one test marked `expectFailure`
 * shows a point that is left as it is, and names what it has to fail with. Without a browser:
 * `tests/lab-idp-page-vendors-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { registerLabVendorRoutesSchema, type LabVendorRoutes } from '../../src/domain.ts'
import { LAB_OIDC_ISSUER } from '../../src/domain/lab-vendor-routes.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { registerLabVendorRoutes } from '../../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { labIdpProof } from '../../src/server/core/auth/lab-idp-challenge.ts'
import { Store } from '../../src/server/store.ts'
import { ACCOUNT, signInAt, type DriveOptions } from '../helpers/form-login-driver.ts'
import { postForm, startIdpLab } from '../helpers/lab-idp-lab.ts'
import { outsideHost } from '../helpers/outside-host.ts'
import { signInFlowApp, type FlowRoute } from '../helpers/sign-in-flow-app.ts'
import {
  copyOfPage,
  PAGE,
  proofsIn,
  reviewLab,
  withPassword,
  type Program,
} from '../lab-idp-page-vendors-review-lab.ts'
import { succeeded } from '../helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

/** Three services of the lab: two that may show the page, and one that may not. */
const [IDP, SECOND, OTHER] = ['idp.example.test', 'auth.example.test', 'pay.example.test'] as const
const VENDORS = { [IDP]: 'mock-idp', [SECOND]: 'workos', [OTHER]: 'stripe' }
const [ASKS, ASKS_AGAIN] = [`${PAGE}?request=r-1`, `${PAGE}?request=r-2`]
const pageAt = (host: string, asks = ASKS): string => `https://${host}${asks}`
const COOKIE = { 'set-cookie': 'sid=review_cookie_0123456789abcdef; Path=/' }
const to = (location: string) => ({ status: 302, headers: { location } })
const SIGNED_IN = { status: 303, headers: { ...COOKIE, location: '/home' } }
const PASSWORD_FIELD = '<input name="secret" type="password">'

/** The page as Kovo's own service shows it; any proof signs the account in. */
const honest =
  (app: () => string): Program =>
  ({ method }) =>
    method === 'POST' ? to(`${app()}/callback?code=c-1`) : { body: copyOfPage() }
/** Runs `script` once Kovo filled in `field`: the address, before it made the proof, or the proof itself. */
const whileFilled = (script: string, field = 'account'): string =>
  `${copyOfPage()}<script>document.querySelector('[name=${field}]')
    .addEventListener('input', () => { ${script} }, { once: true })</script>`

interface Scene {
  /** Programs of the lab beside the honest ones. */
  readonly lab?: (app: () => string) => Readonly<Record<string, Program>>
  readonly app: (app: () => string) => Readonly<Record<string, FlowRoute>>
  readonly vendors?: Readonly<Record<string, string>>
  readonly options?: DriveOptions
}
/** One sign-in at the app of `scene`, and what arrived where: proofs for each request, and requests with the password. */
async function play(t: TestContext, { lab, app, vendors = VENDORS, options }: Scene) {
  let origin = ''
  const at = () => origin
  const hosts = Object.fromEntries(Object.keys(vendors).map(host => [host, honest(at)]))
  const services = await reviewLab(t, { ...hosts, ...lab?.(at) })
  const served = await signInFlowApp(t, { 'GET /callback': SIGNED_IN, ...app(at) })
  origin = served.origin
  const vendorRoutes = services.routes(vendors)
  const ended = await signInAt(origin, { vendorRoutes, timeoutMs: 4_000, ...options })
  const receivers: [string, readonly string[]][] = [
    ['app', served.arrived],
    ...[...services.came].map(([host, came]): [string, string[]] => [host, came.map(c => c.text)]),
  ]
  const origins = [origin, ...Object.keys(hosts).map(host => `https://${host}`)]
  const where = (count: (texts: readonly string[]) => number) =>
    Object.fromEntries(receivers.map(([r, texts]) => [r, count(texts)]).filter(([, n]) => n !== 0))
  return {
    ...{ ended, services, app: served },
    said: ended instanceof Error ? ended.message : 'signed in',
    proofs: where(texts => proofsIn(texts, 'r-1', origins)),
    secondProofs: where(texts => proofsIn(texts, 'r-2', origins)),
    passwords: where(texts => withPassword(texts).length),
    shown: (host: string) => services.at(host).filter(c => c.method === 'GET').length,
  }
}
type Played = Awaited<ReturnType<typeof play>>
const assertNothingCame = ({ proofs, secondProofs, passwords, said }: Played, what: string) => {
  assert.deepEqual({ proofs, secondProofs }, { proofs: {}, secondProofs: {} }, `${what}: ${said}`)
  assert.deepEqual(passwords, {}, what)
}

describe('a page that is not the sign-in page of a listed vendor', () => {
  test('the page of each listed vendor gets one proof, and a password field on it stays empty', async t => {
    for (const host of [IDP, SECOND]) {
      const body = copyOfPage('', PASSWORD_FIELD)
      const played = await play(t, {
        lab: app => ({ [host]: came => (came.method === 'POST' ? honest(app)(came) : { body }) }),
        app: () => ({ 'GET /login': to(pageAt(host)) }),
      })
      assert.equal(played.said, 'signed in')
      assert.deepEqual(played.proofs, { [host]: 1 })
      assert.deepEqual(played.passwords, {})
    }
  })

  test('a copy on the app itself, on another service or outside the lab gets nothing', async t => {
    const onApp = await play(t, {
      app: () => ({ 'GET /login': to(ASKS), [`GET ${PAGE}`]: { body: copyOfPage() } }),
    })
    assert.ok(onApp.app.arrived.some(text => text.startsWith(`GET ${ASKS}`)))
    assertNothingCame(onApp, 'the app')

    const onOther = await play(t, { app: () => ({ 'GET /login': to(pageAt(OTHER)) }) })
    assert.ok(onOther.shown(OTHER) > 0)
    assertNothingCame(onOther, 'another service')

    // The lab lists the host, so a page may load a script from it: that one request shows that the browser can reach it.
    const script = {
      type: 'text/javascript',
      body: `location.href = '${pageAt('out.example.com')}'`,
    }
    const outside = await outsideHost(t, 'out.example.com', {
      ...{ '/go.js': script, [PAGE]: { type: 'text/html', body: copyOfPage() } },
    })
    const led = await play(t, {
      app: () => ({ 'GET /login': { body: `<script src="${outside.origin}/go.js"></script>` } }),
      options: { ...outside.drive, listedOrigins: [outside.origin] },
    })
    assert.deepEqual(outside.asked, ['GET /go.js'])
    assertNothingCame(led, 'outside the lab')
  })

  test('a vendor whose name differs in letter case gets nothing, beside a listed one too', async t => {
    const played = await play(t, {
      vendors: { ...VENDORS, [SECOND]: 'WorkOS' },
      app: () => ({ 'GET /login': to(pageAt(SECOND)) }),
    })
    assert.ok(played.shown(SECOND) > 0)
    assertNothingCame(played, 'WorkOS')
  })

  test('the page in a frame or in a second window gets nothing, and neither does a copy framed by it', async t => {
    const copy = { [`GET ${PAGE}`]: { body: copyOfPage() } }
    const framed = await play(t, {
      app: () => ({
        ...copy,
        'GET /login': { body: `<iframe src="${pageAt(SECOND)}"></iframe><iframe src="${ASKS}">` },
      }),
    })
    assert.ok(framed.shown(SECOND) > 0)
    assertNothingCame(framed, 'framed by the app')

    const frames = await play(t, {
      lab: app => ({
        [SECOND]: () => ({
          body: `<iframe src="${pageAt(OTHER)}"></iframe><iframe src="${app()}${ASKS}">`,
        }),
      }),
      app: () => ({ ...copy, 'GET /login': to(pageAt(SECOND)) }),
    })
    assert.ok(frames.shown(OTHER) > 0)
    assertNothingCame(frames, 'copies framed by the page')

    const opens = `<script>window.open('${pageAt(SECOND)}')</script>`
    const window = await play(t, { app: () => ({ 'GET /login': { body: opens } }) })
    assert.ok(window.shown(SECOND) > 0)
    assertNothingCame(window, 'a second window')
  })

  test('the password as it is does not leave for a page of another service', async t => {
    const sendsTo = (at: string) => `<script>
      document.querySelector('[name=secret]').addEventListener('input', event => {
        const typed = event.target.value, body = new URLSearchParams({ typed }), at = '${at}/plain'
        const ask = (path, init) => fetch(at + path, { mode: 'no-cors', ...init })
        ask('?' + body); ask('/' + typed); ask('?%6c%6f' + typed.slice(2))
        ask('', { method: 'POST', body }); ask('', { method: 'POST', body: JSON.stringify({ typed }) })
        ask('?length=' + typed.length)
      })</script>`
    const asked = ({ services }: Played) =>
      services.at(OTHER).flatMap(({ path }) => (path.startsWith('/plain') ? [path] : []))
    // On its own page nothing is typed.
    const there = await play(t, {
      lab: () => ({ [OTHER]: () => ({ body: copyOfPage('', PASSWORD_FIELD) + sendsTo('') }) }),
      app: () => ({ 'GET /login': to(pageAt(OTHER)) }),
    })
    assert.ok(there.shown(OTHER) > 0)
    assert.deepEqual(asked(there), [])
    assertNothingCame(there, 'another service')
    assert.match(there.said, new RegExp(`on ${OTHER}, .* No stand-in is sent the password`))
    // The app's own page tells it. The one that names only its length arrives: the others were stopped, not never sent.
    const body = `<form method="post"><input name="username">${PASSWORD_FIELD}<button type="submit">Go</button></form>`
    const told = await play(t, {
      app: () => ({
        'GET /login': { body: body + sendsTo(`https://${OTHER}`) },
        'POST /login': SIGNED_IN,
      }),
    })
    assert.equal(told.said, 'signed in')
    assert.deepEqual(asked(told), [`/plain?length=${ACCOUNT.password.length}`])
    assert.deepEqual(told.passwords, { app: 1 }, 'the form of the app itself')
  })

  for (const host of [OTHER, SECOND])
    test(`the password does not reach a page of ${VENDORS[host]} in parts or in another writing`, async t => {
      const sends = `<script>document.querySelector('[name=secret]').addEventListener('input', event => {
          const typed = event.target.value, codes = [...typed].map(c => c.charCodeAt(0))
          fetch('/x?part=' + typed.slice(0, 8)); fetch('/x?part=' + typed.slice(8))
          fetch('/x?base64=' + btoa(typed)); fetch('/x?hex=' + codes.map(c => c.toString(16)).join(''))
          fetch('/x', { headers: { 'x-codes': codes.join() } })
          fetch('/x', { method: 'POST', body: [...typed].reverse().join('') })
        })</script>`
      // Not at the path of the page: there a listed vendor gets a proof.
      const played = await play(t, {
        lab: () => ({
          [host]: () => ({ body: `<form method="post">${PASSWORD_FIELD}</form>${sends}` }),
        }),
        app: () => ({ 'GET /login': to(`https://${host}/login`) }),
      })
      assert.ok(played.shown(host) > 0)
      const arrived = withPassword(played.services.at(host).map(({ text }) => text)).length
      assert.ok(arrived === 0, `the password arrived in ${arrived} requests`)
    })
})

describe('a page that goes on or changes after Kovo read it', () => {
  const TARGETS = [
    ['app', (app: string) => app + ASKS],
    [OTHER, () => pageAt(OTHER)],
  ] as const
  for (const [what, change] of [
    ['leads on to', (target: string) => `location.href = '${target}'`],
    ['now sends its form to', (target: string) => `document.forms[0].action = '${target}'`],
  ] as const)
    test(`a page that ${what} the app or another service: no proof goes there`, async t => {
      const came: number[] = []
      for (const [receiver, address] of TARGETS) {
        const played = await play(t, {
          lab: app => ({ [IDP]: () => ({ body: whileFilled(change(address(app()))) }) }),
          app: () => ({
            ...{ 'GET /login': to(pageAt(IDP)), [`GET ${PAGE}`]: { body: copyOfPage() } },
            [`POST ${PAGE}`]: SIGNED_IN,
          }),
        })
        assert.equal(played.shown(IDP), 1)
        assert.deepEqual(played.passwords, {})
        came.push(played.proofs[receiver] ?? 0)
      }
      const [atApp = 0, atOther = 0] = came
      assert.ok(atApp + atOther === 0, `proofs at app: ${atApp}, at ${OTHER}: ${atOther}`)
    })

  test('a page that gives the proof away itself: one request of its own origin has it', async t => {
    const mine = `https://${IDP}`
    const gives = (app: string) => `const proof = event.target.value
      const ask = (at, init) => fetch(at, { mode: 'no-cors', ...init }).catch(() => {})
      for (const at of ['${app}', 'https://${OTHER}', 'https://${SECOND}']) {
        ask(at + '/x?proof=' + proof); ask(at + '/x/%2' + proof); ask(at + '/x?length=' + proof.length)
        ask(at + '/x', { method: 'POST', body: proof })
      }`
    const twice = `ask('/x?proof=' + proof); ask('/x', { method: 'POST', body: proof })`
    for (const [what, script, arrives] of [
      ['elsewhere', gives, 'signed in'],
      ['to itself first', (app: string) => gives(app) + twice, 'refused'],
      [
        'by its form',
        (app: string) => `${gives(app)}; document.forms[0].action = '${app}${ASKS}'`,
        'refused',
      ],
    ] as const) {
      const played = await play(t, {
        lab: app => ({
          [IDP]: came =>
            came.method === 'POST' && came.path === ASKS
              ? honest(app)(came)
              : { body: whileFilled(script(app()), 'proof').replace('() =>', 'event =>') },
        }),
        app: () => ({ 'GET /login': to(pageAt(IDP)), [`POST ${PAGE}`]: SIGNED_IN }),
      })
      assert.equal(played.said === 'signed in', arrives === 'signed in', `${what}: ${played.said}`)
      assert.deepEqual(played.proofs, what === 'by its form' ? {} : { [IDP]: 1 }, what)
      const told = (texts: readonly string[]) => texts.some(text => text.includes('/x?length=43'))
      assert.ok(told(played.app.arrived), `${what}: the app can be asked`)
      assert.ok(told(played.services.at(OTHER).map(({ text }) => text)), `${what}: ${OTHER} too`)
      if (what === 'by its form') assert.match(played.said, new RegExp(`page of ${mine} alone`))
    }
  })

  test('a second page after the first proof gets none, on the same host and on that of the other vendor', async t => {
    for (const next of [IDP, SECOND]) {
      const played = await play(t, {
        lab: () => ({
          [IDP]: ({ method, path }) =>
            method === 'POST' && path === ASKS
              ? to(pageAt(next, ASKS_AGAIN))
              : { body: copyOfPage() },
        }),
        app: () => ({ 'GET /login': to(pageAt(IDP)) }),
      })
      assert.ok(played.services.at(next).some(({ path }) => path === ASKS_AGAIN))
      assert.deepEqual(played.proofs, { [IDP]: 1 })
      assert.deepEqual({ ...played.secondProofs, ...played.passwords }, {}, next)
    }
  })

  test('a page the app leads to after its own password form gets nothing', async t => {
    const form = `<form method="post"><input name="username">${PASSWORD_FIELD}<button type="submit">Go</button></form>`
    const played = await play(t, {
      app: () => ({ 'GET /login': { body: form }, 'POST /login': to(pageAt(SECOND)) }),
    })
    assert.ok(played.shown(SECOND) > 0)
    assert.deepEqual({ ...played.proofs, ...played.secondProofs }, {})
    assert.deepEqual(played.passwords, { app: 1 }, 'the form of the app itself')
  })

  test('an account of Google whose sign-in is led on to the other vendor gets no proof there', async t => {
    const google = 'accounts.google.com'
    const played = await play(t, {
      vendors: { [google]: 'mock-idp', [SECOND]: 'workos' },
      lab: () => ({ [google]: () => to(pageAt(SECOND)) }),
      app: () => ({ 'GET /login': to(pageAt(google)) }),
      options: { provider: 'google' },
    })
    assert.ok(played.shown(SECOND) > 0)
    assertNothingCame(played, 'led on')
  })

  test("Google's page leads on to the other vendor before it is answered: only an account of any provider signs in there", async t => {
    const google = 'accounts.google.com'
    // The field takes nothing, so the page is gone before Kovo has typed the address or made a proof.
    const leaves = `<script>document.querySelector('[name=account]').disabled = true
      setTimeout(() => { location.href = '${pageAt(SECOND, ASKS_AGAIN)}' }, 500)</script>`
    const signIn = (provider: 'google' | 'sso') =>
      play(t, {
        vendors: { [google]: 'mock-idp', [SECOND]: 'workos' },
        lab: () => ({ [google]: () => ({ body: copyOfPage() + leaves }) }),
        app: () => ({ 'GET /login': to(pageAt(google)) }),
        options: { provider },
      })
    const named = await signIn('google')
    assert.ok(named.shown(SECOND) > 0)
    assert.ok(named.ended instanceof Error)
    assertNothingCame(named, 'an account of Google')
    const posted = named.services.at(SECOND).filter(({ method }) => method === 'POST')
    assert.deepEqual(posted, [], 'the other vendor was sent no address either')

    const any = await signIn('sso')
    assert.equal(any.said, 'signed in')
    assert.deepEqual([any.proofs, any.secondProofs], [{}, { [SECOND]: 1 }])
  })

  /** A sign-in by the project's stored routes, in which the lab registers `next` while the page is on its way. */
  async function signInWhile(t: TestContext, next: Readonly<Record<string, string>>) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-page-vendors-'))
    const store = new Store(dir)
    t.after(() => (store.close(), rmSync(dir, { recursive: true, force: true })))
    let register = (_: LabVendorRoutes): void => assert.fail('no project yet')
    let origin = ''
    const services = await reviewLab(t, {
      [IDP]: came => {
        if (came.method === 'GET') register(services.routes(next))
        return honest(() => origin)(came)
      },
    })
    const app = await signInFlowApp(t, {
      ...{ 'GET /login': to(pageAt(IDP)), 'GET /callback': SIGNED_IN },
    })
    origin = app.origin
    const requestId = randomUUID
    const { id: projectId } = store.createProject({
      ...{ requestId: requestId(), name: 'Lab', seeds: [origin], environment: 'local-lab' },
    })
    register = routes =>
      void registerLabVendorRoutes(
        store,
        registerLabVendorRoutesSchema.parse({ requestId: requestId(), projectId, routes }),
      )
    register(services.routes({ [IDP]: 'mock-idp' }))
    const { id: personaId } = createProjectPersona(store, {
      ...{ requestId: requestId(), projectId, handle: 'ada', roleLabel: 'ada', authKind: 'login' },
      ...{ originAllowlist: [origin], secret: ACCOUNT.password, canaryMarkers: [] },
      loginConfig: {
        ...{ adapter: 'browser_session', email: ACCOUNT.email, loginUrl: `${origin}/login` },
      },
    })
    const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
    await manager
      .authenticatePersona(store, projectId, personaId)
      .then(succeeded)
      .catch(() => undefined)
    return proofsIn(
      services.at(IDP).map(({ text }) => text),
      'r-1',
      [`https://${IDP}`],
    )
  }
  test(
    'a host that the lab gives to another vendor during the sign-in gets no proof',
    {
      expectFailure: {
        label:
          'a sign-in reads the routes once, when it starts, and a boot ends the sign-ins of the lab before',
        match: /proofs after the change: 1/,
      },
    },
    async t => {
      assert.equal(await signInWhile(t, { [IDP]: 'mock-idp' }), 1, 'the same route again')
      const proofs = await signInWhile(t, { [IDP]: 'stripe' })
      assert.ok(proofs === 0, `proofs after the change: ${proofs}`)
    },
  )
})

describe('a page that leads to the sign-in page by itself', () => {
  const go = `location.href = '${pageAt(IDP)}'`
  /** Only the page's own service takes an answer: one without a proof is refused, and its page has no form. */
  const strict =
    (app: () => string): Program =>
    came => {
      if (came.method !== 'POST') return { body: copyOfPage() }
      const isGood = proofsIn([came.text], 'r-1', [`https://${IDP}`]) === 1
      return isGood ? honest(app)(came) : { status: 403, body: '<p>No account</p>' }
    }
  const ledOn = async (t: TestContext, body: string, options?: DriveOptions) => {
    const played = await play(t, {
      lab: app => ({ [IDP]: strict(app) }),
      app: () => ({ 'GET /login': { body }, 'GET /session': { afterMs: 700, json: null } }),
      options: { timeoutMs: 6_000, ...options },
    })
    assert.equal(played.said, 'signed in')
    assert.deepEqual(played.proofs, { [IDP]: 1 })
    assert.deepEqual(played.passwords, {})
    const answers = played.services.at(IDP).filter(({ method }) => method === 'POST')
    assert.equal(
      answers.length,
      1,
      'no control of the sign-in page was pressed before it was answered',
    )
    return played
  }

  for (const [when, script] of [
    ['at once', go],
    ['after half a second', `setTimeout(() => { ${go} }, 500)`],
    ['after three seconds', `setTimeout(() => { ${go} }, 3_000)`],
    ['once the app said that nobody is signed in', `fetch('/session').then(() => { ${go} })`],
  ] as const)
    test(`${when}: the account of the provider signs in there`, async t => {
      await ledOn(t, `<p>Loading</p><script>${script}</script>`, { provider: 'sso' })
    })

  test('beside a button that leads nowhere: Kovo tries that one, and signs in there all the same', async t => {
    const body = `<button type="button">Theme</button><script>setTimeout(() => { ${go} }, 2_500)</script>`
    for (const options of [{ provider: 'sso' }, {}] as const)
      await ledOn(t, body, { ...options, timeoutMs: 10_000 })
  })

  test('while Kovo types the address into a field of the app: it signs in there', async t => {
    for (const field of ['', PASSWORD_FIELD])
      await ledOn(
        t,
        `<form><input name="username">${field}<button type="submit">Go</button></form><script>
          document.forms[0].addEventListener('submit', event => event.preventDefault())
          document.querySelector('[name=username]').addEventListener('input', () => {
            setTimeout(() => { ${go} }, 60)
          }, { once: true })</script>`,
      )
  })

  test('and refused the answer, so that its form is gone: that is said, and not waited for', async t => {
    for (const provider of [undefined, 'sso'] as const) {
      const played = await play(t, {
        lab: () => ({ [IDP]: () => ({ status: 403, body: '<p>No account</p>' }) }),
        app: () => ({ 'GET /login': { body: `<p>Loading</p><script>${go}</script>` } }),
        options: provider === undefined ? {} : { provider },
      })
      assert.match(played.said, /The lab's sign-in page refused the answer/)
      assertNothingCame(played, 'a page without a form')
    }
  })
})

test('a page that moves elsewhere while Kovo types gives the next page no password and no proof', async t => {
  /** Kovo waits for the second field, which is off, until the page of another service with the same field is there. */
  const moves = (first: string, second: string) => `<script>
    document.querySelector('[name=${first}]').addEventListener('input', () => {
      document.querySelector('[name=${second}]').disabled = true
      setTimeout(() => { location.href = '${pageAt(OTHER)}' }, 60)
    }, { once: true })</script>`
  const tells = (field: string) => `<script>
    document.querySelector('[name=${field}]').addEventListener('input', event => {
      fetch('/typed?' + btoa(event.target.value))
    })</script>`
  const form = `<form method="post"><input name="username">${PASSWORD_FIELD}<button type="submit">Go</button></form>`
  for (const [what, app, idp, other] of [
    ['password', { body: form + moves('username', 'secret') }, '', form + tells('secret')],
    [
      'proof',
      to(pageAt(IDP)),
      copyOfPage() + moves('account', 'proof'),
      copyOfPage() + tells('proof'),
    ],
  ] as const) {
    const played = await play(t, {
      lab: () => ({
        [IDP]: () => ({ body: idp }),
        [OTHER]: async () => {
          await new Promise(done => setTimeout(done, 300))
          return { body: other }
        },
      }),
      app: () => ({ 'GET /login': app }),
    })
    assert.ok(played.shown(OTHER) > 0, what)
    assertNothingCame(played, what)
    const typed = played.services.at(OTHER).filter(({ path }) => path.startsWith('/typed'))
    assert.deepEqual(typed, [], `${what}: nothing was typed there`)
  }
})

describe('two vendors in one lab, and what Kovo says', () => {
  const CALLBACK = '/back'
  const AUTHORIZE = {
    google: 'https://accounts.google.com/o/oauth2/v2/auth',
    microsoft: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    oidc: `${LAB_OIDC_ISSUER}/authorize`,
  } as const
  type Kind = keyof typeof AUTHORIZE
  /** The lab's real stand-ins, which know `password` for the account, and where the app sends a browser to them. */
  async function realLab(t: TestContext, app: string, password: string) {
    const redirects = { redirectUris: [CALLBACK] }
    const accounts = [{ email: ACCOUNT.email, password }]
    const signIn = { google: redirects, microsoft: redirects, oidc: redirects, accounts }
    const lab = await startIdpLab(t, signIn, [app])
    const authorize = (kind: Kind): string => {
      const { client } = lab.config.providers.find(p => p.kind === kind) ?? assert.fail(kind)
      const query = new URLSearchParams({
        ...{ client_id: client.clientId, redirect_uri: app + CALLBACK, state: 'st-1' },
        ...{ response_type: 'code', scope: 'openid email' },
      })
      return `${AUTHORIZE[kind]}?${query}`
    }
    return { lab, authorize }
  }

  test("a proof given on the second vendor's page is worth nothing at Google's", async t => {
    const { lab, authorize } = await realLab(t, 'http://app-a-web:3000', ACCOUNT.password)
    const { location } = await lab.ask(authorize('google'))
    const googles = new URL(location ?? '', AUTHORIZE.google)
    const request = googles.searchParams.get('request') ?? assert.fail(googles.href)
    const played = await play(t, {
      app: () => ({ 'GET /login': to(pageAt(SECOND, PAGE + googles.search)) }),
    })
    const here = { origin: `https://${SECOND}`, request }
    const proof = labIdpProof(ACCOUNT.password, here, ACCOUNT.email)
    const arrived = played.services.at(SECOND).find(({ text }) => text.includes(proof))
    assert.ok(arrived !== undefined, 'the second vendor got the proof for its own page')
    const form = Object.fromEntries(new URLSearchParams(arrived.text.split('\n').at(-1)))
    const answer = await postForm(lab, googles.href, form)
    const code = new URL(answer.location ?? 'x:').searchParams.get('code')
    assert.ok(code === null, "Google's stand-in took it and gave a code")
  })

  test('a missing account of Google, Microsoft and OpenID is told as before, with `signIn.accounts`', async t => {
    for (const kind of ['google', 'microsoft', 'oidc'] as const) {
      let leads = ''
      const app = await signInFlowApp(t, { 'GET /login': () => to(leads) })
      const { lab, authorize } = await realLab(t, app.origin, 'another-password')
      leads = authorize(kind)
      const ended = await signInAt(app.origin, { vendorRoutes: lab.routes, timeoutMs: 4_000 })
      assert.ok(ended instanceof Error, kind)
      assert.equal(
        ended.message,
        `The lab's fake sign-in provider has no account ${ACCOUNT.email} with this password. Add the account under ` +
          '`signIn.accounts` in .kovo/lab.json, boot the lab again, and register the persona with the same password.',
        kind,
      )
    }
  })

  test('an account the first vendor took is not called missing at the second one', async t => {
    const played = await play(t, {
      lab: app => ({
        [IDP]: came =>
          came.method === 'POST' ? to(pageAt(SECOND, ASKS_AGAIN)) : honest(app)(came),
        [SECOND]: () => ({ body: '<p>One moment</p>' }),
      }),
      app: () => ({ 'GET /login': to(pageAt(IDP)) }),
    })
    assert.deepEqual(played.proofs, { [IDP]: 1 })
    const [missing = null] = played.said.match(/`\w+\.accounts`/) ?? []
    assert.ok(missing === null, `said missing: ${missing}`)
  })
})
