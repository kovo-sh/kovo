/**
 * Real Chromium: each ending that a step of the sign-in says by name, from the step that makes it to the words a person reads. One
 * sign-in by the production driver for each, with the one cause it is told as and its whole message. And what a stop that is
 * returned does on its way: it ends what it ended when it was thrown, and is forgotten where a failure was forgotten.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { err, ok } from '../src/server/core/fx/result.ts'
import type { NamedStop } from '../src/server/boundary/auth/sign-in-cause.ts'
import { pressHandOff, signInPageByPage } from '../src/server/boundary/auth/sign-in-page-steps.ts'
import type { SignInCause } from '../src/server/boundary/auth/sign-in-seen.ts'
import { ADA, kovoProject, startApp, startFirebaseLab } from './helpers/firebase-sign-in-lab.ts'
import { FORM, signInAt, type DriveOptions } from './helpers/form-login-driver.ts'
import { mailSignInApp } from './helpers/mail-sign-in-app.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { locatorStandIn, pageStandIn } from './helpers/sign-in-browser-stand-in.ts'
import { formPostIdp, signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'
import {
  DATABASE,
  FIRESTORE,
  readable,
  SIGN_IN,
  withPrograms,
} from './lab-firestore-sign-in-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()

interface Ending {
  readonly ended: unknown
  readonly origin: string
}
interface Told {
  readonly signIn: (t: TestContext) => Promise<Ending>
  readonly kind: SignInFailed['kind']
  readonly cause: SignInCause['kind']
  /** `<app>` stands for the address of the app. */
  readonly message: string
}

async function at(
  t: TestContext,
  routes: Readonly<Record<string, FlowRoute>>,
  options: DriveOptions = {},
): Promise<Ending> {
  const { origin } = await signInFlowApp(t, routes)
  return { origin, ended: await signInAt(origin, { timeoutMs: 3_000, ...options }) }
}

/** The page signs in with a script: `then` runs with the token the app answered. */
const SCRIPTED = (then: string) => `${FORM}<script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const body = new URLSearchParams(new FormData(event.target))
    const { token } = await (await fetch('/session', { method: 'POST', body })).json()
    ${then}
  })</script>`
const TOKEN = 'k7Qw2Zx9Lm4Rt8Vb1Nc6Yh3Jd5Fg0Ps'

/** Firebase signs the account in, and a change that the page makes in Firestore then gets no answer. */
async function unansweredChange(t: TestContext): Promise<Ending> {
  const lab = await withPrograms(t, await startFirebaseLab(t), {
    [FIRESTORE]: ({ method }, res) =>
      method === 'OPTIONS' ? res.writeHead(200, readable).end() : undefined,
  })
  const app = await startApp(t, {
    'GET /login': () => ({
      body: `<form id="login"><input name="email" type="email"><input name="password" type="password">
        <button type="submit">Go</button></form><script>
        document.getElementById('login').addEventListener('submit', async event => {
          event.preventDefault()
          const { email, password } = Object.fromEntries(new FormData(event.target))
          const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ email, password, returnSecureToken: true }) })
          const { idToken, localId } = await signedIn.json()
          const name = '${DATABASE}/documents/kc_signed/' + localId
          const writes = [{ update: { name, fields: { t: { stringValue: 'on' } } } }]
          void fetch('https://${FIRESTORE}/v1/${DATABASE}/documents:commit', { method: 'POST',
            headers: { authorization: 'Bearer ' + idToken }, body: JSON.stringify({ writes }) })
          localStorage.setItem('session', JSON.stringify({ localId, idToken }))
          document.getElementById('login').remove()
        })</script>`,
    }),
  })
  const ended = await kovoProject(t, lab, app, 3_000)
    .signIn('ada', ADA, '/login')
    .catch((error: unknown) => error)
  return { ended, origin: app.origin }
}

const ENDINGS: { readonly [Kind in NamedStop['kind']]: Told } = {
  headers_unproven: {
    signIn: t =>
      at(t, {
        'GET /login': {
          body: SCRIPTED(`await fetch('/api/me', { headers: { 'x-session-token': token } })
            event.target.remove()`),
        },
        'POST /session': { json: { token: TOKEN } },
        'GET /api/me': { json: { ok: true } },
      }),
    kind: 'headers_unproven',
    cause: 'headers_unproven',
    message:
      'Browser login on <app>/login issued request headers, but no replayed GET proved that they alone sign the ' +
      'persona in (no_private_witness). Set the persona verify path to a page that answers 401 or redirects to ' +
      'the sign-in page when signed out.',
  },
  told: {
    signIn: t =>
      at(t, {
        'GET /login': { body: FORM },
        'POST /login': { status: 303, headers: { location: '/login' } },
      }),
    kind: 'credentials_refused',
    cause: 'credentials_refused',
    message:
      'Browser login on <app>/login did not complete (credentials rejected or an interactive challenge blocked ' +
      'the submit; Kovo never bypasses CAPTCHA / anti-bot challenges — use a cookie-based or token-based ' +
      'persona instead).',
  },
  failed_return: {
    async signIn(t) {
      const idp = await formPostIdp(t, origin => ({
        ...{ status: 302, headers: { location: `${origin}/callback?code=c-1` } },
      }))
      const { origin } = await signInFlowApp(t, {
        'GET /login': { status: 302, headers: { location: idp.signInUrl } },
        'GET /callback': { status: 500, body: 'It broke.' },
      })
      idp.returnTo(origin)
      return { origin, ended: await signInAt(origin, { vendorRoutes: idp.routes }) }
    },
    kind: 'not_completed',
    cause: 'no_session_after_provider',
    message:
      "The lab's sign-in provider signed the account in, but the app signed nobody in. The app answered GET " +
      '<app>/callback, the address it was sent back to, with HTTP 500.',
  },
  change_unanswered: {
    signIn: unansweredChange,
    kind: 'not_completed',
    cause: 'unexplained',
    message:
      "The page changed the account's own record in the lab's Firestore, and the answer to that never came. The " +
      'change may still be made, so Kovo does not count the account as signed in: test it again. `kovo lab logs ' +
      'kovo-firestore --json` shows what the lab answered.',
  },
  mail_not_requested: {
    async signIn(t) {
      const dead = `<form method="post" action="/request"><input type="email" name="email">
        <button onclick="event.preventDefault()">Mail me a link</button></form>`
      const app = await mailSignInApp(t, 'link', undefined, dead)
      const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 3_000 })
      return { origin: app.origin, ended }
    },
    kind: 'not_completed',
    cause: 'mail_not_requested',
    message:
      'Kovo filled in the form for a mail on <app>/login and submitted it, but saw the page send nothing with ' +
      'the address of ada, so the app was not asked for a message. The form may want something that Kovo does ' +
      'not fill in, or its script may have failed.',
  },
  covered: {
    signIn: t =>
      at(t, {
        'GET /login': {
          body: `${FORM}<dialog id="news"><h2>What is new</h2><input></dialog><script>
            const news = document.getElementById('news')
            news.addEventListener('keydown', event => event.key === 'Escape' && event.preventDefault())
            news.showModal()</script>`,
        },
      }),
    kind: 'not_completed',
    cause: 'unexplained',
    message:
      'Kovo could not fill in the sign-in form, so the app refused nobody. Another element of the page takes ' +
      'the click: <dialog id="news"> ("What is new") lies over the control. Kovo pressed Escape once, and it ' +
      'stayed. What helps: turn that window off for the lab (a setting of the app, or a seeded "already seen"), ' +
      'or use a sign-in address that does not show it.',
  },
  button_off: {
    signIn: t => at(t, { 'GET /login': { body: FORM.replace('"submit"', '"submit" disabled') } }),
    kind: 'not_completed',
    cause: 'button_off',
    message:
      'Kovo could not submit the sign-in form on <app>/login, so the app refused nobody: its button "Go" stayed ' +
      'switched off, although Kovo filled in what the form asks for. What helps: open that page in your own ' +
      'browser and see what switches the button on (a script that has to load, a box to tick, another field). ' +
      'If the sign-in cannot do without it, sign in by hand and add the account with `--storage-state <file>`.',
  },
  form_not_sent: {
    signIn: t =>
      at(t, { 'GET /login': { body: FORM.replace('<form', '<form onsubmit="return false"') } }),
    kind: 'not_completed',
    cause: 'form_not_sent',
    message:
      'Kovo could not submit the sign-in form on <app>/login, so the app refused nobody: the page sent nothing ' +
      'when Kovo pressed its button "Go", twice, although Kovo filled in what the form asks for. What helps: ' +
      'open that page in your own browser and see what the form waits for (a script that has to load, a box to ' +
      'tick, another field). If the sign-in cannot do without it, sign in by hand and add the account with ' +
      '`--storage-state <file>`.',
  },
}

describe('a sign-in says the ending of its step', { concurrency: 4 }, () => {
  for (const [stop, { signIn, kind, cause, message }] of Object.entries(ENDINGS))
    test(stop, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const { ended, origin } = await signIn(t)
      assert.ok(ended instanceof SignInFailed, String(ended))
      const said = ended.message.replaceAll(origin, '<app>')
      assert.deepEqual([ended.kind, ended.observation?.cause.kind, said], [kind, cause, message])
    })
})

const COVERED: NamedStop = { kind: 'covered', message: 'A window lies over the form.' }

test('a stop on a page that went on is forgotten, and the next page is signed in on from the start', async () => {
  let at = '/first'
  const signedInOn: string[] = []
  const signIn = (goesOn: boolean) =>
    signInPageByPage({
      at: () => at,
      async signInHere() {
        signedInOn.push(at)
        if (at !== '/first') return ok(undefined)
        if (goesOn) at = '/second'
        return err(COVERED)
      },
      isDone: () => at !== '/first',
      mayGoOn: async () => true,
    })
  assert.deepEqual(await signIn(false), err(COVERED))
  assert.deepEqual(signedInOn.splice(0), ['/first'])
  assert.deepEqual(await signIn(true), ok(undefined))
  assert.deepEqual(signedInOn, ['/first', '/second'])
})

test('a window over the way to the provider is no failure once the page led on by itself', async () => {
  const handOff = async (leadsOn: boolean) => {
    let ledOn = false
    const control = locatorStandIn({
      hover: async () => assert.fail('something lies over it'),
      evaluateAll: async (): Promise<any> => ({ element: '<div id="news">', inOwnForm: false }),
    })
    const page = pageStandIn({
      url: () => 'http://app-a.test/login',
      waitForTimeout: () => new Promise(done => setTimeout(done, 5)),
      // The page leads on while Kovo looks whether the window closes.
      keyboard: { press: async () => void (ledOn = leadsOn) },
    })
    const { signal } = new AbortController()
    return await pressHandOff(
      ...([page, control, { shown: (text: string) => text, ledOn: () => ledOn }] as const),
      {
        ...{ over: signal, stopped: signal, giveUp: () => {} },
        press: () => assert.fail('nothing is pressed under a window'),
      },
    )
  }
  assert.deepEqual(await handOff(true), ok(undefined))
  const stayed = await handOff(false)
  assert.ok(!stayed.ok)
  assert.match(
    stayed.error.message,
    /^Kovo could not open the sign-in form.*<div id="news"> lies over/,
  )
})

describe('nothing of a step runs after its stop', { concurrency: 2 }, () => {
  test('a window that comes before the second press is named, and the form is not pressed again', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    // Text that comes after the press would be the page's answer to it.
    const page = `${FORM}<dialog id="news" aria-label="What is new"><input></dialog><script>
      const news = document.getElementById('news')
      news.addEventListener('keydown', event => event.key === 'Escape' && event.preventDefault())
      addEventListener('click', event => {
        if (event.target.tagName === 'BUTTON') fetch('/seen?press')
      }, true)
      document.getElementById('login').onsubmit = () => {
        setTimeout(() => news.showModal(), 200)
        return false
      }</script>`
    const app = await signInFlowApp(t, { 'GET /login': { body: page } })
    const ended = await signInAt(app.origin, { timeoutMs: 6_000 })
    assert.ok(ended instanceof SignInFailed, String(ended))
    assert.match(ended.message, /^Kovo could not submit the sign-in form, .*<dialog id="news">/)
    assert.deepEqual([app.seen, app.writes], [['press'], []])
  })

  test('a stop does not wait for an answer that is still due', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const timeoutMs = 15_000
    let arrivedMs = 0
    const page = `${FORM}<div id="news" style="position:fixed;inset:0">News</div><script>
      // While Kovo goes for the button, after it pressed Escape: a write of the page that carries nothing typed.
      addEventListener('keydown', event => {
        const write = () => fetch('/presence', { method: 'POST', body: '{}' })
        if (event.key === 'Escape') setTimeout(write, 1500)
      }, true)</script>`
    const app = await signInFlowApp(t, {
      'GET /login': { body: page },
      'POST /presence': () => {
        arrivedMs = Date.now()
        return { json: {}, afterMs: 2 * timeoutMs }
      },
    })
    const ended = await signInAt(app.origin, { timeoutMs })
    const tookMs = Date.now() - arrivedMs
    assert.ok(ended instanceof SignInFailed, String(ended))
    assert.match(ended.message, /^Kovo could not submit the sign-in form, .*<div id="news">/)
    assert.deepEqual(app.writes, ['POST /presence'])
    t.diagnostic(`ended ${tookMs} ms after the write arrived`)
    assert.ok(tookMs < timeoutMs, `it waited ${tookMs} ms for the answer`)
  })
})
