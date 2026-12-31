/**
 * Real Chromium: a mailed link that signs in the session the browser already had, so that no cookie gets a new value. The page
 * behind it waits for nothing of the link: Kovo presses nothing there, a "Log out" least of all, and the end of the sign-in
 * decides. A dead link, whose own page asks for the address again, stays refused, also when its answer signs the cookie anew.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { serveWriteLedger } from './helpers/chatty-login-app.ts'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { StubCatcher } from './helpers/mail-sign-in-app.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'

const SKIP = await chromiumGap()

const ASK = `<form method="post" action="/request"><input type="email" name="email" autocomplete="email">
  <button>Mail me a link</button></form>`
const LOG_OUT = '<form method="post" action="/logout"><button>Log out</button></form>'
const SEARCH = '<form action="/search"><input type="search" name="q"><button>Search</button></form>'
const BARE_SEARCH = '<input type="search" name="q">'

interface Arm {
  /** What the page behind the link shows, given its token. */
  readonly page: (token: string) => string
  /** What the page shows once its form was sent to the link's own address. */
  readonly afterPress?: Arm['page']
  /** `dead`: the link signs nobody in. */
  readonly link: 'signs_in' | 'signs_in_by_press' | 'dead'
  /** The answer to the link gives the cookie another signature. */
  readonly resigned?: boolean
}

/** An app that gives every visitor a session, and signs that one in. */
async function sameSessionApp(t: TestContext, arm: Arm) {
  const catcher = new StubCatcher()
  const signedIn = new Set<string>()
  const opened: string[] = []
  let origin = ''
  const app = await serveWriteLedger(t, (req, res, body) => {
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const held = /\bsid=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1]
    const sid = held ?? randomBytes(16).toString('hex')
    const give = () => `sid=${sid}.${randomBytes(8).toString('hex')}; Path=/; HttpOnly`
    const page = (html: string, cookie = held === undefined ? [give()] : []) =>
      void res
        .writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'set-cookie': cookie })
        .end(`<!doctype html><link rel="icon" href="data:,">${html}`)
    switch (`${req.method} ${url.pathname}`) {
      case 'GET /login':
        return page(ASK)
      case 'POST /request': {
        const to = new URLSearchParams(body).get('email') ?? ''
        const links = [`${origin}/verify?token=${randomBytes(16).toString('hex')}`]
        catcher.deliver({ to: [to], links, lines: ['Sign in'] })
        return void res.writeHead(303, { location: '/sent' }).end()
      }
      case 'GET /verify': {
        const token = url.searchParams.get('token') ?? ''
        opened.push(token)
        if (arm.link === 'signs_in') signedIn.add(sid)
        return page(arm.page(token), arm.resigned ? [give()] : [])
      }
      case 'POST /verify':
        if (arm.link === 'signs_in_by_press') signedIn.add(sid)
        return page(
          arm.afterPress?.(new URLSearchParams(body).get('token') ?? '') ?? '',
          arm.resigned ? [give()] : [],
        )
      case 'POST /logout':
        signedIn.delete(sid)
        return page('Bye')
      default:
        return page('Check your email')
    }
  })
  origin = app.origin
  const ended = await signInAt(origin, {
    mail: { kind: 'lab_mail', secret: 'link', hint: null, mailbox: catcher },
  })
  assert.equal(opened.length, 1, 'the link is opened once')
  return { ...app, ended, signedIn }
}

const CONFIRM = (token: string) =>
  `<form method="post" action="/verify"><input type="hidden" name="token" value="${token}"><button>Go on</button></form>`

describe('a mailed link that signs in the session the browser had', { concurrency: 3 }, () => {
  for (const [what, arm, writes] of [
    ['only "Log out"', { page: () => LOG_OUT, link: 'signs_in' }, []],
    ['a search form and "Log out"', { page: () => SEARCH + LOG_OUT, link: 'signs_in' }, []],
    ['a search field and "Log out"', { page: () => BARE_SEARCH + LOG_OUT, link: 'signs_in' }, []],
    [
      '"Log out", its cookie signed anew',
      { page: () => LOG_OUT, link: 'signs_in', resigned: true },
      [],
    ],
    [
      '"Log out" after the press of its one button',
      { page: CONFIRM, afterPress: () => SEARCH + LOG_OUT, link: 'signs_in_by_press' },
      ['POST /verify'],
    ],
  ] as const satisfies readonly (readonly [string, Arm, readonly string[]])[])
    test(`is signed in when its page shows ${what}`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const { ended, signedIn, writes: wrote } = await sameSessionApp(t, arm)
      assert.ok(!(ended instanceof Error), String(ended))
      const sid = /sid=([0-9a-f]+)/.exec(ended.value)?.[1] ?? ''
      assert.ok(signedIn.has(sid), 'the session Kovo holds is signed in')
      assert.deepEqual(wrote, ['POST /request', ...writes])
    })

  for (const [what, arm, writes] of [
    ['for the address again', { page: () => ASK, link: 'dead' }, []],
    [
      'for the address again, and signs its cookie anew',
      { page: () => ASK, link: 'dead', resigned: true },
      [],
    ],
    [
      'for the address again, at another address of the app',
      { page: () => ASK.replace('/request', '/resend') + SEARCH, link: 'dead' },
      [],
    ],
    [
      'for the address again after the press, and signs its cookie anew',
      { page: CONFIRM, afterPress: () => ASK, link: 'dead', resigned: true },
      ['POST /verify'],
    ],
    [
      'for the same press again',
      { page: CONFIRM, afterPress: CONFIRM, link: 'dead' },
      ['POST /verify'],
    ],
  ] as const satisfies readonly (readonly [string, Arm, readonly string[]])[])
    test(`is refused when it is dead and its own page asks ${what}`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const { ended, writes: wrote } = await sameSessionApp(t, arm)
      assert.ok(ended instanceof PersonaAuthError, String(ended))
      assert.equal(ended.code, 'AUTH_FAILED')
      assert.match(ended.message, /did not sign the account in/)
      assert.ok(!ended.message.includes(ACCOUNT.email), ended.message)
      assert.deepEqual(wrote, ['POST /request', ...writes])
    })
})
