/** What the scripted sign-in of a `form_login` policy may write (`form-login-write-guard.ts`), and who else has no such rule. */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  resolveAuthOriginPolicy,
  type AuthEgressProfile,
} from '../src/server/boundary/auth/auth-origin-policy.ts'
import type {
  RoutedSignInRequest,
  SignInWrites,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { SignInPageActivity } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import type {
  PlaywrightFormContext,
  PlaywrightFormPage,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import { toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'
import { readApiResponseMints } from '../src/server/boundary/auth/sign-in-response-mints.ts'

const APP = 'https://app-a.example'
const IDP = 'https://sso.example.test'

function writesOf(profile: AuthEgressProfile, allowLocalLab = false) {
  return resolveAuthOriginPolicy({
    ...{ profile, targetUrl: new URL('/login', APP), allowlist: [APP], allowLocalLab },
    ...{ idpOrigins: undefined, assetOrigins: undefined, scopePolicy: undefined },
    custodyManifest: undefined,
  }).signInWrites
}

interface Cookie {
  readonly name: string
  readonly value: string
  readonly path?: string
}

/** The browser's cookies, all of one host: a test changes them as an answer would. */
class Jar {
  cookies: Cookie[] = []
  readonly read = async (url?: string) => {
    const path = url === undefined ? null : new URL(url).pathname
    const sent = this.cookies.filter(c => path === null || path.startsWith(c.path ?? '/'))
    return sent.map(c => ({ domain: 'app-a.example', path: '/', ...c }))
  }
}

function formWrites(jar = new Jar()) {
  const writes = writesOf('form_login')
  assert.ok(writes)
  writes.attachJar(jar.read)
  return writes
}

const PAGE = { name: 'the sign-in page' }
const TOKEN = 'k7Qp2xV9mB4tR8wZ1cN6'
const UUID = '3b241101-e2bb-4255-8caf-4136c566a962'

const script = (
  method = 'POST',
  headers: Record<string, string> = { 'content-type': 'application/json' },
  { path = '/api/any', body = '' } = {},
): RoutedSignInRequest => ({
  ...{ url: () => `${APP}${path}`, method: () => method, isNavigationRequest: () => false },
  ...{ resourceType: () => 'fetch', postDataBuffer: () => Buffer.from(body) },
  allHeaders: async () => headers,
})
const navigation = (method: string, origin = APP, page = PAGE): RoutedSignInRequest => ({
  ...{ url: () => `${origin}/login`, method: () => method, isNavigationRequest: () => true },
  ...{ resourceType: () => 'document', postDataBuffer: () => null, allHeaders: async () => ({}) },
  frame: () => ({ parentFrame: () => null, page: () => page }),
})
const framed: RoutedSignInRequest = {
  ...navigation('POST'),
  frame: () => ({ parentFrame: () => ({}), page: () => PAGE }),
}
const newPopup: RoutedSignInRequest = {
  ...navigation('POST'),
  frame: () => {
    throw new Error('Frame for this navigation request is not available')
  },
}

const admits = async (writes: SignInWrites, request: RoutedSignInRequest) =>
  (await writes.judge(request)).kind !== 'refuse'

/** Why a refused write may have been the sign-in itself; fails when the write was admitted. */
async function lostSignIn(writes: SignInWrites, request: RoutedSignInRequest) {
  const verdict = await writes.judge(request)
  assert.ok(verdict.kind === 'refuse')
  return verdict.lostSignIn
}

/** The head of the answer to a navigation, as the browser reports it. */
const landed = (
  writes: SignInWrites,
  request: RoutedSignInRequest,
  status = 200,
  location?: string,
) =>
  writes.observeResponse({
    ...{ request: () => request, status: () => status },
    headers: (): Record<string, string> => (location === undefined ? {} : { location }),
  })

interface Answer {
  readonly headers?: Record<string, string>
  readonly body?: string
}

/** What a write's answer gives, read by the production reader. */
const mintsOf = ({ headers = {}, body = '' }: Answer) =>
  readApiResponseMints({
    ...{ method: 'POST', url: `${APP}/login`, status: 200, resourceType: 'fetch' },
    ...{ headers: toLosslessHeaderList(headers), body: Buffer.from(body) },
  })

/** The host sends `request` for the page: call the result with what the app answers. */
async function hostSends(writes: SignInWrites, request: RoutedSignInRequest = script()) {
  const verdict = await writes.judge(request)
  assert.ok(verdict.kind === 'host', verdict.kind)
  return (answer: Answer = {}) => {
    verdict.answer.gave(mintsOf(answer))
    verdict.answer.done()
  }
}

const CHANGED = 'an earlier response had already minted or rotated a cookie'

describe('the writes of a scripted sign-in', () => {
  test('only a form login is held to them', () => {
    assert.equal(writesOf('interactive_capture'), null)
    assert.equal(writesOf('headless_refresh'), null)
    assert.equal(writesOf('credential_fetch'), null)
  })

  test('reads always pass; no write does before a step or after it, done or failed', async () => {
    const writes = formWrites()
    const refusesWrites = async () => {
      for (const method of ['GET', 'HEAD', 'OPTIONS'])
        assert.equal(await admits(writes, script(method)), true, method)
      assert.equal(await admits(writes, navigation('POST')), false)
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
        assert.equal(await admits(writes, script(method)), false, method)
    }
    await refusesWrites()
    await writes.withSubmit(async () => assert.equal(await admits(writes, script()), true))
    await refusesWrites()
    const failed = writes.withSubmit(async () => Promise.reject(new Error('no button')))
    await assert.rejects(failed, /no button/)
    await refusesWrites()
  })

  test('a step admits every write of the page until something ends it', async () => {
    const writes = formWrites()
    await writes.withSubmit(async () => {
      for (const body of ['{"ok":true}', 'ok', '', JSON.stringify({ eventId: UUID, salt: TOKEN })])
        (await hostSends(writes))({ headers: { 'content-type': 'application/json' }, body })
      ;(await hostSends(writes, script('PUT')))()
      assert.deepEqual(await writes.judge(navigation('POST')), { kind: 'browser' })
    })
  })

  test('every phase refuses a write without a method, and one that navigates a frame or a popup', async () => {
    const writes = writesOf('form_login', true)
    assert.ok(writes)
    writes.attachJar(new Jar().read)
    writes.observeRequest(navigation('GET'))
    const openPopup = navigation('POST', APP, { name: 'an open popup' })
    const refused = async (phase: string) => {
      const untold = { url: () => APP }
      for (const request of [untold, { ...untold, method: () => '' }, framed, newPopup, openPopup])
        assert.deepEqual(await writes.judge(request), { kind: 'refuse', lostSignIn: null }, phase)
      assert.equal(await admits(writes, { ...framed, method: () => 'GET' }), true, 'a read')
    }
    await refused('idle')
    await writes.withSubmit(async () => {
      await refused('submitting')
      assert.equal(await admits(writes, navigation('POST')), true)
    })
    writes.markSignedIn()
    await refused('signed_in')
    writes.beginOperatorStep()
    await refused('operator_step')
  })

  test('a cookie the step gave or changed refuses the writes that would carry it, and no others', async () => {
    const old = [
      { name: 'lb', value: 'backend-1' },
      { name: 'csrf', value: TOKEN },
    ]
    for (const [name, now, refused] of [
      ['the same as before', old, false],
      ['one deleted', old.slice(1), false],
      ['a new one elsewhere', [...old, { name: 'sid', value: '1', path: '/other' }], false],
      ['a new one, however short', [...old, { name: 'sid', value: '1' }], true],
      ['one rotated', [{ name: 'lb', value: 'backend-2' }, old[1]!], true],
      ['a namesake for a longer path', [...old, { name: 'lb', value: 'x', path: '/api' }], true],
    ] as const) {
      const jar = new Jar()
      const writes = formWrites(jar)
      await writes.withSubmit(async () => {
        // Whatever the page's reads set before its first write is no sign-in.
        jar.cookies = [...old]
        ;(await hostSends(writes))({ headers: { 'set-cookie': `csrf=${TOKEN}; Path=/` } })
        jar.cookies = [...now]
        const verdict = await writes.judge(script())
        const why = verdict.kind === 'refuse' ? verdict.lostSignIn : null
        assert.equal(why, refused ? CHANGED : null, name)
      })
      await writes.withSubmit(async () => assert.equal(await admits(writes, script()), true, name))
    }
  })

  test('a jar that cannot be read, or that nobody attached, lets no write pass', async () => {
    const unattached = writesOf('form_login')
    assert.ok(unattached)
    await unattached.withSubmit(async () => {
      assert.match((await lostSignIn(unattached, script())) ?? '', /did not tell its cookies/)
    })
    const writes = formWrites()
    await writes.withSubmit(async () => {
      ;(await hostSends(writes))()
      writes.attachJar(async () => Promise.reject(new Error('Target closed')))
      assert.match((await lostSignIn(writes, script())) ?? '', /did not tell its cookies/)
    })
  })

  test('a write waits for every answer before it, and one that cannot be read whole refuses it', async () => {
    const writes = formWrites()
    await writes.withSubmit(async () => {
      const [first, second] = [await writes.judge(script()), writes.judge(script())]
      let judged = false
      void second.then(() => (judged = true))
      await new Promise(done => setImmediate(done))
      assert.equal(judged, false)
      assert.ok(first.kind === 'host')
      first.answer.done()
      // Judged one at a time: the third waits for the answer to the second.
      const third = writes.judge(navigation('POST'))
      const sent = await second
      assert.ok(sent.kind === 'host')
      sent.answer.gave({ kind: 'unreadable' })
      sent.answer.done()
      assert.equal((await third).kind, 'refuse')
    })
    let deep: unknown = 'x'
    for (let i = 0; i < 20; i++) deep = { deep }
    for (const [name, body] of [
      ['too long', ' '.repeat(300_000)],
      ['too deep', JSON.stringify(deep)],
    ] as const)
      await writes.withSubmit(async () => {
        ;(await hostSends(writes))({ body })
        assert.match((await lostSignIn(writes, script())) ?? '', /could not be read whole/, name)
      })
  })

  test('a token an answer gave ends the step only once a write carries it, wherever it does', async () => {
    const writes = formWrites()
    const json = JSON.stringify
    const escaped = [...TOKEN].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
    const unicode = [...TOKEN].map(c => `\\u00${c.charCodeAt(0).toString(16)}`).join('')
    const given: readonly Answer[] = [
      { headers: { 'x-request-id': TOKEN } },
      { headers: { 'set-cookie': `t=${TOKEN}; Path=/elsewhere` } },
      { body: json({ data: { token: TOKEN } }) },
      { body: `﻿${json({ token: TOKEN })}` },
      { body: TOKEN },
      { body: json(TOKEN) },
    ]
    const carried = [
      script('POST', { authorization: `Bearer ${TOKEN}` }),
      script('POST', { cookie: `theme=dark; t=${TOKEN}` }),
      script('POST', {}, { path: `/graphql?access_token=${TOKEN}` }),
      script('POST', {}, { path: `/graphql?access_token=${escaped}` }),
      script('POST', {}, { path: `/s/${escaped}` }),
      script('POST', {}, { body: json({ token: TOKEN }) }),
      script('POST', {}, { body: `{"token":"${unicode}"}` }),
      script('POST', {}, { body: `bad=%zz&token=${escaped}` }),
      script('POST', {}, { body: escaped }),
    ]
    for (const answer of given)
      for (const request of carried)
        await writes.withSubmit(async () => {
          ;(await hostSends(writes))(answer)
          ;(await hostSends(writes))()
          const what = `${json(answer)} ${request.url()}`
          assert.match((await lostSignIn(writes, request)) ?? '', /carried a token/, what)
          assert.equal(await admits(writes, script()), false, 'the step is over')
        })
    const { allHeaders: _, ...headless } = script()
    const { postDataBuffer: __, ...bodiless } = script()
    for (const untold of [headless, bodiless])
      await writes.withSubmit(async () => {
        ;(await hostSends(writes))(given[0])
        assert.match((await lostSignIn(writes, untold)) ?? '', /did not tell/)
      })
  })

  test('the host reads what a step that wrote, or left, reads next, and waits for none of it', async () => {
    const writes = formWrites()
    writes.observeRequest(navigation('GET'))
    const read = { kind: 'browser' }
    await writes.withSubmit(async () => {
      assert.deepEqual(await writes.judge(script('GET')), read)
      ;(await hostSends(writes))()
      const image = { ...script('GET'), resourceType: () => 'image' }
      const events = { ...script('GET'), resourceType: () => 'eventsource' }
      for (const other of [image, events, script('OPTIONS')])
        assert.deepEqual(await writes.judge(other), read)
      const poll = await writes.judge(script('GET'))
      assert.ok(poll.kind === 'host')
      assert.equal(await admits(writes, navigation('POST')), true, 'the poll is still open')
    })
    writes.observeRequest(navigation('GET', IDP))
    await writes.withSubmit(async () => {
      ;(await hostSends(writes, script('GET')))({ body: JSON.stringify({ token: TOKEN }) })
      const carrying = script('POST', { authorization: TOKEN })
      assert.match((await lostSignIn(writes, carrying)) ?? '', /carried a token/)
    })
    assert.deepEqual(await writes.judge(script('GET')), read)
  })

  test("a late answer to an earlier step's write leaves the next step as it is", async () => {
    const writes = formWrites()
    let late: Awaited<ReturnType<typeof hostSends>> | undefined
    const login = navigation('POST')
    await writes.withSubmit(async () => {
      late = await hostSends(writes)
    })
    await writes.withSubmit(async () => assert.equal(await admits(writes, login), true))
    await writes.withSubmit(async () => {
      late?.({ body: JSON.stringify({ token: TOKEN }) })
      landed(writes, login)
      assert.equal(await admits(writes, script('POST', { authorization: TOKEN })), true)
    })
  })

  test("the answer to the page's own form submit ends the step unless it leads away", async () => {
    const writes = formWrites()
    writes.observeRequest(navigation('GET'))
    for (const [status, location, ends] of [
      ...([200, 204, 401, 422, 500] as const).map(code => [code, undefined, true] as const),
      ...[[302, '/home', true] as const, [303, `${APP}/home`, true] as const],
      ...[[303, undefined, true] as const, [301, `${IDP}/authorize`, false] as const],
      ...[[302, `${IDP}/authorize`, false] as const, [307, '/login', false] as const],
      [308, '/login', false] as const,
    ])
      await writes.withSubmit(async () => {
        const login = navigation('POST')
        assert.deepEqual(await writes.judge(login), { kind: 'browser' })
        const next = writes.judge(script())
        landed(writes, login, status, location)
        const expected = ends ? { kind: 'refuse', lostSignIn: null } : { kind: 'host' }
        const { kind, ...rest } = await next
        assert.deepEqual(ends ? { kind, ...rest } : { kind }, expected, `${status} ${location}`)
      })
    // One the browser gave up says nothing.
    await writes.withSubmit(async () => {
      const login = navigation('POST')
      assert.equal(await admits(writes, login), true)
      const next = admits(writes, script())
      writes.abandon(login)
      assert.equal(await next, true)
    })
  })

  test('the page landing on an exact origin ends the step; a frame or an identity provider does not', async () => {
    const writes = formWrites()
    writes.observeRequest(navigation('GET'))
    await writes.withSubmit(async ({ over }) => {
      writes.observeRequest(script('GET'))
      writes.observeRequest({ ...framed, method: () => 'GET' })
      writes.observeRequest(navigation('GET', APP, { name: 'a popup' }))
      writes.observeRequest(navigation('POST'))
      ;(await hostSends(writes))()
      writes.observeRequest(navigation('GET'))
      await over
      assert.equal(await lostSignIn(writes, script()), null, 'the sign-in itself went out')
    })
    await writes.withSubmit(async () => {
      writes.observeRequest(navigation('GET', IDP))
      assert.equal(await admits(writes, script()), true)
    })
  })

  test('the first GET back from an identity provider keeps the step open, the next one ends it', async () => {
    const jar = new Jar()
    const writes = formWrites(jar)
    const back = async (cookies: Cookie[]) => {
      const callback = navigation('GET')
      writes.observeRequest(callback)
      const posted = writes.judge(script())
      // The callback's own answer is waited for: its cookies count.
      jar.cookies = cookies
      landed(writes, callback)
      return await posted
    }
    writes.observeRequest(navigation('GET', IDP))
    await writes.withSubmit(async () => {
      const posted = await back([])
      assert.ok(posted.kind === 'host', 'it posts what the provider gave it')
      posted.answer.done()
      writes.observeRequest(navigation('GET'))
      assert.equal(await admits(writes, script()), false)
    })
    writes.observeRequest(navigation('GET', IDP))
    await writes.withSubmit(async () => {
      const posted = await back([{ name: 'sid', value: '1' }])
      assert.deepEqual(posted, { kind: 'refuse', lostSignIn: CHANGED }, 'it signed in by itself')
    })
    writes.observeRequest(navigation('GET', IDP))
    await writes.withSubmit(async () => {
      const callback = navigation('POST')
      writes.observeRequest(callback)
      assert.equal(await admits(writes, callback), true, 'a form_post callback')
      landed(writes, callback, 303, '/home')
      writes.observeRequest(navigation('GET'))
      assert.equal(await admits(writes, script()), false, 'no longer the first one back')
    })
  })

  test('a write after a step that sent none is told apart from background noise', async () => {
    const writes = formWrites()
    assert.equal(await lostSignIn(writes, script()), null)
    await writes.withSubmit(async () => undefined)
    assert.match((await lostSignIn(writes, script())) ?? '', /already over/)
    writes.observeRequest(navigation('POST'))
    assert.match((await lostSignIn(writes, navigation('POST'))) ?? '', /already over/)
    writes.observeRequest(navigation('GET'))
    assert.equal(await lostSignIn(writes, script()), null, 'the page is another one')
    await writes.withSubmit(async () => assert.equal(await admits(writes, script()), true))
    assert.equal(await lostSignIn(writes, script()), null)
  })

  test('a completed sign-in writes nothing more, and submits nothing more', async () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login')
    let waiting: ReturnType<SignInWrites['judge']> | undefined
    await writes.withSubmit(async () => {
      waiting = writes.judge(script())
      writes.release({}, 'POST', login)
      writes.markSignedIn()
    })
    assert.equal((await waiting)?.kind, 'refuse', 'a write still being judged')
    assert.equal(await admits(writes, navigation('POST')), false)
    assert.equal(await admits(writes, script()), false)
    assert.equal(await admits(writes, script('GET')), true)
    assert.equal(writes.redeem('POST', login), false)
    await assert.rejects(
      writes.withSubmit(async () => undefined),
      /sign-in is over/,
    )
  })

  test('only a completed sign-in on a local lab reaches an operator step', async () => {
    const hosted = formWrites()
    hosted.markSignedIn()
    assert.throws(() => hosted.beginOperatorStep(), /local-lab/)
    assert.equal(await admits(hosted, navigation('POST')), false)
    const lab = writesOf('form_login', true)
    assert.ok(lab)
    assert.throws(() => lab.beginOperatorStep(), /completed sign-in/)
    lab.markSignedIn()
    lab.beginOperatorStep()
    assert.equal(await admits(lab, navigation('POST')), true)
    assert.equal(await admits(lab, script()), true)
  })

  test('the proxy forwards a plaintext write once per pass, and reads without one', () => {
    const writes = formWrites()
    const login = new URL('http://127.0.0.1:3000/login?next=%2F')
    const [first, second] = [{}, {}]
    assert.equal(writes.redeem('GET', login), true)
    assert.equal(writes.redeem('POST', login), false)
    writes.release(first, 'POST', login)
    assert.equal(writes.redeem('POST', new URL('/api/any', login)), false)
    assert.equal(writes.redeem('PUT', login), false)
    assert.equal(writes.redeem('POST', login), true)
    assert.equal(writes.redeem('POST', login), false)
    writes.release(second, 'POST', login)
    writes.abandon(first)
    assert.equal(
      writes.redeem('POST', login),
      true,
      'a spent request takes no other write its pass',
    )
    writes.release(second, 'POST', login)
    writes.abandon(second)
    assert.equal(writes.redeem('POST', login), false, 'the browser gave the write up')
    // Two alike: whichever the proxy forwarded, the one that fails leaves no pass behind.
    writes.release(first, 'POST', login)
    writes.release(second, 'POST', login)
    assert.equal(writes.redeem('POST', login), true)
    writes.abandon(first)
    assert.equal(writes.redeem('POST', login), false, 'a 307 nobody judged finds none')
  })
})

describe('what the sign-in page is still doing', () => {
  /** The activity of one page; the test is the browser that reports events, and mocked timers are the clock. */
  function observed() {
    const listeners = new Map<string, (request: RoutedSignInRequest) => void>()
    let loaded = () => {}
    const page = {
      on: (_event: string, listener: () => void) => void (loaded = listener),
    } as unknown as PlaywrightFormPage
    const activity = new SignInPageActivity()
    activity.attach({
      on: (event: string, listener: (request: RoutedSignInRequest) => void) =>
        void listeners.set(event, listener),
    } as unknown as PlaywrightFormContext)
    activity.attachPage(page)
    activity.begin(null)
    return {
      ...{ activity, page, load: () => loaded() },
      tell: (event: string, request: RoutedSignInRequest) => listeners.get(event)?.(request),
    }
  }
  const to = (page: object): RoutedSignInRequest => ({
    ...navigation('GET'),
    frame: () => ({ parentFrame: () => null, page: () => page }),
  })

  test('a popup that navigates submits nothing for it', () => {
    const { activity, page, tell } = observed()
    tell('request', to({ name: 'a popup' }))
    assert.equal(activity.submitted(), false)
    tell('request', to(page))
    assert.equal(activity.submitted(), true)
  })

  test('an open event stream is silence; a document still loading is not', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const { activity, page, load, tell } = observed()
    tell('request', { ...script('GET'), resourceType: () => 'eventsource' })
    const quiet = (state: { done: boolean }) =>
      activity.quiet(new Promise(() => undefined), 60_000).then(() => void (state.done = true))
    const first = { done: false }
    const silent = quiet(first)
    t.mock.timers.tick(500)
    await silent
    const document = to(page)
    tell('request', document)
    tell('requestfinished', document)
    const second = { done: false }
    const settled = quiet(second)
    t.mock.timers.tick(5_000)
    await Promise.resolve()
    assert.equal(second.done, false, 'its scripts may not have run')
    load()
    t.mock.timers.tick(500)
    await settled
  })
})
