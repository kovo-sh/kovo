/** Which auth policy holds its browser's writes to a sign-in, and what a sign-in page is still doing (`sign-in-page-activity.ts`). */
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  resolveAuthOriginPolicy,
  type AuthEgressProfile,
} from '../src/server/boundary/auth/auth-origin-policy.ts'
import {
  SignInPageActivity,
  type RoutedSignInRequest,
  type SignInResponse,
} from '../src/server/boundary/auth/sign-in-page-activity.ts'
import type { FirestoreListening } from '../src/server/boundary/egress/lab-firestore-listening.ts'
import { LISTENS_NOWHERE } from '../src/server/boundary/egress/lab-firestore-service.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'

const APP = 'https://app-a.example'

function writesOf(profile: AuthEgressProfile) {
  return resolveAuthOriginPolicy({
    ...{ profile, targetUrl: new URL('/login', APP), allowlist: [APP], allowLocalLab: false },
    ...{ idpOrigins: undefined, assetOrigins: undefined, scopePolicy: undefined },
    custodyManifest: undefined,
    declaredRefreshUrl: undefined,
  }).signInWrites
}

test('only a form login is held to the writes of its sign-in', () => {
  assert.equal(writesOf('interactive_capture'), null)
  assert.equal(writesOf('headless_refresh'), null)
  assert.equal(writesOf('credential_fetch'), null)
  assert.equal(writesOf('form_login')?.allowsPlaintextWriteNow(), false)
})

const read = (resourceType: string): RoutedSignInRequest => ({
  ...{ url: () => `${APP}/api/any`, resourceType: () => resourceType },
  isNavigationRequest: () => false,
})

describe('what the sign-in page is still doing', () => {
  /** The activity of one page; the test is the browser that reports events, and mocked timers are the clock. */
  function observed(listening: FirestoreListening = LISTENS_NOWHERE) {
    const listeners = new Map<string, (value: never) => void>()
    const onPage = new Map<string, () => void>()
    const page = {
      on: (event: string, listener: () => void) => void onPage.set(event, listener),
    } as unknown as AuthBrowserPage
    const activity = new SignInPageActivity(liveHostRuntime, listening)
    activity.attach({
      on: (event: string, listener: (value: never) => void) => void listeners.set(event, listener),
    } as unknown as AuthBrowserContext)
    activity.attachPage(page)
    activity.begin(null)
    return {
      ...{ activity, page, onPage: (event: string) => onPage.get(event)?.() },
      tell: (event: string, request: RoutedSignInRequest) =>
        listeners.get(event)?.(request as never),
      answer: (response: SignInResponse) => listeners.get('response')?.(response as never),
    }
  }
  const to = (page: object): RoutedSignInRequest => ({
    ...{ url: () => `${APP}/login`, isNavigationRequest: () => true },
    frame: () => ({ parentFrame: () => null, page: () => page }),
  })

  test('a popup that navigates submits nothing for it', () => {
    const { activity, page, tell } = observed()
    tell('request', to({ name: 'a popup' }))
    assert.equal(activity.submitted(), false)
    tell('request', to(page))
    assert.equal(activity.submitted(), true)
  })

  test('an address counts as sent in any case, a code only as it was typed', () => {
    const { activity, tell } = observed()
    const sends = (query: string, body = ''): RoutedSignInRequest => ({
      ...{ url: () => `${APP}/api/any${query}`, postDataBuffer: () => Buffer.from(body) },
    })
    const submits = (request: RoutedSignInRequest): boolean => {
      tell('request', request)
      return activity.submitted()
    }
    const account = { kind: 'account', value: 'Ada.L+QA@App-A.test ' } as const
    for (const request of [
      sends('', '{"email":"ada.l+qa@app-a.test"}'),
      sends('?email=ada.l%2bqa%40app-a.test'),
      sends('', 'email=Ada.L%2BQA%40App-A.test'),
    ]) {
      activity.begin(account)
      assert.equal(submits(sends('', '{"email":"bob@app-a.test"}')), false)
      assert.equal(submits(request), true)
    }
    activity.begin({ kind: 'exact', value: 'Zk4nQ8' })
    assert.equal(submits(sends('', '{"code":"zk4nq8"}')), false)
    assert.equal(submits(sends('', '{"code":"Zk4nQ8"}')), true)
  })

  test('an open event stream is silence; a document still loading is not', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const { activity, page, onPage, tell } = observed()
    tell('request', read('eventsource'))
    const quiet = (state: { done: boolean }) =>
      activity.quiet(new AbortController().signal, 60_000).then(() => void (state.done = true))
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
    onPage('load')
    t.mock.timers.tick(500)
    await settled
  })

  test('the request in which a page waits for Firestore is silence, begun or ended; the ones around it are not', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const { activity, tell } = observed()
    const at = 'https://firestore.googleapis.com/google.firestore.v1.Firestore/Listen/channel?VER=8'
    const channel = (query: string, method = 'GET'): RoutedSignInRequest => ({
      ...{ url: () => at + query, method: () => method, resourceType: () => 'xhr' },
    })
    const waits = channel('&SID=its-id&RID=rpc&AID=0&CI=0')
    const state = { done: false }
    const quiet = activity
      .quiet(new AbortController().signal, 60_000)
      .then(() => void (state.done = true))
    // News come all the time, and each answer is followed by the next question.
    for (let i = 0; i < 4; i++) {
      tell('request', waits)
      t.mock.timers.tick(100)
      tell('requestfinished', waits)
    }
    assert.equal(activity.sentAnything(), false)
    t.mock.timers.tick(100)
    await quiet
    const asks = channel('&SID=its-id&RID=2', 'POST')
    tell('request', asks)
    const second = { done: false }
    const settled = activity
      .quiet(new AbortController().signal, 60_000)
      .then(() => void (second.done = true))
    t.mock.timers.tick(5_000)
    await Promise.resolve()
    assert.equal(second.done, false, 'what the page asks for is under way')
    tell('requestfinished', asks)
    t.mock.timers.tick(500)
    await settled
  })

  test('such a request is under way until the first answer to what the page asked, in its own step and once', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    let awaited: { target: number }[] = []
    const onlyListens = () => awaited.length === 0
    const listening = { awaitedBy: () => awaited, awaited: () => awaited, onlyListens }
    const { activity, tell } = observed(listening)
    const waits = { url: () => 'https://firestore.googleapis.com/a-wait', method: () => 'GET' }
    /** Whether the page is silent within `ms`; `limitMs`: the time the step has. */
    const silentWithin = async (ms: number, limitMs = 60_000): Promise<boolean> => {
      const over = new AbortController()
      let silent = false
      const quiet = activity.quiet(over.signal, limitMs).then(() => (silent = !over.signal.aborted))
      t.mock.timers.tick(ms)
      await new Promise(done => setImmediate(done))
      over.abort()
      await quiet
      return silent
    }
    tell('request', waits)
    assert.equal(await silentWithin(500), true, 'it only listens')
    // A message of the page adds a target while the same request is open.
    awaited = [{ target: 2 }]
    assert.equal(await silentWithin(5_000), false)
    // The answer had news, and not all: the next request waits for the rest.
    tell('requestfinished', waits)
    tell('request', waits)
    assert.equal(await silentWithin(5_000), false)
    const [asked] = awaited
    awaited = []
    assert.equal(await silentWithin(500), true, 'the server completed it')
    awaited = [asked ?? assert.fail()]
    activity.begin(null)
    assert.equal(await silentWithin(500), true, 'the step before had asked')
    awaited = [{ target: 4 }]
    assert.equal(await silentWithin(1_000, 1_000), true, 'the time of the step is up')
    assert.equal(await silentWithin(500), true, 'and nobody waits for the same once more')
    awaited = [{ target: 4 }]
    assert.equal(await silentWithin(5_000), false, 'another one with its number is another one')
    // The page may stop to ask, whatever the server never said.
    tell('requestfinished', waits)
    assert.equal(await silentWithin(500), true)
  })

  test('a navigation that opens no document leaves the page as loaded as it was', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const answered = (request: RoutedSignInRequest, status: number, disposition = '') => ({
      ...{ request: () => request, status: () => status },
      headers: (): Record<string, string> => ({ 'Content-Disposition': disposition }),
    })
    for (const [name, status, disposition] of [
      ['204', 204, ''],
      ['205', 205, ''],
      ['an attachment', 200, 'Attachment; filename="a.pdf"'],
      ['a download', 200, 'inline'],
    ] as const) {
      const { activity, page, onPage, tell, answer } = observed()
      const first = to(page)
      tell('request', first)
      tell('requestfinished', first)
      let done = false
      const settled = activity
        .quiet(new AbortController().signal, 60_000)
        .then(() => void (done = true))
      t.mock.timers.tick(1_000)
      await Promise.resolve()
      assert.equal(done, false, name)
      // The answer may be to a later hop of the same navigation.
      answer(answered({ ...to(page), redirectedFrom: () => first }, status, disposition))
      if (name === 'a download') onPage('download')
      t.mock.timers.tick(500)
      await settled
    }
  })

  test('is not waited for once the step is over', async () => {
    const { activity, page, tell } = observed()
    tell('request', to(page))
    const over = new AbortController()
    const settled = activity.quiet(over.signal, 60_000)
    over.abort()
    await settled
    await activity.quiet(over.signal, 60_000)
  })
})
