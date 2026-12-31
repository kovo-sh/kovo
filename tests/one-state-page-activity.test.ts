/**
 * Rung 1 (<5s, `$0`, no browser): what `SignInPageActivity` says of one sign-in step, in the event orders its state has to keep
 * apart. The test is the browser that reports events, through Playwright and through the page's own session.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import {
  SignInPageActivity,
  type RoutedSignInRequest,
} from '../src/server/boundary/auth/sign-in-page-activity.ts'
import type { PlaywrightCdpSession } from '../src/server/boundary/browser/launch.ts'
import { LISTENS_NOWHERE } from '../src/server/boundary/egress/lab-firestore-service.ts'
import { SIGN_IN_STEP_BUDGET } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const { quietSettleMs, formSettleMs } = SIGN_IN_STEP_BUDGET
const LIMIT_MS = 60_000
const APP = 'http://app-a.test'
const CODE = { kind: 'exact', value: 'Zk4nQ8' } as const

const sends = (path: string, method = 'GET', resourceType = 'fetch'): RoutedSignInRequest => ({
  ...{ url: () => APP + path, method: () => method, resourceType: () => resourceType },
})

/** A page that has done nothing yet. `follow`: its own session starts to tell. */
function opened() {
  const clock = virtualHostRuntime()
  const listeners = new Map<string, (value: unknown) => void>()
  const on = (event: string, listener: (value: unknown) => void) =>
    void listeners.set(event, listener)
  const page = { on } as unknown as AuthBrowserPage
  const activity = new SignInPageActivity(clock, LISTENS_NOWHERE)
  activity.attach({ on } as unknown as AuthBrowserContext)
  activity.attachPage(page)
  const session = { on, send: async () => ({}) } as unknown as PlaywrightCdpSession
  const settle = async (ms: number): Promise<void> => {
    await clock.advance(ms)
    await new Promise(done => setImmediate(done))
  }
  /** Whether `wait` ends within `ms`; it is given up after that. */
  const endsWithin = async (
    ms: number,
    wait: (over: AbortSignal) => Promise<void>,
  ): Promise<boolean> => {
    const over = new AbortController()
    let ended = false
    const waited = wait(over.signal).then(() => (ended = true))
    await settle(ms)
    const inTime = ended
    over.abort()
    await waited
    return inTime
  }
  return {
    ...{ activity, follow: () => activity.followSession(session) },
    tell: (event: string, value?: unknown) => listeners.get(event)?.(value),
    /** The page's own session tells of a request. */
    pageTells: (requestId: string, path: string, method: string) =>
      listeners.get('Network.requestWillBeSent')?.({
        ...{ requestId, type: 'Fetch', request: { url: APP + path, method, headers: {} } },
      }),
    opens: (path: string): RoutedSignInRequest => ({
      ...{ ...sends(path, 'GET', 'document'), isNavigationRequest: () => true },
      frame: () => ({ parentFrame: () => null, page: () => page }),
    }),
    silent: () => endsWithin(quietSettleMs, over => activity.quiet(over, LIMIT_MS)),
    caughtUp: (ms: number) => endsWithin(ms, over => activity.caughtUp(over, LIMIT_MS)),
    says: () => ({
      anything: activity.sentAnything(),
      submitted: activity.submitted(),
      step: activity.sentStep(),
    }),
  }
}

const NOTHING = { anything: false, submitted: false, step: false }
const SUBMITTED = { anything: true, submitted: true, step: true }

describe('what a step sent', () => {
  test('nobody can say that nothing was sent before the page itself tells', async () => {
    const { follow, says } = opened()
    assert.deepEqual(says(), { ...NOTHING, step: true })
    await follow()
    assert.deepEqual(says(), NOTHING)
  })

  test('a write counts from the first of the two that tells of it, and a read does not', async () => {
    const { activity, follow, pageTells, tell, says } = opened()
    await follow()
    pageTells('1', '/read', 'GET')
    assert.deepEqual(says(), NOTHING)
    tell('request', sends('/read'))
    assert.deepEqual(says(), { ...NOTHING, anything: true })
    activity.begin(null)
    pageTells('2', '/write', 'POST')
    assert.deepEqual(says(), { ...NOTHING, step: true }, 'the page is ahead of Playwright')
    tell('request', sends('/read'))
    tell('request', sends('/write', 'POST'))
    assert.deepEqual(says(), { anything: true, submitted: false, step: true })
    activity.begin(null)
    tell('request', sends('/write', 'POST'))
    assert.deepEqual(says(), { anything: true, submitted: false, step: true }, 'Playwright alone')
    activity.begin(null)
    assert.deepEqual(says(), NOTHING)
  })

  test('a step that sent the typed value stays submitted, whatever follows, and loads nothing', async () => {
    const { activity, follow, tell, says, silent } = opened()
    await follow()
    activity.begin(CODE)
    const read = sends(`/check?code=${CODE.value}`)
    tell('request', read)
    assert.deepEqual(says(), SUBMITTED)
    tell('requestfinished', read)
    const next = sends('/read')
    tell('request', next)
    tell('requestfailed', next)
    assert.deepEqual(says(), SUBMITTED)
    assert.equal(await silent(), true)
    activity.begin(null)
    tell('request', read)
    assert.deepEqual(says(), { ...NOTHING, anything: true }, 'the next step typed no code')
  })
})

describe('a document on its way', () => {
  test('is awaited until its own end, not that of a request after it or of a navigation before it', async () => {
    const { activity, tell, opens, silent } = opened()
    activity.begin(CODE)
    const [first, second] = [opens('/first'), opens('/second')]
    tell('request', first)
    tell('request', second)
    tell('requestfailed', first)
    // What the new document asks for may hold the typed value too.
    for (const request of [sends('/read'), sends(`/check?code=${CODE.value}`)]) {
      tell('request', request)
      tell('requestfailed', request)
    }
    tell('requestfinished', second)
    assert.equal(await silent(), false)
    tell('load')
    assert.equal(await silent(), true)
    assert.equal(activity.submitted(), true)
  })

  test('that never comes ends the wait, and the step has submitted all the same', async () => {
    const { follow, tell, opens, says, silent } = opened()
    await follow()
    const navigation = opens('/next')
    tell('request', navigation)
    assert.equal(await silent(), false)
    tell('requestfailed', navigation)
    assert.equal(await silent(), true)
    assert.deepEqual(says(), SUBMITTED)
  })

  test('is not the next step’s: neither its request nor its end counts there', async () => {
    const { activity, follow, tell, opens, says, silent } = opened()
    await follow()
    const navigation = opens('/next')
    tell('request', navigation)
    activity.begin(null)
    assert.equal(await silent(), true)
    tell('requestfailed', navigation)
    tell('load')
    assert.deepEqual(says(), NOTHING)
  })

  test('counts as loaded when the document before it says so late', async () => {
    const { tell, opens, silent } = opened()
    const navigation = opens('/next')
    tell('request', navigation)
    tell('load')
    tell('requestfinished', navigation)
    assert.equal(await silent(), true)
  })
})

describe('a page that gets more ready', () => {
  test('has caught up once what was on its way at the start is there; with nothing on its way it shows no sign', async () => {
    const { activity, follow, tell, caughtUp } = opened()
    await follow()
    const script = sends('/app.js', 'GET', 'script')
    tell('request', script)
    assert.equal(await caughtUp(formSettleMs), false, 'it left in this step')
    activity.begin(null)
    assert.equal(await caughtUp(formSettleMs), false, 'it is still on its way')
    tell('requestfinished', script)
    assert.equal(await caughtUp(formSettleMs), true)
    activity.begin(null)
    assert.equal(await caughtUp(formSettleMs), false, 'nothing was on its way')
  })

  test('is not waited for any longer once it sends the step', async () => {
    const { activity, follow, tell, pageTells, caughtUp } = opened()
    await follow()
    tell('request', sends('/app.js', 'GET', 'script'))
    activity.begin(null)
    pageTells('1', '/write', 'POST')
    assert.equal(await caughtUp(0), true)
  })
})
