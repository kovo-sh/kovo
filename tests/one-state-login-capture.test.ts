/**
 * The operator's login capture when two things happen to it at once: it ends while a page still loads, while its session is
 * being read, or while it is being closed. Its real runner, with a scripted browser at the outer edge.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { startInteractiveLoginCapture } from '../src/server/boundary/auth/browser-session-auth-capture.ts'
import type { StartInteractiveCaptureOptions } from '../src/server/boundary/auth/browser-session-auth.ts'
import type { CaptureStreamEvent } from '../src/server/boundary/auth/browser-session-auth-types.ts'
import { asAuthBrowserDriver } from './helpers/auth-browser-driver-fake.ts'

const APP = 'https://app.example.com'
const TTL_MS = 60_000
const TIMED_OUT = 'Capture session timed out after TTL.'
const CANCELED = 'Capture session canceled by operator.'

type Gate = PromiseWithResolvers<void>
type Listener = (value: never) => void

/** A browser whose loads, storage read and close wait for a gate once the test sets one. */
function scripted() {
  const gates: { load?: Gate; storage?: Gate; close?: Gate } = {}
  const log: string[] = []
  const on = new Map<string, Listener>()
  let current = 'about:blank'
  const page = {
    goto: async (url: string) => {
      log.push(`goto ${url}`)
      await gates.load?.promise
      current = url
      return null
    },
    url: () => current,
    title: async () => 'Sign in',
    on: (event: string, listener: Listener) => void on.set(event, listener),
    evaluate: async () => ({}) as never,
    close: async () => void log.push('close page'),
  }
  const cdp = {
    send: async (method: string) => void log.push(method),
    on: (event: string, listener: Listener) => void on.set(event, listener),
    detach: async () => void log.push('detach'),
  }
  const launchBrowser = async () =>
    asAuthBrowserDriver({
      newContext: async () => ({
        route: async () => {},
        routeWebSocket: async () => {},
        addInitScript: async () => {},
        newPage: async () => page,
        newCDPSession: async () => cdp,
        storageState: async () => {
          await gates.storage?.promise
          return { cookies: [], origins: [] }
        },
        close: async () => {},
      }),
      close: async () => {
        await gates.close?.promise
        log.push('close browser')
      },
    })
  const tell = (event: string, value?: unknown) => on.get(event)?.(value as never)
  return {
    ...{ gates, log, launchBrowser },
    /** The page went to `url` by itself. */
    wentTo: (url: string) => ((current = url), tell('framenavigated')),
    sendsFrame: (data: string) => tell('Page.screencastFrame', { data }),
    times: (entry: string) => log.filter(line => line === entry).length,
  }
}

const start = (
  browser: ReturnType<typeof scripted>,
  onClosed?: StartInteractiveCaptureOptions['onClosed'],
) =>
  startInteractiveLoginCapture({
    ...{ projectId: 'project-1', targetOrigin: APP, ttlMs: TTL_MS },
    ...{ resolveHost: async () => ['93.184.216.34'], launchBrowser: browser.launchBrowser },
    ...(onClosed ? { onClosed } : {}),
  })

/** Lets everything run that waits for no gate. */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 20; i += 1) await new Promise(resolve => setImmediate(resolve))
}
const mockTime = (t: TestContext) => t.mock.timers.enable({ apis: ['setTimeout'] })

test('time runs out while the first page loads: the start hands over an expired, closed capture', async t => {
  mockTime(t)
  const browser = scripted()
  const load = (browser.gates.load = Promise.withResolvers<void>())
  const closed: string[] = []
  const starting = start(browser, (_id, state) => closed.push(state))
  await settle()
  t.mock.timers.tick(TTL_MS)
  await settle()
  assert.deepEqual(closed, ['expired'])
  assert.equal(browser.times('close browser'), 1)
  load.reject(new Error('page closed'))

  const capture = await starting
  assert.equal(capture.state, 'expired')
  assert.equal(capture.lastError(), `Failed to load ${APP}/: page closed`)
  assert.equal(capture.currentUrl(), `${APP}/`)
  await assert.rejects(capture.completeCapture(), /no longer active \(expired\)/)
  await capture.dispose()
  assert.deepEqual(closed, ['expired'])
  assert.equal(browser.times('close browser'), 1)
})

for (const by of ['time', 'the operator'] as const)
  test(`${by} ends a capture whose session is being read: it stays completed and is closed once`, async t => {
    mockTime(t)
    const browser = scripted()
    const closed: string[] = []
    const capture = await start(browser, (_id, state) => closed.push(state))
    const events: CaptureStreamEvent[] = []
    capture.subscribe(event => events.push(event))
    events.length = 0
    const storage = (browser.gates.storage = Promise.withResolvers<void>())
    const completing = capture.completeCapture()
    await settle()
    assert.equal(capture.state, 'completed')
    assert.deepEqual(closed, [])
    await assert.rejects(capture.completeCapture(), /no longer active \(completed\)/)

    if (by === 'time') t.mock.timers.tick(TTL_MS)
    else await capture.cancelCapture()
    await settle()
    const reason = by === 'time' ? TIMED_OUT : CANCELED
    assert.deepEqual(events, [{ type: 'status', state: 'completed', reason }])
    assert.deepEqual(closed, ['completed'])
    assert.equal(browser.times('close browser'), 1)

    storage.resolve()
    assert.equal((await completing).targetOrigin, APP)
    assert.equal(capture.captureMetadata().verifyOrigin, APP)
    assert.equal(capture.captureMetadata(), capture.captureMetadata())
    assert.equal(capture.needsSecondSignIn(), null)
    assert.equal(events.length, 1)
    assert.deepEqual(closed, ['completed'])
    assert.equal(browser.times('close browser'), 1)
  })

test('a session that could not be read leaves a completed, closed capture that still names its address', async () => {
  const browser = scripted()
  const capture = await start(browser)
  const storage = (browser.gates.storage = Promise.withResolvers<void>())
  const completing = capture.completeCapture()
  storage.reject(new Error('storage lost'))
  await assert.rejects(completing, /storage lost/)
  assert.equal(capture.state, 'completed')
  assert.equal(browser.times('close browser'), 1)
  assert.equal(capture.captureMetadata().verifyPath, '/')
  assert.notEqual(capture.captureMetadata(), capture.captureMetadata())
})

test('a navigation that ends while the session is read is still told, and is where the capture ended', async () => {
  const browser = scripted()
  const capture = await start(browser)
  const events: CaptureStreamEvent[] = []
  capture.subscribe(event => events.push(event))
  events.length = 0
  const load = (browser.gates.load = Promise.withResolvers<void>())
  const storage = (browser.gates.storage = Promise.withResolvers<void>())
  const navigating = capture.navigate(`${APP}/home`)
  const completing = capture.completeCapture()
  load.resolve()
  assert.deepEqual(await navigating, { url: `${APP}/home` })
  assert.deepEqual(events, [
    { type: 'error', message: '' },
    { type: 'url', url: `${APP}/home` },
  ])
  // What the page does by itself no longer counts.
  browser.wentTo(`${APP}/later`)
  browser.sendsFrame('late')
  assert.equal(events.length, 2)
  storage.resolve()
  await completing
  assert.equal(capture.captureMetadata().verifyPath, '/home')
  assert.equal(capture.latestFrame(), null)
})

for (const ends of ['loads', 'fails'] as const)
  test(`a navigation that ${ends} after the operator canceled changes what the capture last showed, and tells nobody`, async () => {
    const browser = scripted()
    const capture = await start(browser)
    browser.sendsFrame('seen')
    const events: CaptureStreamEvent[] = []
    capture.subscribe(event => events.push(event))
    events.length = 0
    const load = (browser.gates.load = Promise.withResolvers<void>())
    const navigating = capture.navigate(`${APP}/home`)
    await capture.cancelCapture()
    assert.deepEqual(events, [{ type: 'status', state: 'canceled', reason: CANCELED }])
    if (ends === 'loads') {
      load.resolve()
      await navigating
    } else {
      load.reject(new Error('page closed'))
      await assert.rejects(navigating, /page closed/)
    }
    const failed = `Failed to load ${APP}/home: page closed`
    assert.equal(capture.currentUrl(), ends === 'loads' ? `${APP}/home` : `${APP}/`)
    assert.equal(capture.lastError(), ends === 'loads' ? null : failed)
    assert.equal(events.length, 1)

    browser.wentTo(`${APP}/later`)
    browser.sendsFrame('late')
    assert.notEqual(capture.currentUrl(), `${APP}/later`)
    assert.equal(capture.latestFrame()?.data, 'seen')
    const late: CaptureStreamEvent[] = []
    capture.subscribe(event => late.push(event))
    assert.deepEqual(late, [{ type: 'status', state: 'canceled' }])
  })

test('whoever closes a capture that is being closed waits for the same close', async () => {
  const browser = scripted()
  const closed: string[] = []
  const capture = await start(browser, (_id, state) => closed.push(state))
  const close = (browser.gates.close = Promise.withResolvers<void>())
  const ended: string[] = []
  const both = Promise.all([
    capture.cancelCapture().then(() => ended.push('canceled')),
    capture.dispose().then(() => ended.push('disposed')),
  ])
  await settle()
  assert.deepEqual(ended, [])
  assert.deepEqual(closed, ['canceled'])
  close.resolve()
  await both
  assert.equal(browser.times('Page.stopScreencast'), 1)
  assert.equal(browser.times('close browser'), 1)
})

test('an owner that closes the capture as it is told of the end is told again, and the browser closes once', async () => {
  const browser = scripted()
  const closed: string[] = []
  let again: Promise<void> | undefined
  const capture = await start(browser, (_id, state) => {
    closed.push(state)
    again ??= closed.length === 1 ? capture.dispose() : undefined
  })
  await capture.cancelCapture()
  await again
  assert.deepEqual(closed, ['canceled', 'canceled'])
  assert.equal(browser.times('Page.stopScreencast'), 2)
  assert.equal(browser.times('close browser'), 1)
})

test('an owner that fails when told of the end leaves the browser open until the capture is closed again', async () => {
  const browser = scripted()
  const closed: string[] = []
  const capture = await start(browser, (_id, state) => {
    if (closed.push(state) === 1) throw new Error('owner failed')
  })
  await assert.rejects(capture.cancelCapture(), /owner failed/)
  assert.equal(capture.state, 'canceled')
  assert.equal(browser.times('close browser'), 0)
  await capture.dispose()
  assert.deepEqual(closed, ['canceled', 'canceled'])
  assert.equal(browser.times('close browser'), 1)
})
