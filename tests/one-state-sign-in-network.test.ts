/**
 * What a request that the browser dropped means (`sign-in-network-change.ts`), in each order of the drop, the sending of the
 * password and the next browser of the sign-in. The browser's events are told by hand: their order is what is under test.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AuthBrowserContext } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { SignInNetwork } from '../src/server/boundary/auth/sign-in-network-change.ts'

const PASSWORD = 'typed-password'

function signIn() {
  const did = { nothing: true }
  const network = new SignInNetwork(
    () => did.nothing,
    () => [PASSWORD],
  )
  /** The next browser of the sign-in, which tells what its page asks for and loses. */
  const open = () => {
    const listeners = new Map<string, (request: unknown) => void>()
    const context = {
      on: (event: string, listener: (request: unknown) => void) =>
        void listeners.set(event, listener),
    } as unknown as AuthBrowserContext
    network.attach(context, () => undefined)
    return {
      asks: (body = '') => {
        const request = {
          failure: () => ({ errorText: 'net::ERR_NETWORK_CHANGED' }),
          resourceType: () => 'fetch',
          postDataBuffer: () => Buffer.from(body),
          headers: () => ({ 'content-type': 'application/json' }),
        }
        listeners.get('request')?.(request)
        return request
      },
      loses: (request: unknown) => listeners.get('requestfailed')?.(request),
    }
  }
  return { network, open, did }
}
const WITH_PASSWORD = JSON.stringify({ password: PASSWORD })

/** Whether each promise has resolved by now. */
async function resolved(...promises: readonly Promise<void>[]): Promise<readonly boolean[]> {
  const seen = promises.map(() => false)
  promises.forEach((promise, i) => void promise.then(() => (seen[i] = true)))
  await new Promise(done => setImmediate(done))
  return seen
}

test('who waits since before a browser that lost nothing hears of what the next one loses', async () => {
  const { network, open } = signIn()
  const beforeAny = network.pageLost()
  open()
  const atFirst = network.pageLost()
  const second = open()
  assert.deepEqual(await resolved(beforeAny, atFirst), [false, false])
  second.loses(second.asks())
  assert.deepEqual(await resolved(beforeAny, atFirst), [true, true])
})

test('who waits for the next browser does not hear of what the one before it lost', async () => {
  const { network, open } = signIn()
  const first = open()
  const atFirst = network.pageLost()
  first.loses(first.asks())
  const second = open()
  const atSecond = network.pageLost()
  assert.deepEqual(await resolved(atFirst, atSecond), [true, false])
  second.loses(second.asks())
  assert.deepEqual(await resolved(atSecond), [true])
})

test('who waited for a browser whose loss could not be made good hears nothing of the next one', async () => {
  const { network, open, did } = signIn()
  did.nothing = false
  const first = open()
  const atFirst = network.pageLost()
  first.loses(first.asks())
  assert.deepEqual([network.dropped(), network.opensAgain()], [true, false])
  const second = open()
  did.nothing = true
  second.loses(second.asks())
  assert.deepEqual(await resolved(atFirst, network.pageLost()), [false, true])
})

test('a drop counts as before the password by when its request was made, and stays that', () => {
  const { network, open } = signIn()
  const browser = open()
  const early = browser.asks()
  const password = browser.asks(WITH_PASSWORD)
  const late = browser.asks()
  const state = () => [network.dropped(), network.droppedBeforeSecret()]
  browser.loses(password)
  assert.deepEqual(state(), [true, false])
  browser.loses(late)
  assert.deepEqual(state(), [true, false])
  browser.loses(early)
  assert.deepEqual(state(), [true, true])
  browser.loses(late)
  assert.deepEqual(state(), [true, true])
})

test('a request made after a drop and after the password is one after the password', () => {
  const { network, open } = signIn()
  const browser = open()
  browser.loses(browser.asks(WITH_PASSWORD))
  browser.loses(browser.asks())
  assert.deepEqual([network.dropped(), network.droppedBeforeSecret()], [true, false])
})

test('the password that one browser sent, however late it is told, is not sent in the next one', () => {
  const { network, open } = signIn()
  const first = open()
  first.asks(WITH_PASSWORD)
  const second = open()
  first.asks(WITH_PASSWORD)
  second.loses(second.asks())
  assert.equal(network.droppedBeforeSecret(), true)
})

test('the browser that is about to be replaced still tells its drops, and still sent the password', async () => {
  const { network, open } = signIn()
  let browser = open()
  let opened = 0
  const seen: unknown[] = []
  const waiting: Promise<void>[] = []
  await network.whileItHolds(
    async () => {
      opened += 1
      if (opened === 1) browser.loses(browser.asks(WITH_PASSWORD))
      if (opened === 2) {
        // Not attached again: the browser before is closing, and the next one never opened.
        seen.push(network.dropped())
        waiting.push(network.pageLost())
        browser.loses(browser.asks())
        seen.push(network.dropped(), network.droppedBeforeSecret())
        throw new Error('no browser')
      }
      if (opened === 3) browser = open()
    },
    () => undefined,
  )
  assert.deepEqual([opened, seen], [3, [false, true, false]])
  assert.deepEqual(await resolved(...waiting, network.pageLost()), [true, false])
})
