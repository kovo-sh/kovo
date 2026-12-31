/**
 * Which browser a sign-in has, when two things happen in an unusual order: the network drops a request before or after a write
 * left, in this browser or in one that is closed by now, and the next browser does not open. The pages are scripted; the
 * write judge, the search for the provider's control and the clean-up are the production ones.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AuthBrowserLocator } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  asAuthBrowserDriver,
  browserCdpOf,
  inFormField,
  type AuthBrowserContextFake,
} from './helpers/auth-browser-driver-fake.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { signInAt } from './helpers/form-login-driver.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const APP = 'http://127.0.0.1:9'
const IDP = 'https://idp.example.test'

/** What a page does at one moment of its browser's life. */
interface Page {
  /** It sends a write, which the production judge lets go. */
  readonly write: () => Promise<void>
  /** The browser drops a request because the network of the computer changed. */
  readonly drop: () => void
}
type Act = (page: Page) => Promise<void> | void
interface Browser {
  readonly opens?: Act
  /** Kovo follows the one control of the page. */
  readonly pressed?: Act
  readonly closes?: Act
  readonly launch?: 'fails'
}

/** Signs in through a provider that no control of the page leads to, so the sign-in always fails. The last browser repeats. */
async function signIn(...browsers: readonly [Browser, ...Browser[]]) {
  const log: string[] = []
  let launched = 0
  const launchBrowser = async () => {
    const nr = ++launched
    const script = browsers[nr - 1] ?? {}
    log.push(`launch ${nr}`)
    if (script.launch === 'fails') throw new Error('no browser to be had')
    const dropped: ((request: unknown) => void)[] = []
    const paused: ((hop: unknown) => void)[] = []
    let writes = 0
    let left = Promise.withResolvers<void>()
    const page: Page = {
      write: async () => {
        left = Promise.withResolvers<void>()
        const request = { url: `${APP}/api/state`, method: 'POST', headers: { origin: APP } }
        const hop = { requestId: `write-${++writes}`, resourceType: 'Fetch', request }
        for (const listener of paused) listener(hop)
        await left.promise
        log.push(`write ${nr}`)
      },
      drop: () => {
        log.push(`drop ${nr}`)
        const request = {
          ...{ url: () => `${APP}/form.js`, method: () => 'GET', resourceType: () => 'script' },
          ...{ failure: () => ({ errorText: 'net::ERR_NETWORK_CHANGED' }), frame: () => null },
          ...{ isNavigationRequest: () => false, headers: () => ({}) },
        }
        for (const listener of dropped) listener(request)
      },
    }
    const locator = (selector: string): AuthBrowserLocator => {
      const self = {
        ...inFormField,
        ...{ first: () => self, and: () => self, filter: () => self },
        count: async () =>
          selector.includes('button:enabled') && !selector.endsWith('=1') ? 1 : 0,
        waitFor: async () => {},
        click: async () => await script.pressed?.(page),
      }
      return self as unknown as AuthBrowserLocator
    }
    const context: AuthBrowserContextFake = {
      ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
      on: ((event: string, listener: (value: unknown) => void) => {
        if (event === 'requestfailed') dropped.push(listener)
      }) as AuthBrowserContextFake['on'],
      browser: browserCdpOf({
        send: method => {
          if (method === 'Fetch.continueRequest') left.resolve()
          if (method === 'Fetch.failRequest') left.reject(new Error('the write was refused'))
        },
        listen: (event, listener) => {
          if (event === 'Fetch.requestPaused') paused.push(listener as (hop: unknown) => void)
        },
      }),
      newCDPSession: async () =>
        ({ on: () => {}, send: async () => ({ targetInfo: { targetId: 'main' } }) }) as never,
      ...{ storageState: async () => ({ cookies: [], origins: [] }), cookies: async () => [] },
      newPage: async () => ({
        goto: async () => {
          await script.opens?.(page)
          return { status: () => 200, headers: () => ({}), text: async () => '' }
        },
        waitForTimeout: async ms => await new Promise(done => setTimeout(done, ms)),
        waitForLoadState: async () => {},
        url: () => `${APP}/login`,
        ...{ locator, getByRole: fakeRoleButtons, frames: () => [] },
        evaluate: async <T>() => [] as T,
        close: async () => await script.closes?.(page),
      }),
      close: async () => {},
    }
    return asAuthBrowserDriver({
      newContext: async () => context,
      close: async () => void log.push(`close ${nr}`),
    })
  }
  const error = await signInAt(APP, {
    ...{ provider: 'sso', idpOrigins: [IDP], timeoutMs: 300, launchBrowser },
  })
  return { log, error }
}

const drop: Act = page => page.drop()
const write: Act = page => page.write()

test('a drop with no write before it: the page is opened again, once the first browser is closed', async () => {
  const { log } = await signIn({ opens: drop }, { pressed: write }, {})
  assert.deepEqual(log, [
    ...['launch 1', 'drop 1', 'close 1'],
    ...['launch 2', 'write 2', 'close 2', 'launch 3', 'close 3'],
  ])
})

test('a write and then the drop, in one browser: the sign-in does not start again', async () => {
  const { log } = await signIn({
    opens: async page => {
      await page.write()
      page.drop()
    },
  })
  // The second browser is the one that the search opens after each control.
  assert.deepEqual(log, ['launch 1', 'write 1', 'drop 1', 'close 1', 'launch 2', 'close 2'])
})

test('a drop after a write that left in a browser closed by now: nothing is opened again', async () => {
  const { log, error } = await signIn({ pressed: write }, { opens: drop })
  assert.deepEqual(log, ['launch 1', 'write 1', 'close 1', 'launch 2', 'drop 2', 'close 2'])
  assert.ok(error instanceof PersonaAuthError, String(error))
  assert.equal(error.observation?.cause.kind, 'network_changed', error.message)
})

test('a drop after a browser that wrote nothing: the sign-in starts again', async () => {
  const { log } = await signIn({}, { opens: drop }, {})
  const again = ['launch 2', 'drop 2', 'close 2', 'launch 3', 'close 3', 'launch 4', 'close 4']
  assert.deepEqual(log, ['launch 1', 'close 1', ...again])
})

test('a write that leaves only while its browser closes does not count for the next one', async () => {
  const { log } = await signIn({ closes: write }, { opens: drop }, {})
  const again = ['launch 2', 'drop 2', 'close 2', 'launch 3', 'close 3', 'launch 4', 'close 4']
  assert.deepEqual(log, ['launch 1', 'write 1', 'close 1', ...again])
})

test('a next browser that does not open: the failure tells what the closed one saw', async () => {
  const { log, error } = await signIn({}, { launch: 'fails' })
  assert.deepEqual(log, ['launch 1', 'close 1', 'launch 2'])
  assert.ok(error instanceof PersonaAuthError, String(error))
  assert.match(error.message, /no browser to be had/)
  assert.equal(error.observation?.url, `${APP}/login`)
})

test('a first browser that does not open: there is no page to tell of', async () => {
  const { log, error } = await signIn({ launch: 'fails' })
  assert.deepEqual(log, ['launch 1'])
  assert.ok(error instanceof Error && !(error instanceof PersonaAuthError))
  assert.equal(error.message, 'no browser to be had')
})
