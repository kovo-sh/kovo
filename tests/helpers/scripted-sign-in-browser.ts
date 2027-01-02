/**
 * A sign-in page fake that sends real HTTP requests the way the app's own script would (no Chromium): submitting the form
 * posts the typed email and password to `/auth/sign_in` as JSON, then runs the app's `PageScript`. With `oneTimeCode` the
 * page asks for a code first and posts it to `/auth/code`; `segmented` splits its field into six one-character boxes. A
 * `formless` page has no `<form>`: Enter does nothing there, and only its one untyped button submits.
 */
import assert from 'node:assert/strict'
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../../src/server/boundary/auth/auth-browser-driver.ts'
import {
  PersonaAuthManager,
  type PersonaAuthManagerOptions,
} from '../../src/server/boundary/auth/persona-auth.ts'
import { LOGIN_AFFORDANCES } from '../../src/server/boundary/auth/login-affordances.ts'
import type { PlaywrightStorageState } from '../../src/server/boundary/custody/vault-types.ts'
import type { SignInTimers } from '../../src/server/boundary/auth/sign-in-page-activity.ts'
import { SIGN_IN_STEP_BUDGET } from '../../src/server/core/budgets/run-safety-budgets-auth.ts'
import { fakeRoleButtons } from './fake-sign-in-page.ts'
import { evaluateFieldOf, inFormField, type FakeField } from './auth-browser-driver-fake.ts'
import { virtualHostRuntime } from './virtual-host-runtime.ts'

/** Where a page signs in with a password at Firebase. */
export const FIREBASE_SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=AIza${'Ab1_-'.repeat(7)}`

/** One request of the app's script; `path` may be another origin's absolute URL. */
export type Send = (
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string,
) => Promise<{ res: Response; body: string }>

const FORMLESS_BUTTON = LOGIN_AFFORDANCES.formlessSubmitControls.at(-1)

/** What an app's own script does once its sign-in answered, and the cookies the browser then holds. */
export interface PageScript {
  readonly signedIn: (send: Send, answer: { res: Response; body: string }) => Promise<unknown>
  readonly cookies: Cookies | (() => Cookies)
  /** What the browser's first opening of the sign-in page is answered with; without it the page just opens. */
  readonly opened?: () => Answer | null
  readonly oneTimeCode?: true | 'segmented'
  readonly formless?: true
  /** The page signs in at the lab's Firebase first, through Kovo's own router (`scripted-firebase-service.ts`). */
  readonly asksFirebase?: true
  /** What each origin's web storage holds once signed in (none when absent). */
  readonly storage?: PlaywrightStorageState['origins'] | (() => PlaywrightStorageState['origins'])
  /** For a page that stays open after the sign-in. */
  readonly staysOpen?: {
    /** Kovo opened the page's own address again; what it was answered with. `unanswered`: the address that gave no answer. */
    readonly openedAgain: () => Answer | { readonly unanswered: string }
    readonly closed: () => void
    /** Called once, with what tells the browser of an answer to a request of the page, and of a request without one. */
    readonly answers?: (
      tell: (url: string, answer: Answer) => void,
      lose: (url: string, errorText: string) => void,
    ) => void
  }
}

type Cookies = ReadonlyArray<{ name: string; value: string }>
interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
}
const now = <T extends object>(held: T | (() => T)): T =>
  typeof held === 'function' ? held() : held

/** A sign-in page over real HTTP: submitting the password form runs the app's script (sign in, then its API calls). */
export function scriptedSignInBrowser(
  origin: string,
  /** A function gives each browser a script of its own. */
  scripts: PageScript | (() => PageScript),
): () => Promise<AuthBrowserDriver> {
  return async () => {
    const script = now(scripts)
    const contextListeners: Array<(value: unknown) => void> = []
    const failedListeners: Array<(value: unknown) => void> = []
    const listeners: Array<(value: unknown) => void> = []
    const requestListeners: Array<(value: unknown) => void> = []
    const filled = new Map<string, string>()
    /** A box keeps one character of what is put into it, and a key typed into it moves the focus to the next one. */
    let boxes = ['9', '', '', '', '', '']
    const segmented = script.oneTimeCode === 'segmented'
    const typeKeys = (text: string) => {
      if (!segmented) return void filled.set('code', (filled.get('code') ?? '') + text)
      let focus = 0
      for (const key of text) {
        // `maxlength="1"`: a full box takes no key.
        if (boxes[focus] === '') boxes[focus] = key
        focus = Math.min(focus + 1, boxes.length - 1)
      }
    }
    let signedIn = false
    let asksCode = false
    let router: ((route: any) => Promise<void>) | null = null
    const askFirebase = async (typed: object) => {
      const body = Buffer.from(JSON.stringify({ ...typed, returnSecureToken: true }))
      const headers = { origin, 'content-type': 'application/json' }
      const request = {
        ...{ url: () => FIREBASE_SIGN_IN, method: () => 'POST', resourceType: () => 'fetch' },
        ...{ headers: () => headers, postDataBuffer: () => body, frame: () => null },
        isNavigationRequest: () => false,
      }
      const ended = Promise.withResolvers<number | string>()
      await router?.({
        request: () => request,
        fulfill: async ({ status }: { status: number }) => ended.resolve(status),
        abort: async (code: string) => ended.resolve(code),
      })
      assert.equal(await ended.promise, 200, 'the sign-in service of the lab')
    }
    const send: Send = async (method, path, headers, body) => {
      const url = new URL(path, origin).href
      const request = {
        ...{ url: () => url, method: () => method, resourceType: () => 'fetch' },
        ...{ headers: () => headers, allHeaders: async () => headers },
        ...{ postData: () => body ?? null, isNavigationRequest: () => false, frame: () => null },
      }
      for (const listener of requestListeners) listener(request)
      const res = await fetch(url, { method, headers, ...(body ? { body } : {}) })
      const text = await res.text()
      const respHeaders = Object.fromEntries(res.headers)
      const response = {
        ...{ url: () => url, status: () => res.status, request: () => request },
        ...{ headers: () => respHeaders, allHeaders: async () => respHeaders },
        ...{ text: async () => text, frame: () => null },
      }
      for (const listener of listeners) listener(response)
      return { res, body: text }
    }
    const submit = async () => {
      const typed = asksCode
        ? { code: segmented ? boxes.join('') : filled.get('code') }
        : { email: filled.get('email'), password: filled.get('password') }
      if (script.asksFirebase && !asksCode) await askFirebase(typed)
      const { res, body } = await send(
        'POST',
        asksCode ? '/auth/code' : '/auth/sign_in',
        { 'content-type': 'application/json', 'x-build': 'b-19Fk3Qz8Wm' },
        JSON.stringify(typed),
      )
      if (!res.ok) return void (boxes = boxes.map(() => ''))
      if (script.oneTimeCode && !asksCode) return void (asksCode = true)
      asksCode = false
      signedIn = true
      await script.signedIn(send, { res, body })
    }
    const locator = (selector: string) => {
      const field = selector.includes('one-time-code')
        ? 'code'
        : selector.includes('type="password"') || selector.includes('current-password')
          ? 'password'
          : selector.includes('email')
            ? 'email'
            : null
      const button = script.formless && selector === FORMLESS_BUTTON
      const shown = () =>
        !signedIn && (button || (field !== null && (field === 'code') === asksCode))
      const self: AuthBrowserLocator & FakeField = {
        count: async () => (shown() ? 1 : 0),
        ...{ first: () => self, and: () => self, filter: () => self },
        isVisible: async () => shown(),
        waitFor: async ({ state }) => {
          if (shown() !== (state === 'visible')) throw new Error(`not ${state}`)
        },
        fill: async value => {
          if (field === 'code' && segmented) boxes[0] = value.slice(0, 1)
          else filled.set(field!, value)
        },
        evaluateAll: evaluateFieldOf(script.formless ? null : {}),
        elementHandle: inFormField.elementHandle,
        pressSequentially: async text => typeKeys(text),
        click: submit,
        press: script.formless ? async () => {} : submit,
      }
      return self
    }
    const stored = () => (signedIn ? now(script.storage ?? []) : [])
    const requestOf = (url: string, navigation: boolean) => {
      const frame = { parentFrame: () => null, page: () => page }
      const request = { url: () => url, method: () => 'POST', frame: () => frame }
      return { ...request, isNavigationRequest: () => navigation }
    }
    const tell = (url: string, { status, headers = {} }: Answer, navigation = false) => {
      const response = {
        request: () => requestOf(url, navigation),
        ...{ status: () => status, headers: () => headers },
      }
      for (const listener of contextListeners) listener(response)
    }
    const lose = (url: string, errorText: string, navigation = false) => {
      const request = { ...requestOf(url, navigation), failure: () => ({ errorText }) }
      for (const listener of failedListeners) listener(request)
    }
    script.staysOpen?.answers?.(tell, lose)
    /** Chromium shows a page of its own where nobody answered. */
    let atErrorPage = false
    const page: AuthBrowserPage = {
      goto: async url => {
        if (!signedIn) {
          const first = script.opened?.() ?? null
          if (first === null) return null
          const { status, headers = {} } = first
          return { url: () => url, status: () => status, headers: () => headers }
        }
        if (!script.staysOpen) return null
        const answer = script.staysOpen.openedAgain()
        atErrorPage = 'unanswered' in answer
        if (!('unanswered' in answer)) return void tell(url, answer, true)
        const errorText = 'net::ERR_TUNNEL_CONNECTION_FAILED'
        lose(answer.unanswered, errorText, true)
        throw new Error(`page.goto: ${errorText} at ${answer.unanswered}`)
      },
      waitForTimeout: async () => {},
      waitForLoadState: async () => {},
      url: () =>
        atErrorPage ? 'chrome-error://chromewebdata/' : `${origin}/${signedIn ? 'app' : ''}`,
      ...{ locator, getByRole: () => fakeRoleButtons(), mainFrame: () => null, frames: () => [] },
      on: (event, listener) => {
        if (event === 'response') listeners.push(listener)
        if (event === 'request') requestListeners.push(listener)
      },
      // Playwright's own snapshot has no `sessionStorage`: the page is asked for its origin's.
      evaluate: async (): Promise<any> =>
        Object.fromEntries(
          (stored().find(entry => entry.origin === origin)?.sessionStorage ?? []).map(
            ({ name, value }) => [name, value],
          ),
        ),
      close: async () => {},
    }
    // A script may give each browser other cookies: a list is read when the browser opens.
    const jar = script.cookies
    const cookies = () =>
      now(jar).map(cookie => ({
        ...cookie,
        ...{ domain: new URL(origin).hostname, path: '/', expires: -1 },
        ...{ httpOnly: true, secure: false, sameSite: 'Lax' as const },
      }))
    const context: AuthBrowserContext = {
      route: async (_every, handle) => void (router = async route => await handle(route)),
      ...{ addInitScript: async () => {}, routeWebSocket: async () => {} },
      storageState: async () => ({
        cookies: [],
        origins: stored().map(({ sessionStorage: _tabOnly, ...entry }) => entry),
      }),
      on: (event: string, listener: (value: any) => void) => {
        if (event === 'response' && script.staysOpen) contextListeners.push(listener)
        if (event === 'requestfailed' && script.staysOpen) failedListeners.push(listener)
      },
      ...{ newPage: async () => page, cookies: async () => cookies(), close: async () => {} },
    }
    return { newContext: async () => context, close: async () => script.staysOpen?.closed() }
  }
}

/**
 * The real manager over scripted sign-in pages, on virtual time: a page reports no request events, so its quiet window
 * can observe nothing. The clock moves only while no page of this manager has a request under way (two personas may sign
 * in at once), so a script that sends after its click returned still holds the window open.
 */
export class ScriptedSignInManager extends PersonaAuthManager {
  readonly #timers: SignInTimers

  constructor(
    origin: string,
    scripts: PageScript | (() => PageScript),
    options: Omit<PersonaAuthManagerOptions, 'launchBrowser'>,
  ) {
    const clock = virtualHostRuntime()
    let underWay = 0
    let advancing = false
    const advance = async (): Promise<void> => {
      if (advancing) return
      advancing = true
      while (underWay === 0 && clock.pendingTimers() > 0)
        await clock.advance(SIGN_IN_STEP_BUDGET.quietSettleMs)
      advancing = false
    }
    const watched = (script: PageScript): PageScript => ({
      ...script,
      signedIn: (send, answer) =>
        script.signedIn(async (...request) => {
          underWay += 1
          try {
            return await send(...request)
          } finally {
            underWay -= 1
            void advance()
          }
        }, answer),
    })
    super({
      ...options,
      launchBrowser: scriptedSignInBrowser(origin, () => watched(now(scripts))),
    })
    this.#timers = {
      schedule: (ms, fire, liveness) => {
        const timer = clock.schedule(ms, fire, liveness)
        void advance()
        return timer
      },
    }
  }

  protected override signInTimers(): SignInTimers {
    return this.#timers
  }
}
