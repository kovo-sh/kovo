/**
 * A sign-in page fake that sends real HTTP requests the way the app's own script would (no Chromium): submitting the form
 * posts the typed email and password to `/auth/sign_in` as JSON, then runs the app's `PageScript`. With `oneTimeCode` the
 * page asks for a code first and posts it to `/auth/code`; `segmented` splits its field into six one-character boxes. A
 * `formless` page has no `<form>`: Enter does nothing there, and only its one untyped button submits.
 */
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import {
  PersonaAuthManager,
  type PersonaAuthManagerOptions,
} from '../../src/server/boundary/auth/persona-auth.ts'
import { LOGIN_AFFORDANCES } from '../../src/server/boundary/auth/login-affordances.ts'
import type { PlaywrightStorageState } from '../../src/server/boundary/custody/vault-types.ts'
import type { SignInTimers } from '../../src/server/boundary/auth/sign-in-page-activity.ts'
import { SIGN_IN_STEP_BUDGET } from '../../src/server/core/budgets/run-safety-budgets-auth.ts'
import { fakeRoleButtons } from './fake-sign-in-page.ts'
import { evaluateFieldOf } from './auth-browser-driver-fake.ts'
import { virtualHostRuntime } from './virtual-host-runtime.ts'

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
  readonly cookies: ReadonlyArray<{ name: string; value: string }>
  readonly oneTimeCode?: true | 'segmented'
  readonly formless?: true
  /** What each origin's web storage holds once signed in (none when absent). */
  readonly storage?: PlaywrightStorageState['origins']
}

/** A sign-in page over real HTTP: submitting the password form runs the app's script (sign in, then its API calls). */
export function scriptedSignInBrowser(
  origin: string,
  script: PageScript,
): () => Promise<AuthBrowserDriver> {
  return async () => {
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
      const self = {
        count: async () => (shown() ? 1 : 0),
        ...{ first: () => self, and: () => self, filter: () => self },
        isVisible: async () => shown(),
        waitFor: async ({ state }: { state: string }) => {
          if (shown() !== (state === 'visible')) throw new Error(`not ${state}`)
        },
        fill: async (value: string) => {
          if (field === 'code' && segmented) boxes[0] = value.slice(0, 1)
          else filled.set(field!, value)
        },
        evaluateAll: evaluateFieldOf(script.formless ? null : {}),
        pressSequentially: async (text: string) => typeKeys(text),
        click: submit,
        press: script.formless ? async () => {} : submit,
      }
      return self
    }
    const stored = () => (signedIn ? (script.storage ?? []) : [])
    const page = {
      goto: async () => null,
      waitForTimeout: async () => {},
      waitForLoadState: async () => {},
      url: () => `${origin}/${signedIn ? 'app' : ''}`,
      ...{ locator, getByRole: () => fakeRoleButtons(), mainFrame: () => null, frames: () => [] },
      on: (event: string, listener: (value: unknown) => void) => {
        if (event === 'response') listeners.push(listener)
        if (event === 'request') requestListeners.push(listener)
      },
      // Playwright's own snapshot has no `sessionStorage`: the page is asked for its origin's.
      evaluate: async () =>
        Object.fromEntries(
          (stored().find(entry => entry.origin === origin)?.sessionStorage ?? []).map(
            ({ name, value }) => [name, value],
          ),
        ),
      close: async () => {},
    }
    const cookies = script.cookies.map(cookie => ({
      ...cookie,
      ...{ domain: new URL(origin).hostname, path: '/', expires: -1 },
      ...{ httpOnly: true, secure: false, sameSite: 'Lax' },
    }))
    const context = {
      ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
      storageState: async () => ({
        cookies: [],
        origins: stored().map(({ sessionStorage: _tabOnly, ...entry }) => entry),
      }),
      ...{ newPage: async () => page, cookies: async () => cookies, close: async () => {} },
    }
    return {
      newContext: async () => context,
      close: async () => {},
    } as unknown as AuthBrowserDriver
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
    script: PageScript,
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
    const watched: PageScript = {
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
    }
    super({ ...options, launchBrowser: scriptedSignInBrowser(origin, watched) })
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
