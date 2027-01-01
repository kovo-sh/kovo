/**
 * The one way a test hands a scripted browser to an auth flow: it scripts the members that flow drives, and a member it
 * leaves out fails the flow that reaches for it. `on` on a context fake is what `SignInPageActivity` listens to; without
 * it no request is ever under way and the quiet window alone settles the page.
 */
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserElement,
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../../src/server/boundary/auth/auth-browser-driver.ts'
import type { CaptureCdpSession } from '../../src/server/boundary/auth/browser-session-auth-capture-input.ts'
import { cdpSessionStandIn, type StandInEvents } from './sign-in-browser-stand-in.ts'

export type AuthBrowserPageFake = Partial<AuthBrowserPage>

export type AuthBrowserContextFake = Partial<
  Omit<AuthBrowserContext, 'newPage' | 'newCDPSession'>
> & {
  newPage(): Promise<AuthBrowserPageFake>
  newCDPSession?(): Promise<CaptureCdpSession>
}

export interface AuthBrowserDriverFake {
  newContext(options?: Record<string, unknown>): Promise<AuthBrowserContextFake>
  close(): Promise<void>
}

export const asAuthBrowserDriver = (fake: AuthBrowserDriverFake): AuthBrowserDriver =>
  fake as unknown as AuthBrowserDriver

/** `context.browser` of a fake: its CDP session answers through `send`, and hands what listens on it to `listen`. */
export const browserCdpOf =
  (script: {
    send: (method: string, params: unknown) => void
    listen: StandInEvents['on']
  }): NonNullable<AuthBrowserContext['browser']> =>
  () => ({
    newBrowserCDPSession: async () =>
      cdpSessionStandIn({ send: script.send, on: script.listen, detach: async () => {} }),
  })

/** The CDP of a fake that pauses no request; an unattended browser session opens no page without one. */
export const idleBrowserCdp = browserCdpOf({ send: () => {}, listen: () => {} })

/** `locator.evaluateAll` of a fake's one input: only its form owner is scripted, no button is off and nothing lies over it. */
export const evaluateFieldOf =
  (form: object | null): AuthBrowserLocator['evaluateAll'] =>
  async fn => {
    const owner = form && { elements: [], getAttribute: () => null, ...form }
    return fn([
      {
        form: owner,
        ...{ parentElement: null, querySelectorAll: () => [] },
        ...{ checkVisibility: () => true, getRootNode: () => ({ querySelectorAll: () => [] }) },
        scrollIntoView: () => {},
        getBoundingClientRect: () => ({ x: 0, y: 0, width: 10, height: 10 }),
        ownerDocument: {
          elementFromPoint: () => null,
          querySelectorAll: () => (owner === null ? [] : [owner]),
          defaultView: {
            getComputedStyle: () => ({ display: 'block', visibility: 'visible' }),
            // Nothing presses here: the fake's own `click` and `press` submit.
            addEventListener: () => {},
          },
        },
      },
    ] as unknown as Element[])
  }

/** What a fake says happens to its one input or control, whatever document that is in. */
export interface FakeField {
  fill?(value: string): Promise<unknown>
  pressSequentially?(text: string): Promise<unknown>
  click?(options: { timeout: number }): Promise<unknown>
  press?(key: string): Promise<unknown>
}

/** `locator.elementHandle` of a fake: the text that the driver puts into the element in the page is the fake's `fill`. */
export const elementOf = (field: FakeField): AuthBrowserElement => ({
  evaluate: async <T, A>(_fn: (element: Element, arg: A) => T, arg: A): Promise<T> => {
    if (typeof arg !== 'string') return true as T
    await field.fill?.(arg)
    return 'typed' as T
  },
  waitForElementState: async () => {},
  type: async text => void (await field.pressSequentially?.(text)),
  press: async key => void (await field.press?.(key)),
  hover: async () => {},
  click: async options => void (await field.click?.(options)),
})

/** What a fake input inside a `<form>` answers besides its script; one that asks for a code types it itself. */
export const inFormField = {
  evaluateAll: evaluateFieldOf({}),
  async elementHandle(this: FakeField): Promise<AuthBrowserElement> {
    return elementOf(this)
  },
  pressSequentially: async (_text: string): Promise<void> => {
    throw new Error('this page asks for no one-time code')
  },
}
