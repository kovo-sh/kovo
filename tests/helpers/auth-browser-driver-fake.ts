/**
 * The one way a test hands a scripted browser to an auth flow: it scripts the members that flow drives, and a member it
 * leaves out fails the flow that reaches for it. `on` on a context fake is what `SignInPageActivity` listens to; without
 * it no request is ever under way and the quiet window alone settles the page.
 */
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../../src/server/boundary/auth/auth-browser-driver.ts'
import type { CaptureCdpSession } from '../../src/server/boundary/auth/browser-session-auth-capture-input.ts'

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
          defaultView: { getComputedStyle: () => ({ display: 'block', visibility: 'visible' }) },
        },
      },
    ] as unknown as Element[])
  }

/** What a fake input inside a `<form>` answers besides its script; one that asks for a code types it itself. */
export const inFormField: Pick<AuthBrowserLocator, 'evaluateAll' | 'pressSequentially'> = {
  evaluateAll: evaluateFieldOf({}),
  pressSequentially: async () => {
    throw new Error('this page asks for no one-time code')
  },
}
