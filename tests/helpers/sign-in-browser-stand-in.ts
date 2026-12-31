/**
 * The browser of a sign-in, for a test that says itself what the browser does. The real one is an outside program, so a
 * stand-in is fine, but it has every member of its type: it needs no cast, a new member of the type does not compile until it is
 * listed here, and one that the test gave no script throws and says which it is.
 */
import type {
  AuthBrowserContext,
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../../src/server/boundary/auth/auth-browser-driver.ts'

/** The part of a CDP session that a sign-in uses. */
type SignInCdpSession = Awaited<ReturnType<NonNullable<AuthBrowserContext['newCDPSession']>>>

const unscripted = (member: string) => (): never => {
  throw new Error(`The test gave the stand-in browser no script for ${member}.`)
}

export const pageStandIn = (script: Partial<AuthBrowserPage> = {}): Required<AuthBrowserPage> => ({
  goto: unscripted('page.goto'),
  waitForTimeout: unscripted('page.waitForTimeout'),
  waitForLoadState: unscripted('page.waitForLoadState'),
  url: unscripted('page.url'),
  title: unscripted('page.title'),
  locator: unscripted('page.locator'),
  getByRole: unscripted('page.getByRole'),
  keyboard: { press: unscripted('page.keyboard.press') },
  frames: unscripted('page.frames'),
  mainFrame: unscripted('page.mainFrame'),
  on: unscripted('page.on'),
  evaluate: unscripted('page.evaluate'),
  close: unscripted('page.close'),
  ...script,
})

export const contextStandIn = (
  script: Partial<AuthBrowserContext> = {},
): Required<AuthBrowserContext> => ({
  route: unscripted('context.route'),
  addInitScript: unscripted('context.addInitScript'),
  routeWebSocket: unscripted('context.routeWebSocket'),
  newPage: unscripted('context.newPage'),
  browser: unscripted('context.browser'),
  newCDPSession: unscripted('context.newCDPSession'),
  on: unscripted('context.on'),
  cookies: unscripted('context.cookies'),
  storageState: unscripted('context.storageState'),
  close: unscripted('context.close'),
  ...script,
})

/** `first`, `and` and `filter` narrow what is found; unless scripted they give the same locator again. */
export function locatorStandIn(
  script: Partial<AuthBrowserLocator> = {},
): Required<AuthBrowserLocator> {
  const self: Required<AuthBrowserLocator> = {
    count: unscripted('locator.count'),
    first: () => self,
    and: () => self,
    filter: () => self,
    isVisible: unscripted('locator.isVisible'),
    waitFor: unscripted('locator.waitFor'),
    elementHandle: unscripted('locator.elementHandle'),
    evaluateAll: unscripted('locator.evaluateAll'),
    hover: unscripted('locator.hover'),
    ...script,
  }
  return self
}

/** `send` gives the answer of a CDP method; its many answer types are Chromium's, and nobody checks a scripted one. */
export function cdpSessionStandIn(script: {
  readonly send?: (method: string, params: unknown) => unknown
  readonly on?: StandInEvents['on']
  readonly detach?: () => Promise<void>
}): SignInCdpSession {
  const { send = unscripted('session.send'), on = unscripted('session.on') } = script
  const session: SignInCdpSession = {
    send: async (method: string, params?: unknown): Promise<any> => send(method, params),
    on: (event: string, listener: Listener): any => {
      on(event, listener)
      return session
    },
    detach: script.detach ?? unscripted('session.detach'),
  }
  return session
}

/** What listens to a browser takes the browser's own objects; a test tells it of as much of one as it scripts. */
type Listener = (told: any) => void

/** The events of a browser that the test is: `on` for the stand-ins, `tell` for the test. */
export function standInEvents() {
  const listeners = new Map<string, Listener[]>()
  return {
    on: (event: string, listener: Listener): void =>
      void listeners.set(event, [...(listeners.get(event) ?? []), listener]),
    tell: (event: string, told?: unknown): void => {
      for (const listener of listeners.get(event) ?? []) listener(told)
    },
  }
}
export type StandInEvents = ReturnType<typeof standInEvents>
