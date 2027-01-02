/**
 * The ONE structural Playwright surface every auth browser is driven through (interactive capture, headless refresh, form
 * login). Real Chromium satisfies it as is. An optional member is one older drivers lack: its caller fails closed.
 */
import type { PlaywrightStorageState } from '../custody/vault-types.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'
import type { SignInResponse } from './sign-in-page-activity.ts'

type LoadState = 'load' | 'domcontentloaded' | 'networkidle'

export interface AuthBrowserCookie {
  name: string
  value: string
  domain: string
  path?: string
  httpOnly?: boolean
  secure?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  /** The top-level site a CHIPS `Partitioned` cookie is keyed to (Chromium); absent for an unpartitioned cookie. */
  partitionKey?: string
  /** Playwright expresses cookie expiry in seconds. */
  expires?: number
}

/** Playwright `ElementHandle`: one element of one document. What is done to it fails once the browser has left that document. */
export interface AuthBrowserElement {
  evaluate<T, A>(fn: (element: Element, arg: A) => T, arg: A): Promise<T>
  waitForElementState(
    state: 'visible' | 'enabled' | 'editable',
    options: { readonly timeout: number },
  ): Promise<void>
  /** Focuses the element, then types key by key into whatever holds the focus. */
  type(text: string, options: { readonly timeout: number }): Promise<void>
  press(key: string, options: PressOptions): Promise<void>
  /** Waits, like a click, until the element is there, still and uncovered, also once the mouse is over it. */
  hover(options: { readonly timeout: number }): Promise<void>
  click(options: PressOptions): Promise<void>
}

/**
 * Unless `noWaitAfter` says otherwise, Playwright's press goes on until the page it opens has begun to arrive, and fails when that
 * takes longer than its `timeout`. Without that wait, a click does not say either that something took it as the mouse arrived.
 */
interface PressOptions {
  readonly timeout: number
  readonly noWaitAfter: boolean
}

export interface AuthBrowserLocator {
  count(): Promise<number>
  first(): AuthBrowserLocator
  /** Playwright `locator.and`: matches of both locators (the submit choice intersects with `getByRole`). */
  and(other: AuthBrowserLocator): AuthBrowserLocator
  /** Playwright `locator.filter({ visible: true })`: only the visible matches. */
  filter(options: { visible: true }): AuthBrowserLocator
  isVisible?(options?: { timeout?: number }): Promise<boolean>
  /** Playwright `locator.waitFor`: resolves once the first match reaches `state`, rejects on `timeout`. */
  waitFor(options: {
    state: 'attached' | 'detached' | 'visible' | 'hidden'
    timeout: number
  }): Promise<void>
  /** Playwright `locator.elementHandle`: waits until there is a match on the page, whichever page that is by then. */
  elementHandle(options: { readonly timeout: number }): Promise<AuthBrowserElement>
  /** Playwright `locator.evaluateAll`: runs in the page over the current matches, without waiting for one. */
  evaluateAll<T>(fn: (elements: Element[]) => T): Promise<T>
  /** Playwright `locator.hover`: waits, like a click, until the control is there, still and uncovered. */
  hover?(options?: { timeout?: number }): Promise<void>
}

export interface AuthBrowserPage {
  goto(url: string, options?: { waitUntil?: LoadState; timeout?: number }): Promise<unknown>
  /** Only a bounded poll of a page condition may use it (`provider-control.ts`), never a fixed settle. */
  waitForTimeout(ms: number): Promise<void>
  waitForLoadState?(state: LoadState, options?: { timeout?: number }): Promise<void>
  url(): string
  title?(): Promise<string>
  locator(selector: string): AuthBrowserLocator
  /** Playwright `page.getByRole`: accessible, non-hidden buttons (the sign-in submit choice). */
  getByRole(role: 'button', options: { disabled: false }): AuthBrowserLocator
  /** Playwright `page.keyboard`: a key for whatever holds the focus (Escape, for a window over the form). */
  keyboard?: { press(key: string): Promise<void> }
  frames?(): Array<{ url(): string }>
  mainFrame?(): unknown
  /** Playwright page events: the auth wire observer records `response` custody exchanges through it. */
  on?(event: string, listener: (...args: unknown[]) => void): void
  evaluate<T>(fn: () => T | Promise<T>): Promise<T>
  close(): Promise<void>
}

export interface AuthBrowserRoute {
  request(): {
    url(): string
    method?(): string
    resourceType?(): string
    headers?(): Record<string, string>
    postDataBuffer?(): Buffer | null
    isNavigationRequest?(): boolean
    /** Playwright `request.frame()`: throws while the navigating page has no frame yet. */
    frame?(): { parentFrame(): unknown; page?(): unknown }
    allHeaders?(): Promise<Record<string, string>>
    /** Playwright `request.failure()`: why a request that failed did, or null. */
    failure?(): { readonly errorText: string } | null
  }
  abort(errorCode?: string): Promise<void>
  continue(): Promise<void>
  fulfill?(options: {
    status?: number
    contentType?: string
    headers?: Record<string, string>
    body?: string | Buffer
  }): Promise<void>
}

export interface AuthBrowserWebSocketRoute {
  url(): string
  close(options?: { code?: number; reason?: string }): Promise<void> | void
  connectToServer?(): Promise<void> | void
}

export interface AuthBrowserContext {
  route(url: string, handler: (route: AuthBrowserRoute) => Promise<void> | void): Promise<void>
  addInitScript?(script: string): Promise<void>
  routeWebSocket?(
    url: string,
    handler: (ws: AuthBrowserWebSocketRoute) => Promise<void> | void,
  ): Promise<void>
  newPage(): Promise<AuthBrowserPage>
  /** The browser-wide and the page's own CDP sessions the sign-in gate judges writes by (`sign-in-cdp-gate.ts`). */
  browser?(): {
    newBrowserCDPSession(): Promise<Pick<PlaywrightCdpSession, 'send' | 'on' | 'detach'>>
  } | null
  newCDPSession?(
    page: AuthBrowserPage,
  ): Promise<Pick<PlaywrightCdpSession, 'send' | 'on' | 'detach'>>
  /** Playwright context events: how the driver knows what its page is still doing (`sign-in-page-activity.ts`). */
  on?: {
    (
      event: 'request' | 'requestfinished' | 'requestfailed',
      listener: (request: ReturnType<AuthBrowserRoute['request']>) => void,
    ): void
    (event: 'response', listener: (response: SignInResponse) => void): void
    (event: 'console', listener: (message: { text(): string }) => void): void
  }
  cookies(urls?: string | string[]): Promise<AuthBrowserCookie[]>
  storageState(options?: { indexedDB: boolean }): Promise<PlaywrightStorageState>
  close(): Promise<void>
}

/** A launched browser. */
export interface AuthBrowserDriver {
  newContext(options?: Record<string, unknown>): Promise<AuthBrowserContext>
  close(): Promise<void>
}
