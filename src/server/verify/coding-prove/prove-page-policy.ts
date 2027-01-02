/**
 * The ONE default-deny method table of the script-facing live page (`layer: verify`): `KovoPage`, its locators, frames,
 * responses, requests and routes. `prove-playwright-page.ts` builds the runtime objects from it and
 * {@link renderKovoPagePolicyDts} renders the `kovo.d.ts` declarations from it, so a method exists at run time exactly
 * when the types say so. A Playwright method absent from the table does not exist on the page; one listed with `deny`
 * exists only to say why it is refused and what to run instead.
 *
 * Keys: page methods are bare (`goto`), every other receiver is dotted (`locator.fill`, `response.body`,
 * `route.fulfill`). Each section is checked against the real Playwright type (`TableOf`), so a misspelled or
 * removed method is a compile error.
 */
import type {
  PlaywrightFrameLocator,
  PlaywrightLivePage,
  PlaywrightLiveRoute,
  PlaywrightLocator,
  PlaywrightRequest,
  PlaywrightResponse,
} from '../../boundary/browser/launch.ts'

/** How the wrapper decodes one positional argument (script value in, host value out). */
export type PageArgKind =
  | 'url'
  | 'timeout'
  | 'files'
  | 'locator'
  | 'event'
  | 'navigation'
  | 'click'
  | 'waitFor'
  | 'selector'
  | 'text'
  | 'textOptions'
  | 'role'
  | 'roleOptions'
  | 'index'
  | 'key'
  | 'value'
  | 'values'
  | 'name'
  | 'loadState'
  | 'responseMatcher'
  | 'requestMatcher'

/** How the wrapper projects a result back to the script; `mask` hides host secrets and minted plaintext in all text. */
export type PageOutKind =
  | 'mask'
  | 'response'
  | 'request'
  | 'locator'
  | 'page'
  | 'void'
  | 'boolean'
  | 'number'

interface AllowedPageMethod {
  readonly args?: readonly PageArgKind[]
  readonly out: PageOutKind
  /** The action joins the arm transcript the kernel binds twins with. */
  readonly transcript?: boolean
  /** TypeScript signature after the method name. */
  readonly dts: string
  readonly doc?: string
  readonly deny?: undefined
}

interface DeniedPageMethod {
  /** Plain-English reason + runnable snippet. */
  readonly deny: string
  /** Playwright's own method is synchronous: the refusal throws at the call instead of rejecting. */
  readonly sync?: boolean
  /** Declared although refused (its rejection has a reason code scripts catch); absent = not in `kovo.d.ts`. */
  readonly dts?: string
  readonly doc?: string
  readonly args?: undefined
  readonly out?: undefined
  readonly transcript?: undefined
}

export type PageMethodPolicy = AllowedPageMethod | DeniedPageMethod

/** `S` when each key is a method of the real Playwright type `T` and each value a policy; else a compile error. */
type TableOf<
  T,
  S extends { readonly [K in keyof S]: K extends keyof T ? PageMethodPolicy : never },
> = S

type AllowedKeys<T> = {
  [K in keyof T]: T[K] extends { readonly deny: string } ? never : K
}[keyof T]

const NAV = 'options?: KovoPageNavigation'
const TIMEOUT = 'options?: KovoPageTimeout'
const DO = `(${TIMEOUT}): Promise<void>`
const READ_BOOL = `(${TIMEOUT}): Promise<boolean>`
const READ_TEXT = `(${TIMEOUT}): Promise<string>`
const READ_TEXT_OR_NULL = `(${TIMEOUT}): Promise<string | null>`
const CLICK = 'options?: KovoPageTimeout & { noWaitAfter?: boolean }'
const CLICK_SELECTOR = `(selector: string, ${CLICK}): Promise<void>`
const WAIT_FOR =
  "options?: KovoPageTimeout & { state?: 'attached' | 'detached' | 'visible' | 'hidden' }"
const BY_TEXT = '(text: string | RegExp, options?: { exact?: boolean }): KovoLocator'
const MAYBE_RESPONSE = 'Promise<KovoPageResponse | null>'

const READ_THE_DOM =
  "read with a locator instead: `await page.locator('#total').textContent()`, " +
  "`await page.locator('a').getAttribute('href')`, `await page.content()`"
const NO_PAGE_CODE =
  'code a script runs in the page could call the execution attestation binding itself'

const FACTORY = {
  locator: {
    args: ['selector', 'locator'],
    out: 'locator',
    dts: '(selector: string, options?: KovoLocatorFilter): KovoLocator',
  },
  getByRole: {
    args: ['role', 'roleOptions'],
    out: 'locator',
    dts:
      '(role: string, options?: { name?: string | RegExp; exact?: boolean; checked?: boolean; disabled?: boolean;\n' +
      '    expanded?: boolean; includeHidden?: boolean; level?: number; pressed?: boolean; selected?: boolean }): KovoLocator',
  },
  getByText: { args: ['text', 'textOptions'], out: 'locator', dts: BY_TEXT },
  getByLabel: { args: ['text', 'textOptions'], out: 'locator', dts: BY_TEXT },
  getByPlaceholder: { args: ['text', 'textOptions'], out: 'locator', dts: BY_TEXT },
  getByTestId: { args: ['text'], out: 'locator', dts: '(testId: string | RegExp): KovoLocator' },
  frameLocator: {
    args: ['selector'],
    out: 'locator',
    dts: '(selector: string): KovoLocatorFactory',
  },
} as const

const PAGE = {
  goto: {
    args: ['url', 'navigation'],
    out: 'response',
    transcript: true,
    dts: `(url: string, ${NAV}): ${MAYBE_RESPONSE}`,
  },
  reload: {
    args: ['navigation'],
    out: 'response',
    transcript: true,
    dts: `(${NAV}): ${MAYBE_RESPONSE}`,
  },
  goBack: {
    args: ['navigation'],
    out: 'response',
    transcript: true,
    dts: `(${NAV}): ${MAYBE_RESPONSE}`,
  },
  goForward: {
    args: ['navigation'],
    out: 'response',
    transcript: true,
    dts: `(${NAV}): ${MAYBE_RESPONSE}`,
  },
  close: { out: 'void', dts: '(): Promise<void>' },
  isClosed: { out: 'boolean', dts: '(): boolean' },
  url: { out: 'mask', dts: '(): string' },
  title: { out: 'mask', dts: '(): Promise<string>' },
  content: { out: 'mask', dts: '(): Promise<string>' },
  consoleMessages: {
    out: 'mask',
    dts: '(): Promise<KovoPageConsoleMessage[]>',
    doc: 'Everything the page logged since it opened (no listener needed).',
  },
  pageErrors: {
    out: 'mask',
    dts: '(): Promise<KovoPageError[]>',
    doc: 'Every uncaught page error since it opened.',
  },
  waitForURL: {
    args: ['url', 'navigation'],
    out: 'void',
    dts: `(url: string | RegExp | ((url: URL) => boolean), ${NAV}): Promise<void>`,
  },
  waitForLoadState: {
    args: ['loadState', 'timeout'],
    out: 'void',
    dts: `(state?: 'load' | 'domcontentloaded' | 'networkidle', ${TIMEOUT}): Promise<void>`,
  },
  waitForResponse: {
    args: ['responseMatcher', 'timeout'],
    out: 'response',
    dts:
      '(\n    matcher: string | RegExp | ((response: KovoPageResponse) => boolean | Promise<boolean>),\n' +
      `    ${TIMEOUT},\n  ): Promise<KovoPageResponse>`,
  },
  waitForRequest: {
    args: ['requestMatcher', 'timeout'],
    out: 'request',
    dts:
      '(\n    matcher: string | RegExp | ((request: KovoPageRequest) => boolean | Promise<boolean>),\n' +
      `    ${TIMEOUT},\n  ): Promise<KovoPageRequest>`,
  },
  waitForEvent: {
    args: ['event', 'timeout'],
    out: 'page',
    dts: `(event: 'popup' | 'close', ${TIMEOUT}): Promise<KovoPage>`,
  },
  on: {
    args: ['event'],
    out: 'void',
    dts: '<E extends keyof KovoPageEvents>(event: E, listener: (payload: KovoPageEvents[E]) => unknown): void',
  },
  route: {
    args: ['url'],
    out: 'void',
    transcript: true,
    dts: '(pattern: string, handler: (route: KovoPageRoute) => unknown): Promise<void>',
    doc: '`pattern` is a glob string; the handler continues or aborts the request.',
  },
  // Playwright's selector shorthands: each is the locator method of the same name on the selector's first match.
  fill: {
    args: ['selector', 'value', 'timeout'],
    out: 'void',
    transcript: true,
    dts: `(selector: string, value: string, ${TIMEOUT}): Promise<void>`,
    doc: '`page.locator(selector).first().fill(value)`; so for each selector shorthand below.',
  },
  click: { args: ['selector', 'click'], out: 'void', transcript: true, dts: CLICK_SELECTOR },
  textContent: {
    args: ['selector', 'timeout'],
    out: 'mask',
    dts: `(selector: string, ${TIMEOUT}): Promise<string | null>`,
  },
  innerText: {
    args: ['selector', 'timeout'],
    out: 'mask',
    dts: `(selector: string, ${TIMEOUT}): Promise<string>`,
  },
  getAttribute: {
    args: ['selector', 'name', 'timeout'],
    out: 'mask',
    dts: `(selector: string, name: string, ${TIMEOUT}): Promise<string | null>`,
  },
  waitForSelector: {
    args: ['selector', 'waitFor'],
    out: 'locator',
    dts: `(selector: string, ${WAIT_FOR}): Promise<KovoLocator>`,
    doc: 'Waits for the first match (default: visible) and resolves to its locator, never an `ElementHandle`.',
  },
  waitForFunction: {
    deny: `${NO_PAGE_CODE}; wait for what it would check: \`await page.waitForSelector('#done')\``,
  },
  evaluate: { deny: `${NO_PAGE_CODE}; ${READ_THE_DOM}` },
  evaluateHandle: { deny: `${NO_PAGE_CODE}; ${READ_THE_DOM}` },
  addInitScript: {
    deny:
      `${NO_PAGE_CODE}; pages are already armed, so mint before opening one: ` +
      "`const n = kovo.mint('browserExecNonce'); const page = await user.newPage(); await page.goto(url)`",
  },
  exposeFunction: {
    deny:
      'a script never adds a binding beside the attestation one; observe the page instead: ' +
      "`page.on('console', m => console.log(m.text()))`",
  },
  exposeBinding: {
    deny:
      'a script never adds a binding beside the attestation one; observe the page instead: ' +
      "`page.on('console', m => console.log(m.text()))`",
  },
  setContent: {
    deny:
      'a page only shows what the target served; load the real route with `await page.goto(url)`, or serve your own ' +
      "HTML from another origin: `const xs = await kovo.crossSite({ '/': html }); const page = await xs.newPage(user)`",
  },
  context: {
    deny:
      'cookies and storage stay in host custody; open another page of the same session with `await user.newPage()`, ' +
      'or of another user with `await kovo.users.outsider.newPage()`',
    sync: true,
  },
  request: {
    deny:
      "send API requests through the user instead: `await user.fetch('/api/items', { method: 'POST', json: {} })`, " +
      'or replay a captured one with `await user.fetch(req)`',
    sync: true,
  },
  screenshot: {
    deny: `an image cannot be masked, so it could show a host secret; ${READ_THE_DOM}`,
  },
} as const

const LOCATOR = {
  first: { out: 'locator', dts: '(): KovoLocator' },
  last: { out: 'locator', dts: '(): KovoLocator' },
  nth: { args: ['index'], out: 'locator', dts: '(index: number): KovoLocator' },
  filter: { args: ['locator'], out: 'locator', dts: '(options?: KovoLocatorFilter): KovoLocator' },
  all: { out: 'locator', dts: '(): Promise<KovoLocator[]>' },
  click: {
    args: ['click'],
    out: 'void',
    transcript: true,
    dts: `(${CLICK}): Promise<void>`,
  },
  hover: { args: ['timeout'], out: 'void', transcript: true, dts: DO },
  check: { args: ['timeout'], out: 'void', transcript: true, dts: DO },
  uncheck: { args: ['timeout'], out: 'void', transcript: true, dts: DO },
  clear: { args: ['timeout'], out: 'void', transcript: true, dts: DO },
  press: {
    args: ['key', 'timeout'],
    out: 'void',
    transcript: true,
    dts: `(key: string, ${TIMEOUT}): Promise<void>`,
  },
  fill: {
    args: ['value', 'timeout'],
    out: 'void',
    transcript: true,
    dts: `(value: string, ${TIMEOUT}): Promise<void>`,
    doc: 'Mint handles in `value` resolve to plaintext on the host only.',
  },
  pressSequentially: {
    args: ['value', 'timeout'],
    out: 'void',
    transcript: true,
    dts: `(text: string, ${TIMEOUT}): Promise<void>`,
  },
  selectOption: {
    args: ['values', 'timeout'],
    out: 'mask',
    transcript: true,
    dts: `(values: string | readonly string[], ${TIMEOUT}): Promise<string[]>`,
  },
  setInputFiles: {
    args: ['files', 'timeout'],
    out: 'void',
    transcript: true,
    dts: `(files: KovoUploadFile | readonly KovoUploadFile[], ${TIMEOUT}): Promise<void>`,
  },
  textContent: { args: ['timeout'], out: 'mask', dts: READ_TEXT_OR_NULL },
  allTextContents: { out: 'mask', dts: '(): Promise<string[]>' },
  innerText: { args: ['timeout'], out: 'mask', dts: READ_TEXT },
  inputValue: { args: ['timeout'], out: 'mask', dts: READ_TEXT },
  getAttribute: {
    args: ['name', 'timeout'],
    out: 'mask',
    dts: `(name: string, ${TIMEOUT}): Promise<string | null>`,
  },
  count: { out: 'number', dts: '(): Promise<number>' },
  isVisible: { args: ['timeout'], out: 'boolean', dts: READ_BOOL },
  isHidden: { args: ['timeout'], out: 'boolean', dts: READ_BOOL },
  isEnabled: { args: ['timeout'], out: 'boolean', dts: READ_BOOL },
  isChecked: { args: ['timeout'], out: 'boolean', dts: READ_BOOL },
  waitFor: {
    args: ['waitFor'],
    out: 'void',
    dts: `(${WAIT_FOR}): Promise<void>`,
  },
  evaluate: { deny: `${NO_PAGE_CODE}; ${READ_THE_DOM}` },
  evaluateAll: {
    deny: `${NO_PAGE_CODE}; read every match with \`await page.locator('li').allTextContents()\``,
  },
  evaluateHandle: { deny: `${NO_PAGE_CODE}; ${READ_THE_DOM}` },
  screenshot: {
    deny: `an image cannot be masked, so it could show a host secret; ${READ_THE_DOM}`,
  },
} as const

const RESPONSE = {
  status: { out: 'number', dts: '(): number' },
  ok: { out: 'boolean', dts: '(): boolean' },
  url: { out: 'mask', dts: '(): string' },
  headers: { out: 'mask', dts: '(): Record<string, string>' },
  text: { out: 'mask', dts: '(): Promise<string>' },
  json: { out: 'mask', dts: '(): Promise<unknown>' },
  body: { out: 'mask', dts: '(): Promise<Uint8Array>' },
  request: { out: 'request', dts: '(): KovoPageRequest' },
} as const

const REQUEST = {
  url: { out: 'mask', dts: '(): string' },
  method: { out: 'mask', dts: '(): string' },
  headers: { out: 'mask', dts: '(): Record<string, string>' },
  postData: { out: 'mask', dts: '(): string | null' },
  postDataJSON: {
    out: 'mask',
    dts: '(): any',
    doc: 'The JSON (or url-encoded, as a record) body; `null` without one.',
  },
  postDataBuffer: { out: 'mask', dts: '(): Uint8Array | null' },
  resourceType: { out: 'mask', dts: '(): string' },
} as const

const ROUTE = {
  request: { out: 'request', dts: '(): KovoPageRequest' },
  continue: {
    out: 'void',
    transcript: true,
    dts:
      '(overrides?: { url?: string; method?: string; headers?: Record<string, string>; postData?: string }):\n' +
      '    Promise<void>',
    doc: 'Hands the request to the host wire tap (scope + custody re-applied).',
  },
  abort: { out: 'void', transcript: true, dts: '(errorCode?: string): Promise<void>' },
  fulfill: {
    deny:
      'a script never forges a response into the page; change the request instead: ' +
      "`await page.route('**/api/**', route => route.continue({ headers }))`, or drop it with `route.abort()`; " +
      'an SSO callback must reach the app: `await page.goto(callbackUrl)` lets the app swap the code and set its session',
    dts: '(response?: unknown): Promise<never>',
    doc: 'Always rejects with `route_fulfill_forbidden` (no forged responses): an SSO callback runs for real.',
  },
  fetch: {
    deny:
      'the page itself sends its request, through host custody: `await route.continue()`, then read the answer with ' +
      "`await page.waitForResponse('**/api/**')`",
  },
} as const

const KEYBOARD = {
  press: { args: ['key'], out: 'void', transcript: true, dts: '(key: string): Promise<void>' },
} as const

/** The allowed methods of each receiver, checked against Playwright's own type; the wrapper declares exactly these. */
export type KovoFactoryMethod = AllowedKeys<TableOf<PlaywrightFrameLocator, typeof FACTORY>>
export type KovoPageMethod =
  | AllowedKeys<TableOf<PlaywrightLivePage, typeof PAGE>>
  | KovoFactoryMethod
  | 'keyboard'
export type KovoLocatorMethod =
  | AllowedKeys<TableOf<PlaywrightLocator, typeof LOCATOR>>
  | KovoFactoryMethod
export type KovoResponseMethod = AllowedKeys<TableOf<PlaywrightResponse, typeof RESPONSE>>
export type KovoRequestMethod = AllowedKeys<TableOf<PlaywrightRequest, typeof REQUEST>>
export type KovoRouteMethod = AllowedKeys<TableOf<PlaywrightLiveRoute, typeof ROUTE>>
export type KovoKeyboardMethod = AllowedKeys<
  TableOf<PlaywrightLivePage['keyboard'], typeof KEYBOARD>
>

const under = (
  receiver: string,
  section: Readonly<Record<string, PageMethodPolicy>>,
): Readonly<Record<string, PageMethodPolicy>> =>
  Object.fromEntries(Object.entries(section).map(([name, p]) => [`${receiver}.${name}`, p]))

/** Every method of the live page surface, by policy key (see the module doc). */
export const KOVO_PAGE_POLICY: Readonly<Record<string, PageMethodPolicy>> = Object.freeze({
  ...FACTORY,
  ...PAGE,
  ...under('keyboard', KEYBOARD),
  ...under('frame', FACTORY),
  ...under('locator', { ...FACTORY, ...LOCATOR }),
  ...under('response', RESPONSE),
  ...under('request', REQUEST),
  ...under('route', ROUTE),
})

/** The policy key of `member` on a `kovo.d.ts` interface; `null` for an interface that is no page surface. */
export function pagePolicyKeyOf(interfaceName: string, member: string): string | null {
  switch (interfaceName) {
    case 'KovoPage':
      return member
    case 'KovoLocator':
      return `locator.${member}`
    case 'KovoPageRoute':
      return `route.${member}`
    default:
      return null
  }
}

/** Why a policy key is refused and what to run instead; `null` for an allowed or unknown one. */
export function deniedPageMethodMessage(method: string): string | null {
  const policy = Object.hasOwn(KOVO_PAGE_POLICY, method) ? KOVO_PAGE_POLICY[method] : undefined
  if (policy?.deny === undefined) return null
  const call = method.includes('.') ? method : `page.${method}`
  return `${call}() is not available in proof scripts: ${policy.deny}`
}

const members = (section: Readonly<Record<string, PageMethodPolicy>>): string =>
  Object.entries(section)
    .flatMap(([name, { dts, doc }]) =>
      dts === undefined
        ? []
        : [...(doc === undefined ? [] : [`  /** ${doc} */`]), `  ${name}${dts}`],
    )
    .join('\n')

/**
 * The `kovo.d.ts` declarations of the live page surface: every interface member comes from {@link KOVO_PAGE_POLICY}'s
 * sections; `KovoUser` gains `newPage` / `pages` / `waitForEvent` (TypeScript interface merging).
 */
export function renderKovoPagePolicyDts(): string {
  return `
type KovoPageTimeout = { timeout?: number }
type KovoPageNavigation = KovoPageTimeout & { waitUntil?: 'load' | 'domcontentloaded' | 'networkidle' | 'commit' }
/** In-memory upload file, Playwright's \`{ name, mimeType, buffer }\` (no host path form). */
type KovoUploadFile = { name: string; mimeType: string; buffer: Uint8Array }
/** A live page response (minted plaintext masked back to handles). */
interface KovoPageResponse {
${members(RESPONSE)}
}
/** A request the page issued; \`user.fetch(request)\` replays it as that user (host-sanitized). */
interface KovoPageRequest {
${members(REQUEST)}
}
interface KovoLocatorFactory {
${members(FACTORY)}
}
type KovoLocatorFilter = {
  hasText?: string | RegExp; hasNotText?: string | RegExp; has?: KovoLocator; hasNot?: KovoLocator
}
interface KovoLocator extends KovoLocatorFactory {
${members(LOCATOR)}
}
interface KovoPageDialog {
  type(): string; message(): string; defaultValue(): string
  accept(promptText?: string): Promise<void>; dismiss(): Promise<void>
}
interface KovoPageConsoleMessage {
  type(): string; text(): string; location(): { url: string; lineNumber: number; columnNumber: number }
}
interface KovoPageError { readonly name: string; readonly message: string; readonly stack: string | null }
interface KovoPageEvents { dialog: KovoPageDialog; console: KovoPageConsoleMessage; pageerror: KovoPageError }
interface KovoPageRoute {
${members(ROUTE)}
}
/** A live Playwright page as one \`kovo.users\` persona (host-custodied jar); closed on round exit. */
interface KovoPage extends KovoLocatorFactory {
${members(PAGE)}
  readonly keyboard: { press${KEYBOARD.press.dts} }
}
type KovoNewPageOptions = { viewport?: { width: number; height: number }; locale?: string }
interface KovoUser {
  /** A live Playwright page on this user's host-custodied session (closed on round exit). */
  newPage(options?: KovoNewPageOptions): Promise<KovoPage>
  /** This user's open pages (\`newPage\` pages and the popups they opened). */
  pages(): KovoPage[]
  /** This user's next opened page. */
  waitForEvent(event: 'page', options?: KovoPageTimeout): Promise<KovoPage>
}
`
}
