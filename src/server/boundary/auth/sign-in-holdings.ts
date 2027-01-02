/**
 * What the browser of a sign-in holds that the app may know it by: the app's cookies, and a bearer token its page sent or
 * stored. The end of the sign-in takes its session from here, and before that the same tells whether typing the password
 * brought one, although no request carried the password (a page may send only what it made from it).
 */
import { whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { setCookieLines } from '../../core/http/html-wire-codec.ts'
import { normalizePlaywrightStorageState, type PersonaCookieRecord } from '../custody/vault.ts'
import { cookieAppliesToOrigin } from '../custody/vault-bundle.ts'
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { cookieCodec } from './auth-credential-codec.ts'
import { readContextStorageState } from './context-storage-state.ts'
import type { CapturedExchange } from './credential-provenance.ts'
import { isOriginInScope, personaCookieRecords } from './persona-auth-cookies.ts'
import type { MailedSecret } from './sign-in-mail.ts'
import { selectLoginWireTruthBearers, storageStateTokenCandidates } from './session-liveness.ts'

/** What the browser holds at one moment. */
export interface Held {
  readonly cookies: readonly PersonaCookieRecord[]
  readonly bearer: string | null
}

export class SignInHoldings {
  readonly #context: AuthBrowserContext
  readonly #page: AuthBrowserPage
  readonly #allowlist: readonly string[]

  constructor(context: AuthBrowserContext, page: AuthBrowserPage, allowlist: readonly string[]) {
    this.#context = context
    this.#page = page
    this.#allowlist = allowlist
  }

  /**
   * Every path's cookies: a `urls` argument would also path-match and drop `Path=/app` ones. Identity-provider cookies stay
   * out, so they never pass for this app's session.
   */
  async cookies(): Promise<PersonaCookieRecord[]> {
    return personaCookieRecords(await this.#context.cookies()).filter(cookie =>
      this.#allowlist.some(entry => {
        const origin = URL.parse(entry)
        return origin !== null && cookieAppliesToOrigin(cookie, origin)
      }),
    )
  }

  /** Every origin's storage, and the tokens in that of the app's own. */
  async storage() {
    const read = await readContextStorageState(this.#context, this.#page)
    const state = normalizePlaywrightStorageState(read.state)
    const tokens = storageStateTokenCandidates(
      state,
      whenCanonicalOrigin(origin => isOriginInScope(origin, this.#allowlist)),
    )
    return { state, unread: read.unread, tokens }
  }

  async now(
    targetOrigin: string,
    wireBearers: Parameters<typeof selectLoginWireTruthBearers>[1],
  ): Promise<Held> {
    const cookies = await this.cookies()
    const { tokens } = await this.storage()
    return {
      cookies,
      bearer: selectLoginWireTruthBearers(targetOrigin, wireBearers, tokens).primary,
    }
  }
}

/** The cookies that more than one answer of `exchanges` gave a value of its own, by name. */
function givenAnew(exchanges: readonly CapturedExchange[]): ReadonlySet<string> {
  const values = new Map<string, Set<string>>()
  for (const { url: raw, responseHeaders } of exchanges) {
    const url = URL.parse(raw)
    if (url === null) continue
    for (const [name, value] of Object.entries(responseHeaders)) {
      if (name.toLowerCase() !== 'set-cookie') continue
      for (const line of (typeof value === 'string' ? [value] : value).flatMap(setCookieLines)) {
        const cookie = cookieCodec.parseSetCookieRecord(line, url)
        if (cookie)
          values.set(cookie.name, (values.get(cookie.name) ?? new Set()).add(cookie.value))
      }
    }
  }
  return new Set([...values].flatMap(([name, given]) => (given.size > 1 ? [name] : [])))
}

/**
 * Whether the browser holds a session at `after` that it did not hold at `before`: a cookie or a bearer token that is new, or
 * has another value. What every visitor gets was there before, and a cookie that the app gives anew with each of its answers
 * (`since`: the ones since `before`) says nothing.
 */
export function broughtSession(
  before: Held,
  after: Held,
  since: readonly CapturedExchange[],
): boolean {
  if (after.bearer !== null && after.bearer !== before.bearer) return true
  const visitors = givenAnew(since)
  return after.cookies.some(({ name, value, domain, path }) => {
    const prior = before.cookies.find(
      held => held.name === name && held.domain === domain && held.path === path,
    )
    return prior === undefined || (prior.value !== value && !visitors.has(name))
  })
}

/** What the page got of the account's secret. `before`: what the browser held right before Kovo first typed the password. */
export type Given =
  | { readonly kind: 'nothing' }
  | { readonly kind: 'password_typed'; readonly before: Held }
  | { readonly kind: 'password_pressed'; readonly before: Held }
  | { readonly kind: 'mailed'; readonly secret: MailedSecret }
