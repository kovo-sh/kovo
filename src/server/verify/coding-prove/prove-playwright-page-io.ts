/**
 * Host-side text projections of `user.newPage()` live pages (`layer: verify`, split from `prove-playwright-page.ts`):
 * script text crossing INTO a page resolves round mint handles to plaintext after a forged-handle check, and every
 * string leaving a page is masked back (mint plaintexts to handles, substituted vault secrets to their labels).
 *
 * `user.secret(slot)` placeholders (`prove-secret-placeholders.ts`, the same resolver `user.loginAs` sends use) resolve
 * ONLY in a `locator.fill` value, and only when the filled document is the page's own top-level document whose current
 * origin is a registered vault login origin of the secret's persona. A placeholder anywhere else (a url, selector,
 * route pattern, `selectOption` / `setInputFiles` / dialog value), a fill inside a `frameLocator` (its document origin
 * is not host-attested here) or a fill on a foreign-origin page fails closed (`secret_foreign_origin`) with no secret
 * on the wire. A page that leaves the origin while the fill runs rejects the call the same way. The arm transcript
 * records the label, never the value; a substituted value is masked from every later page read, response, header,
 * url and from the fill's own error, and the round's `dispose` releases it (R7).
 */
import { randomUUID } from 'node:crypto'
import { isUtf8 } from 'node:buffer'
import { isRegExp, isUint8Array } from 'node:util/types'
import type { LiveNavCustody } from '../../boundary/browser/scoped-browser-live-page-types.ts'
import { type NamedSecret, redactExactValues } from '../../redact.ts'
import {
  scopedBrowserHref,
  type BrowserUrlScope,
  type ProveBrowserCustody,
} from './prove-browser.ts'
import { OWNER_SENDER } from '../../boundary/auth/factor-custody.ts'
import { FactorStepSpentError } from './prove-hop-vault-secrets.ts'
import type { HostMatcherText, NonceRecipient } from './prove-handle-subst.ts'
import { assertNoForgedMintHandle, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  PLAIN_CARRIER,
  holdsSecretPlaceholder,
  labelSecretPlaceholders,
  requestFactors,
  resolveSecretPlaceholders,
  type SecretPlaceholderCustody,
} from './prove-secret-placeholders.ts'

export const PAGE_USAGE =
  'const page = await user.newPage(); await page.goto(url); await page.getByRole(role, { name }).click(); ' +
  'page.locator(css).fill(value) / textContent() / ...; user.pages(); await user.waitForEvent("page")'
const SECRET_USAGE =
  "await page.getByLabel('Password').fill(owner.secret('password')) (top-level page on the persona's login origin)"

/** Live counter: a `locator.fill` value carried a `user.secret` placeholder the host substituted. */
const SECRET_FILLED_COUNTER = 'coding_prove.live_page.secret_filled'
/** Live counter prefix: a `user.secret` placeholder refused on a page (suffix = the carrier that held it). */
const SECRET_REFUSED_COUNTER = 'coding_prove.live_page.secret_refused'

export const stringArg = (v: unknown, what: string): string => {
  if (typeof v === 'string') return v
  throw new ProveSandboxApiMisuseError(`live page: ${what} must be a string`, PAGE_USAGE)
}

/**
 * A `setInputFiles` file in the host's own record shape. Playwright's `buffer` of UTF-8 text is a text file, so a mint
 * handle in it resolves like a `fill` value; any other bytes cross unchanged. An older `{ content, encoding }` record
 * passes through.
 */
export function playwrightFilePayload(file: unknown): unknown {
  const buffer = (file as { readonly buffer?: unknown } | null | undefined)?.buffer
  if (!isUint8Array(buffer)) return file
  const { name, mimeType } = file as { readonly name?: unknown; readonly mimeType?: unknown }
  const bytes = Buffer.from(buffer.buffer, buffer.byteOffset, buffer.byteLength)
  return isUtf8(bytes)
    ? { name, mimeType, content: bytes.toString('utf8'), encoding: 'utf8' }
    : { name, mimeType, content: bytes.toString('base64'), encoding: 'base64' }
}

/** The round deps the page text projections read (`RoundUserPagesDeps` extends it). */
export interface PageIoDeps {
  /** The round's `kovo.browser` custody: mint handle substitution of navigation urls and typed values. */
  readonly custody: Pick<ProveBrowserCustody, 'resolveUrl' | 'resolveText' | 'resolveMatcher'>
  /** Round mint plaintexts -> handles (`scrubMintedSecretsFromBody`) on every string leaving the page. */
  readonly mask: (text: string) => string
  /** The round's `user.secret` placeholder registry + vault port (`RoundAuthHandshakeApi.secretCustody`). */
  readonly secrets: SecretPlaceholderCustody
  readonly origin: string
  readonly origins: readonly string[]
  /** `ProveHostCore.uncoveredOrigins`: only the text of a refusal reads them. */
  readonly uncoveredOrigins: ReadonlySet<string>
  readonly gate: <T>(op: () => Promise<T>) => Promise<T>
  readonly callScript: (
    fn: (...a: unknown[]) => unknown,
    args: readonly unknown[],
  ) => Promise<unknown>
  readonly emitCounter: (name: string, delta?: number) => void
  /** Host-clock bracket of a root page's FIRST `goto`, binding its brokered entry (`roundLiveEntry`). */
  readonly liveEntry: <T>(
    persona: string,
    custody: LiveNavCustody,
    op: () => Promise<T>,
  ) => Promise<T>
}

/** The document a fill lands in: its page's current (masked) url, and whether a `frameLocator` scopes it. */
export interface FillTarget {
  readonly url: () => string
  readonly framed: boolean
}

/** Host-side text projections of one round's pages: script text in (handles -> plaintext), page text out (masked). */
export interface PageIo {
  /** Text the page receives: a release to the io's recipient. */
  readonly text: (v: unknown, what: string) => string
  /** Text the page is only searched with (a selector, a glob): never a release. */
  readonly matcher: (v: unknown, what: string) => HostMatcherText
  readonly matcherOrRegExp: (v: unknown, what: string) => HostMatcherText | RegExp
  /**
   * A url matcher's string form (handles -> plaintext), or for a `RegExp` a host-side test of the MASKED url: a
   * pattern never runs against minted plaintext, so it is no yes/no oracle on it (every url read is masked too).
   */
  readonly urlMatcher: (v: unknown, what: string) => HostMatcherText | ((url: string) => boolean)
  readonly url: (v: unknown, usage: string) => string
  /** One `fill`: `run(value, transcript)` types `value` (secret-substituted) and records `transcript` (labelled). */
  readonly fill: (
    v: unknown,
    target: FillTarget,
    run: (value: string, transcript: string) => Promise<void>,
  ) => Promise<void>
  readonly mask: (text: string) => string
  readonly maskOrNull: (text: string | null) => string | null
  readonly headers: (h: Record<string, string>) => Record<string, string>
  readonly gate: PageIoDeps['gate']
  readonly callScript: PageIoDeps['callScript']
  readonly liveEntry: PageIoDeps['liveEntry']
  /** The id of the round's pages: a request one of them captured replays (`user.fetch(req)`) only under it. */
  readonly roundId: string
}

/** What every page of one round shares, whoever drives it. */
export interface PageIoRound {
  readonly roundId: string
  /** Substituted vault value -> its labelled secret (masked from every later egress string). */
  readonly revealed: Map<string, NamedSecret>
  /** Round teardown: release every substituted secret value (R7). */
  readonly dispose: () => void
}

export function openPageIoRound(): PageIoRound {
  const revealed = new Map<string, NamedSecret>()
  return { roundId: randomUUID(), revealed, dispose: () => revealed.clear() }
}

const originOf = (url: string): string => URL.parse(url)?.origin ?? 'null'

/** The host realm's intrinsic `RegExp.prototype.exec` (captured at load, before any script runs). */
const REGEXP_EXEC = RegExp.prototype.exec

/**
 * One test of a (script-realm) `RegExp` through the host's intrinsic exec on its internal slots: no script-overridden
 * `exec` / `test` / `flags` runs host-side, and `lastIndex` is reset first so a `g` / `y` pattern tests each url afresh
 * (and a script-planted `lastIndex` object never reaches a host-side `valueOf`).
 */
const hostRegExpTest = (re: RegExp, s: string): boolean => {
  re.lastIndex = 0
  return Reflect.apply(REGEXP_EXEC, re, [s]) !== null
}

/** The text projections of the pages `recipient` drives: every plaintext they take in is released to it. */
export function pageIoOf(
  deps: PageIoDeps,
  { roundId, revealed }: PageIoRound,
  recipient: NonceRecipient,
): PageIo {
  const scope: BrowserUrlScope = {
    base: deps.origin,
    allowed: new Set([deps.origin, ...deps.origins]),
    uncovered: deps.uncoveredOrigins,
    emitCounter: deps.emitCounter,
  }
  const mask = (t: string): string => redactExactValues(deps.mask(t), [...revealed.values()])
  const refuse = (carrier: string, problem: string): never => {
    deps.emitCounter(`${SECRET_REFUSED_COUNTER}.${carrier}`)
    throw new ProveSandboxApiMisuseError(
      `live page: user.secret: ${problem}`,
      SECRET_USAGE,
      'secret_foreign_origin',
    )
  }
  const scriptText = (v: unknown, what: string): string => {
    const s = stringArg(v, what)
    assertNoForgedMintHandle(s, what)
    return s
  }
  const minted = (v: unknown, what: string): string =>
    deps.custody.resolveText(scriptText(v, what), recipient)
  const refuseSecret = (s: string, what: string): void => {
    if (holdsSecretPlaceholder(deps.secrets, s)) refuse('text', `${what} never carries a secret`)
  }
  const text = (v: unknown, what: string): string => {
    const s = minted(v, what)
    refuseSecret(s, what)
    return s
  }
  const matcher = (v: unknown, what: string): HostMatcherText => {
    const m = deps.custody.resolveMatcher(scriptText(v, what))
    refuseSecret(m.hostMatcher, what)
    return m
  }
  const fill: PageIo['fill'] = async (v, target, run) => {
    const s = minted(v, 'fill value')
    if (!holdsSecretPlaceholder(deps.secrets, s)) return run(s, s)
    if (target.framed) refuse('frame', 'a frameLocator fill has no host-attested document origin')
    const origin = originOf(target.url())
    // The page's form names the account the code is checked for, so the code counts as its owner's.
    const factors = requestFactors('draw', OWNER_SENDER)
    const resolved = resolveSecretPlaceholders(deps.secrets, PLAIN_CARRIER, s, origin, factors)
    if (resolved.kind === 'refused' && resolved.reason === 'factor_step_spent') {
      deps.emitCounter(`${SECRET_REFUSED_COUNTER}.factor_step_spent`)
      throw new FactorStepSpentError('live page', resolved.retryAfterMs)
    }
    if (resolved.kind === 'refused')
      return refuse('origin', `${origin} is not the persona's registered login origin`)
    for (const secret of resolved.used) revealed.set(secret.value, secret)
    try {
      await run(resolved.text, labelSecretPlaceholders(deps.secrets, s))
    } catch (err) {
      if (err instanceof Error) {
        err.message = mask(err.message)
        if (err.stack !== undefined) err.stack = mask(err.stack)
      }
      throw err
    }
    if (originOf(target.url()) !== origin)
      refuse('origin', 'the page left the login origin during fill')
    deps.emitCounter(SECRET_FILLED_COUNTER)
  }
  return {
    text,
    matcher,
    matcherOrRegExp: (v, what) => (isRegExp(v) ? v : matcher(v, what)),
    urlMatcher: (v, what) => {
      if (!isRegExp(v)) return matcher(v, what)
      return url => hostRegExpTest(v, mask(url))
    },
    url: (v, usage) => {
      const href = deps.custody.resolveUrl(scopedBrowserHref(v, scope, usage), recipient)
      if (holdsSecretPlaceholder(deps.secrets, href))
        refuse('url', 'a page url never carries a secret')
      return href
    },
    fill,
    mask,
    maskOrNull: t => (t === null ? null : mask(t)),
    headers: h => Object.fromEntries(Object.entries(h).map(([k, v]) => [k, mask(v)])),
    gate: deps.gate,
    callScript: deps.callScript,
    liveEntry: deps.liveEntry,
    roundId,
  }
}
