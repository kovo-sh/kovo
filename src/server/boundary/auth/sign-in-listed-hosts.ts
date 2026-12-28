/**
 * What the sign-in browser of a local lab may load from the outside hosts its `.kovo/lab.json` lists (`externalServices`):
 * the scripts, styles and fonts that the page's own files name there, and nothing else. `sign-in-cdp-gate.ts` asks here for
 * each hop to such a host, beside the origin policy, which admits only an https read there and never a page of its own.
 *
 * - Reads only: `GET`, without a body and without a credential header.
 * - Never what a script asked for: the browser tells what started each request. A script can also make the page ask in its
 *   place (`document.write`, an inline module or a style rule it adds), which the browser does not tell. So every part of the
 *   address must stand in the file that named it, as that file's server sent it: an address with data in it never does.
 * - Without cookies: the jar's cookies for the host are deleted right before each request. One request per site is under way
 *   at a time, so that none can take a cookie another one's answer has just set.
 *
 * Whatever the browser does not tell in time (a popup's request, an out-of-process frame's) is refused.
 */
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { LosslessHeaderList } from '../../core/http/header-planes.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { registrableDomain } from '../../public-suffix.ts'
import type { PlaywrightCdpSession } from '../browser/launch.ts'

/** Whether a CDP `Network.ResourceType` is one a page is made of. */
function isPagePart(resourceType: string): boolean {
  switch (resourceType) {
    case 'Script':
    case 'Stylesheet':
    case 'Font':
      return true
    default:
      return false
  }
}

const NO_PAGE_PART = 'from a host the lab lists, Kovo loads only scripts, styles and fonts'
const BY_SCRIPT =
  "a script of the page asked for it, and Kovo loads from a host the lab lists only what the page's own files name"
const UNTOLD = 'nothing shows what in the page asked for it'
const UNNAMED = 'no file of the page names that address as its server sent it'
const NO_TURN = 'an earlier request to that site had no answer yet'

/** What a paused hop to a listed host says of itself. */
export interface ListedHostHop {
  readonly requestId: string
  readonly networkId: string | undefined
  readonly resourceType: string
  readonly method: string
  readonly url: URL
  readonly headers: LosslessHeaderList
  readonly hasBody: boolean
}

/** What started a request; `address` is its first hop's, before any redirect. */
interface RequestStart {
  readonly address: string
  readonly scripted: boolean
  readonly namedIn: string | null
}

interface LoadedFile {
  readonly networkId: string
  whole: boolean
}

const withoutFragment = (raw: string): string => {
  const url = URL.parse(raw)
  if (url === null) return raw
  url.hash = ''
  return url.href
}

/** Whether every part of `address` stands in `text`, or in the address of the file `text` is (a relative reference). */
function namesAddress(text: string, file: string, address: string): boolean {
  const { hostname, pathname, search } = new URL(address)
  // As HTML and a script's string write the characters of an address.
  const said = `${file}\n${text.replaceAll('&amp;', '&').replaceAll('\\/', '/')}`
  return [hostname, ...pathname.split('/'), search].every(part => said.includes(part))
}

export class ListedHostGate {
  readonly #origins: ReadonlySet<string>
  readonly #timeoutMs: number
  #session: Pick<PlaywrightCdpSession, 'send'> | null = null
  /** By loader id. */
  readonly #started = new Map<string, RequestStart>()
  /** By address, the page's own files and what they loaded; the last one of an address stands. */
  readonly #files = new Map<string, LoadedFile>()
  /** Per site, settled once every request let go before has its answer. */
  readonly #turns = new Map<string, Promise<void>>()
  readonly #underWay = new Map<string, () => void>()
  #changed = Promise.withResolvers<void>()

  constructor(origins: ReadonlySet<string>, timeoutMs: number) {
    this.#origins = origins
    this.#timeoutMs = timeoutMs
  }

  covers(url: URL): boolean {
    return this.#origins.has(url.origin)
  }

  /** Call before the page's `Network` domain is enabled. */
  attachPage(session: Pick<PlaywrightCdpSession, 'send' | 'on'>): void {
    if (this.#origins.size === 0) return
    this.#session = session
    session.on('Network.requestWillBeSent', ({ requestId, request, initiator }) => {
      if (!this.#started.has(requestId))
        this.#started.set(requestId, {
          address: withoutFragment(request.url),
          scripted: initiator.stack !== undefined,
          namedIn: initiator.url === undefined ? null : withoutFragment(initiator.url),
        })
      this.#files.set(withoutFragment(request.url), { networkId: requestId, whole: false })
      this.#wake()
    })
    session.on('Network.loadingFinished', ({ requestId }) => {
      for (const file of this.#files.values()) if (file.networkId === requestId) file.whole = true
      this.#wake()
    })
  }

  /** Why the hop may not leave, or null when it may; it then has its site's turn until {@link ended}. */
  async refuses(hop: ListedHostHop): Promise<string | null> {
    const { requestId, networkId, resourceType, method, url, headers, hasBody } = hop
    // The jar's cookies are no word of the page's, and are deleted below.
    const signed = headers
      .map(([name]) => name.toLowerCase())
      .some(name => name !== 'cookie' && CREDENTIAL_HEADERS.has(name))
    if (!isPagePart(resourceType) || method !== 'GET' || hasBody || signed) return NO_PAGE_PART
    if (url.username !== '' || url.password !== '') return NO_PAGE_PART
    const session = this.#session
    if (session === null || networkId === undefined) return UNTOLD
    const { quietSettleMs } = SIGN_IN_STEP_BUDGET
    if (!(await this.#until(() => this.#started.has(networkId), quietSettleMs))) return UNTOLD
    const start = this.#started.get(networkId)
    if (start === undefined) return UNTOLD
    if (start.scripted) return BY_SCRIPT
    if (!(await this.#isNamed(session, start))) return UNNAMED
    if (!(await this.#takeTurn(requestId, url))) return NO_TURN
    const { cookies } = await session.send('Network.getCookies', { urls: [url.href] })
    for (const { name, domain, path, partitionKey } of cookies)
      await session.send('Network.deleteCookies', {
        ...{ name, domain, path },
        ...(partitionKey === undefined ? {} : { partitionKey }),
      })
    return null
  }

  /** The hop has its answer's head, or never gets one. */
  ended(requestId: string): void {
    this.#underWay.get(requestId)?.()
    this.#underWay.delete(requestId)
  }

  async #isNamed(
    session: Pick<PlaywrightCdpSession, 'send'>,
    { namedIn, address }: RequestStart,
  ): Promise<boolean> {
    if (namedIn === null) return false
    const file = this.#files.get(namedIn)
    if (file === undefined || !(await this.#until(() => file.whole, this.#timeoutMs))) return false
    const { body, base64Encoded } = await session.send('Network.getResponseBody', {
      requestId: file.networkId,
    })
    const text = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body
    return namesAddress(text, namedIn, address)
  }

  async #takeTurn(requestId: string, url: URL): Promise<boolean> {
    const site = registrableDomain(url.hostname) ?? url.hostname
    const before = this.#turns.get(site) ?? Promise.resolve()
    const own = Promise.withResolvers<void>()
    this.#underWay.set(requestId, own.resolve)
    this.#turns.set(
      site,
      before.then(() => own.promise),
    )
    let mine = false
    void before.then(() => {
      mine = true
      this.#wake()
    })
    if (await this.#until(() => mine, this.#timeoutMs)) return true
    this.ended(requestId)
    return false
  }

  #wake(): void {
    const { resolve } = this.#changed
    this.#changed = Promise.withResolvers<void>()
    resolve()
  }

  /** Whether `done` holds within `timeoutMs`. */
  async #until(done: () => boolean, timeoutMs: number): Promise<boolean> {
    if (done()) return true
    const late = Promise.withResolvers<void>()
    let over = false
    const timer = setTimeout(() => {
      over = true
      late.resolve()
    }, timeoutMs)
    while (!done() && !over) await Promise.race([this.#changed.promise, late.promise])
    clearTimeout(timer)
    return done()
  }
}
