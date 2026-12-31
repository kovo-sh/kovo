/**
 * What the open page of a sign-in received that may be a newer session (`layer: boundary`): an answer of the sign-in provider,
 * a cookie the app set, or a token the page stored. `signed-in-page.ts` looks at the page then, and not at a guessed moment.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'
import type { SignInBrowser } from './sign-in-browser.ts'
import { pageTurn, type SignInResponse } from './sign-in-page-activity.ts'
import { collectStorageTokenCandidates } from './session-wire-truth.ts'

export interface NewsOfPage {
  readonly browser: Pick<SignInBrowser, 'context' | 'page' | 'isApp'>
  readonly isProvider: (origin: string) => boolean
  /** Whether one of these tokens ends later than what the session in use holds. */
  readonly endsLater: (tokens: readonly string[]) => boolean
  readonly tell: () => void
}

/** Calls `tell` whenever the page has something new, for as long as its browser is open. */
export function watchPageNews({ browser, isProvider, endsLater, tell }: NewsOfPage): void {
  const { context, page, isApp } = browser
  const opening = context.newCDPSession?.(page) ?? null
  const watchStorage = async (): Promise<void> => {
    const session = await opening
    if (session === null) return
    const stored = ({ storageId, key, newValue }: StoredItem): void => {
      const origin = storageId.securityOrigin ?? URL.parse(storageId.storageKey ?? '')?.origin
      if (origin === undefined || !isApp(origin)) return
      const tokens = collectStorageTokenCandidates(origin, [[key, newValue]])
      if (endsLater(tokens.map(({ value }) => value))) tell()
    }
    session.on('DOMStorage.domStorageItemAdded', stored)
    session.on('DOMStorage.domStorageItemUpdated', stored)
    await session.send('DOMStorage.enable')
  }
  const answered = async (response: SignInResponse): Promise<void> => {
    const { origin } = URL.parse(response.request().url()) ?? {}
    if (origin === undefined) return
    if (isProvider(origin)) {
      await response.finished?.()
      // The page's script stores what it got.
      const session = await opening
      if (session !== null) await pageTurn(session)
    } else {
      if (!isApp(origin)) return
      // The browser tells a `Set-Cookie` line only among all headers.
      const headers = (await response.allHeaders?.()) ?? response.headers()
      if (headerCI(headers, 'set-cookie') === '') return
    }
    tell()
  }
  watchStorage().catch(reportCustodyFailure('page_settle'))
  context.on?.(
    'response',
    response => void answered(response).catch(reportCustodyFailure('page_settle')),
  )
}

/** What Chromium tells of one entry that a page wrote into its `localStorage` or `sessionStorage`. */
interface StoredItem {
  readonly storageId: { readonly securityOrigin?: string; readonly storageKey?: string }
  readonly key: string
  readonly newValue: string
}
