/**
 * Typing into a page and pressing its controls (`layer: boundary`), so that a page takes them only as the one it is by then. An
 * app may send the browser elsewhere at any moment, also between Kovo's look at a page and its typing there, and a selector then
 * finds a field of the next page. So the element itself is taken first: it belongs to one document. Then the address is judged,
 * and nothing done to the element reaches a later document.
 */
import type {
  AuthBrowserElement,
  AuthBrowserLocator,
  AuthBrowserPage,
} from './auth-browser-driver.ts'
import { POLL_MS } from './sign-in-fields.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

/** Throws unless the page at this address may take what Kovo is about to type or press there. */
export type PageJudge = (url: string) => void

const isConnected = (element: Element): boolean => element.isConnected

/**
 * Does `act` on the element that `found` selects on the page as it is now, once `takes` let that page have it. `ready`: what the
 * element has to be before that. When the page goes away earlier, the next one is judged in its place.
 */
export async function onPage<T>(
  page: AuthBrowserPage,
  found: AuthBrowserLocator,
  takes: PageJudge,
  act: (element: AuthBrowserElement, leftMs: () => number) => Promise<T>,
  timeoutMs = 5_000,
  ready: readonly ('visible' | 'enabled' | 'editable')[] = ['visible'],
): Promise<T> {
  const untilMs = Date.now() + timeoutMs
  const leftMs = (): number => Math.max(1, untilMs - Date.now())
  for (;;) {
    takes(page.url())
    while ((await found.count()) === 0 && Date.now() < untilMs) {
      await page.waitForTimeout(POLL_MS)
      takes(page.url())
    }
    const element = await found.elementHandle({ timeout: leftMs() })
    // In this order: the address is at least as new as the element, and an element of an older document takes nothing.
    takes(page.url())
    let hasActed = false
    try {
      for (const state of ready) await element.waitForElementState(state, { timeout: leftMs() })
      hasActed = true
      return await act(element, leftMs)
    } catch (error) {
      if (Date.now() >= untilMs) throw error
      // The page may have drawn it anew. An element of a page that is gone cannot be asked.
      const isThere = await element
        .evaluate(isConnected, null)
        .catch(reportCustodyFailure('page_settle'))
      if (isThere === true) throw error
      if (isThere === false) continue
      // Its successor is there once it can be read, and then `page.url()` is that one's.
      await found.count()
      takes(page.url())
      if (hasActed) throw error
    }
  }
}

/** `closed`: the page lets nobody type into the field now. `stayed_empty`: something else kept the focus. */
type Typed = 'typed' | 'stayed_empty' | 'closed'

/** Runs in the page, in one turn: the text goes into this field, or nowhere. */
function typeHere(element: Element, value: string): Typed {
  const field = element as HTMLInputElement
  if (field.closest('[inert]') !== null || !field.matches(':read-write')) return 'closed'
  const root = field.getRootNode() as Document | ShadowRoot
  const { ownerDocument: page } = field
  field.focus()
  if (root.activeElement !== field) return field.value === '' ? 'stayed_empty' : 'typed'
  field.select()
  // As a person's own typing, this gives the page events that it can trust.
  if (value === '') page.execCommand('delete')
  else page.execCommand('insertText', false, value)
  return 'typed'
}

/** Puts `value` into `field` in place of what it holds, once the field can be changed. */
export const typeOnPage = (
  page: AuthBrowserPage,
  field: AuthBrowserLocator,
  value: string,
  takes: PageJudge,
  timeoutMs?: number,
): Promise<Exclude<Typed, 'closed'>> =>
  onPage(
    page,
    field,
    takes,
    async (element, leftMs) => {
      for (;;) {
        const went = await element.evaluate(typeHere, value)
        if (went !== 'closed') return went
        if (leftMs() === 1)
          throw new Error(
            'The field took no text in time: the element is inert, or is no field for a text.',
          )
        await page.waitForTimeout(POLL_MS)
      }
    },
    timeoutMs,
    ['visible', 'enabled', 'editable'],
  )
