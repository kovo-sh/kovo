import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { appSessionStorage, sessionStorageInitScript } from '../custody/session-snapshot-codec.ts'
import type { PlaywrightStorageState } from '../custody/vault-types.ts'

/** `sessionStorage` of the page's current document; empty when the page cannot be read (an opaque origin). */
async function readSessionStorage(
  page: Pick<AuthBrowserPage, 'evaluate'>,
): Promise<Array<{ name: string; value: string }>> {
  try {
    const values: unknown = await page.evaluate(() => ({ ...window.sessionStorage }))
    if (values === null || typeof values !== 'object') return []
    return Object.entries(appSessionStorage(values as Record<string, string>)).flatMap(
      ([name, value]) => (typeof value === 'string' ? [{ name, value }] : []),
    )
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    console.warn(JSON.stringify({ type: 'auth.session_storage.unread', error }))
    return []
  }
}

/**
 * Snapshot a sign-in context including IndexedDB, where some apps keep their session, and `page`'s `sessionStorage`
 * (Playwright's snapshot has none). Playwright fails the whole snapshot when one database cannot be serialized, so
 * cookies and localStorage are then read alone and the loss is named.
 */
export async function readContextStorageState(
  context: Pick<AuthBrowserContext, 'storageState'>,
  page: Pick<AuthBrowserPage, 'evaluate' | 'url'>,
): Promise<PlaywrightStorageState> {
  const state = await context.storageState({ indexedDB: true }).catch(async (err: unknown) => {
    const plain = await context.storageState()
    const error = err instanceof Error ? err.message : String(err)
    console.warn(JSON.stringify({ type: 'auth.indexeddb.unread', error }))
    return plain
  })
  const sessionStorage = await readSessionStorage(page)
  const origin = URL.parse(page.url())?.origin
  if (sessionStorage.length === 0 || origin === undefined) return state
  const own = state.origins.find(entry => entry.origin === origin) ?? { origin, localStorage: [] }
  const others = state.origins.filter(entry => entry.origin !== origin)
  return { ...state, origins: [...others, { ...own, sessionStorage }] }
}

/** Seed `state`'s `sessionStorage`, which `newContext({ storageState })` ignores, before any page of `context` opens. */
export async function seedContextSessionStorage(
  context: Pick<AuthBrowserContext, 'addInitScript'>,
  state: PlaywrightStorageState,
): Promise<void> {
  const script = sessionStorageInitScript(
    new Map(
      state.origins.map(({ origin, sessionStorage }) => [
        origin,
        Object.fromEntries((sessionStorage ?? []).map(({ name, value }) => [name, value])),
      ]),
    ),
  )
  if (script === null) return
  if (!context.addInitScript) throw new Error('Browser context cannot restore sessionStorage.')
  await context.addInitScript(script)
}
