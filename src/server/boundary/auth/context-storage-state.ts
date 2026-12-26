import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { appSessionStorage, sessionStorageInitScript } from '../custody/session-snapshot-codec.ts'
import type { PlaywrightStorageState } from '../custody/vault-types.ts'
import { custodyErrorDetail } from '../browser/browser-custody-failure.ts'

/** A storage plane the snapshot could not read: its absence from the state is a failed read, never an empty plane. */
export interface UnreadStoragePlane {
  readonly plane: 'indexeddb' | 'session_storage'
  readonly detail: string
}

/** A sign-in context's snapshot: what was read, and every plane that was not (`[]`: the state is complete). */
export interface ContextStorageRead {
  readonly state: PlaywrightStorageState
  readonly unread: readonly UnreadStoragePlane[]
}

type StorageEntries = Array<{ name: string; value: string }>

type SessionStorageRead =
  | { readonly kind: 'read'; readonly entries: StorageEntries }
  | { readonly kind: 'unread'; readonly plane: UnreadStoragePlane }

function unreadPlane(plane: UnreadStoragePlane['plane'], err: unknown): UnreadStoragePlane {
  const detail = custodyErrorDetail(err)
  console.warn(JSON.stringify({ type: `auth.${plane}.unread`, error: detail }))
  return { plane, detail }
}

/** One line naming the planes a snapshot lacks, for the operator or the sign-in's own refusal. */
export const unreadPlanesNote = (unread: readonly UnreadStoragePlane[]): string =>
  `Browser storage could not be read: ${unread.map(u => `${u.plane} (${u.detail})`).join(', ')}.`

/** `sessionStorage` of the page's current document; `unread` when the page cannot be read (an opaque origin). */
async function readSessionStorage(
  page: Pick<AuthBrowserPage, 'evaluate'>,
): Promise<SessionStorageRead> {
  try {
    const values: unknown = await page.evaluate(() => ({ ...window.sessionStorage }))
    if (values === null || typeof values !== 'object')
      return { kind: 'unread', plane: unreadPlane('session_storage', 'page returned no storage') }
    const entries = Object.entries(appSessionStorage(values as Record<string, string>)).flatMap(
      ([name, value]) => (typeof value === 'string' ? [{ name, value }] : []),
    )
    return { kind: 'read', entries }
  } catch (err) {
    return { kind: 'unread', plane: unreadPlane('session_storage', err) }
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
): Promise<ContextStorageRead> {
  const unread: UnreadStoragePlane[] = []
  const state = await context.storageState({ indexedDB: true }).catch(async (err: unknown) => {
    const plain = await context.storageState()
    unread.push(unreadPlane('indexeddb', err))
    return plain
  })
  const session = await readSessionStorage(page)
  if (session.kind === 'unread') return { state, unread: [...unread, session.plane] }
  const sessionStorage = session.entries
  const origin = URL.parse(page.url())?.origin
  if (sessionStorage.length === 0 || origin === undefined) return { state, unread }
  const own = state.origins.find(entry => entry.origin === origin) ?? { origin, localStorage: [] }
  const others = state.origins.filter(entry => entry.origin !== origin)
  return { state: { ...state, origins: [...others, { ...own, sessionStorage }] }, unread }
}

/**
 * A refreshed snapshot with the stored planes its own read lost at `origin` carried forward: a failed read never
 * replaces a stored plane with an empty one. A plane that was read (even empty) always wins.
 */
export function carryUnreadPlanes(
  read: ContextStorageRead,
  prior: PlaywrightStorageState,
  origin: CanonicalOrigin,
): PlaywrightStorageState {
  const held = prior.origins.find(entry => entry.origin === origin)
  if (held === undefined || read.unread.length === 0) return read.state
  const lost = new Set(read.unread.map(u => u.plane))
  const own = read.state.origins.find(entry => entry.origin === origin) ?? {
    origin,
    localStorage: [],
  }
  const merged = {
    ...own,
    ...(lost.has('session_storage') && held.sessionStorage
      ? { sessionStorage: held.sessionStorage }
      : {}),
    ...(lost.has('indexeddb') && held.indexedDB ? { indexedDB: held.indexedDB } : {}),
  }
  const others = read.state.origins.filter(entry => entry.origin !== origin)
  return { ...read.state, origins: [...others, merged] }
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
