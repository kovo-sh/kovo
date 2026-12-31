// @closed-union
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { appSessionStorage, sessionStorageInitScript } from '../custody/session-snapshot-codec.ts'
import type { PlaywrightStorageState } from '../custody/vault-types.ts'
import { custodyErrorDetail } from '../browser/browser-custody-failure.ts'

/** A storage plane the snapshot could not read: its absence from the state is a failed read, never an empty plane. */
export type UnreadStoragePlane =
  /** Playwright reads IndexedDB for the whole context, so a failed read loses it for every origin. */
  | { readonly plane: 'indexeddb'; readonly scope: 'context'; readonly detail: string }
  /** `sessionStorage` is read from one page; `origin` is that page's (`null`: an opaque one). */
  | {
      readonly plane: 'session_storage'
      readonly scope: 'origin'
      readonly origin: CanonicalOrigin | null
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

function unreadDetail(plane: UnreadStoragePlane['plane'], err: unknown): string {
  const detail = custodyErrorDetail(err)
  console.warn(JSON.stringify({ type: `auth.${plane}.unread`, error: detail }))
  return detail
}

/** One line naming the planes a snapshot lacks, for the operator or the sign-in's own refusal. */
export const unreadPlanesNote = (unread: readonly UnreadStoragePlane[]): string =>
  `Browser storage could not be read: ${unread.map(u => `${u.plane} (${u.detail})`).join(', ')}.`

/** `sessionStorage` of the page's current document; `unread` when the page cannot be read (an opaque origin). */
async function readSessionStorage(
  page: Pick<AuthBrowserPage, 'evaluate' | 'url'>,
): Promise<SessionStorageRead> {
  const unread = (err: unknown): SessionStorageRead => {
    const detail = unreadDetail('session_storage', err)
    const origin = toCanonicalOrigin(page.url())
    return { kind: 'unread', plane: { plane: 'session_storage', scope: 'origin', origin, detail } }
  }
  try {
    const values: unknown = await page.evaluate(() => ({ ...window.sessionStorage }))
    if (values === null || typeof values !== 'object') return unread('page returned no storage')
    const entries = Object.entries(appSessionStorage(values as Record<string, string>)).flatMap(
      ([name, value]) => (typeof value === 'string' ? [{ name, value }] : []),
    )
    return { kind: 'read', entries }
  } catch (err) {
    return unread(err)
  }
}

/**
 * How Firestore's browser library names the store in which it keeps documents, if the app wants that: `firestore/<name of the
 * Firebase app>/<project>[.<database>]/main`, in version 8 as in 13. Only the name of the app may have a slash in it.
 */
// @syntactic-regex: wire-grammar `indexedDbStoragePrefix` of the `firebase` library — the whole name of its store
const FIRESTORE_STORE = /^firestore\/.+\/[^/]+\/main$/s

/**
 * `state` without the documents that Firestore's library keeps in the browser. They are the app's data and no part of a session,
 * the library loads them anew, and there may be more of them than a saved session may hold.
 */
const withoutDocuments = (state: PlaywrightStorageState): PlaywrightStorageState => ({
  ...state,
  origins: state.origins.map(entry => {
    if (entry.indexedDB === undefined) return entry
    const isKept = ({ name }: { name?: unknown }): boolean =>
      !FIRESTORE_STORE.test(String(name))
    return { ...entry, indexedDB: entry.indexedDB.filter(isKept) }
  }),
})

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
  const whole = await context.storageState({ indexedDB: true }).catch(async (err: unknown) => {
    const plain = await context.storageState()
    unread.push({
      plane: 'indexeddb',
      scope: 'context',
      detail: unreadDetail('indexeddb', err),
    })
    return plain
  })
  const state = withoutDocuments(whole)
  const session = await readSessionStorage(page)
  if (session.kind === 'unread') return { state, unread: [...unread, session.plane] }
  const sessionStorage = session.entries
  const origin = URL.parse(page.url())?.origin
  if (sessionStorage.length === 0 || origin === undefined) return { state, unread }
  const own = state.origins.find(entry => entry.origin === origin) ?? { origin, localStorage: [] }
  const others = state.origins.filter(entry => entry.origin !== origin)
  return { state: { ...state, origins: [...others, { ...own, sessionStorage }] }, unread }
}

/** The stored origins that get `lost` back: every one for a context-wide plane, one for a page's own. */
function restoredFrom(
  lost: UnreadStoragePlane,
  prior: PlaywrightStorageState,
  settledOrigin: CanonicalOrigin,
): PlaywrightStorageState['origins'] {
  switch (lost.plane) {
    case 'indexeddb':
      return prior.origins.flatMap(({ origin, indexedDB }) =>
        indexedDB ? [{ origin, localStorage: [], indexedDB }] : [],
      )
    case 'session_storage':
      return prior.origins.flatMap(({ origin, sessionStorage }) =>
        origin === (lost.origin ?? settledOrigin) && sessionStorage
          ? [{ origin, localStorage: [], sessionStorage }]
          : [],
      )
    default:
      return assertNever(lost)
  }
}

/**
 * A refreshed snapshot with the stored planes its own read lost carried forward: a failed read never replaces a stored
 * plane with an empty one. A plane that was read (even empty) always wins. `settledOrigin` is the page the refresh
 * settled on.
 */
export function carryUnreadPlanes(
  read: ContextStorageRead,
  prior: PlaywrightStorageState,
  settledOrigin: CanonicalOrigin,
): PlaywrightStorageState {
  const origins = new Map(read.state.origins.map(entry => [entry.origin, entry]))
  for (const lost of read.unread) {
    for (const held of restoredFrom(lost, prior, settledOrigin)) {
      const own = origins.get(held.origin)
      origins.set(held.origin, own ? { ...own, ...held, localStorage: own.localStorage } : held)
    }
  }
  return { ...read.state, origins: [...origins.values()] }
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
