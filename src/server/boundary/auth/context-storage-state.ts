import type { PlaywrightStorageState } from '../custody/vault-types.ts'
import type { PlaywrightContextLike } from './browser-session-auth-types.ts'

/**
 * Snapshot a sign-in context including IndexedDB, where some apps keep their session. Playwright fails the whole
 * snapshot when one database cannot be serialized, so cookies and localStorage are then read alone and the loss is named.
 */
export async function readContextStorageState(
  context: PlaywrightContextLike,
): Promise<PlaywrightStorageState> {
  try {
    return await context.storageState({ indexedDB: true })
  } catch (err) {
    const state = await context.storageState()
    const error = err instanceof Error ? err.message : String(err)
    console.warn(JSON.stringify({ type: 'auth.indexeddb.unread', error }))
    return state
  }
}
