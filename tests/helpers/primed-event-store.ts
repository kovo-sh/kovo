/**
 * Real primed `Store` for tests that hand a `RequestBroker` (or another seam) a storage sink: replaces
 * `{ event: () => {} } as never` internal fakes with the production `Store`, opened from the per-process
 * primed template (`openPrimedStore`) in a fresh temp data dir and torn down by the caller's hook.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Store } from '../../src/server/store.ts'
import { openPrimedStore } from './store-template.ts'

/** `onTeardown` is the `node:test` `after` / `t.after` that closes the store and removes its data dir. */
export function primedEventStore(label: string, onTeardown: (fn: () => void) => void): Store {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${label}-`))
  const store = openPrimedStore(join(dir, 'data'))
  onTeardown(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}
