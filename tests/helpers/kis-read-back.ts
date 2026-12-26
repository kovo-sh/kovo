/** An in-memory capsule store that answers `readKisExchange` like the run store: the bodies its own inserts landed. */
import type { KisReadBackStore } from '../../src/server/verify/replay/kis-live-parity.ts'
import type { KisStoreLike } from '../../src/server/verify/replay/kernel-input-snapshot.ts'

export function withKisReadBack<S extends KisStoreLike>(store: S): S & KisReadBackStore {
  const bodies = new Map<string, string>()
  return {
    ...store,
    insertKernelInputSnapshot: row => {
      const inserted = store.insertKernelInputSnapshot(row)
      if (!('refused' in inserted))
        for (const { sha256, body } of row.exchanges) bodies.set(sha256, body)
      return inserted
    },
    readKisExchange: (_runId, sha256) => bodies.get(sha256) ?? null,
  }
}
