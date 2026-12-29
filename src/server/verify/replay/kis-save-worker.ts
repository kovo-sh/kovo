/**
 * `worker_threads` entrypoint of KIS saves (`layer: verify`), spawned and fed by `kis-save-thread.ts`. It does the
 * work that grows with the run's history: rebuild the capsule, name its operation, sanitize, content-address, then read
 * the stored row back and replay it. All of it runs through the functions a synchronous save calls, over one
 * `kisTextMemo` that lives as long as the run holds the thread. It never touches the run store.
 */
import { parentPort } from 'node:worker_threads'
import type { KernelInputSnapshotInsert } from '../../store.ts'
import { prepareKernelInputSnapshot, type KernelInputSnapshotV1 } from './kernel-input-snapshot.ts'
import { readBackPersistedKis } from './kis-live-parity.ts'
import { KisDeltaDecoder } from './kis-save-delta.ts'
import type { KisSaveAsk, KisSaveForget, KisSaveReply } from './kis-save-thread.ts'
import { kisTextMemo } from './kis-text-work.ts'
import { resolvedOpIdOf } from './live-kis-sink.ts'

/** Everything this thread keeps between messages: one run's, never the next one's. */
const emptyRun = () => ({
  texts: kisTextMemo(),
  decoder: new KisDeltaDecoder(),
  /** Bodies the run store holds exactly as they were sent back, keyed like its rows (run, digest): never sent again. */
  held: new Set<string>(),
  /** The capsule sent back last, until the store's answer to it is read back. */
  open: null as {
    readonly live: KernelInputSnapshotV1
    readonly insert: KernelInputSnapshotInsert
  } | null,
})
let run = emptyRun()
const heldKey = (runId: string, sha256: string): string => `${runId}\0${sha256}`

function replyTo(ask: KisSaveAsk, captured: KernelInputSnapshotV1 | null): KisSaveReply {
  const { texts, held } = run
  switch (ask.kind) {
    case 'prepare': {
      run.open = null
      if (captured === null) throw new TypeError('kis: nothing to prepare')
      const live =
        ask.operation === 'probe'
          ? { ...captured, opId: resolvedOpIdOf(() => captured, texts) }
          : captured
      const prepared = prepareKernelInputSnapshot(live, { runId: ask.runId }, texts)
      if (prepared.kind === 'over_cap') return prepared
      const { insert } = prepared
      run.open = { live, insert }
      const exchanges = insert.exchanges.filter(e => !held.has(heldKey(ask.runId, e.sha256)))
      return { kind: 'prepared', insert: { ...insert, exchanges } }
    }
    case 'stored': {
      if (run.open === null) throw new TypeError('kis: a stored row answers no prepared capsule')
      const { live, insert } = run.open
      run.open = null
      const stored = new Map<string, string | null>(insert.exchanges.map(e => [e.sha256, e.body]))
      for (const [sha256, body] of ask.alteredBodies) stored.set(sha256, body)
      const row = { runId: insert.runId, snapshotJson: ask.alteredJson ?? insert.snapshotJson }
      const readKisExchange = (_runId: string, sha256: string) => stored.get(sha256) ?? null
      const readBack = readBackPersistedKis({ readKisExchange }, row, live, texts)
      const altered = new Set(ask.alteredBodies.map(([sha256]) => sha256))
      for (const { sha256 } of insert.exchanges)
        if (!altered.has(sha256)) held.add(heldKey(insert.runId, sha256))
      return { kind: 'read_back', readBack }
    }
  }
}

const port = parentPort
if (port === null) throw new Error('kis-save-worker.ts runs as a worker thread only')
port.on('message', (ask: KisSaveAsk | KisSaveForget) => {
  if (ask.kind === 'forget') {
    run = emptyRun()
    return
  }
  // Outside the guard: a delta that does not decode leaves the two sides' ids apart, so it ends this thread and the next
  // save starts a new one that is sent everything again.
  const captured =
    ask.kind === 'prepare' ? (run.decoder.decode(ask.capsule) as KernelInputSnapshotV1) : null
  let reply: KisSaveReply
  try {
    reply = replyTo(ask, captured)
  } catch (err) {
    reply = { kind: 'failed', errorName: err instanceof Error ? err.name : typeof err }
  }
  port.postMessage(reply)
})
