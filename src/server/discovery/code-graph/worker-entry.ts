/**
 * `worker_threads` entrypoint for the code-graph parser: parses one shard of pre-read source files with Tree-sitter
 * WASM and streams {@link ShardMessage}s back (a structured failure on a throw, never a silent drop). A tripped runtime
 * contract is posted to the builder first, which records it in the run's scope.
 */
import { parentPort, workerData } from 'node:worker_threads'
import { createContractScope, invariant, withContractScope } from '../../core/contracts/index.ts'
import { parseShard } from './extract.ts'
import { codeGraphFailureReason } from './failure-reason.ts'
import { WORKER_SHARD_CONSERVED } from './shard-contract.ts'
import type { ShardItem, ShardMessage } from './types.ts'

const port = parentPort
if (!port) throw new Error('code-graph worker-entry must run inside a worker thread')
const { shard } = workerData as { readonly shard: readonly ShardItem[] }
let settled = 0
let endedEarly = false // a failed file ends the thread; the builder resumes the rest in a fresh one
const send = (msg: ShardMessage): void => {
  if (msg.kind === 'file' || msg.kind === 'file_failed') settled++
  if (msg.kind === 'file_failed') endedEarly = true
  port.postMessage(msg)
}
try {
  await withContractScope(createContractScope({ kind: 'worker', port }), async () => {
    await parseShard(shard, send)
    // At least one file: the builder makes no progress on a shard that settles none.
    const conserved = settled > 0 && (endedEarly || settled === shard.length)
    invariant(WORKER_SHARD_CONSERVED, conserved, { settled, given: shard.length })
  })
} catch (err) {
  const stack = err instanceof Error ? (err.stack ?? err.message) : String(err)
  send({ kind: 'worker_failed', reason: codeGraphFailureReason(err), stack })
}
