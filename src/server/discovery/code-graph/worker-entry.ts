/**
 * `worker_threads` entrypoint for the code-graph parser: parses one shard of pre-read source files with Tree-sitter
 * WASM and streams {@link ShardMessage}s back (a structured failure on a throw, never a silent drop).
 */
import { parentPort, workerData } from 'node:worker_threads'
import { parseShard } from './extract.ts'
import { codeGraphFailureReason } from './failure-reason.ts'
import type { ShardItem, ShardMessage } from './types.ts'

const port = parentPort
if (!port) throw new Error('code-graph worker-entry must run inside a worker thread')
const { shard } = workerData as { readonly shard: readonly ShardItem[] }
const send = (msg: ShardMessage): void => port.postMessage(msg)
try {
  await parseShard(shard, send)
} catch (err) {
  const stack = err instanceof Error ? (err.stack ?? err.message) : String(err)
  send({ kind: 'worker_failed', reason: codeGraphFailureReason(err), stack })
}
