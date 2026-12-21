/**
 * `worker_threads` entrypoint for the code-graph parser: parses one shard of pre-read source files with Tree-sitter
 * WASM and posts back a {@link ShardResult} (a structured error on failure, never a silent drop).
 */
import { parentPort, workerData } from 'node:worker_threads'
import { parseShard } from './extract.ts'
import type { ShardItem, ShardResult } from './types.ts'

const port = parentPort
if (!port) throw new Error('code-graph worker-entry must run inside a worker thread')
const { shard } = workerData as { readonly shard: readonly ShardItem[] }
let result: ShardResult
try {
  result = { kind: 'ok', files: await parseShard(shard) }
} catch (err) {
  result = {
    kind: 'error',
    message: err instanceof Error ? (err.stack ?? err.message) : String(err),
  }
}
port.postMessage(result)
