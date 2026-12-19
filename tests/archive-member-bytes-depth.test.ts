/**
 * `archiveMemberBytes` nesting depth never reaches the JS call stack: a deeply nested (or self-reproducing, e.g. a gzip
 * quine) archive ends on the shared decoded-byte budget as `unscannable`, or opens whole, but never throws `RangeError`.
 * The walk runs in a Worker with a small stack so a recursive walker overflows at a fixture depth that stays cheap.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Worker } from 'node:worker_threads'
import { gzipSync } from 'node:zlib'

// A recursive walker overflows a 0.5 MiB stack near 1,000-1,500 levels; 3,000 levels (~103 MiB decoded in total) and a
// 96 MiB budget (spent ~2,500 levels deep) both pass that depth with margin.
const DEPTH = 3000

function nestedGzip(depth: number): Uint8Array {
  let b: Uint8Array = new TextEncoder().encode('leaf')
  for (let k = 0; k < depth; k++) b = gzipSync(b, { level: 0 })
  return b
}

function runInSmallStack(bytes: Uint8Array, limit: number): Promise<unknown> {
  const moduleUrl = new URL('../src/server/core/http/archive-member-bytes.ts', import.meta.url).href
  const src = `
    const { parentPort, workerData } = require('node:worker_threads')
    import(workerData.moduleUrl).then(({ archiveMemberBytes }) => {
      try {
        const r = archiveMemberBytes(workerData.bytes, workerData.limit)
        parentPort.postMessage(r.kind === 'members' ? { kind: r.kind, count: r.views.length } : { kind: r.kind })
      } catch (e) {
        parentPort.postMessage({ threw: e instanceof Error ? e.name : String(e) })
      }
    })`
  const worker = new Worker(src, {
    eval: true,
    workerData: { moduleUrl, bytes, limit },
    resourceLimits: { stackSizeMb: 0.5 },
  })
  return new Promise((resolve, reject) => {
    worker.once('message', m => {
      resolve(m)
      void worker.terminate()
    })
    worker.once('error', reject)
  })
}

test('deep nesting within budget opens every level without a stack overflow', async () => {
  assert.deepEqual(await runInSmallStack(nestedGzip(DEPTH), 512 * 1024 * 1024), {
    kind: 'members',
    count: DEPTH,
  })
})

test('deep nesting over budget is unscannable, never a RangeError', async () => {
  assert.deepEqual(await runInSmallStack(nestedGzip(DEPTH), 96 * 1024 * 1024), {
    kind: 'unscannable',
  })
})
