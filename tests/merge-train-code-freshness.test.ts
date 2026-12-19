import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createCodeFreshness } from '../scripts/lib/merge-train-code-freshness.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
// Partial .d.mts: load the consumer surface untyped, like the other merge-train suites.
const q = await import(pathToFileURL(join(ROOT, 'scripts/lib/merge-train-queue.mjs')).href)

function tmp(t: { after(fn: () => void): void }, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** drainRollingTrain harness: injected fingerprint reader, cycle runner and lock that records holds. */
function harness(
  t: { after(fn: () => void): void },
  fingerprints: string[],
  cyclesWithWork: number,
) {
  const dir = tmp(t, 'mt-fresh-')
  const logs: string[] = []
  let reads = 0
  const read = () => fingerprints[Math.min(reads++, fingerprints.length - 1)]!
  const lock = { held: 0, acquired: 0 }
  let ran = 0
  const deps = {
    file: join(dir, 'q.json'),
    lockPath: join(dir, 'l'),
    redLock: join(dir, 'main-red.lock'),
    stopped: () => false,
    coalesce: async () => null,
    sweepOrphans: async () => {},
    codeFreshness: createCodeFreshness(read, m => logs.push(m)),
    acquireLock: () => {
      lock.held += 1
      lock.acquired += 1
      return { release: () => (lock.held -= 1) }
    },
    runCycle: async () => {
      assert.equal(lock.held, 1, 'cycles run under the consumer flock')
      ran += 1
      return ran <= cyclesWithWork
        ? { dequeued: 1, merged: [`b${ran}`], queue: { settled: { failed: [] } } }
        : { dequeued: 0 }
    },
  }
  return { deps, logs, lock, ran: () => ran }
}

describe('merge-train consumer code freshness', () => {
  test('unchanged code keeps cycling until the queue drains', async t => {
    const h = harness(t, ['aaaa'], 3)
    const r = await q.drainRollingTrain({ base: 'main' }, h.deps)
    assert.equal(r.status, 'DRAINED')
    assert.equal(r.cycles.length, 3)
    assert.equal(h.ran(), 4)
    assert.deepEqual(h.logs, [])
  })

  test('code changed after a cycle: stop before the next claim, flock released', async t => {
    // baseline read, check before cycle 1 (same), check before cycle 2 (changed)
    const h = harness(t, ['a'.repeat(40), 'a'.repeat(40), 'b'.repeat(40)], 5)
    const r = await q.drainRollingTrain({ base: 'main' }, h.deps)
    assert.equal(r.status, 'CODE_STALE')
    assert.equal(r.cycles.length, 1, 'the settled cycle is reported, no further claim made')
    assert.equal(h.ran(), 1)
    assert.equal(h.lock.acquired, 1)
    assert.equal(h.lock.held, 0, 'consumer flock released')
    assert.deepEqual(r.codeStale, { old: 'a'.repeat(12), new: 'b'.repeat(12) })
    assert.deepEqual(h.logs, [`CONSUMER_CODE_STALE old=${'a'.repeat(12)} new=${'b'.repeat(12)}`])
  })
})
