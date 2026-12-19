/**
 * scripts/lib/merge-train-speculative.mts: the head pass's settle write (applyBatchResults, ONE locked queue write)
 * failing on a queue-lock wait settled nothing, so it is an unsettled head pass like a merge-batch throw: the head's
 * claims and the speculative batch are released back to the queue and the fault propagates. It used to run outside
 * the try, leaving the head AND the speculative claims `in_flight` under the live consumer. Injected queue io. < 1s.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  runSpeculativeBatches,
  type Gate,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'

const LOCK_WAIT = 'merge-train-queue: lock busy for 30000ms'
const sha = (c: string) => c.repeat(40)

function harness(opts: { releaseFails: boolean }) {
  const head: QueueClaim[] = [{ branch: 'agents/head', sha: sha('a') }]
  const late: QueueClaim[] = [{ branch: 'agents/late', sha: sha('b') }]
  const batches = [head, late]
  const released: string[] = []
  const logs: string[] = []
  const red = mkdtempSync(join(tmpdir(), 'kovo-spec-settle-'))
  const io: SpeculativeIo = {
    runMergeBatch: async (_o, deps) => {
      const gate = (deps.wrapGate as (inner: Gate) => Gate)(async () => {
        await new Promise(r => setTimeout(r, 20)) // the speculative batch is claimed while the head gate runs
        return { ok: true }
      })
      await gate({
        baseSha: sha('c'),
        tipSha: sha('d'),
        label: 'h',
        hint: 'any',
        branches: [],
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      return {
        base: 'main',
        baseSha: sha('d'),
        gateCalls: 1,
        landings: 1,
        elapsedMs: 1,
        results: head.map(c => ({ branch: c.branch, status: 'MERGED' })),
        merged: [],
        failed: [],
      }
    },
    gate: async () => ({ ok: true }),
    buildTip: (_r: string, _b: string, branches: readonly { name: string; sha: string }[]) => ({
      tip: sha('f'),
      included: branches,
    }),
    revParse: () => sha('d'),
    treeOf: () => sha('e'),
    queue: {
      dequeueReadyBatch: () => batches.shift() ?? [],
      claimableCount: () => batches.length,
      criticalClaimable: () => false,
      passRate: lane => ({ lane, p: null, samples: 0 }),
      releaseClaims: (cs: readonly QueueClaim[]) => {
        if (opts.releaseFails && cs === head) throw new Error(LOCK_WAIT)
        released.push(...cs.map(c => c.branch))
      },
      applyBatchResults: () => {
        throw new Error(LOCK_WAIT)
      },
    },
    redLockPath: join(red, 'main-red.lock'),
    recordCriticalLane: () => {},
    pollMs: 1,
    sleep: () => Promise.resolve(),
    log: (l: string) => void logs.push(l),
  }
  const run = () =>
    runSpeculativeBatches({ repo: '/nonexistent', base: 'main' }, {}, {}, io).finally(() =>
      rmSync(red, { recursive: true, force: true }),
    )
  return { run, released, logs }
}

test('a settle write lost to a queue-lock wait releases the head and the speculative claims', async () => {
  const h = harness({ releaseFails: false })
  await assert.rejects(h.run(), new RegExp(LOCK_WAIT))
  assert.deepEqual(h.released.sort(), ['agents/head', 'agents/late'])
  assert.ok(
    h.logs.some(l => l.startsWith('SPECULATIVE_DISCARD reason=head_pass_error')),
    h.logs.join('\n'),
  )
})

test('a failed head release is logged and still releases the speculative batch', async () => {
  const h = harness({ releaseFails: true })
  await assert.rejects(h.run(), new RegExp(LOCK_WAIT))
  assert.deepEqual(h.released, ['agents/late'])
  assert.ok(
    h.logs.some(l => l.startsWith('HEAD_PASS_CLEANUP_FAILED step=release_head')),
    h.logs.join('\n'),
  )
})
