/**
 * QA 518c92719 P2: the auto-replay probe claim reads and re-stamps the reviewer outage under its file lock. A verdict
 * that clears the outage (`clearOutage`) while the pass awaits the train-queue read must stay cleared: the pass must
 * not re-stamp the outage from the state it read before the await, and with the outage gone it replays every range.
 * A probe claimed by another pass in between keeps this pass paused (no second probe).
 */
import assert from 'node:assert/strict'
import type { spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { R305_GEMINI_SPILLOVER_OPUS_RETRY_MS } from '../scripts/lib/opus-quota-outage.mts'
import { autoReplayErroredReviews } from '../scripts/lib/post-merge-review-auto-replay.mts'
import { type ReviewFn, runPostMergeReview } from '../scripts/lib/post-merge-review.mts'
import { clearOutage, readOutage, recordOutage } from '../scripts/lib/review-proxy-outage.mts'

const outage: ReviewFn = async () => ({
  verdict: 'DEGRADED_ASYNC',
  reason: 'reviewer_outage: every reviewer route is out of quota or unavailable (local: http=503)',
  outage: true,
})

/** Two outage-errored ranges and a recorded reviewer outage whose probe is due at `probeAt`. */
async function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'pmr-replay-race-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const said: string[] = []
  const say = (m: string) => void said.push(m)
  for (const n of [1, 3]) {
    await runPostMergeReview(
      {
        repo: dir,
        baseSha: `${n}`.repeat(40),
        headSha: `${n + 1}`.repeat(40),
        branches: [{ name: `agents/b${n}`, sha: `${n + 1}`.repeat(40) }],
        stateDir: dir,
        queueFile: join(dir, 'review-queue.json'),
      },
      { review: outage, say },
    )
  }
  const recorded = readOutage(dir, 'reviewer')
  assert.equal(recorded.kind, 'outage')
  const checkedAt = Date.parse(recorded.kind === 'outage' ? recorded.checkedAt : '')
  const probeAt = checkedAt + R305_GEMINI_SPILLOVER_OPUS_RETRY_MS + 1000
  const spawned: string[][] = []
  const spawnChild = ((cmd: string, args: string[]) => {
    spawned.push([cmd, ...args])
    return Object.assign(new EventEmitter(), { unref: () => {}, pid: 1 })
  }) as unknown as typeof spawn
  const replay = () =>
    autoReplayErroredReviews(
      { repo: dir, stateDir: dir, trainQueue: join(dir, 'train-queue.json') },
      {
        ...{
          trigger: 'landing',
          env: { ...process.env, KOVO_GATE_STATE_DIR: dir },
          nowMs: probeAt,
        },
        ...{ backstopSec: 60, preflight: () => ({ kind: 'ready' }), spawnChild, say },
        scopeProbe: {
          env: {},
          run: () => ({ status: 1, stdout: '', stderr: '' }),
          platform: 'darwin',
        },
      },
    )
  return { dir, said, spawned, probeAt, replay }
}

test('a clearOutage that lands during the queue read is never undone by the probe re-stamp', async t => {
  const f = await fixture(t)
  const pass = f.replay() // gate read (probe due) runs synchronously, then the pass awaits the queue read
  assert.equal(clearOutage(f.dir, 'reviewer'), true)
  const r = await pass
  assert.equal(readOutage(f.dir, 'reviewer').kind, 'none', 'the cleared outage stays cleared')
  assert.equal(r.kind, 'replayed')
  assert.equal(
    r.kind === 'replayed' && r.reviewIds.length,
    2,
    'no outage left: every range replays',
  )
  assert.equal(f.spawned.length, 2)
  assert.ok(!f.said.some(l => l.startsWith('REVIEWER_OUTAGE_PROBE ')), f.said.join('\n'))
})

test('a probe claimed by another pass during the queue read keeps this pass paused', async t => {
  const f = await fixture(t)
  const pass = f.replay()
  recordOutage(f.dir, 'reviewer', 'other pass probe', f.probeAt) // the other pass's claim re-stamps first
  const r = await pass
  assert.equal(r.kind, 'outage')
  assert.equal(f.spawned.length, 0)
  const now = readOutage(f.dir, 'reviewer')
  assert.equal(now.kind === 'outage' && now.detail, 'other pass probe')
})
