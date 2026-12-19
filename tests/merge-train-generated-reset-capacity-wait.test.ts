/**
 * The post-job offload capacity wait (scripts/lib/post-job-capacity-wait.mts) the merge train's generated-JSON row
 * tools now share with the kernel checks (merge-train-manifest-conflict.mts `runOnRowHost`): a `pool_saturated` pick
 * is re-run after a POST_JOB_OFFLOAD_WAIT until it places (the regen runs; no GENERATED_RESET_FAILED infra fault),
 * a pool saturated past the run timeout stays `unplaced` (capacity) with the spent budget named, and a routing miss or a
 * repo the pool never serves fails at once with no wait. Fake clock + scripted offload outcomes; real git for the
 * pool-served probe (this checkout holds POOL_REPO_GENESIS; a fresh temp repo does not).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { offloadWithCapacityWait } from '../scripts/lib/post-job-capacity-wait.mts'
import { POST_JOB_WAIT_PROBE_MS } from '../scripts/lib/post-job-placement.mts'
import type { OffloadOutcome } from '../scripts/lib/post-job-remote-offload.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SATURATED: OffloadOutcome = {
  where: 'unplaced',
  cause: 'capacity',
  reason: 'pick: pool_saturated',
}
const REMOTE: OffloadOutcome = {
  where: 'remote',
  node: 'kovo-worker-1',
  host: 'w1',
  result: { status: 0, stdout: '', stderr: '' },
}

function harness(outcomes: readonly OffloadOutcome[], cwd = ROOT, timeoutMs = 600_000) {
  let now = 0
  const lines: string[] = []
  const sleeps: number[] = []
  let calls = 0
  const spec = {
    label: 'regen-kernel-manifest',
    cwd,
    env: { PATH: process.env.PATH, HOME: process.env.HOME },
    timeoutMs,
    clock: { now: () => now, sleep: (ms: number) => void (sleeps.push(ms), (now += ms)) },
    say: (l: string) => void lines.push(l),
  }
  const out = offloadWithCapacityWait(spec, () => outcomes[Math.min(calls++, outcomes.length - 1)]!)
  return { out, lines, sleeps, calls }
}

test('saturated twice then placed: the regen runs remote after two POST_JOB_OFFLOAD_WAIT probes', () => {
  const h = harness([SATURATED, SATURATED, REMOTE])
  assert.equal(h.out.where, 'remote')
  assert.equal(h.calls, 3)
  assert.deepEqual(h.sleeps, [POST_JOB_WAIT_PROBE_MS, POST_JOB_WAIT_PROBE_MS])
  assert.equal(h.lines.length, 2)
  assert.match(
    h.lines[0]!,
    /^POST_JOB_OFFLOAD_WAIT label=regen-kernel-manifest .*pool_saturated.* attempt=1 /,
  )
})

test('saturated past the run timeout stays unplaced (capacity) with the spent budget named', () => {
  const h = harness([SATURATED], ROOT, POST_JOB_WAIT_PROBE_MS * 2)
  assert.equal(h.out.where, 'unplaced')
  assert.ok(h.out.where === 'unplaced' && h.out.cause === 'capacity')
  assert.match(
    h.out.where === 'unplaced' ? h.out.reason : '',
    /capacity wait spent \(waited_ms=40000 /,
  )
  assert.equal(h.calls, 3)
})

test('a routing miss fails at once: no wait', () => {
  const routing: OffloadOutcome = {
    where: 'unplaced',
    cause: 'routing',
    reason: 'pick: no_eligible_node',
  }
  const h = harness([routing])
  assert.deepEqual(h.out, routing)
  assert.deepEqual(h.sleeps, [])
})

test('a capacity miss on a repo the pool never serves is a routing miss: no wait', (t: TestContext) => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-capwait-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  spawnSync('git', ['init', '-q', repo])
  const h = harness([SATURATED], repo)
  assert.ok(h.out.where === 'unplaced' && h.out.cause === 'routing')
  assert.match(h.out.where === 'unplaced' ? h.out.reason : '', /repo-not-pool-served/)
  assert.deepEqual(h.sleeps, [])
})
