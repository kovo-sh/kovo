import assert from 'node:assert/strict'
import { test } from 'node:test'
import { spawnTestChild } from '../scripts/lib/fast-test-spawn.mts'

// GATE_FILE_MS (run-fast-tests.sh) and shard balancing read `ms`: it must stop at the child's own exit, never at the
// later `close` that waits for the group teardown of a lingering grandchild still holding the stdout pipe.
test('ms is spawn -> child exit, excluding the kill grace spent reaping a SIGTERM-ignoring grandchild', async () => {
  const killGraceMs = 1_500
  // The shell exits at once; its backgrounded grandchild ignores SIGTERM and keeps stdout open, so `close` only
  // fires after the group SIGKILL that follows the grace.
  const script = "trap '' TERM; sleep 30 & echo started"
  const t0 = performance.now()
  const res = await spawnTestChild('/bin/sh', ['-c', script], {
    env: process.env,
    timeoutMs: 20_000,
    maxOutputBytes: 1024 * 1024,
    stuckMs: null,
    killGraceMs,
  })
  const settledMs = performance.now() - t0
  assert.equal(res.err, null)
  assert.match(res.stdout, /started/)
  assert.ok(
    settledMs >= killGraceMs,
    `settle waited for the group teardown (${Math.round(settledMs)}ms)`,
  )
  assert.ok(res.ms < killGraceMs, `ms ${res.ms} excludes the ${killGraceMs}ms post-exit teardown`)
})
