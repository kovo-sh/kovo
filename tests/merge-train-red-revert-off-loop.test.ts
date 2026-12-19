/**
 * merge-train-red-revert.mts `defaultRedRevertDeps.runMergeBatch`: the revert's merge-batch gate runs inside the
 * merge-queue daemon's async loop, so it must run OFF the event loop (the daemon's signal handlers, watch wakes and
 * sweep timer stay live for the whole gate) and die with the daemon's second-signal abort. A blocking spawnSync froze
 * them for the full gate. Real merge-batch.mjs child in a scratch non-repo dir (it exits at once), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { defaultRedRevertDeps } from '../scripts/lib/merge-train-red-revert.mts'

async function deps(t: TestContext, abortSignal: AbortSignal) {
  const dir = mkdtempSync(join(tmpdir(), 'red-revert-off-loop-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return defaultRedRevertDeps(
    { repo: dir, base: 'main', remoteGate: 'local', push: false },
    {
      lockFile: join(dir, 'main-red.lock'),
      stateDir: dir,
      queueFile: join(dir, 'queue.json'),
      env: { ...process.env, KOVO_STATE_DIR: dir },
      acquireLock: () => null,
      log: () => {},
      abortSignal,
    },
  )
}

test('the revert merge-batch gate runs off the event loop: timers fire while it runs', async t => {
  const d = await deps(t, new AbortController().signal)
  let ticks = 0
  const timer = setInterval(() => (ticks += 1), 1)
  try {
    const landed = await d.runMergeBatch('agents/red-revert-x', 'tok')
    assert.match(landed.status, /^INVALID_SUMMARY rc=2 /)
  } finally {
    clearInterval(timer)
  }
  assert.ok(ticks > 0, 'the daemon loop was frozen for the whole gate')
})

test('the daemon abort kills the gate: an aborted attempt never lands', async t => {
  const ctl = new AbortController()
  ctl.abort()
  const d = await deps(t, ctl.signal)
  const landed = await d.runMergeBatch('agents/red-revert-x', 'tok')
  assert.match(landed.status, /^INVALID_SUMMARY rc=143 /)
})
