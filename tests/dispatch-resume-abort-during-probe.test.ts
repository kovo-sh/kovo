/**
 * An abort raised while the `--after-branch` fail-fast watch runs its awaited initial producer probe still reaches the
 * inner wait (kovo-dispatch-resume.mts `failFastQueueWaiter`): the wait sees an aborted signal at once instead of
 * parking until its own end. Hermetic, < 5s: temp KOVO_STATE_DIR with no producer ledger (the probe says `waiting`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { failFastQueueWaiter } from '../scripts/lib/kovo-dispatch-resume.mts'

const PARK_MS = 3000

test('an abort during the initial producer probe reaches the inner queue wait', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dispatch-abort-probe-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const stateDir = join(root, 'state')
  const env = {
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    HOME: root,
    KOVO_POOL_OFF: '1',
  }
  const lines: string[] = []
  const waiter = failFastQueueWaiter(
    (_branches, at) =>
      new Promise(done => {
        const settle = (reason: string) => done({ ok: false, reason, waitedSec: 0, pending: '' })
        if (at.signal.aborted) return settle('aborted')
        const timer = setTimeout(() => settle('parked-to-end'), PARK_MS)
        at.signal.addEventListener('abort', () => {
          clearTimeout(timer)
          settle('aborted')
        })
      }),
    {
      env,
      repoDir: root,
      stateDir: join(stateDir, 'dag-runs'),
      say: l => lines.push(l),
      pollMs: 60_000,
    },
  )
  const ctl = new AbortController()
  const pending = waiter(['agents/prod'], { id: 'n1', signal: ctl.signal })
  ctl.abort() // the watch is suspended in its awaited initial probe
  const r = await pending
  assert.equal(r.ok, false)
  assert.equal(r.ok === false && r.reason, 'aborted', lines.join('\n'))
})
