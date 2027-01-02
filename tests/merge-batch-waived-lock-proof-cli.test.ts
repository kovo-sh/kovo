/**
 * A waived main-red lock over the REAL merge-batch CLI: an unrelated landing keeps it, the landing that fixes the red clears
 * it. A file of its own: it alone takes a third of merge-batch-waived-lock-proof.test.ts's time.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { readRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { MERGE_BATCH, ENV, setup } from './helpers/waived-lock-repo.ts'

test('real CLI: an unrelated landing keeps the lock, then the fix lands and clears it', t => {
  const e = setup(t)
  const pool = join(e.root, 'pool.json')
  writeFileSync(pool, JSON.stringify({ nodes: [{ name: 'local', local: true }] }))
  const run = (branch: string) =>
    spawnSync(
      process.execPath,
      [
        MERGE_BATCH,
        branch,
        ...['--remote-gate', 'off'],
        ...['--clear-red-lock-if', e.token, '--no-opus-review', '--json'],
      ],
      {
        cwd: e.repo,
        encoding: 'utf8',
        env: {
          ...ENV,
          KOVO_MERGE_BATCH_GATE_CMD: 'true',
          KOVO_MERGE_NO_PUSH: '1',
          KOVO_STATE_DIR: e.stateDir,
          KOVO_GATE_STATE_DIR: e.stateDir,
          KOVO_TMPDIR: join(e.root, 'tmp'),
          KOVO_POOL_CONFIG: pool,
          KOVO_POOL_LEASES_PATH: join(e.root, 'leases.json'),
        },
      },
    )
  const other = run('other')
  assert.equal(other.status, 0, other.stderr)
  assert.match(other.stderr, /RED_LOCK_KEPT .*reason=still_red tests=tests\/t\.test\.ts/)
  assert.equal(readRedLock(e.lockFile)?.token, e.token)
  const fix = run('fix')
  assert.equal(fix.status, 0, fix.stderr)
  assert.match(fix.stderr, /RED_LOCK_CLEARED /)
  assert.equal(readRedLock(e.lockFile), null)
})
