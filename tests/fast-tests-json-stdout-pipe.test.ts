import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

// The merge gate reads `run-fast-tests.sh --check-only --json` through a pipe. console.log on a POSIX pipe is
// async, so process.exit() right after it cut the >128 KiB inventory short and every sharded gate fell back
// to a single node. A slow reader reproduces the truncation deterministically.
test('--check-only --json --shard inventory survives a slow pipe reader intact', () => {
  const r = spawnSync(
    'bash',
    [
      '-c',
      'bash scripts/run-fast-tests.sh --check-only --json --shard 1/1 --quarantine tests/QUARANTINE.json | (sleep 0.5; cat)',
    ],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  )
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout) as { ok: boolean; shardFiles: string[] }
  assert.equal(report.ok, true)
  assert.ok(report.shardFiles.length > 0)
})
