import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'

const PARKED_POOL = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] })

const runGuard = (args: readonly string[]) => {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_COMPUTE_POOL: PARKED_POOL }
  for (const k of [
    'NODE_TEST_CONTEXT',
    'KOVO_POOL_REMOTE',
    'KOVO_ALLOW_LOCAL_HEAVY',
    'KOVO_POOL_OFF',
    'CI',
  ])
    delete env[k]
  return spawnSync(
    process.execPath,
    ['scripts/lib/forbid-local-heavy.mts', 'run-fast-tests.sh', ...args],
    { encoding: 'utf8', env },
  )
}

test('parked local: run-fast-tests.sh --check-only quarantine validation is introspection, allowed', () => {
  const r = runGuard(['--check-only', '--quarantine', 'tests/QUARANTINE.json'])
  assert.equal(r.status, 0, r.stderr)
  assert.doesNotMatch(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY/)
})

test('parked local: a real run-fast-tests.sh suite run is still refused with exit 75', () => {
  const r = runGuard(['--quarantine', 'tests/QUARANTINE.json'])
  assert.equal(r.status, 75)
  assert.match(r.stderr, /LOCAL_DISABLED_FORBID_HEAVY script=run-fast-tests\.sh/)
})
