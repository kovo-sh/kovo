/**
 * A `run-fast-tests.sh` nested in a plain `node --test` suite (worker-self-check.sh, a developer's shell) leaves the
 * host's shared resources to the outer run, as it does in the gate, whose hermetic suites carry a sandboxed cache dir:
 * it never queues on the host test-slot pool (a busy node held it past its caller's 60 s cap) and never prunes a
 * compile cache it only inherited. Real processes over a temp HOME, < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

import { hostTestSlotCount } from '../scripts/lib/dynamic-test-slots.mts'
import { createHostTestSlotPool, createTestSlotPool } from '../scripts/run-fast-tests.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')

test('a nested runner finishes while every host slot is held, and leaves the inherited compile cache alone', async t => {
  const home = mkdtempSync(join(tmpdir(), 'nested-runner-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const suites = join(home, 'tests')
  const compileCache = join(home, 'compile-cache')
  for (const d of [suites, compileCache]) mkdirSync(d)
  writeFileSync(
    join(suites, 'one.test.ts'),
    "import { test } from 'node:test'\ntest('ok', () => {})\n",
  )

  const slots = hostTestSlotCount({ nproc: availableParallelism() })
  const pool = createTestSlotPool({ dir: join(home, '.cache/kovo/test-slots'), slots })
  t.after(() => pool.releaseAll())
  assert.equal((await pool.acquire(slots)).indices.length, slots, 'every host slot is held')

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    NODE_TEST_CONTEXT: 'child-v8', // what a plain `node --test` hands its suites
    NODE_COMPILE_CACHE: compileCache,
    KOVO_FAST_TEST_TIMINGS: '0',
  }
  for (const key of ['KOVO_CACHE_DIR', 'KOVO_TEST_SLOTS', 'KOVO_FAST_TEST_COMPILE_CACHE'])
    delete env[key]
  const args = ['--suites-only', '--json', '--jobs', '1', '--tests-dir', suites]
  const res = await spawnAsync(t, 'bash', [join(ROOT, 'scripts/run-fast-tests.sh'), ...args], {
    cwd: ROOT,
    env,
    signal: AbortSignal.any([t.signal, AbortSignal.timeout(20_000)]),
  })
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  assert.equal(JSON.parse(res.stdout).ok, true)
  assert.equal(existsSync(join(compileCache, '.kovo-prune.stamp')), false, 'no host-wide prune')
})

test('only a nested runner without its own cache dir skips the host slot pool', t => {
  const home = mkdtempSync(join(tmpdir(), 'nested-runner-pool-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  assert.equal(createHostTestSlotPool({ HOME: home, NODE_TEST_CONTEXT: 'child-v8' }), null)
  assert.notEqual(createHostTestSlotPool({ HOME: home }), null, 'a top-level runner is metered')
  const sandboxed = { HOME: home, NODE_TEST_CONTEXT: 'child-v8', KOVO_CACHE_DIR: join(home, 'c') }
  assert.notEqual(createHostTestSlotPool(sandboxed), null, 'a sandboxed cache dir has its own pool')
})
