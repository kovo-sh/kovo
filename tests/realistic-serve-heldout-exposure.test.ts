/**
 * QA 518c92719 guards (synthetic salt only):
 * - `run.ts serve` (real process) on a held-out seed records the seed in the exposure registry BEFORE the lab
 *   boots, so a later `--certify --seeds <served seed>` is refused.
 * - An explicit `--exposed-seeds` path ADDS to the host-wide store instead of replacing it.
 * - QA d69101ac3: explicit-path writes also land in the host-wide store, so a sibling worktree's default
 *   `--certify` reader sees the exposure and the certify cursor.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import {
  loadExposedSeedState,
  recordExposedHeldoutSeeds,
} from '../scripts/lib/heldout-exposed-seed-store.ts'
import { spawnAsync, type SpawnAsyncResult } from './helpers/spawn-async.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const RUN_TS = join(REPO, 'benchmarks/realistic-bench/run.ts')
const SALT = 'synthetic-test-salt-0123456789ab'
const SEED = 1000123

const scratch = mkdtempSync(join(tmpdir(), 'rb-serve-exposure-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

test('serve records a held-out seed before boot; --certify --seeds reuse is refused', async t => {
  const stateDir = join(scratch, 'serve-state')
  const store = join(stateDir, 'exposed-heldout-seeds.json')
  const stop = new AbortController()
  const served = spawnAsync(
    t,
    process.execPath,
    [
      RUN_TS,
      'serve',
      '--app',
      'acme-saas',
      '--seed',
      String(SEED),
      '--out-dir',
      join(scratch, 'out'),
    ],
    {
      cwd: REPO,
      env: {
        ...process.env,
        KOVO_ALLOW_LOCAL_LAB: '1',
        KOVO_RB_HELDOUT_SALT: SALT,
        KOVO_BENCH_STATE_DIR: stateDir,
      },
      signal: AbortSignal.any([t.signal, stop.signal]),
    },
  )
  let exited: SpawnAsyncResult | null = null
  served.then(
    r => (exited = r),
    () => {},
  )
  // serve runs until signalled: the exposure write happens before boot, so stop it once it lands.
  while (!existsSync(store)) {
    if (exited)
      assert.fail(`serve exited before recording exposure:\n${(exited as SpawnAsyncResult).stderr}`)
    await delay(20)
  }
  stop.abort()
  await served.catch(() => {})

  const prev = process.env.KOVO_BENCH_STATE_DIR
  process.env.KOVO_BENCH_STATE_DIR = stateDir
  try {
    assert.ok(loadExposedSeedState().exposedSeeds.has(SEED), 'served seed is recorded as exposed')
    assert.throws(
      () => parseMatrixArgs(['--certify', '--seeds', String(SEED)], { KOVO_RB_HELDOUT_SALT: SALT }),
      /--certify refuses held-out seeds already exposed by an earlier run: 1000123/,
    )
  } finally {
    if (prev === undefined) delete process.env.KOVO_BENCH_STATE_DIR
    else process.env.KOVO_BENCH_STATE_DIR = prev
  }
})

test('an explicit --exposed-seeds path adds to the host-wide store, never replaces it', () => {
  const stateDir = join(scratch, 'union-state')
  const prev = process.env.KOVO_BENCH_STATE_DIR
  process.env.KOVO_BENCH_STATE_DIR = stateDir
  try {
    recordExposedHeldoutSeeds({
      certificateId: 'host-run',
      domain: 'certify',
      startIndex: 0,
      endIndex: 4,
      seeds: [SEED],
      overlap: 'refuse',
    })
    const fresh = join(scratch, 'fresh-registry.json')
    const view = loadExposedSeedState(fresh)
    assert.ok(view.exposedSeeds.has(SEED), 'host exposure survives an explicit path')
    assert.equal(view.highestIndex, 4, 'host certify cursor survives an explicit path')
    assert.throws(
      () =>
        parseMatrixArgs(['--certify', '--seeds', String(SEED), '--exposed-seeds', fresh], {
          KOVO_RB_HELDOUT_SALT: SALT,
        }),
      /--certify refuses held-out seeds already exposed by an earlier run: 1000123/,
    )

    const written = recordExposedHeldoutSeeds(
      {
        certificateId: 'explicit-run',
        domain: 'certify',
        startIndex: 5,
        endIndex: 9,
        seeds: [SEED + 1],
        overlap: 'dedupe',
      },
      fresh,
    )
    assert.deepEqual(
      written.records.map(r => r.certificateId).sort(),
      ['explicit-run', 'host-run'],
      'returned view lists the record once',
    )
    // A sibling worktree reads only the host-wide store (no --exposed-seeds).
    const host = loadExposedSeedState()
    assert.ok(host.exposedSeeds.has(SEED + 1), 'explicit-path writes also land in the host store')
    assert.equal(host.highestIndex, 9, 'explicit-path certify cursor advances the host store')
    assert.throws(
      () =>
        parseMatrixArgs(['--certify', '--seeds', String(SEED + 1)], { KOVO_RB_HELDOUT_SALT: SALT }),
      /--certify refuses held-out seeds already exposed by an earlier run: 1000124/,
    )
    assert.deepEqual(
      loadExposedSeedState(fresh)
        .records.map(r => r.certificateId)
        .sort(),
      ['explicit-run', 'host-run'],
    )
  } finally {
    if (prev === undefined) delete process.env.KOVO_BENCH_STATE_DIR
    else process.env.KOVO_BENCH_STATE_DIR = prev
  }
})
