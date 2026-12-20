/**
 * QA 518c92719 guards (synthetic salt only):
 * - `run.ts serve` on a held-out seed records the seed in the exposure registry BEFORE the lab
 *   boots, so a later `--certify --seeds <served seed>` is refused.
 * - An explicit `--exposed-seeds` path ADDS to the host-wide store instead of replacing it.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import {
  loadExposedSeedState,
  recordExposedHeldoutSeeds,
} from '../scripts/lib/heldout-exposed-seed-store.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const RUN_TS = join(REPO, 'benchmarks/realistic-bench/run.ts')
const SALT = 'synthetic-test-salt-0123456789ab'
const SEED = 1000123

const scratch = mkdtempSync(join(tmpdir(), 'rb-serve-exposure-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function serveHeldout(stateDir: string, outDir: string): Promise<{ code: number | null; stderr: string }> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(
      process.execPath,
      [RUN_TS, 'serve', '--app', 'acme-saas', '--seed', String(SEED), '--out-dir', outDir],
      {
        cwd: REPO,
        env: {
          ...process.env,
          KOVO_ALLOW_LOCAL_LAB: '1',
          KOVO_RB_HELDOUT_SALT: SALT,
          KOVO_BENCH_STATE_DIR: stateDir,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stderr = ''
    child.stdout.resume()
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString()
      if (stderr.includes('listening at')) child.kill('SIGINT')
    })
    child.on('error', reject)
    child.on('close', code => resolvePromise({ code, stderr }))
  })
}

test('serve records a held-out seed before boot; --certify --seeds reuse is refused', async () => {
  const stateDir = join(scratch, 'serve-state')
  const outDir = join(scratch, 'serve-out')
  const { code, stderr } = await serveHeldout(stateDir, outDir)
  assert.equal(code, 0, stderr)
  assert.match(stderr, new RegExp(`seed=${SEED} \\(held-out\\)`))
  assert.ok(existsSync(join(outDir, `acme-saas-${SEED}.groundtruth.json`)))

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

    recordExposedHeldoutSeeds(
      { certificateId: 'explicit-run', domain: 'smoke', startIndex: 0, endIndex: 0, seeds: [SEED + 1] },
      fresh,
    )
    const host = loadExposedSeedState()
    assert.ok(!host.exposedSeeds.has(SEED + 1), 'explicit-path writes stay in the explicit registry')
    assert.deepEqual(
      loadExposedSeedState(fresh).records.map(r => r.certificateId).sort(),
      ['explicit-run', 'host-run'],
    )
  } finally {
    if (prev === undefined) delete process.env.KOVO_BENCH_STATE_DIR
    else process.env.KOVO_BENCH_STATE_DIR = prev
  }
})
