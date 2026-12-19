/**
 * The standalone realistic-bench runner records every held-out seed it executes in the exposure registry
 * BEFORE any cell runs (the same `recordMatrixSeedExposure` helper the matrix uses), so a later matrix
 * `--certify` refuses those seeds and a certify draw skips them.
 *
 *   - real CLI: `--held-out --seeds` persists exposure even when every cell then fails fast.
 *   - re-recording the same explicit seeds (a matrix child after its parent recorded them) adds no duplicate.
 *   - a certify draw skips seeds a standalone run already executed (draw-cursor half of the leak).
 *   - clean twin: dev seeds leave the registry untouched; verified `--heldout-smoke-draw` cells record
 *     their seeds under `domain: 'smoke'` (exposed, but the certify index cursor never moves).
 *   - a forged smoke claim (seed not derived from the smoke HMAC domain in bounds) is refused pre-cell.
 *   - matrix held-out cells forward `--exposed-seeds` (and the smoke draw bounds) to the child runner.
 *
 * Cells fail fast on a missing `--resume-snapshot` directory, so no app boots. Uses a synthetic salt only.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import { drawUnburnedHeldoutSeeds, loadExposedSeedState } from '../scripts/bench-ledger.ts'
import { buildCells, cellChildArgs, parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import { parseRealisticArgs } from '../scripts/benchmark-realistic-args.ts'
import {
  assertSmokeDrawSeeds,
  recordMatrixSeedExposure,
} from '../scripts/lib/heldout-seed-exposure.ts'
import { listHeldoutSeedsWithIndices } from '../benchmarks/realistic-bench/generator/seeds.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const REALISTIC = join(REPO_ROOT, 'scripts', 'benchmark-realistic.ts')
const MATRIX = join(REPO_ROOT, 'scripts', 'benchmark-agentic-matrix.ts')
const TEST_SALT = 'realistic-bench-exposure-test-salt-0001'

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'realistic-exposure-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

async function run(t: TestContext, script: string, argv: string[]) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_RB_HELDOUT_SALT: TEST_SALT,
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_DATA_DIR
  const { child } = spawnDisposable(t, process.execPath, [script, ...argv], {
    cwd: REPO_ROOT,
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done =>
    child.once('close', exitCode => done(exitCode)),
  )
  return { code, stderr }
}

/** A standalone realistic run whose cells fail fast (missing resume checkpoint) after exposure is recorded. */
function realisticArgs(dir: string, exposedPath: string, seedArgs: string[]): string[] {
  return [
    '--app',
    'acme-saas',
    ...seedArgs,
    '--resume-snapshot',
    join(dir, 'no-such-snapshot'),
    '--exposed-seeds',
    exposedPath,
    '--out-dir',
    join(dir, 'out'),
    '--no-ledger',
  ]
}

describe('standalone realistic-bench held-out runs record exposure', { concurrency: true }, () => {
  test('a held-out run is recorded before its cells, and matrix --certify then refuses those seeds', async t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    const seeds = '1000001,1000002'
    const first = await run(
      t,
      REALISTIC,
      realisticArgs(dir, exposedPath, ['--held-out', '--seeds', seeds]),
    )
    assert.notEqual(first.code, 0, 'cells fail fast on the missing checkpoint')
    assert.doesNotMatch(first.stderr, /unknown flag/)
    const state = loadExposedSeedState(exposedPath)
    assert.deepEqual([...state.exposedSeeds].sort(), [1000001, 1000002], first.stderr)
    assert.equal(state.records.length, 1)
    assert.equal(state.records[0]!.domain, 'certify')
    assert.equal(state.highestIndex, -1, 'explicit seeds never advance the HMAC cursor')

    // A matrix child (or a rerun) re-recording already-exposed explicit seeds adds no duplicate record.
    recordMatrixSeedExposure(
      { seeds: [1000001, 1000002], exposedSeedsPath: exposedPath },
      'rerun',
      'sha',
    )
    assert.equal(
      loadExposedSeedState(exposedPath).records.length,
      1,
      'already-exposed seeds add no record',
    )

    const certify = await run(t, MATRIX, [
      '--certify',
      '--no-llm',
      '--seeds',
      `${seeds},1000003`,
      '--exposed-seeds',
      exposedPath,
      '--out-dir',
      join(dir, 'matrix-out'),
    ])
    assert.equal(certify.code, 2, certify.stderr)
    assert.match(certify.stderr, /already exposed by an earlier run: 1000001,1000002/)
    assert.equal(existsSync(join(dir, 'matrix-out')), false)
  })

  test('a certify draw skips certify-domain seeds a standalone run already executed', async t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    const listed = listHeldoutSeedsWithIndices(2, TEST_SALT, {
      startIndex: 0,
      domain: 'certify',
    }).map(s => s.seed)
    const r = await run(
      t,
      REALISTIC,
      realisticArgs(dir, exposedPath, ['--held-out', '--seeds', listed.join(',')]),
    )
    assert.notEqual(r.code, 0)
    const drawn = drawUnburnedHeldoutSeeds(3, TEST_SALT, undefined, REPO_ROOT, { exposedPath })
    assert.deepEqual(
      drawn.filter(seed => listed.includes(seed)),
      [],
    )
  })

  test('dev seeds record nothing; smoke-domain cells record their seeds as smoke exposure', async t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    const [smokeSeed] = listHeldoutSeedsWithIndices(1, TEST_SALT, {
      startIndex: 2,
      domain: 'smoke',
    })
    const smokeSeeds = [
      '--held-out',
      '--seeds',
      String(smokeSeed!.seed),
      '--heldout-smoke-draw',
      '2:2',
    ]
    const [dev, smoke] = await Promise.all([
      run(t, REALISTIC, realisticArgs(dir, exposedPath, ['--seed', '1'])),
      run(t, REALISTIC, realisticArgs(dir, exposedPath, smokeSeeds)),
    ])
    for (const r of [dev, smoke]) {
      assert.notEqual(r.code, 0)
      assert.doesNotMatch(r.stderr, /unknown flag|smoke HMAC domain/)
    }
    const state = loadExposedSeedState(exposedPath)
    assert.deepEqual([...state.exposedSeeds], [smokeSeed!.seed], smoke.stderr)
    assert.deepEqual(
      state.records.map(r => [r.domain, r.startIndex, r.endIndex]),
      [['smoke', 2, 2]],
    )
    assert.equal(state.highestIndex, -1, 'smoke exposure never advances the certify cursor')
    assert.throws(
      () => parseRealisticArgs(['--seed', '1', '--heldout-smoke-draw', '0:0'], {}),
      /--heldout-smoke-draw requires --held-out/,
    )
    for (const bad of ['smoke', '3:1', '-1:2'])
      assert.throws(
        () =>
          parseRealisticArgs(['--held-out', '--seeds', '1000009', '--heldout-smoke-draw', bad], {
            KOVO_RB_HELDOUT_SALT: TEST_SALT,
          }),
        /--heldout-smoke-draw must be <start>:<end>/,
      )
  })

  test('a forged smoke claim is refused before any cell runs and before any exposure write', async t => {
    const dir = tmp(t)
    const exposedPath = join(dir, 'EXPOSED_SEEDS.json')
    // A certify-domain seed (or a smoke seed outside the claimed bounds) cannot pass as smoke.
    const [certifySeed] = listHeldoutSeedsWithIndices(1, TEST_SALT, { domain: 'certify' })
    const [smokeAt5] = listHeldoutSeedsWithIndices(1, TEST_SALT, { startIndex: 5, domain: 'smoke' })
    for (const seed of [certifySeed!.seed, smokeAt5!.seed]) {
      const r = await run(
        t,
        REALISTIC,
        realisticArgs(dir, exposedPath, [
          '--held-out',
          '--seeds',
          String(seed),
          '--heldout-smoke-draw',
          '0:4',
        ]),
      )
      assert.notEqual(r.code, 0)
      assert.match(r.stderr, /do not derive from the smoke HMAC domain at indices 0\.\.4/)
      assert.equal(
        existsSync(join(dir, 'out')),
        false,
        'refused at parse, before the out dir / any cell',
      )
    }
    assert.equal(existsSync(exposedPath), false)
    const smokeDraw = { domain: 'smoke' as const, startIndex: 0, endIndex: 3 }
    assert.throws(
      () => assertSmokeDrawSeeds([certifySeed!.seed], smokeDraw, TEST_SALT),
      /do not derive from the smoke HMAC domain/,
    )
    const smokeSeeds = listHeldoutSeedsWithIndices(2, TEST_SALT, { startIndex: 0, domain: 'smoke' })
    assertSmokeDrawSeeds(
      smokeSeeds.map(entry => entry.seed),
      { ...smokeDraw, endIndex: smokeSeeds[1]!.index },
      TEST_SALT,
    )
  })

  test('matrix held-out cells forward the registry and HMAC domain to the child runner', () => {
    const exposedSeedsPath = '/tmp/exposure-registry.json'
    const flagValue = (argv: string[], flag: string) => argv[argv.indexOf(flag) + 1]
    for (const domain of ['certify', 'smoke'] as const) {
      const [smokeSeed] = listHeldoutSeedsWithIndices(1, TEST_SALT, { domain: 'smoke' })
      const args = parseMatrixArgs(
        ['--no-llm', '--seeds', String(smokeSeed!.seed), '--exposed-seeds', exposedSeedsPath],
        {
          KOVO_RB_HELDOUT_SALT: TEST_SALT,
        },
      )
      const draw = domain === 'smoke' ? { heldoutDraw: { domain, startIndex: 0, endIndex: 0 } } : {}
      const matrixArgs = { ...args, ...draw }
      const childArgs = cellChildArgs(buildCells(matrixArgs)[0]!, matrixArgs)
      const parsed = parseRealisticArgs(childArgs.slice(1), { KOVO_RB_HELDOUT_SALT: TEST_SALT })
      assert.equal(flagValue(childArgs, '--exposed-seeds'), exposedSeedsPath)
      assert.equal(parsed.exposedSeedsPath, exposedSeedsPath)
      assert.deepEqual(
        parsed.heldoutSmokeDraw,
        domain === 'smoke' ? { startIndex: 0, endIndex: 0 } : undefined,
      )
    }
  })
})
