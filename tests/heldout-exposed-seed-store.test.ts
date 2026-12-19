/**
 * Host-wide held-out exposure store: fresh checkouts never re-issue exposed seeds as certifying.
 *
 *   - Two fresh checkouts sharing one `KOVO_BENCH_STATE_DIR` draw disjoint certify windows.
 *   - Legacy per-checkout `EXPOSED_SEEDS.json` records and local ledger rows are honoured and migrated.
 *   - Explicitly reusing an exposed seed fails closed (`--certify`) or downgrades to non-certifying.
 *   - Concurrent writers (separate processes) never drop each other's records.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import {
  defaultExposedSeedsPath,
  drawUnburnedHeldoutSeedsWithMeta,
  loadExposedSeedState,
} from '../scripts/bench-ledger.ts'
import { parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const MATRIX_SCRIPT = join(REPO_ROOT, 'scripts', 'benchmark-agentic-matrix.ts')
const STORE_MODULE = pathToFileURL(
  join(REPO_ROOT, 'scripts', 'lib', 'heldout-exposed-seed-store.ts'),
).href
const TEST_SALT = 'heldout-exposed-seed-store-test-salt-01'

function tmp(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Point the host-wide store at a fresh state dir for this test only. */
function sharedStateDir(t: TestContext): string {
  const dir = tmp(t, 'bench-state-')
  const prior = process.env.KOVO_BENCH_STATE_DIR
  process.env.KOVO_BENCH_STATE_DIR = dir
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_BENCH_STATE_DIR
    else process.env.KOVO_BENCH_STATE_DIR = prior
  })
  return dir
}

function certifyDraw(checkout: string, record: boolean, id = 'cert') {
  return drawUnburnedHeldoutSeedsWithMeta(3, TEST_SALT, undefined, checkout, {
    domain: 'certify',
    recordExposure: record,
    certificateId: id,
  })
}

async function runChild(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<{ code: number | null; stderr: string }> {
  const { child } = spawnDisposable(t, process.execPath, args, {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
  const code = await new Promise<number | null>(done =>
    child.once('close', exitCode => done(exitCode)),
  )
  return { code, stderr }
}

describe('host-wide held-out exposure store', () => {
  test('a second fresh checkout never re-issues seeds the first checkout drew', t => {
    const stateDir = sharedStateDir(t)
    const checkout1 = tmp(t, 'checkout-1-')
    const checkout2 = tmp(t, 'checkout-2-')
    assert.equal(defaultExposedSeedsPath(), join(stateDir, 'exposed-heldout-seeds.json'))

    const first = certifyDraw(checkout1, true, 'checkout-1')
    assert.equal(first.startIndex, 0)
    const second = certifyDraw(checkout2, true, 'checkout-2')
    assert.ok(
      second.startIndex > first.endIndex,
      `${second.startIndex} must exceed ${first.endIndex}`,
    )
    assert.deepEqual(
      second.seeds.filter(seed => first.seeds.includes(seed)),
      [],
    )

    const state = loadExposedSeedState(undefined, checkout1)
    for (const seed of [...first.seeds, ...second.seeds]) assert.ok(state.exposedSeeds.has(seed))
    assert.equal(state.highestIndex, second.endIndex)
  })

  test('legacy per-checkout registry and ledger rows are honoured and migrated', t => {
    sharedStateDir(t)
    const legacy = tmp(t, 'checkout-legacy-')
    // The legacy checkout burned the certify window 0..2 and ran one more held-out seed (ledger only).
    const burned = certifyDraw(tmp(t, 'probe-'), false)
    mkdirSync(join(legacy, 'benchmarks', 'realistic-bench'), { recursive: true })
    writeFileSync(
      join(legacy, 'benchmarks', 'realistic-bench', 'EXPOSED_SEEDS.json'),
      JSON.stringify({
        schemaVersion: 1,
        highestIndex: burned.endIndex,
        records: [{ certificateId: 'legacy', recordedAt: 'x', ...burned }],
      }),
    )
    mkdirSync(join(legacy, 'benchmarks', 'results', 'runs'), { recursive: true })
    writeFileSync(
      join(legacy, 'benchmarks', 'results', 'runs', 'r1.jsonl'),
      `${JSON.stringify({ seed: 1_777_001 })}\n`,
    )

    const fromLegacy = certifyDraw(legacy, true, 'after-legacy')
    assert.ok(fromLegacy.startIndex > burned.endIndex)
    assert.deepEqual(
      fromLegacy.seeds.filter(seed => burned.seeds.includes(seed)),
      [],
    )

    // History now lives in the host-wide store: a fresh checkout sees every legacy exposure.
    const fresh = loadExposedSeedState(undefined, tmp(t, 'checkout-fresh-'))
    for (const seed of [...burned.seeds, 1_777_001, ...fromLegacy.seeds])
      assert.ok(fresh.exposedSeeds.has(seed))
    assert.equal(fresh.highestIndex, fromLegacy.endIndex)
    assert.deepEqual(fresh.records.map(r => r.certificateId).sort(), [
      'after-legacy',
      'legacy',
      'legacy-ledger-migration',
    ])
  })

  test('explicitly passing an exposed seed fails closed or is non-certifying', t => {
    sharedStateDir(t)
    const drawn = certifyDraw(tmp(t, 'checkout-'), true)
    const env = { KOVO_RB_HELDOUT_SALT: TEST_SALT }
    const reused = drawn.seeds.join(',')
    assert.throws(() => parseMatrixArgs(['--certify', '--seeds', reused], env), /already exposed/)
    const heldOut = parseMatrixArgs(['--held-out', '--seeds', reused], env)
    assert.equal(heldOut.certifying, false)
    assert.match(heldOut.nonCertifyingReason ?? '', /exposed-heldout-seed/)
  })

  test('CLI: a fresh checkout refuses --certify on a seed exposed via the shared store', async t => {
    const stateDir = sharedStateDir(t)
    const drawn = certifyDraw(tmp(t, 'checkout-'), true)
    const out = join(tmp(t, 'cli-out-'), 'out')
    const res = await runChild(
      t,
      [MATRIX_SCRIPT, '--certify', '--no-llm', '--seeds', drawn.seeds.join(','), '--out-dir', out],
      { KOVO_RB_HELDOUT_SALT: TEST_SALT, KOVO_BENCH_STATE_DIR: stateDir },
    )
    assert.equal(res.code, 2, res.stderr)
    assert.match(res.stderr, /already exposed/)
  })

  test('concurrent writers in separate processes never lose records', async t => {
    const stateDir = sharedStateDir(t)
    const writer = (n: number) =>
      [
        `const { recordExposedHeldoutSeeds } = await import(${JSON.stringify(STORE_MODULE)})`,
        `for (let i = 0; i < 5; i += 1) recordExposedHeldoutSeeds({ certificateId: 'w${n}-' + i,`,
        `domain: 'smoke', startIndex: -1, endIndex: -1, seeds: [${1_800_000 + n * 10} + i] })`,
      ].join('\n')
    const results = await Promise.all(
      [0, 1, 2, 3].map(n =>
        runChild(t, ['--input-type=module', '-e', writer(n)], { KOVO_BENCH_STATE_DIR: stateDir }),
      ),
    )
    for (const r of results) assert.equal(r.code, 0, r.stderr)
    const stored = JSON.parse(
      readFileSync(join(stateDir, 'exposed-heldout-seeds.json'), 'utf8'),
    ) as {
      records: unknown[]
    }
    assert.equal(stored.records.length, 20)
  })
})
