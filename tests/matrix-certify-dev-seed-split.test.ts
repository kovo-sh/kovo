/**
 * A certifying matrix run contains ONLY fresh held-out seeds.
 *
 *   - parse time: `--certify` refuses any public dev seed (< HELDOUT_SEED_FLOOR) mixed into `--seeds`;
 *     a non-`--certify` mixed run is non-certifying.
 *   - defence in depth: `validateLedgerRow` / `buildLedgerRow` reject certifying=true on any
 *     non-held-out split or a dev-range seed.
 *   - clean twins: held-out-only `--certify` still certifies and its rows still validate.
 *   - real CLI: the refusal happens before any output directory is created.
 *
 * Uses a synthetic salt only.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  LEDGER_SCHEMA_VERSION,
  validateLedgerRow,
  type LedgerRow,
} from '../scripts/bench-ledger.ts'
import { parseMatrixArgs } from '../scripts/benchmark-agentic-matrix.ts'
import { buildLedgerRow } from '../scripts/score-primitives.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const MATRIX_SCRIPT = join(REPO_ROOT, 'scripts', 'benchmark-agentic-matrix.ts')
const ENV = { KOVO_RB_HELDOUT_SALT: 'matrix-certify-dev-seed-split-test-salt-01' }
const HELD_OUT = ['1000101', '1000202', '1000303']
const HEAD_SHA = execFileSync('git', ['rev-parse', 'HEAD'], {
  cwd: REPO_ROOT,
  encoding: 'utf8',
}).trim()

function exposedPath(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'matrix-certify-split-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'EXPOSED_SEEDS.json')
}

function row(overrides: Partial<LedgerRow>): LedgerRow {
  return {
    schemaVersion: LEDGER_SCHEMA_VERSION,
    recordedAt: '2026-12-11T00:00:00.000Z',
    suite: 'realistic-bench',
    gitSha: HEAD_SHA,
    dirty: false,
    benchmarkVersion: 'a'.repeat(64),
    effectiveConfigHash: 'b'.repeat(64),
    app: 'acme-saas',
    split: 'held-out',
    mode: 'grey-box',
    llm: 'deterministic-no-llm',
    seed: 1_000_101,
    repeat: 1,
    certifying: true,
    reportable: true,
    status: 'VALID',
    targets: 20,
    confirmed: 10,
    recall: 0.5,
    rawPrecision: 1,
    strictPrecision: 1,
    precision: 1,
    decoyFalsePositives: 0,
    unmatchedFalsePositives: 0,
    costUsd: 0,
    ...overrides,
  }
}

describe('certifying matrix runs reject public dev seeds', () => {
  test('--certify refuses dev seeds mixed with fresh held-out seeds; held-out-only twin certifies', t => {
    assert.throws(
      () =>
        parseMatrixArgs(
          [
            '--certify',
            '--seeds',
            ['1', '2', ...HELD_OUT].join(','),
            '--exposed-seeds',
            exposedPath(t),
          ],
          ENV,
        ),
      /--certify refuses public dev seeds.*1,2/,
    )
    const clean = parseMatrixArgs(
      ['--certify', '--seeds', HELD_OUT.join(','), '--exposed-seeds', exposedPath(t)],
      ENV,
    )
    assert.equal(clean.certifying, true)
    assert.equal(clean.nonCertifyingReason, null)
  })

  test('a mixed dev + held-out run without --certify is non-certifying', t => {
    const mixed = parseMatrixArgs(
      ['--seeds', ['1', '2', ...HELD_OUT].join(','), '--exposed-seeds', exposedPath(t)],
      ENV,
    )
    assert.equal(mixed.certifying, false)
    assert.match(mixed.nonCertifyingReason ?? '', /^mixed-dev-seeds \(1,2\)$/)
    const heldOnly = parseMatrixArgs(
      ['--seeds', HELD_OUT.join(','), '--exposed-seeds', exposedPath(t)],
      ENV,
    )
    assert.equal(heldOnly.certifying, true)
  })

  test('validateLedgerRow rejects certifying=true on a non-held-out split or a dev-range seed', () => {
    const opts = { repoRoot: REPO_ROOT, skipGitCheck: true }
    assert.throws(
      () => validateLedgerRow(row({ split: 'dev', seed: 1 }), opts),
      /certifying=true requires split='held-out'/,
    )
    assert.throws(
      () => validateLedgerRow(row({ split: 'sealed' }), opts),
      /certifying=true requires split='held-out'/,
    )
    assert.throws(
      () => validateLedgerRow(row({ split: 'held-out', seed: 2 }), opts),
      /held-out seed >= 1000000/,
    )
    assert.doesNotThrow(() => validateLedgerRow(row({}), opts))
    assert.doesNotThrow(() =>
      validateLedgerRow(row({ split: 'dev', seed: 1, certifying: false }), opts),
    )
  })

  test('buildLedgerRow refuses to stamp a dev-split cell certifying; held-out twin is stamped', () => {
    const base = {
      cell: {
        app: 'acme-saas',
        targets: 20,
        confirmed: 10,
        precision: 1,
        decoyFalsePositives: 0,
        unmatchedFalsePositives: 0,
      },
      suite: 'realistic-bench' as const,
      gitSha: HEAD_SHA,
      dirty: false,
      benchmarkVersion: 'a'.repeat(64),
      effectiveConfigHash: 'b'.repeat(64),
      mode: 'grey-box',
      llm: 'deterministic-no-llm' as const,
      certifying: true,
    }
    assert.throws(
      () => buildLedgerRow({ ...base, split: 'dev', seed: 1 }),
      /certifying=true requires split='held-out'/,
    )
    const held = buildLedgerRow({ ...base, split: 'held-out', seed: 1_000_101 })
    assert.equal(held.certifying, true)
    assert.equal(held.split, 'held-out')
  })

  test('CLI: --certify with dev seeds exits 2 before creating the out dir', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'matrix-certify-split-cli-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const outDir = join(dir, 'out')
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [
        MATRIX_SCRIPT,
        '--certify',
        '--no-llm',
        '--no-ledger',
        '--seeds',
        ['1', '2', ...HELD_OUT].join(','),
        '--exposed-seeds',
        join(dir, 'EXPOSED_SEEDS.json'),
        '--out-dir',
        outDir,
      ],
      { cwd: REPO_ROOT, env: { ...process.env, ...ENV }, stdio: ['ignore', 'ignore', 'pipe'] },
    )
    let stderr = ''
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    const code = await new Promise<number | null>(done =>
      child.once('close', exitCode => done(exitCode)),
    )
    assert.equal(code, 2, stderr)
    assert.match(stderr, /--certify refuses public dev seeds/)
    assert.equal(existsSync(outDir), false)
  })
})
