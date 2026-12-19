/**
 * M7 orchestration: the deterministic realistic-bench matrix (`scripts/benchmark-agentic-matrix.ts --no-llm`).
 *
 * Core gate invariant (`scripts/test-tiers.ts`). Every deterministic matrix cell is the real product
 * floor — `scripts/benchmark-realistic.ts --no-llm` (`Execution`, Zero-LLM). The former standalone
 * `benchmark-realistic-matrix.ts` runner collapsed into the agentic matrix's `--no-llm` lane, so these
 * cases pin that contract: rejection of the retired runner/procedural knobs, per-cell isolation, and a
 * child argv that the product CLI parses into a `--no-llm`, ledger-free (no double-write) run.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildCells,
  cellArtifactPaths,
  cellChildArgs,
  cellEnv,
  parseMatrixArgs,
} from '../scripts/benchmark-agentic-matrix.ts'
import { parseRealisticArgs } from '../scripts/benchmark-realistic.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// Placeholder, not a real held-out salt: only satisfies the >= 16-char presence check.
const PLACEHOLDER_SALT = 'placeholder-salt-for-parser-tests'
const noLlm = (...argv: string[]) => parseMatrixArgs(['--no-llm', ...argv], {})

describe('M7 orchestration: deterministic matrix CLI', () => {
  test('--no-llm covers all three apps in grey-box with the auto verifier', () => {
    const opts = noLlm()
    assert.deepEqual(opts.apps, ['acme-saas', 'shopflow', 'opsportal'])
    assert.deepEqual(opts.modes, ['grey-box'])
    assert.equal(opts.noLlm, true)
    assert.equal(opts.verifier, 'auto')
    const narrowed = noLlm('--apps', 'acme-saas', '--seeds', '42,1,2')
    assert.deepEqual(narrowed.apps, ['acme-saas'])
    assert.deepEqual(narrowed.seeds, [42, 1, 2])
  })

  test('retired runner, ledger-alias, and procedural knobs are unknown flags, not silently ignored', () => {
    const retired = [
      '--suite', '--split', '--mode', '--promote-ledger', '--warm-workers', '--model-gate',
      '--profile-mode', '--max-requests', '--probe-concurrency',
    ]
    for (const flag of retired) {
      assert.throws(() => noLlm(flag, '1'), /unknown flag/, flag)
    }
  })

  test('empty app selections and held-out seeds without a salt fail closed', () => {
    assert.throws(() => noLlm('--apps', ','), /--apps/)
    assert.throws(() => noLlm('--seeds', 'x'), /seed 'x'/)
    assert.throws(() => noLlm('--seeds', '1000042'), /KOVO_RB_HELDOUT_SALT/)
  })

  test('real process: a retired flag exits 2 before any cell is spawned', () => {
    const r = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts/benchmark-agentic-matrix.ts'), '--no-llm', '--suite', 'realistic'],
      { encoding: 'utf8', timeout: 15_000, env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' } },
    )
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /unknown flag --suite/)
  })
})

describe('M7 orchestration: deterministic cells run Execution --no-llm', () => {
  test('cell argv targets the product runner with --no-llm and no ledger double-write', () => {
    const opts = noLlm('--apps', 'shopflow', '--seeds', '7', '--out-dir', '/tmp/m7-orch-matrix', '--max-duration-ms', '90000')
    const [cell] = buildCells(opts)
    const args = cellChildArgs(cell!, opts)
    assert.equal(args[0], 'scripts/benchmark-realistic.ts')
    for (const flag of ['--no-llm', '--no-ledger']) assert.ok(args.includes(flag), `${flag} missing`)
    assert.ok(!args.includes('--held-out'))
    assert.ok(!args.includes('--data-dir'), 'deterministic cells never inherit a model data dir')
    const flagValue = (flag: string) => args[args.indexOf(flag) + 1]
    assert.equal(flagValue('--app'), 'shopflow')
    assert.equal(flagValue('--seed'), '7')
    assert.equal(flagValue('--mode'), 'grey-box')
    assert.equal(flagValue('--max-duration-ms'), '90000')
    assert.equal(flagValue('--out-dir'), cellArtifactPaths('/tmp/m7-orch-matrix', cell!).dir)
    for (const retired of ['benchmarks/realistic-bench/benchmark-realistic.ts', 'scripts/benchmark-recall.ts', '--profile-mode']) {
      assert.ok(!args.includes(retired), `${retired} must never be spawned`)
    }
  })

  test('the product CLI parses the cell argv into a deterministic, ledger-free single cell', () => {
    const opts = noLlm('--apps', 'acme-saas', '--seeds', '42', '--out-dir', '/tmp/m7-orch-matrix')
    const args = cellChildArgs(buildCells(opts)[0]!, opts)
    const parsed = parseRealisticArgs(args.slice(1), {})
    assert.equal(parsed.noLlm, true)
    assert.equal(parsed.noLedger, true)
    assert.deepEqual(parsed.apps, ['acme-saas'])
    assert.deepEqual(parsed.seeds, [42])
  })

  test('held-out cells forward --held-out', () => {
    const opts = parseMatrixArgs(['--no-llm', '--apps', 'opsportal', '--seeds', '1000043'], {
      KOVO_RB_HELDOUT_SALT: PLACEHOLDER_SALT,
    })
    assert.ok(cellChildArgs(buildCells(opts)[0]!, opts).includes('--held-out'))
  })

  test('each cell gets an isolated label and no procedural knob env', () => {
    const opts = noLlm('--apps', 'acme-saas,shopflow', '--seeds', '1', '--out-dir', '/tmp/m7-orch-matrix')
    const [ca, cb] = buildCells(opts)
    const a = cellEnv(ca!, opts, {})
    const b = cellEnv(cb!, opts, {})
    assert.notEqual(a.KOVO_CELL_ID, b.KOVO_CELL_ID)
    assert.equal(a.KOVO_RUN_LABEL, a.KOVO_CELL_ID)
    assert.notEqual(cellArtifactPaths(opts.outDir, ca!).dir, cellArtifactPaths(opts.outDir, cb!).dir)
    assert.deepEqual(Object.keys(a).filter(k => k.startsWith('KOVO_BENCH_')), [])
  })
})
