/**
 * C38 W3-S0 seed-surface retirement (runtime half): the CLI rejects the retired `--seed-surface` flags and keeps
 * `--report <path>`. The import-boundary half (no `option7-*` imports, seed-surface deleted, no engine barrel in
 * `scripts/cli.ts`) is `scripts/static-invariants/engine-contracts-boundary.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseCliArgs } from '../scripts/lib/cli-args.ts'

describe('engine-contracts boundary (C38 W3-S0)', () => {
  it('retired seed-surface ablation flags are rejected (superseded by --report <path>)', () => {
    for (const flag of ['--seed-surface', '--seed-surface-only']) {
      assert.throws(
        () => parseCliArgs(['scan', '--origin', 'http://127.0.0.1:4733', flag, 'seeds.json']),
        /Unknown CLI flag/,
      )
    }
    assert.ok(
      parseCliArgs([
        'scan',
        '--origin',
        'http://127.0.0.1:4733',
        '--report',
        'r.sarif',
      ]).reportPath?.endsWith('r.sarif'),
    )
  })
})
