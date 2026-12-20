/**
 * `scripts/next-council-gate.mjs` human summary: the real CLI (non-`--json`) renders through the sibling
 * `next-council-summary.mts` module, and the gate keeps re-exporting `renderSummary` for callers.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { renderSummary } from '../scripts/next-council-summary.mts'

const GATE = fileURLToPath(new URL('../scripts/next-council-gate.mjs', import.meta.url))

test('real CLI prints the human summary when no telemetry exists', () => {
  const dir = mkdtempSync(join(tmpdir(), 'next-council-summary-'))
  try {
    const res = spawnSync(
      process.execPath,
      [
        GATE,
        '--skip-telemetry-probe',
        '--ledger',
        join(dir, 'ledger.json'),
        '--priorities',
        join(dir, 'priorities.md'),
        '--red-lock',
        join(dir, 'main-red.lock'),
        '--bl-audit-ledger',
        join(dir, 'bl-audit-ledger.json'),
        '--now',
        '2026-12-20T00:00:00Z',
      ],
      { encoding: 'utf8', cwd: dir },
    )
    assert.equal(res.status, 0, res.stderr)
    const [head, stale] = res.stdout.split('\n')
    assert.equal(head, 'next-council-gate: REFRESH_DATA_FIRST (no_death_map_data)')
    assert.match(stale ?? '', /^ {2}stale: no_death_map_data/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('gate re-exports the sibling renderer and caps evidence lines per candidate', async () => {
  const gate = await import(GATE)
  assert.equal(gate.renderSummary, renderSummary)
  const out = renderSummary({
    action: 'REFRESH_DATA_FIRST',
    reason: 'x',
    staleReasons: ['a'],
    refreshPlan: [{ app: 'app-a' }, { app: 'app-b', node: 'n1' }],
    candidates: [
      {
        rank: 1,
        impactScore: 2,
        topic: 't:k',
        title: 'T',
        trigger: 'X',
        leaseStatus: 'S',
        evidence: ['e1', 'e2', 'e3', 'e4'],
      },
    ],
  })
  assert.equal(
    out,
    [
      'next-council-gate: REFRESH_DATA_FIRST (x)',
      '  stale: a',
      '  refresh: app-a@any_node app-b@n1',
      '  #1 [2] t:k — T (X, S)',
      '      · e1',
      '      · e2',
      '      · e3',
    ].join('\n'),
  )
})
