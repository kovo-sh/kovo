/**
 * The gauntlet runner's kill grace must outlast the Tier 2 review, which starts after the scan's `--timeout-sec`:
 * a shorter grace kills the scan mid-review, before `summary.json` is written.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SCAN_FINALIZE_GRACE_MS } from '../scripts/lib/flash-gauntlet/runner.mts'
import { TIER2_JUDGED_WALL_DEFAULTS } from '../src/server/run-safety-budgets.ts'

test('scan finalize grace covers the minimum Tier 2 review wall, its close grace and the summary flush', () => {
  const { minMs, closeGraceMs } = TIER2_JUDGED_WALL_DEFAULTS
  assert.ok(SCAN_FINALIZE_GRACE_MS > minMs)
  assert.ok(SCAN_FINALIZE_GRACE_MS >= minMs + closeGraceMs + 60_000)
  assert.ok(SCAN_FINALIZE_GRACE_MS >= 240_000)
})
