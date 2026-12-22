/**
 * Proof (throwaway): a reviewer shard that BLOCKs on a self-declared P0 with an out-of-contract ruleId must never
 * parse into a PASS-able finding list. Either the shard fails (caller degrades to DEGRADED_ASYNC, no delta anchor) or
 * the blocker survives; silently dropping it while a valid P1 sits beside it turns BLOCK into PASS.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  applyOverrides,
  mergeShardFindings,
  parseReviewerStdout,
} from '../scripts/lib/opus-review-verdict.mts'
import { SEAM_RULE_IDS } from '../scripts/lib/seam-rules-contract.mts'

const opts = { cwd: '', expectedModel: 'claude-opus-5-5' }
const validRule = SEAM_RULE_IDS[0]
const p1 = { severity: 'P1', ruleId: validRule, file: 'src/a.ts', line: 3, proof: 'advisory' }

/** Shard outcome as opus-diff-review.mjs sees it: a thrown parse is a failed (degraded) shard. */
function shardVerdict(stdout: string): 'DEGRADED_ASYNC' | 'PASS' | 'BLOCK' {
  let parsed
  try {
    parsed = parseReviewerStdout(stdout, opts)
  } catch {
    return 'DEGRADED_ASYNC'
  }
  return applyOverrides(mergeShardFindings([parsed.findings]), []).verdict as 'PASS' | 'BLOCK'
}

test('reviewer BLOCK with an out-of-contract P0 beside a valid P1 never settles PASS', () => {
  const stdout = JSON.stringify({
    verdict: 'BLOCK',
    findings: [
      { severity: 'P0', ruleId: 'R99-UNKNOWN', file: 'src/b.ts', line: 9, proof: 'blocker' },
      p1,
    ],
  })
  assert.notEqual(shardVerdict(stdout), 'PASS', 'self-declared P0 blocker was dropped into a PASS')
})

test('clean twin: reviewer PASS with a stray P2 beside a valid P1 still parses to PASS', () => {
  const stdout = JSON.stringify({
    verdict: 'PASS',
    findings: [{ severity: 'P2', ruleId: validRule, file: 'src/c.ts', line: 1, proof: 'nit' }, p1],
  })
  assert.equal(shardVerdict(stdout), 'PASS')
})
