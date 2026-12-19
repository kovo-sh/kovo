/**
 * pmr-ff5cb1d43409: the MAX_FINDINGS cap is rendering-only. The effective verdict, the repro gate and the host-gated
 * verdict file see every finding: a P0 behind >= MAX_FINDINGS P1 advisories (or a P0 that sanitization leaves without
 * file/summary/invariant) must still yield REJECTED, never ADVISORY.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  MAX_FINDINGS,
  gatedVerdictDoc,
  parseVerdict,
  renderFindings,
  sanitizeFinding,
} from '../scripts/lib/redblue-verdict.mts'

const advisory = (i: number) => ({
  file: `src/a${i}.ts`,
  summary: 'hardening advisory',
  classification: 'hardening_advisory',
})

test('a P0 after MAX_FINDINGS P1 advisories keeps the verdict REJECTED and reaches the gated doc', () => {
  const p0 = {
    file: 'src/k.ts',
    summary: 'blocking regression',
    classification: 'new_oracle_fp',
    reproScript: 'x',
  }
  const raw = [...Array.from({ length: MAX_FINDINGS }, (_, i) => advisory(i)), p0]
  const v = parseVerdict({
    verdictFileText: JSON.stringify({ verdict: 'REJECTED', findings: raw }),
  })!
  assert.equal(v.verdict, 'REJECTED')
  assert.equal(v.findings.length, 1)
  assert.equal(v.findings[0]!.index, MAX_FINDINGS + 1)
  assert.equal(v.advisories.length, MAX_FINDINGS)
  assert.equal(v.repros.get(MAX_FINDINGS + 1), 'x')
  assert.equal((gatedVerdictDoc(v).findings as unknown[]).length, MAX_FINDINGS + 1)
})

test('renderFindings caps output and emits truncation telemetry', () => {
  const all = Array.from({ length: MAX_FINDINGS + 2 }, (_, i) =>
    sanitizeFinding(advisory(i), i + 1)!,
  )
  const lines = renderFindings(all)
  assert.equal(lines.length, MAX_FINDINGS + 1)
  assert.match(lines.at(-1)!, /2 more finding\(s\) not rendered/)
  assert.equal(renderFindings(all.slice(0, 2)).length, 2)
})

test('a content-free typed P0 is kept (fail closed); a content-free P1 is dropped', () => {
  const empty = { file: '../../etc', summary: '', invariant: '' }
  assert.equal(
    sanitizeFinding({ ...empty, classification: 'blocking_fp_regression' }, 1)?.severity,
    'P0',
  )
  assert.equal(sanitizeFinding({ ...empty, classification: 'hardening_advisory' }, 1), null)
  const v = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [advisory(0), { ...empty, classification: 'new_oracle_fp' }],
    }),
  })!
  assert.equal(v.verdict, 'REJECTED')
})
