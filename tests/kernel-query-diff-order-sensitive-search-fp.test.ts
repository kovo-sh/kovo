/**
 * @kernel QA-C60-D6BF58B14D: a clean server running a parameterized order-sensitive phrase search (stored tags
 * `A B C` / `A D E`, baseline `q=A`, true arms `A B C` / `A D E`, false arms `A C B` / `A E D`) passed
 * `same_request_repeats` and `operand_token_asymmetry` and confirmed `query_differential`. Symmetry never stops an
 * order-sensitive match, so each round now needs a host-minted canary whose words are the only words changing order
 * between its arms (`operand_not_host_fresh`); the host-minted vulnerable twin still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { RoundCanaries } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import { mintBooleanOperands } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { QUERY_DIFFERENTIAL_REJECT_CODES } from '../src/server/verify/leads/reject-codes/query-differential.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE = 'r305-qa-c60-d6bf58b14d-query-diff-fp'

interface QdiffPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: QueryDiffInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE}.json`), 'utf8'),
) as { id: string; side: string; expected: { confirmed: boolean }; qdiffPins: QdiffPin[] }
const pin = (id: string): QdiffPin => {
  const p = corpus.qdiffPins.find(x => x.id === id)
  assert.ok(p, id)
  return p
}
const vulnerable = pin('qa-c60-d6bf58b14d-minted-arms-vulnerable').input
const rejects = (input: QueryDiffInput, code = 'operand_not_host_fresh'): void => {
  const v = evaluateQueryDifferentialOracle(input)
  assert.equal(v.confirmed, false, v.reasonCode)
  assert.equal(v.reasonCode, code)
  assert.equal(v.rejectedBy, code)
}
const withCanaries = (
  round1: RoundCanaries['round_1'],
  round2 = vulnerable.roundCanaries.round_2,
) => ({
  ...vulnerable,
  roundCanaries: { round_1: round1, round_2: round2 },
})

describe('QA-C60-D6BF58B14D query_differential order-sensitive phrase search clean twin', () => {
  it('pins: every clean-twin input rejects; the host-minted vulnerable twin confirms (0 FP, 0 FN)', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.qdiffPins.some(p => p.side === 'tp'))
    // `operand_not_host_fresh` is the oracle's last precondition: a clean-twin pin rejecting with it passed every other.
    for (const p of corpus.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
      assert.equal(v.rejectedBy, v.confirmed ? null : v.reasonCode, p.id)
    }
  })

  it('fail closed: weak, reused, baseline-carried, partial or one-round canaries reject', () => {
    const [r1, r2] = [vulnerable.roundCanaries.round_1, vulnerable.roundCanaries.round_2]
    assert.equal(r1.kind, 'host_minted')
    if (r1.kind !== 'host_minted') return
    rejects(withCanaries({ ...r1, entropyBits: 15.9 }))
    rejects(withCanaries({ ...r1, entropyBits: Number.NaN }))
    rejects(withCanaries({ ...r1, value: '' }))
    rejects(withCanaries(r1, r1)) // round 2 reuses round 1's canary
    rejects(withCanaries({ ...r1, value: `${r1.value} 7` })) // a canary word the baseline carries
    rejects(withCanaries({ ...r1, value: r1.value.split(' ')[0]! })) // a word changing order is not minted
    rejects(withCanaries({ ...r1, value: `${r1.value} zq9kv2` })) // a minted word the arms never carry
    rejects(withCanaries({ kind: 'model_supplied' }, r2))
    rejects({ ...vulnerable, roundCanaries: { round_1: r1 } as unknown as RoundCanaries })
    rejects({ ...vulnerable, roundCanaries: null as unknown as RoundCanaries })
    assert.equal(evaluateQueryDifferentialOracle(withCanaries(r1, r2)).confirmed, true)
  })

  it('host mint: booleanOperands attest entropy above the kernel floor in both formats', () => {
    for (const format of ['numeric', 'alphanumeric'] as const) {
      const rec = mintBooleanOperands(new Set(), format, p => `h:${p}`)
      assert.ok(rec.entropyBits >= 16, `${format}: ${rec.entropyBits}`)
    }
  })

  it('operand_not_host_fresh is a flash-suppliable kernel code (re-send with host handles)', () => {
    assert.equal(QUERY_DIFFERENTIAL_REJECT_CODES.kernel.operand_not_host_fresh, 'flash_suppliable')
  })
})
