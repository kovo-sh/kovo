/**
 * Prove-host math mint operand disjointness (<1s, pure): the stored `compute_expr` kernel rejects a round whose
 * request planes carry a challenge operand digit-bounded outside its expression (`operand_outside_expr`). The benign
 * control literal is random hex, so the host mint must keep every round operand out of every round benign literal —
 * otherwise an evaluating twin flakes closed (~1-2% of stored rounds) whenever the hex happens to spell an operand.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { mintMathChallenge } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const core = {
  runId: 'run_math_mint',
  catalog: DEFAULT_PROVE_DIALECTS_CATALOG,
} as unknown as ProveHostCore

function roundState(oracle: HostMintedOracle = new HostMintedOracle()): RoundState {
  return { explore: false, oracle, mints: new Map(), mathChallenges: [] } as unknown as RoundState
}

const digitRuns = (text: string): string[] => text.match(/\d+/g) ?? []

describe('mintMathChallenge keeps round operands out of round benign literals', () => {
  it('no stored A/B pair ever mints a control literal spelling one of its four operands', () => {
    for (let i = 0; i < 1500; i += 1) {
      const state = roundState()
      const used = new Set<string>()
      const a = mintMathChallenge(core, state, used)
      const b = mintMathChallenge(core, state, used, { disjointFrom: a.factors })
      const operands = new Set([...a.factors, ...b.factors])
      for (const lit of [a.benignLiteral, b.benignLiteral]) {
        const hit = digitRuns(lit).find(run => operands.has(run))
        assert.equal(hit, undefined, `benign literal ${lit} carries operand ${hit}`)
      }
    }
  })

  it('re-mints a challenge whose operand is a digit run of an earlier benign literal', () => {
    const oracle = new HostMintedOracle()
    const scripted = [
      [311, 523],
      [772, 944],
      [993, 421],
    ]
    const real = oracle.mintExpressionChallenge.bind(oracle)
    oracle.mintExpressionChallenge = (...args) => {
      const [operandA, operandB] = scripted.shift() ?? [0, 0]
      return Object.freeze({
        ...real(...args),
        operandA,
        operandB,
        expectedOutput: String(operandA * operandB),
      })
    }
    const state = roundState(oracle)
    const used = new Set<string>()
    const a = mintMathChallenge(core, state, used)
    assert.deepEqual(a.factors, ['311', '523'])
    Object.assign(a, { benignLiteral: 'kovo_ctl_772c0ffee' })
    const b = mintMathChallenge(core, state, used, { disjointFrom: a.factors })
    assert.deepEqual(b.factors, ['993', '421'])
  })

  it('re-mints a challenge whose expected product nests in (or shares an operand with) an earlier one', () => {
    const oracle = new HostMintedOracle()
    const scripted = [
      [7, 57], // 399
      [13, 3], // 39 is a substring of 399 -> kernel challenge_not_distinct
      [7, 101], // shares operand 7 with the earlier challenge
      [3, 3], // repeated operand within one challenge
      [11, 23], // 253: distinct
    ]
    const real = oracle.mintExpressionChallenge.bind(oracle)
    oracle.mintExpressionChallenge = (...args) => {
      const [operandA, operandB] = scripted.shift() ?? [0, 0]
      return Object.freeze({
        ...real(...args),
        operandA,
        operandB,
        expectedOutput: String(operandA * operandB),
      })
    }
    const state = roundState(oracle)
    const used = new Set<string>()
    const a = mintMathChallenge(core, state, used)
    assert.equal(a.expected, '399')
    Object.assign(a, { benignLiteral: 'kovo_ctl_abcdef' })
    const b = mintMathChallenge(core, state, used)
    assert.deepEqual(b.factors, ['11', '23'])
    assert.equal(b.expected, '253')
    assert.equal(scripted.length, 0)
  })
})
