/**
 * G5 (Rung 1, <5s, $0, no internal mocks): the tactic-loop end a rejected round carries. It never carries thrown error
 * text, never changes the verdict fields, and a confirmed round carries none.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TacticLoopEnd } from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  type RejectedTacticEnd,
  withTacticLoopEnd,
} from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import {
  rejectedProofOutcome,
  type RejectedRoundRecord,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'

const TACTIC = 'NeedFreshRebracket'
const SURFACED = 'coding_prove.opengoal.end_surfaced'
const tacticLinesOf = (out: { readonly hint?: string | undefined }): string[] =>
  (out.hint ?? '').split('\n').filter(l => l.startsWith('host_tactics:'))

describe('G5: the loop end a rejected round carries', () => {
  const rejected: RoundExecutionResult = {
    confirmed: false,
    failedStage: 'premise',
    reasonCode: 'causal_write_unarmed',
    hint: 'settlement hint',
  }
  const record: RejectedRoundRecord = {
    exchanges: [],
    probeAdjudication: null,
    mintKinds: [],
    browserRoleTags: [],
    boundParams: [],
    console: [],
    scrub: text => text,
  }
  const render = (end: TacticLoopEnd, discharged: readonly (typeof TACTIC)[]) => {
    const counters: string[] = []
    const result = withTacticLoopEnd(rejected, { end, discharged })
    const out = rejectedProofOutcome({
      round: 1,
      round1: record,
      input: { oracle: 'cross_tenant_write', script: '' },
      result,
      notes: new Map(),
      onCounter: name => void counters.push(name),
      detail: [],
    })
    return { result, out, surfaced: counters.filter(c => c === SURFACED).length }
  }

  it('never carries thrown error text, and leaves the verdict fields alone', () => {
    const { result, out, surfaced } = render(
      {
        kind: 'unavailable',
        tactic: TACTIC,
        reason: 'host_send_failed: connect ECONNREFUSED internal-db: raw text',
      },
      [],
    )
    const end: RejectedTacticEnd = {
      kind: 'unavailable',
      tactic: TACTIC,
      reason: 'host_send_failed',
    }
    assert.deepEqual(result, { ...rejected, tacticLoop: { end, discharged: [] } })
    assert.doesNotMatch(JSON.stringify([result, out]), /ECONNREFUSED|internal-db|raw text/)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, rejected.reasonCode)
    assert.deepEqual(tacticLinesOf(out), [
      `host_tactics: end=unavailable tactic=${TACTIC} reason=host_send_failed sent=[]`,
    ])
    assert.equal(surfaced, 1)
  })

  it('renders a re-opened tactic, and a plain kernel reject only once a tactic was sent', () => {
    const plain: TacticLoopEnd = {
      kind: 'refuted',
      refutation: { kind: 'kernel_reject', reasonCode: rejected.reasonCode },
    }
    assert.deepEqual(tacticLinesOf(render({ kind: 'no_progress', tactic: TACTIC }, [TACTIC]).out), [
      `host_tactics: end=no_progress tactic=${TACTIC} sent=[${TACTIC}]`,
    ])
    assert.deepEqual(tacticLinesOf(render(plain, [TACTIC]).out), [
      `host_tactics: end=kernel_reject code=${rejected.reasonCode} sent=[${TACTIC}]`,
    ])
    const silent = render(plain, [])
    assert.deepEqual([tacticLinesOf(silent.out), silent.surfaced], [[], 0])
  })

  it('a confirmed round carries no loop end', () => {
    const confirmed: RoundExecutionResult = {
      confirmed: true,
      reasonCode: 'kernel_confirmed',
      receipt: { decidingExchangeId: 'x1' },
    }
    assert.equal(withTacticLoopEnd(confirmed, { end: { kind: 'qed' }, discharged: [] }), confirmed)
  })
})
