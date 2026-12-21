/**
 * Rung-1 (<5s) pins for PULSE10-P0 stream 2:
 *   - a kernel `missing_role_restriction_premise` whose `role_premise_gap` fact shows the restriction was never checked
 *     (zero denial witnesses, or an auto-guard miss) stays an `open` (retryable) obligation; it retires to
 *     `not_applicable` only when restriction evidence was checked and absent;
 *   - the Turn-0 repo-map prompt no longer tells the recon to drop routes in favour of summaries, and the swarm session
 *     prompt token pins still hold;
 *   - a `settlement_phase_ended` rejection carries the clock's `end` and the bounding `budgetKind` as durable typed
 *     facts (a `control_or_budget_gap` witness), not only in the hint prose.
 *
 * Defensive QA verification only: pure host functions over synthetic fixtures.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  classifyProveOutcome,
  rolePremiseGapKeptOpen,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { renderRepoMapSystemPrompt } from '../src/server/engine/coding-swarm/repo-map/repo-map-prompt.ts'
import {
  ProveSettlementPhaseEndedError,
  type SettlementPhaseBudget,
  type SettlementPhaseEnd,
} from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { settlementTransportRejection } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { checkSessionPromptTokenBudget } from '../scripts/lib/session-prompt-token-budget.mts'

const premiseMiss = (
  fact: { denialWitnessCount: number; autoGuardUnresolved: string | null } | null,
  failedStage = 'missing_role_restriction_premise',
): ProveOutcomeEvidence => ({
  confirmed: false,
  reasonCode: 'missing_role_restriction_premise',
  failedStage,
  ...(fact === null
    ? {}
    : {
        rejectionFacts: {
          witness: {
            kind: 'typed_fact',
            fact: {
              kind: 'role_premise_gap',
              probeMethod: 'POST',
              probePath: '/api/items',
              ...fact,
            },
          },
        } as ProveOutcomeEvidence['rejectionFacts'],
      }),
})

describe('kernel role-premise miss: retire only checked evidence', () => {
  it('zero denial witnesses keeps the obligation open', () => {
    const ev = premiseMiss({ denialWitnessCount: 0, autoGuardUnresolved: null })
    assert.equal(classifyProveOutcome(ev), 'open')
    assert.equal(rolePremiseGapKeptOpen(ev), true)
  })

  it('an unresolved auto-guard keeps the obligation open even with denial witnesses', () => {
    const ev = premiseMiss({ denialWitnessCount: 2, autoGuardUnresolved: 'no_route_guard_bound' })
    assert.equal(classifyProveOutcome(ev), 'open')
    assert.equal(rolePremiseGapKeptOpen(ev), true)
  })

  it('checked-and-absent restriction evidence still retires to not_applicable', () => {
    const ev = premiseMiss({ denialWitnessCount: 1, autoGuardUnresolved: null })
    assert.equal(classifyProveOutcome(ev), 'not_applicable')
    assert.equal(rolePremiseGapKeptOpen(ev), false)
  })

  it('a host pre-kernel slot gap stays open regardless of facts', () => {
    const ev = premiseMiss(
      { denialWitnessCount: 3, autoGuardUnresolved: null },
      'resource_scoped_rbac.premise_unbound',
    )
    assert.equal(classifyProveOutcome(ev), 'open')
  })

  it('a non-role-premise witness fact never changes the classification', () => {
    const ev: ProveOutcomeEvidence = {
      confirmed: false,
      reasonCode: 'missing_role_restriction_premise',
      rejectionFacts: { witness: { kind: 'contract_slot' } },
    }
    assert.equal(classifyProveOutcome(ev), 'not_applicable')
  })
})

describe('Turn-0 repo-map prompt keeps the full route inventory', () => {
  it('no longer discourages exhaustive route lists', () => {
    const prompt = renderRepoMapSystemPrompt()
    assert.equal(prompt.includes('over exhaustive route lists'), false)
    assert.ok(prompt.includes('route you found'), 'asks for every discovered route')
    assert.ok(
      prompt.includes('state-changing/sensitive routes'),
      'state-changing routes stay first',
    )
  })

  it('session prompt token pins still PASS', () => {
    const { ok, violations } = checkSessionPromptTokenBudget()
    assert.equal(ok, true, violations.join('\n'))
  })
})

describe('settlement_phase_ended carries its durable sub-cause', () => {
  const budgets: readonly SettlementPhaseBudget[] = [
    { kind: 'operator_timeout', budgetMs: 1000 },
    { kind: 'barrier_hold', budgetMs: 40 },
    { kind: 'hold_lost', reason: 'round lease revoked, exclusive hold gone' },
  ]
  const ends: readonly SettlementPhaseEnd[] = ['deadline', 'hold_lost', 'cancelled']
  for (const budget of budgets) {
    for (const end of ends) {
      it(`${end} under ${budget.kind}`, () => {
        const counters: string[] = []
        const err = new ProveSettlementPhaseEndedError(end, budget)
        const rejection = settlementTransportRejection(err, '/api/items', n => counters.push(n))
        assert.equal(rejection.reasonCode, 'settlement_phase_ended')
        assert.ok('facts' in rejection)
        assert.deepEqual(rejection.facts, {
          kind: 'control_or_budget_gap',
          gap: { gap: 'settlement_phase_ended', end, budgetKind: budget.kind },
        })
        assert.deepEqual(counters, [`coding_prove.settlement_phase_ended.${end}`])
      })
    }
  }
})
