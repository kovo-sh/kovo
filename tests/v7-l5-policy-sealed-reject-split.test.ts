/**
 * The Root footer's `reject_split(...)` counts live effects the host sealed for the policy review (`policy_sealed`) apart
 * from rejections the kernel judged and left open (`kernel_open`). The code `effect_policy_open` alone attests no seal.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  ProveRejectTally,
  renderRootFooter,
  type RejectSplit,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'

const op = { oracle: 'intra_tenant_rbac', opId: 'PATCH /api/items/7' }

const rejected = (reasonCode: string, fact: object | null): ProofScriptOutcome =>
  ({
    confirmed: false,
    oracle: op.oracle,
    round: 1,
    reasonCode,
    ...(fact === null ? {} : { rejectionFacts: { witness: { kind: 'typed_fact', fact } } }),
  }) as unknown as ProofScriptOutcome

const SEALED = { kind: 'policy_effect_sealed', effect: 'delta' }
const roleGap = (wireEffectSealed: boolean) => ({ kind: 'role_premise_gap', wireEffectSealed })

const splitOf = (outcomes: readonly ProofScriptOutcome[]): RejectSplit => {
  const tally = new ProveRejectTally()
  for (const outcome of outcomes) tally.settle(op, outcome)
  return tally.facts().split
}

const footerOf = (rejectSplit: RejectSplit): string =>
  renderRootFooter({
    money: moneyLeft(10, 0),
    spendUsd: 0,
    secondsLeft: null,
    activeChildren: 0,
    activeAuditors: 0,
    openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
    servedLeads: [],
    maxChildren: 2,
    labCopy: { kind: 'idle' },
    idleSlots: 2,
    uncollectedReports: 0,
    provesRun: { authz: 54, nonAuthz: 0 },
    confirmed: { authz: 0, nonAuthz: 0 },
    confirmedFootholds: null,
    policySealedFootholds: null,
    transportErrorUnresolved: 0,
    rejectSplit,
    forbidden: { forbidden: 0, sends: 0 },
    personaExchanges: [],
    authenticatedSends: [],
    surfaceCollapse: '',
    boardLeads: 0,
    refusedWrites: 0,
    anchoredDirs: { anchored: 0, total: 0, unvisited: [] },
    surface: EMPTY_TALLY,
    routeCoverageFile: null,
  })

const times = (n: number, outcome: ProofScriptOutcome) => Array.from({ length: n }, () => outcome)

describe('reject_split counts policy_sealed apart from kernel_open', () => {
  it('renders 17 sealed open policies and 37 kernel rejections apart', () => {
    const split = splitOf([
      ...times(10, rejected('effect_policy_open', SEALED)),
      ...times(7, rejected('effect_policy_open', roleGap(true))),
      ...times(37, rejected('victim_object_binding_missing', null)),
    ])
    assert.ok(
      footerOf(split).includes(
        ' reject_split(policy_sealed=17 not_applicable=0 no_round=0 host_unarmed=0 kernel_open=37 transient=0) ',
      ),
      footerOf(split),
    )
  })

  it('shows the split when every reject is a sealed one', () => {
    assert.match(
      footerOf(splitOf([rejected('effect_policy_open', SEALED)])),
      /reject_split\(policy_sealed=1 .* kernel_open=0 /,
    )
  })

  it('never calls an open policy the host did not seal policy_sealed', () => {
    const split = splitOf([
      rejected('effect_policy_open', null),
      rejected('effect_policy_open', roleGap(false)),
      rejected('victim_object_binding_missing', SEALED),
    ])
    assert.equal(split.policySealed, 0)
    assert.equal(split.kernelOpen, 3)
  })

  it('documents policy_sealed in the footer legend', () => {
    assert.match(renderRootProgressLegend(), /reject_split: [^;]*; policy_sealed: /)
  })
})
