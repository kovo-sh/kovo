/**
 * The Root footer's `reject_split(...)` counts live effects the host sealed for the policy review (`policy_sealed`) apart
 * from rejections the kernel judged and left open (`kernel_open`). The code `effect_policy_open` alone attests no seal.
 */
import { decisiveOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  buildProveJsonV2,
  parseProveHeader,
  renderProveRunPlainText,
} from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { rejectedProveOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import {
  ProveRejectTally,
  renderRootFooter,
  type RejectSplit,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'

const op = { oracle: 'intra_tenant_rbac' }

const rejected = (reasonCode: string, fact: object | null): ProofScriptOutcome =>
  ({
    confirmed: false,
    oracle: op.oracle,
    round: 1,
    reasonCode,
    ...decisiveOn('PATCH /api/items/7'),
    ...(fact === null
      ? {}
      : { rejectionFacts: { witness: { kind: 'typed_fact', fact }, contractGaps: [] } }),
  }) as unknown as ProofScriptOutcome

const SEALED = { kind: 'policy_effect_sealed', effect: 'delta', tier1Reach: null }
const roleGap = (wireEffectSealed: boolean) => ({
  ...{ kind: 'role_premise_gap', wireEffectSealed },
  ...(wireEffectSealed ? { tier1Reach: null } : {}),
})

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

/** One outcome through every reader of its disposition: the `--prove` text, its JSON, the peers' reject row, the tally. */
const readersOf = (outcome: ProofScriptOutcome) => {
  const disposition = proveDispositionOf(op, outcome)
  const view = {
    ...{ disposition, outcome, mode: null, script: '', exchanges: [], savedSeq: 1 },
    ...{ recipe: null, example: null, repeatCount: null },
  }
  const header = renderProveRunPlainText(view).split('\n')[0] ?? ''
  return {
    disposition,
    header,
    json: buildProveJsonV2(view),
    row: rejectedProveOf(op, outcome, disposition, 'w1'),
    split: splitOf([outcome]),
  }
}

describe('a sealed round is a policy_sealed disposition, not a kernel_open gap', () => {
  it('reads policy_sealed on every surface for each fact that attests the seal', () => {
    for (const fact of [
      SEALED,
      roleGap(true),
      { kind: 'unlisted_hop_reject', hops: [], wireEffectSealed: true },
    ]) {
      const r = readersOf(rejected('effect_policy_open', fact))
      assert.equal(r.disposition.kind, 'policy_sealed', fact.kind)
      assert.equal(r.disposition.scope.kind, 'claim')
      assert.equal(settlesOperation(r.disposition), false, 'other actors and owners stay owed')
      assert.equal(r.header, 'SEALED [policy_sealed] effect_policy_open intra_tenant_rbac r1')
      assert.deepEqual(parseProveHeader(r.header), {
        kind: 'policy_sealed',
        reasonCode: 'effect_policy_open',
        oracle: op.oracle,
        mode: null,
        round: 1,
      })
      assert.equal(r.json.disposition, 'policy_sealed')
      assert.equal(r.json.receiptId, null, 'a handoff is never a confirmation')
      assert.equal(r.row?.disposition, 'policy_sealed')
      assert.equal(r.split.policySealed, 1)
      assert.equal(r.split.kernelOpen, 0)
    }
  })

  it('clean twin: an unsealed open policy stays kernel_open on every surface', () => {
    for (const fact of [null, roleGap(false)]) {
      const r = readersOf(rejected('effect_policy_open', fact))
      assert.equal(r.disposition.kind, 'kernel_open')
      assert.equal(r.header, 'REJECTED [kernel_open] effect_policy_open intra_tenant_rbac r1')
      assert.equal(r.json.disposition, 'kernel_open')
      assert.equal(r.row?.disposition, 'kernel_open')
      assert.equal(r.split.policySealed, 0)
      assert.equal(r.split.kernelOpen, 1)
    }
  })
})
