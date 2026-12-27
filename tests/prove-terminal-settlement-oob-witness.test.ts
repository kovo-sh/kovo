/**
 * Fix-forward pmr-ad703daf5c66: a rejected OOB custody attestation whose witness is the kernel's settled causal miss
 * relays the kernel's typed obligation UNSAT diff onto the settlement, so the structured rejection facts carry it
 * (`witness.kind: 'obligation'`) instead of only the flattened hint; host gates carry no obligation diff.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProveOobRoundAttestation } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  type ContractSlotsView,
  rejectionFactsOf,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { oobCustodyRejection } from '../src/server/verify/coding-prove/projector/oob-custody-settlement.ts'

type Rejected = Extract<ProveOobRoundAttestation, { readonly kind: 'rejected' }>

const NO_SLOTS: ContractSlotsView = {
  unresolvedModes: null,
  roles: [],
  mints: [],
  params: [],
  anonControlRecorded: null,
  chronology: null,
}

const UNSAT = {
  ok: false,
  code: 'oob_callback_unwitnessed',
  cause: { kind: 'not_before', relation: 'after' },
  citations: { exchangeIds: ['hx-probe#1'], role: 'obligation_arm', scope: 'in_window' },
  nextMove: 'sequence_arms',
  edit: { path: [0], rewitness: ['probe'] },
  core: ['oob_callback_unwitnessed'],
} as const

const factsOf = (result: ReturnType<typeof oobCustodyRejection>) =>
  rejectionFactsOf({
    result: result as Parameters<typeof rejectionFactsOf>[0]['result'],
    rejecting: { exchanges: [{ exchangeId: 'hx-probe' }], scrub: t => t },
    contract: NO_SLOTS,
    stateDelta: null,
    visibility: null,
    onCounter: undefined,
  })

describe('terminal settlement: rejected OOB attestation witness', () => {
  it('relays the kernel causal obligation UNSAT into the structured rejection facts', () => {
    const oob = {
      kind: 'rejected',
      reasonCode: 'oob_callback_unwitnessed',
      hint: 'Kernel oob_custody rejected the round',
      witness: {
        kind: 'settled',
        request: {},
        result: {
          family: 'oob_custody',
          ok: false,
          confirmed: false,
          rejectCode: 'oob_callback_unwitnessed',
          unsat: UNSAT,
        },
      },
    } as unknown as Rejected
    const out = oobCustodyRejection('/hook', oob)
    assert.equal(out.confirmed, false)
    assert.equal(out.failedStage, 'oob_custody')
    assert.deepEqual((out as { obligationUnsat?: unknown }).obligationUnsat, UNSAT)
    const facts = factsOf(out)
    assert.equal(facts.witness?.kind, 'obligation')
    assert.ok(facts.witness?.kind === 'obligation')
    assert.equal(facts.witness.code, 'oob_callback_unwitnessed')
    assert.equal(facts.witness.nextMove, 'sequence_arms')
    assert.deepEqual(facts.witness.citation.cited, [{ exchangeId: 'hx-probe', step: 1 }])
  })

  it('relays a kernel causal primitive miss into the structured rejection facts', () => {
    const unsat = {
      ok: false,
      kind: 'primitive',
      primitive: 'oob_callback',
      reason: 'oob_callback_missing',
      nextMove: 'redraw_host_entropy',
    }
    const oob = {
      kind: 'rejected',
      reasonCode: 'oob_callback_missing',
      hint: 'h',
      witness: { kind: 'settled', request: {}, result: { ok: false, unsat } },
    } as unknown as Rejected
    assert.deepEqual(factsOf(oobCustodyRejection('/hook', oob)).witness, {
      kind: 'primitive',
      primitive: 'oob_callback',
      reason: 'oob_callback_missing',
      nextMove: null,
      citation: null,
      fact: null,
    })
  })

  it('a host-gate or gate-miss witness carries no obligation diff', () => {
    const gate = {
      kind: 'rejected',
      reasonCode: 'oob_x',
      hint: 'h',
      witness: { kind: 'host_gate' },
    }
    const gateMiss = {
      ...gate,
      witness: {
        kind: 'settled',
        request: {},
        result: {
          family: 'oob_custody',
          ok: false,
          confirmed: false,
          rejectCode: 'causal_gate',
          unsat: { ok: false, kind: 'adapter', reason: 'r', nextMove: 'rewitness_effect' },
        },
      },
    }
    for (const oob of [gate, gateMiss] as unknown as Rejected[]) {
      const out = oobCustodyRejection(undefined, oob)
      assert.equal((out as { obligationUnsat?: unknown }).obligationUnsat, undefined)
      assert.equal(factsOf(out).witness, null)
    }
  })
})
