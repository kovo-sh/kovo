// @kernel
/**
 * C95 K2-W0-E (M4) cross-round premise chain contract: `verifyConfirmedPremise` mints a `ConfirmedPremise` only from a
 * same-epoch union-view composition (`Same` object binding, `Before` epoch anchors, `Quiet` restorative-write window)
 * or an `ObservedUnchanged` re-observation inside round B's epoch. CT8: a cross-epoch `Quiet` claim fails closed, even
 * with numerically ordered stamps and an empty restorative-write group.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  verifyConfirmedPremise,
  type ObservedUnchangedReading,
  type PremiseHandoff,
  type PremiseHandoffKind,
  type PremiseObligationCode,
  type PremiseResult,
} from '../src/server/kernel/causal/premise-chain.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { evaluateObligationTree, quiet } from '../src/server/kernel/primitives/index.ts'
import type { EvidenceView, SealInput } from '../src/server/kernel/evidence-view/types.ts'
import type {
  Attested,
  AttestedExchangeRef,
  ConfirmedPremise,
  ObservedUnchangedWitness,
} from '../src/shared/brands.ts'

const ORIGIN = 'https://app.example.test'
const EPOCH_A = { id: 'premise-round-a' }
const EPOCH_B = { id: 'premise-round-b' }
const OBJECT = '/api/notes/n-1'

interface Arm {
  readonly id: string
  readonly seq: number
  readonly sent: number
  readonly done: number
  readonly epoch?: { readonly id: string }
  readonly target?: string
  readonly method?: string
}
const exchange = (a: Arm): SealInput => ({
  exchangeId: a.id,
  epoch: a.epoch ?? EPOCH_A,
  seq: a.seq,
  sent: a.sent,
  done: a.done,
  target: a.target ?? OBJECT,
  status: 200,
  responseBody: {
    kind: 'raw_wire',
    text: '{"id":"n-1"}',
    wireBytes: 12,
    declaredBytes: null,
    captureTruncated: false,
  },
  request: {
    origin: ORIGIN,
    method: a.method ?? 'GET',
    headers: { authorization: 'Bearer premise-owner', accept: 'application/json' },
    attestedAuthHeaders: ['authorization'],
    body: null,
  },
})
const seal = (arms: readonly Arm[]): EvidenceView => sealLiveEvidenceView(arms.map(exchange))

// One epoch, host order: out (10-20) < terminal (30-40) < bIn (50-60) < probe (70-80).
const OUT: Arm = { id: 'a-out', seq: 1, sent: 10, done: 20 }
const TERMINAL: Arm = { id: 'a-terminal', seq: 2, sent: 30, done: 40 }
const B_IN: Arm = { id: 'b-in', seq: 4, sent: 50, done: 60 }
const PROBE: Arm = { id: 'b-probe', seq: 5, sent: 70, done: 80 }
const EARLY_WRITE: Arm = { id: 'w-early', seq: 0, sent: 1, done: 5, method: 'DELETE' }
const GAP_WRITE: Arm = { id: 'w-gap', seq: 3, sent: 42, done: 48, method: 'DELETE' }

const sameEpoch = (restorativeWrites: readonly string[] = []) =>
  ({
    kind: 'same_epoch_union',
    aOut: OUT.id,
    aTerminal: TERMINAL.id,
    bIn: B_IN.id,
    bProbe: PROBE.id,
    restorativeWrites,
  }) as const satisfies PremiseHandoff

/** Test stand-in for the seal-minted `ObservedUnchanged` reading (no production minter exists yet). */
const unchanged = (
  baseline: AttestedExchangeRef,
  readback: AttestedExchangeRef,
): ObservedUnchangedReading => ({
  kind: 'unchanged',
  baseline,
  readback,
  state: Object.freeze({}) as Attested<string>,
  normalizedBy: { kind: 'exact' },
  witness: Object.freeze({}) as ObservedUnchangedWitness,
})
const refOf = (view: EvidenceView, id: string): AttestedExchangeRef => {
  const ref = view.ref(id)
  assert.ok(!('kind' in ref), `expected a sealed ref for ${id}`)
  return ref
}

const unsatCode = <K extends PremiseHandoffKind>(r: PremiseResult<K>): PremiseObligationCode => {
  assert.equal(r.ok, false, 'expected the premise to fail closed')
  assert.ok(
    !r.ok && r.reject === 'obligation_unsat',
    `expected an obligation UNSAT, got ${JSON.stringify(r)}`,
  )
  return r.unsat.code
}

describe('verifyConfirmedPremise: same-epoch union view', () => {
  it('mints a premise when A and B share one epoch, the object binds and the window is quiet', () => {
    const view = seal([EARLY_WRITE, OUT, TERMINAL, B_IN, PROBE])
    const r = verifyConfirmedPremise(view, sameEpoch([EARLY_WRITE.id]))
    assert.equal(r.ok, true)
    assert.equal(r.kind, 'same_epoch_union')
  })

  it('rejects a restorative write recorded inside the handoff window', () => {
    const view = seal([OUT, TERMINAL, GAP_WRITE, B_IN, PROBE])
    const r = verifyConfirmedPremise(view, sameEpoch([GAP_WRITE.id]))
    assert.equal(unsatCode(r), 'premise_restored_since_out')
    assert.ok(!r.ok && r.reject === 'obligation_unsat')
    assert.equal(r.unsat.cause.kind, 'intruder')
    assert.deepEqual(r.unsat.core, [
      'premise_restored_since_out',
      'premise_restored_since_terminal',
    ])
  })

  it('rejects a restorative write between A.out and A.terminal (window starts at the premise object)', () => {
    const inRound: Arm = { id: 'w-in-round', seq: 6, sent: 22, done: 28, method: 'DELETE' }
    const view = seal([OUT, inRound, TERMINAL, B_IN, PROBE])
    const r = verifyConfirmedPremise(view, sameEpoch([inRound.id]))
    assert.equal(unsatCode(r), 'premise_restored_since_out')
  })

  it("rejects when B's input names another object", () => {
    const view = seal([OUT, TERMINAL, { ...B_IN, target: '/api/notes/n-2' }, PROBE])
    assert.equal(unsatCode(verifyConfirmedPremise(view, sameEpoch())), 'premise_object_unbound')
  })

  it('rejects an arm the view never sealed', () => {
    const view = seal([OUT, TERMINAL, B_IN])
    const r = verifyConfirmedPremise(view, sameEpoch())
    assert.equal(unsatCode(r), 'premise_out_epoch_unordered')
    assert.ok(!r.ok && r.reject === 'obligation_unsat')
    assert.equal(r.unsat.cause.kind, 'arm_unsealed')
  })

  it("rejects B's input recorded before A produced the object (consumption precedes the premise source)", () => {
    const early: Arm = { ...B_IN, seq: 0, sent: 2, done: 8 }
    const r = verifyConfirmedPremise(seal([early, OUT, TERMINAL, PROBE]), sameEpoch())
    assert.equal(unsatCode(r), 'premise_input_precedes_source')
    assert.ok(!r.ok && r.reject === 'obligation_unsat')
    assert.deepEqual(r.unsat.cause, { kind: 'not_before', relation: 'after' })
  })

  it("rejects B's input recorded after B's probe", () => {
    const late: Arm = { ...B_IN, seq: 6, sent: 90, done: 95 }
    const r = verifyConfirmedPremise(seal([OUT, TERMINAL, PROBE, late]), sameEpoch())
    assert.equal(unsatCode(r), 'premise_input_after_probe')
  })

  it('rejects a restorative-write member the view never sealed (an unsealed member is an intruder)', () => {
    const view = seal([OUT, TERMINAL, B_IN, PROBE])
    assert.equal(
      unsatCode(verifyConfirmedPremise(view, sameEpoch(['w-unsealed']))),
      'premise_restored_since_out',
    )
  })
})

describe('verifyConfirmedPremise: CT8 cross-epoch Quiet claims fail closed', () => {
  it('a bare cross-epoch Quiet with an empty write group discharges (the hole the Before anchors close)', () => {
    const view = seal([TERMINAL, { ...PROBE, epoch: EPOCH_B }])
    const bare = evaluateObligationTree(
      quiet('aTerminal', 'bProbe', 'writes', 'bare_quiet'),
      view,
      {
        arms: { aTerminal: TERMINAL.id, bProbe: PROBE.id },
        groups: { writes: [] },
      },
    )
    assert.equal(bare.ok, true)
  })

  it('rejects A in one epoch and B in another, even with ordered stamps and an empty write group', () => {
    const view = seal([OUT, TERMINAL, { ...B_IN, epoch: EPOCH_B }, { ...PROBE, epoch: EPOCH_B }])
    const r = verifyConfirmedPremise(view, sameEpoch())
    assert.equal(unsatCode(r), 'premise_out_epoch_unordered')
    assert.ok(!r.ok && r.reject === 'obligation_unsat')
    assert.deepEqual(r.unsat.cause, { kind: 'not_before', relation: 'unordered' })
    assert.deepEqual(r.unsat.core, [
      'premise_out_epoch_unordered',
      'premise_terminal_epoch_unordered',
      'premise_input_precedes_source',
    ])
  })

  it("rejects A.terminal outside B's epoch even when A.out is inside it", () => {
    const view = seal([
      { ...OUT, epoch: EPOCH_B },
      TERMINAL,
      { ...B_IN, epoch: EPOCH_B },
      { ...PROBE, epoch: EPOCH_B },
    ])
    assert.equal(
      unsatCode(verifyConfirmedPremise(view, sameEpoch())),
      'premise_terminal_epoch_unordered',
    )
  })

  it('rejects an unstamped handoff under live custody (order is never inferred from seq)', () => {
    const unstamped = sealLiveEvidenceView(
      [OUT, TERMINAL, B_IN, PROBE].map(a => ({ ...exchange(a), sent: null, done: null })),
    )
    assert.equal(
      unsatCode(verifyConfirmedPremise(unstamped, sameEpoch())),
      'premise_out_epoch_unordered',
    )
  })
})

describe('verifyConfirmedPremise: ObservedUnchanged re-observation inside B epoch', () => {
  const REOBSERVE: Arm = { id: 'b-reobserve', seq: 3, sent: 44, done: 46, epoch: EPOCH_B }
  const crossEpoch = (extra: readonly Arm[] = []) =>
    seal([OUT, REOBSERVE, { ...B_IN, epoch: EPOCH_B }, { ...PROBE, epoch: EPOCH_B }, ...extra])
  const handoff = (view: EvidenceView, restorativeWrites: readonly string[] = []) =>
    ({
      kind: 'reobserved_unchanged',
      aOut: OUT.id,
      reobserve: REOBSERVE.id,
      reobservation: unchanged(refOf(view, OUT.id), refOf(view, REOBSERVE.id)),
      bIn: B_IN.id,
      bProbe: PROBE.id,
      restorativeWrites,
    }) as const satisfies PremiseHandoff

  it("mints a premise across epochs when B's epoch re-observed the object unchanged", () => {
    const view = crossEpoch()
    const r = verifyConfirmedPremise(view, handoff(view))
    assert.equal(r.ok, true)
    assert.equal(r.kind, 'reobserved_unchanged')
  })

  it("rejects a re-observation recorded in A's epoch, not B's", () => {
    const view = seal([
      OUT,
      { ...REOBSERVE, epoch: EPOCH_A },
      { ...B_IN, epoch: EPOCH_B },
      { ...PROBE, epoch: EPOCH_B },
    ])
    assert.equal(
      unsatCode(verifyConfirmedPremise(view, handoff(view))),
      'premise_reobservation_epoch_unordered',
    )
  })

  it('rejects a restorative write between the re-observation and the probe', () => {
    const write: Arm = {
      id: 'w-after-reobserve',
      seq: 6,
      sent: 47,
      done: 49,
      epoch: EPOCH_B,
      method: 'DELETE',
    }
    const view = crossEpoch([write])
    const r = verifyConfirmedPremise(view, handoff(view, [write.id]))
    assert.equal(unsatCode(r), 'premise_restored_since_reobservation')
  })

  it('rejects a re-observation of another object', () => {
    const view = seal([
      OUT,
      { ...REOBSERVE, target: '/api/notes/n-2' },
      { ...B_IN, epoch: EPOCH_B },
      { ...PROBE, epoch: EPOCH_B },
    ])
    assert.equal(
      unsatCode(verifyConfirmedPremise(view, handoff(view))),
      'premise_reobservation_unbound',
    )
  })

  it("rejects B's input recorded before the re-observation", () => {
    const early: Arm = { ...B_IN, seq: 2, sent: 41, done: 43, epoch: EPOCH_B }
    const view = seal([OUT, early, REOBSERVE, { ...PROBE, epoch: EPOCH_B }])
    assert.equal(
      unsatCode(verifyConfirmedPremise(view, handoff(view))),
      'premise_input_precedes_source',
    )
  })

  it('rejects a reading whose refs are swapped or minted by another view', () => {
    const view = crossEpoch()
    const swapped = {
      ...handoff(view),
      reobservation: unchanged(refOf(view, REOBSERVE.id), refOf(view, OUT.id)),
    } as const satisfies PremiseHandoff
    assert.deepEqual(verifyConfirmedPremise(view, swapped), {
      ok: false,
      kind: 'reobserved_unchanged',
      reject: 'reobservation_unbound',
      arm: 'baseline',
    })
    const foreign = crossEpoch()
    const borrowed = {
      ...handoff(view),
      reobservation: unchanged(refOf(view, OUT.id), refOf(foreign, REOBSERVE.id)),
    } as const satisfies PremiseHandoff
    assert.deepEqual(verifyConfirmedPremise(view, borrowed), {
      ok: false,
      kind: 'reobserved_unchanged',
      reject: 'reobservation_unbound',
      arm: 'readback',
    })
  })
})

describe('verifyConfirmedPremise: type-level seams', () => {
  it('has no cross-epoch Quiet handoff and keeps premise tokens invariant in their handoff kind', () => {
    const crossEpochQuiet = {
      kind: 'cross_epoch_quiet',
      aOut: OUT.id,
      aTerminal: TERMINAL.id,
      bIn: B_IN.id,
      bProbe: PROBE.id,
      restorativeWrites: [],
    }
    // @ts-expect-error CT8: a cross-epoch Quiet claim is not a representable premise handoff
    const illegal: PremiseHandoff = crossEpochQuiet
    assert.equal(illegal.kind, 'cross_epoch_quiet')
    const r = verifyConfirmedPremise(seal([OUT, TERMINAL, B_IN, PROBE]), sameEpoch())
    assert.ok(r.ok)
    const premise: ConfirmedPremise<'same_epoch_union'> = r.premise
    // @ts-expect-error a same-epoch premise never widens into a re-observed one
    const widened: ConfirmedPremise<'reobserved_unchanged'> = premise
    assert.ok(Object.isFrozen(widened))
  })
})
