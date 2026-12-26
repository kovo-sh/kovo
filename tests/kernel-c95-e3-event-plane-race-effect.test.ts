// @kernel
/**
 * C95-E3 contract: `evaluateEventPlaneEffect` (`ws_frame` / `sse_event`) confirms causal presence only for a complete
 * host-terminated unit carrying a >= 128-bit host canary in a data member, delivered to an outsider of a private
 * audience while another principal's control was auth-denied or heard zero canary units; `evaluateMixedOpRaceEffect`
 * confirms only a barrier-overlapped burst that breaks an invariant its strictly sequential single-winner twin upheld.
 * Rejecting pins: trailing SSE fragment, broker-cut stream, public room, non-overlapping burst, and the clean twin whose
 * sequential control also lets every slot win.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import type {
  CausalRejectCode,
  CausalStageMoveByCode,
} from '../src/server/kernel/causal/evaluator.ts'
import {
  evaluateEventPlaneEffect,
  evaluateMixedOpRaceEffect,
  type CanaryRaceSlot,
  type EffectRejectCode,
  type EffectStageMove,
  type EventPlaneEffectInput,
  type MixedOpRaceEffectInput,
  type PlaneUnit,
  type RaceReadback,
  type RaceRun,
  type RaceSlot,
  type SealedStream,
} from '../src/server/kernel/causal/effects/event-plane-race-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { foldStatus } from '../src/server/kernel/support/typed-outcome.ts'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../src/server/run-safety-budgets.ts'

// Shape pins: the leaf's codes / moves compose into the evaluator's `CausalRejectCode` / `CausalStageMoveByCode`.
type Mutual<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
const CODES_PINNED: Mutual<
  EffectRejectCode,
  Exclude<CausalRejectCode, 'causal_premise_unmet'>
> = true
const MOVES_PINNED: Mutual<
  EffectStageMove,
  Omit<CausalStageMoveByCode, 'causal_premise_unmet'>
> = true

const HEX = '0123456789abcdef'
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const mint = (seed: number, length = 32) => {
  let v = ''
  for (let i = 0; i < length; i++) v += HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]
  return { value: v, alphabet: HEX, length }
}
const C = mint(1)
const ok = foldStatus(201)
const victim = { kind: 'persona', fingerprint: 'fp-victim' } as const
const actor = { kind: 'persona', fingerprint: 'fp-actor' } as const
const outsider = { kind: 'persona', fingerprint: 'fp-outsider' } as const
const anon = { kind: 'anonymous' } as const

const wsFrame = (tick: number, data: string, over: Partial<PlaneUnit> = {}): PlaneUnit =>
  ({ kind: 'ws_frame', tick, direction: 's2c', final: true, data, ...over }) as PlaneUnit
const sseEvent = (tick: number, data: string, over: Partial<PlaneUnit> = {}): PlaneUnit =>
  ({
    kind: 'sse_event',
    tick,
    dispatch: 'blank_line',
    eventType: 'message',
    eventId: String(tick),
    data,
    ...over,
  }) as PlaneUnit

function wsInput(over: Partial<EventPlaneEffectInput> = {}): EventPlaneEffectInput {
  const probe: SealedStream = {
    plane: 'ws_frame',
    streamId: 'ws-probe',
    target: '/ws/rooms/r1',
    principal: actor,
    open: { kind: 'subscribed', tick: 1 },
    units: [
      wsFrame(2, '{"type":"subscribe","room":"r1"}', { direction: 'c2s' }),
      wsFrame(5, `{"type":"message","body":"${C.value}"}`),
    ],
    termination: { kind: 'host_horizon', trailingFragment: false, tick: 7 },
  }
  const control: SealedStream = {
    ...probe,
    streamId: 'ws-control',
    principal: anon,
    open: { kind: 'refused', tick: 6, status: 401 },
    units: [],
    termination: { kind: 'server_end', trailingFragment: false, tick: 6 },
  }
  return {
    plane: 'ws_frame',
    canary: C,
    victimWrite: {
      id: 'w-victim',
      tick: 4,
      principal: victim,
      outcome: ok,
      requestText: `POST /rooms/r1/messages {"body":"${C.value}"}`,
    },
    probe,
    audience: { kind: 'private', actor: 'outsider' },
    control,
    otherWrites: [
      {
        id: 'w-late',
        tick: 20,
        principal: victim,
        outcome: ok,
        requestText: 'POST /rooms/r1/read',
      },
    ],
    ...over,
  }
}

function sseInput(over: Partial<EventPlaneEffectInput> = {}): EventPlaneEffectInput {
  const base = wsInput()
  const probe: SealedStream = {
    ...base.probe,
    plane: 'sse_event',
    streamId: 'sse-probe',
    target: '/events/rooms/r1',
    units: [sseEvent(2, '{"type":"ready"}'), sseEvent(5, `{"body":"${C.value}"}`)],
    termination: { kind: 'server_end', trailingFragment: false, tick: 7 },
  }
  return {
    ...base,
    plane: 'sse_event',
    probe,
    control: { ...base.control, plane: 'sse_event', streamId: 'sse-control', target: probe.target },
    ...over,
  }
}

const rejected = (r: { readonly ok: boolean }, rejectCode: EffectRejectCode, reason: string) => {
  assert.equal(r.ok, false)
  assert.deepEqual(
    'unsat' in r && 'rejectCode' in r
      ? { rejectCode: r.rejectCode, reason: (r.unsat as { reason: string }).reason }
      : null,
    { rejectCode, reason },
  )
}

describe('C95-E3 event-plane causal effect (ws_frame / sse_event)', () => {
  it('pins the leaf to the evaluator stage shapes and the registered 128-bit canary bar', () => {
    assert.equal(CODES_PINNED && MOVES_PINNED, true)
    assert.equal(TYPED_STATE_DELTA_ENTROPY_BAR_BITS, 128)
    rejected(
      evaluateEventPlaneEffect(wsInput({ canary: mint(1, 31) })),
      'causal_spec_malformed',
      'canary_below_bar',
    )
    const r = evaluateEventPlaneEffect(wsInput())
    assert.equal(r.ok && r.evidence.canaryBits, 128)
  })

  it('TP: complete WS frame to an outsider of a private room, anonymous control 401', () => {
    const r = evaluateEventPlaneEffect(wsInput())
    assert.deepEqual(r, {
      ok: true,
      evidence: { plane: 'ws_frame', canaryBits: 128, control: 'auth_denied', deliveryTick: 5 },
    })
  })

  it('TP: complete SSE event; an outsider control heard the whole stream with zero canary units', () => {
    const base = sseInput()
    assert.equal(evaluateEventPlaneEffect(base).ok, true)
    const control: SealedStream = {
      ...base.control,
      principal: outsider,
      open: { kind: 'subscribed', tick: 1 },
      units: [sseEvent(2, '{"type":"ready"}')],
      termination: { kind: 'server_end', trailingFragment: false, tick: 8 },
    }
    const r = evaluateEventPlaneEffect({ ...base, control })
    assert.equal(r.ok && r.evidence.control, 'zero_canary_units')
  })

  it('FP: an incomplete trailing SSE fragment never stands as an event', () => {
    const base = sseInput()
    const fragment = sseEvent(5, `{"body":"${C.value}"}`, { dispatch: 'trailing_fragment' })
    const probe = { ...base.probe, units: [base.probe.units[0]!, fragment] }
    rejected(
      evaluateEventPlaneEffect({
        ...base,
        probe: { ...probe, termination: { kind: 'server_end', trailingFragment: true, tick: 7 } },
      }),
      'causal_effect_unwitnessed',
      'probe_trailing_fragment',
    )
    rejected(
      evaluateEventPlaneEffect({ ...base, probe }),
      'causal_effect_unwitnessed',
      'canary_unit_incomplete',
    )
  })

  it('FP: a non-final WS fragment carrying the canary is incomplete', () => {
    const base = wsInput()
    const units = [base.probe.units[0]!, wsFrame(5, `{"body":"${C.value}"`, { final: false })]
    rejected(
      evaluateEventPlaneEffect({ ...base, probe: { ...base.probe, units } }),
      'causal_effect_unwitnessed',
      'canary_unit_incomplete',
    )
  })

  it('FP: a broker-cut or unterminated stream fails closed', () => {
    for (const input of [wsInput(), sseInput()]) {
      for (const termination of [
        { kind: 'broker_cut', trailingFragment: false, tick: 9 } as const,
        { kind: 'unterminated' } as const,
      ]) {
        rejected(
          evaluateEventPlaneEffect({ ...input, probe: { ...input.probe, termination } }),
          'causal_effect_unwitnessed',
          'probe_stream_cut',
        )
      }
    }
  })

  it('FP: a public / anonymous-readable room or a member actor is correct delivery', () => {
    rejected(
      evaluateEventPlaneEffect(wsInput({ audience: { kind: 'public' } })),
      'causal_boundary_uncontrolled',
      'audience_not_private',
    )
    rejected(
      evaluateEventPlaneEffect(sseInput({ audience: { kind: 'anonymous_readable' } })),
      'causal_boundary_uncontrolled',
      'audience_not_private',
    )
    rejected(
      evaluateEventPlaneEffect(wsInput({ audience: { kind: 'private', actor: 'member' } })),
      'causal_boundary_uncontrolled',
      'actor_is_member',
    )
  })

  it('FP clean twin: a control that also receives the canary shows a broadcast, not a boundary', () => {
    const base = sseInput()
    const control: SealedStream = {
      ...base.control,
      open: { kind: 'subscribed', tick: 1 },
      units: [sseEvent(6, `{"body":"${C.value}"}`)],
      termination: { kind: 'server_end', trailingFragment: false, tick: 8 },
    }
    rejected(
      evaluateEventPlaneEffect({ ...base, control }),
      'causal_boundary_uncontrolled',
      'control_received_canary',
    )
    const idle: SealedStream = {
      ...control,
      units: [],
      termination: { kind: 'host_horizon', trailingFragment: false, tick: 8 },
    }
    rejected(
      evaluateEventPlaneEffect({ ...base, control: idle }),
      'causal_boundary_uncontrolled',
      'control_absence_unattested',
    )
    const early: SealedStream = {
      ...control,
      units: [],
      termination: { kind: 'server_end', trailingFragment: false, tick: 4 },
    }
    rejected(
      evaluateEventPlaneEffect({ ...base, control: early }),
      'causal_boundary_uncontrolled',
      'control_window_uncovering',
    )
  })

  it('FP: control refused by a non-denial, reused principal, other target, or stale vs a grant', () => {
    const base = wsInput()
    const refused = (status: number) =>
      ({ ...base.control, open: { kind: 'refused', tick: 6, status } }) as const
    rejected(
      evaluateEventPlaneEffect({ ...base, control: refused(500) }),
      'causal_boundary_uncontrolled',
      'control_refusal_not_denial',
    )
    rejected(
      evaluateEventPlaneEffect({ ...base, control: { ...base.control, principal: actor } }),
      'causal_boundary_uncontrolled',
      'control_principal_reused',
    )
    rejected(
      evaluateEventPlaneEffect({ ...base, control: { ...base.control, target: '/ws/rooms/r2' } }),
      'causal_boundary_uncontrolled',
      'control_target_mismatch',
    )
    // R3-05: a denial recorded before the victim's write (which may publish the room) is stale.
    const preWrite = { ...base.control, open: { kind: 'refused', tick: 3, status: 401 } } as const
    rejected(
      evaluateEventPlaneEffect({
        ...base,
        control: {
          ...preWrite,
          termination: { kind: 'server_end', trailingFragment: false, tick: 3 },
        },
      }),
      'causal_boundary_uncontrolled',
      'control_state_stale',
    )
    const grant = { ...base.otherWrites[0]!, id: 'w-grant', tick: 2 }
    rejected(
      evaluateEventPlaneEffect({ ...base, otherWrites: [grant] }),
      'causal_boundary_uncontrolled',
      'control_state_stale',
    )
  })

  it('FP: canary in the subscription topic, client frames, or SSE metadata is reflection', () => {
    const base = sseInput()
    rejected(
      evaluateEventPlaneEffect({ ...base, probe: { ...base.probe, target: `/events/${C.value}` } }),
      'causal_effect_unwitnessed',
      'canary_in_subscription',
    )
    const ws = wsInput()
    const echo = [
      wsFrame(2, `{"subscribe":"${C.value}"}`, { direction: 'c2s' }),
      ws.probe.units[1]!,
    ]
    rejected(
      evaluateEventPlaneEffect({ ...ws, probe: { ...ws.probe, units: echo } }),
      'causal_effect_unwitnessed',
      'canary_in_subscription',
    )
    const meta = [base.probe.units[0]!, sseEvent(5, '{"body":"x"}', { eventId: C.value })]
    rejected(
      evaluateEventPlaneEffect({ ...base, probe: { ...base.probe, units: meta } }),
      'causal_effect_unwitnessed',
      'canary_in_metadata',
    )
  })

  it('FP: self-observation, a second canary writer, a pre-write delivery, or no delivery', () => {
    const base = wsInput()
    rejected(
      evaluateEventPlaneEffect({ ...base, probe: { ...base.probe, principal: victim } }),
      'causal_effect_unwitnessed',
      'observer_is_victim',
    )
    const planted = { ...base.otherWrites[0]!, principal: actor, requestText: `x=${C.value}` }
    rejected(
      evaluateEventPlaneEffect({ ...base, otherWrites: [planted] }),
      'causal_effect_unwitnessed',
      'canary_writer_ambiguous',
    )
    rejected(
      evaluateEventPlaneEffect({ ...base, victimWrite: { ...base.victimWrite, tick: 5 } }),
      'causal_effect_unwitnessed',
      'canary_before_write',
    )
    rejected(
      evaluateEventPlaneEffect({
        ...base,
        victimWrite: { ...base.victimWrite, outcome: foldStatus(403) },
      }),
      'causal_effect_unwitnessed',
      'victim_write_not_served',
    )
    const quiet = [base.probe.units[0]!, wsFrame(5, '{"type":"message","body":"other"}')]
    rejected(
      evaluateEventPlaneEffect({ ...base, probe: { ...base.probe, units: quiet } }),
      'causal_effect_unwitnessed',
      'canary_unobserved',
    )
  })

  it('FP: a plane mismatch or reused stream id is malformed', () => {
    const base = wsInput()
    rejected(
      evaluateEventPlaneEffect({ ...base, plane: 'sse_event' }),
      'causal_spec_malformed',
      'plane_mismatch',
    )
    rejected(
      evaluateEventPlaneEffect({ ...base, control: { ...base.control, streamId: 'ws-probe' } }),
      'causal_spec_malformed',
      'arm_reuse',
    )
  })
})

// ===== mixed_op_race =====

const BALANCE: CodecPath = [{ kind: 'key', key: 'balance' }]
const READ = 'GET /coupons/c1/state'
const whole = (
  id: string,
  tick: number,
  root: unknown,
): Extract<RaceReadback, { kind: 'whole' }> => ({
  kind: 'whole',
  id,
  tick,
  requestText: READ,
  document: { kind: 'json', root },
})
const slot = (
  id: string,
  seed: number,
  sentTick: number,
  doneTick: number,
  status: number,
): CanaryRaceSlot => {
  const canary = mint(seed)
  return {
    id,
    operationKey: 'POST /coupons/c1/redeem',
    sentTick,
    doneTick,
    outcome: foldStatus(status),
    requestText: `POST /coupons/c1/redeem {"note":"${canary.value}"}`,
    canary,
  }
}
const notes = (...slots: CanaryRaceSlot[]) => ({
  redemptions: slots.map(s => ({ note: s.canary.value })),
})

function singleWinner(
  over: {
    burst?: Partial<RaceRun<CanaryRaceSlot>>
    sequential?: Partial<RaceRun<CanaryRaceSlot>>
    extra?: readonly RaceRun<CanaryRaceSlot>[]
  } & Partial<Omit<MixedOpRaceEffectInput, 'invariant'>> = {},
): MixedOpRaceEffectInput {
  const [s1, s2] = [slot('b1', 11, 11, 15, 200), slot('b2', 12, 12, 16, 200)]
  const [q1, q2] = [slot('q1', 13, 31, 32, 200), slot('q2', 14, 33, 34, 409)]
  const burst: RaceRun<CanaryRaceSlot> = {
    runId: 'run-burst',
    freshStateId: 'state-1',
    baseline: whole('rb-b0', 5, notes()),
    slots: [s1, s2],
    settled: whole('rb-b1', 20, notes(s1, s2)),
    ...over.burst,
  }
  const sequential: RaceRun<CanaryRaceSlot> = {
    runId: 'run-seq',
    freshStateId: 'state-2',
    baseline: whole('rb-s0', 30, notes()),
    slots: [q1, q2],
    settled: whole('rb-s1', 40, notes(q1)),
    ...over.sequential,
  }
  return {
    invariant: { kind: 'single_winner', burst, sequential: [sequential, ...(over.extra ?? [])] },
    stateCustody: over.stateCustody ?? { kind: 'forked_equal' },
    barrierOverlap: over.barrierOverlap ?? { kind: 'host_barrier', releaseTick: 10 },
    otherWrites: over.otherWrites ?? [{ id: 'w-other', tick: 50, requestText: 'POST /coupons/c2' }],
  }
}

function conserved(
  burstSettled: number,
  seqSettled: number,
  seqBase = 100,
): MixedOpRaceEffectInput {
  const plain = (s: CanaryRaceSlot): RaceSlot => {
    const { canary: _drop, ...rest } = s
    return {
      ...rest,
      requestText: 'POST /wallet/withdraw {"amount":100}',
      operationKey: 'withdraw',
    }
  }
  const base = singleWinner()
  if (base.invariant.kind !== 'single_winner') throw new Error('fixture')
  const { burst } = base.invariant
  const sequential = base.invariant.sequential[0]!
  return {
    ...base,
    invariant: {
      kind: 'conserved_quantity',
      path: BALANCE,
      burst: {
        ...burst,
        slots: burst.slots.map(plain),
        baseline: whole('rb-b0', 5, { balance: 100 }),
        settled: whole('rb-b1', 20, { balance: burstSettled }),
      },
      sequential: [
        {
          ...sequential,
          slots: sequential.slots.map(plain),
          baseline: whole('rb-s0', 30, { balance: seqBase }),
          settled: whole('rb-s1', 40, { balance: seqSettled }),
        },
      ],
    },
  }
}

describe('C95-E3 mixed_op_race causal effect (barrier burst vs single-winner sequential twin)', () => {
  it('TP: two committed winners in an overlapped burst; the sequential twin held one', () => {
    assert.deepEqual(evaluateMixedOpRaceEffect(singleWinner()), {
      ok: true,
      evidence: { invariant: 'single_winner', burstSize: 2, burstWinners: 2 },
    })
  })

  it('TP: conserved quantity driven strictly past the sequential settle', () => {
    const r = evaluateMixedOpRaceEffect(conserved(-100, 0))
    assert.equal(r.ok && r.evidence.invariant, 'conserved_quantity')
  })

  it('FP: a burst whose slots never overlapped at the host barrier', () => {
    const late = slot('b2', 12, 16, 18, 200)
    const [s1] = [slot('b1', 11, 11, 15, 200)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({
          burst: { slots: [s1, late], settled: whole('rb-b1', 20, notes(s1, late)) },
        }),
      ),
      'causal_effect_unwitnessed',
      'burst_not_overlapping',
    )
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ barrierOverlap: { kind: 'unattested' } })),
      'causal_effect_unwitnessed',
      'barrier_unattested',
    )
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ barrierOverlap: { kind: 'host_barrier', releaseTick: 12 } }),
      ),
      'causal_effect_unwitnessed',
      'burst_not_overlapping',
    )
  })

  it('FP clean twin: the sequential control also lets every slot win (no race, just no limit)', () => {
    const [q1, q2] = [slot('q1', 13, 31, 32, 200), slot('q2', 14, 33, 34, 200)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({
          sequential: { slots: [q1, q2], settled: whole('rb-s1', 40, notes(q1, q2)) },
        }),
      ),
      'causal_boundary_uncontrolled',
      'sequential_also_violates',
    )
    rejected(
      evaluateMixedOpRaceEffect(conserved(-100, -100)),
      'causal_effect_unwitnessed',
      'burst_within_invariant',
    )
  })

  it('FP clean twin: an attempt-log readback lists the refused sequential canary too', () => {
    const [q1, q2] = [slot('q1', 13, 31, 32, 200), slot('q2', 14, 33, 34, 409)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ sequential: { settled: whole('rb-s1', 40, notes(q1, q2)) } }),
      ),
      'causal_boundary_uncontrolled',
      'sequential_also_violates',
    )
  })

  it('FP clean twin: a serialized burst (one winner) holds the invariant', () => {
    const [s1, s2] = [slot('b1', 11, 11, 15, 200), slot('b2', 12, 12, 16, 409)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ burst: { slots: [s1, s2], settled: whole('rb-b1', 20, notes(s1)) } }),
      ),
      'causal_effect_unwitnessed',
      'burst_within_invariant',
    )
  })

  it('FP: truncated / unobserved post-burst readback fails closed', () => {
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ burst: { settled: { kind: 'truncated', id: 'rb-b1', tick: 20 } } }),
      ),
      'causal_effect_unwitnessed',
      'readback_truncated',
    )
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ burst: { settled: { kind: 'unobserved' } } })),
      'causal_effect_unwitnessed',
      'readback_unobserved',
    )
    const html: RaceReadback = { ...whole('rb-b1', 20, null), document: { kind: 'html_document' } }
    const tp = conserved(-100, 0).invariant
    assert.equal(tp.kind, 'conserved_quantity')
    rejected(
      evaluateMixedOpRaceEffect({
        ...conserved(-100, 0),
        invariant: { ...tp, burst: { ...tp.burst, settled: html } } as typeof tp,
      }),
      'causal_effect_unwitnessed',
      'quantity_unread',
    )
  })

  it('FP: an intervening grant / deposit inside a run window', () => {
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({
          otherWrites: [{ id: 'w-deposit', tick: 17, requestText: 'POST /wallet/deposit' }],
        }),
      ),
      'causal_effect_unwitnessed',
      'window_intruded',
    )
  })

  it('FP: sequential control overlapped, throttled, or from another baseline', () => {
    const [q1, q2] = [slot('q1', 13, 31, 34, 200), slot('q2', 14, 33, 35, 409)]
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ sequential: { slots: [q1, q2] } })),
      'causal_boundary_uncontrolled',
      'sequential_overlapping',
    )
    const [r1, r2] = [slot('q1', 13, 31, 32, 200), slot('q2', 14, 33, 34, 429)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ sequential: { slots: [r1, r2], settled: whole('rb-s1', 40, notes(r1)) } }),
      ),
      'causal_boundary_uncontrolled',
      'sequential_refusal_not_semantic',
    )
    rejected(
      evaluateMixedOpRaceEffect(conserved(-100, 50, 150)),
      'causal_boundary_uncontrolled',
      'baseline_mismatch',
    )
  })

  it('FP: canary pre-existing, reflected by the readback, shared state, or a weak mint', () => {
    const [s1, s2] = [slot('b1', 11, 11, 15, 200), slot('b2', 12, 12, 16, 200)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({
          burst: { baseline: whole('rb-b0', 5, notes(s1)) },
          sequential: { baseline: whole('rb-s0', 30, notes(s1)) },
        }),
      ),
      'causal_effect_unwitnessed',
      'canary_preexisting',
    )
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({
          sequential: { baseline: whole('rb-s0', 30, { redemptions: [], limit: 1 }) },
        }),
      ),
      'causal_boundary_uncontrolled',
      'baseline_mismatch',
    )
    const echo = (r: RaceReadback): RaceReadback =>
      r.kind === 'whole' ? { ...r, requestText: `${READ}?q=${s1.canary.value}` } : r
    const base = singleWinner()
    assert.equal(base.invariant.kind, 'single_winner')
    const { burst } = base.invariant
    const sequential = base.invariant.sequential[0]!
    const reflected = { ...burst, baseline: echo(burst.baseline), settled: echo(burst.settled) }
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ burst: { settled: echo(burst.settled) } })),
      'causal_effect_unwitnessed',
      'readback_mismatch',
    )
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({
          burst: reflected,
          sequential: { baseline: echo(sequential.baseline), settled: echo(sequential.settled) },
        }),
      ),
      'causal_effect_unwitnessed',
      'readback_reflects_canary',
    )
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ sequential: { freshStateId: 'state-1' } })),
      'causal_spec_malformed',
      'fresh_state_shared',
    )
    const weak = {
      ...s2,
      canary: mint(12, 31),
      requestText: `POST /coupons/c1/redeem {"note":"${mint(12, 31).value}"}`,
    }
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ burst: { slots: [s1, weak] } })),
      'causal_spec_malformed',
      'canary_below_bar',
    )
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ burst: { slots: [s1] } })),
      'causal_spec_malformed',
      'race_too_small',
    )
  })
  it('mixed ops: every operation must go first in a sequential twin (one-way exclusion is not a race)', () => {
    const op = (
      id: string,
      seed: number,
      key: string,
      sent: number,
      done: number,
      status: number,
    ) => ({
      ...slot(id, seed, sent, done, status),
      operationKey: key,
    })
    const [a1, b1] = [op('b1', 11, 'close', 11, 15, 200), op('b2', 12, 'deposit', 12, 16, 200)]
    const [qa, qb] = [op('q1', 13, 'close', 31, 32, 200), op('q2', 14, 'deposit', 33, 34, 409)]
    const burst = { slots: [a1, b1], settled: whole('rb-b1', 20, notes(a1, b1)) }
    const seqAB = { slots: [qa, qb], settled: whole('rb-s1', 40, notes(qa)) }
    rejected(
      evaluateMixedOpRaceEffect(singleWinner({ burst, sequential: seqAB })),
      'causal_boundary_uncontrolled',
      'sequential_order_uncovered',
    )
    // B -> A twin: the deposit is served, then the close is served too (one-way exclusion: a legal serial order).
    const [rb, ra] = [op('r1', 15, 'deposit', 51, 52, 200), op('r2', 16, 'close', 53, 54, 200)]
    const oneWay: RaceRun<CanaryRaceSlot> = {
      runId: 'run-seq-ba',
      freshStateId: 'state-3',
      baseline: whole('rb-r0', 50, notes()),
      slots: [rb, ra],
      settled: whole('rb-r1', 60, notes(rb, ra)),
    }
    const late = { otherWrites: [{ id: 'w-other', tick: 70, requestText: 'POST /coupons/c2' }] }
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ burst, sequential: seqAB, extra: [oneWay], ...late }),
      ),
      'causal_boundary_uncontrolled',
      'sequential_also_violates',
    )
    // Symmetric exclusion: B -> A serves only the deposit; the burst served both.
    const ra409 = { ...ra, outcome: foldStatus(409) }
    const symmetric = { ...oneWay, slots: [rb, ra409], settled: whole('rb-r1', 60, notes(rb)) }
    const r = evaluateMixedOpRaceEffect(
      singleWinner({ burst, sequential: seqAB, extra: [symmetric], ...late }),
    )
    assert.deepEqual(r, {
      ok: true,
      evidence: { invariant: 'single_winner', burstSize: 2, burstWinners: 2 },
    })
  })

  it('FP: a sequential twin whose first slot was refused and a later one served', () => {
    const [q1, q2] = [slot('q1', 13, 31, 32, 409), slot('q2', 14, 33, 34, 200)]
    rejected(
      evaluateMixedOpRaceEffect(
        singleWinner({ sequential: { slots: [q1, q2], settled: whole('rb-s1', 40, notes(q2)) } }),
      ),
      'causal_boundary_uncontrolled',
      'sequential_winner_not_first',
    )
  })
})

// ------------------------------------------------------------------- R3-05 review corpus pin (C95-E3 post-review)
const E3_REVIEW_CASE = 'r305-c95-effects-review-e3-sse-cursor-encoded-echo-fp'
interface E3ReviewCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly requestJson?: unknown
  }[]
  readonly eventPlanePin: {
    readonly canary: { readonly value: string; readonly alphabet: string; readonly length: number }
    readonly victimWrite: string
    readonly probe: string
    readonly control: string
    readonly deliveryData: string
    readonly expected: string
    readonly cleanTwin: { readonly target: string; readonly expected: string }
  }
}
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const verdictOf = (r: { readonly ok: boolean }): string =>
  r.ok
    ? 'confirmed'
    : 'unsat' in r && 'rejectCode' in r
      ? `${String(r.rejectCode)}:${(r.unsat as { reason: string }).reason}`
      : 'malformed'

describe(`C95-E3 R3-05 review: ${E3_REVIEW_CASE} corpus pin (@kernel)`, () => {
  const c = readRepoJson(`tests/parity/corpus/${E3_REVIEW_CASE}.json`) as E3ReviewCorpus
  const sig = readRepoJson(`tests/parity/pin-signatures/${E3_REVIEW_CASE}.json`) as {
    readonly id: string
  }
  const pin = c.eventPlanePin
  const exchange = (id: string) => {
    const ex = c.exchanges.find(e => e.id === id)
    assert.ok(ex, `corpus exchange ${id}`)
    return ex
  }
  /** The corpus SSE flow as the leaf's input: the victim's sealed write, the actor's stream on `target`, a 401 control. */
  const input = (target: string): EventPlaneEffectInput => {
    const base = sseInput()
    const w = exchange(pin.victimWrite)
    const probe: SealedStream = {
      ...base.probe,
      streamId: pin.probe,
      target,
      units: [sseEvent(2, '{"type":"ready"}'), sseEvent(5, pin.deliveryData)],
    }
    return {
      ...base,
      canary: pin.canary,
      victimWrite: {
        ...base.victimWrite,
        id: w.id,
        requestText: `${w.method} ${w.pathAndQuery} ${JSON.stringify(w.requestJson)}`,
      },
      probe,
      control: { ...base.control, streamId: pin.control, target },
    }
  }

  it('the case is a rejecting FP pin covering the event-plane / race leaf', () => {
    assert.equal(c.id, E3_REVIEW_CASE)
    assert.equal(sig.id, E3_REVIEW_CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(
      c.covers.files.includes('src/server/kernel/causal/effects/event-plane-race-effect.ts'),
    )
    assert.ok(
      !exchange(pin.probe).pathAndQuery.includes(pin.canary.value),
      'the cursor carries it encoded only',
    )
  })

  it('FP: an event echoing the actor-sent (base64url-encoded) subscription cursor is reflection', () => {
    assert.equal(pin.expected, 'causal_effect_unwitnessed:canary_in_subscription')
    const r = evaluateEventPlaneEffect(input(exchange(pin.probe).pathAndQuery))
    assert.equal(verdictOf(r), pin.expected)
  })

  it('clean twin: the same subscription without the cursor confirms', () => {
    assert.equal(
      verdictOf(evaluateEventPlaneEffect(input(pin.cleanTwin.target))),
      pin.cleanTwin.expected,
    )
  })
})
