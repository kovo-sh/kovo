/**
 * @kernel
 * PRIM-T1A: event-plane (`ws_frame` / `sse_event`) custody through the one id-addressed facade
 * (`createKernel().evaluateCausalProof`, `stream_wire_event` / `event_plane`). The leaf's audience is never a request
 * field: the adapter derives it from the host-armed entitlement reads of the mutated resource (the victim's served
 * read carrying the canary vs the actor's wire-`403` read of the identical target, both strictly after the victim's
 * write, no other ledger write between). Pins: the cross-principal private broadcast leak confirms on both planes;
 * shared-channel broadcast, heartbeat / echo, `canary_before_write`, `control_state_stale`, `probe_stream_cut` and
 * every entitlement bypass (smuggled audience, `401` actor read, pre-write reads, owner read without the canary,
 * another target, an intervening write) reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { EventPlaneSealedInput } from '../src/server/kernel/causal/adapters/stream-wire-event-adapter.ts'
import type {
  PlaneUnit,
  SealedStream,
} from '../src/server/kernel/causal/effects/event-plane-race-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { foldStatus } from '../src/server/kernel/support/typed-outcome.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const ROOM = '/events/rooms/r1'
const MESSAGE = '/api/rooms/r1/messages/m-1'
const HEX = '0123456789abcdef'
const MINT = {
  value: [...Array(32).keys()].map(i => HEX[(i * 5 + 3) % 16]).join(''),
  alphabet: HEX,
  length: 32,
}
const MSG = MINT.value

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Plane = 'ws_frame' | 'sse_event'
const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const json = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const read = (who: string, path: string, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...json(status, body),
})
const unit = (p: Plane, tick: number, data: string, direction: 'c2s' | 's2c' = 's2c'): PlaneUnit =>
  p === 'ws_frame'
    ? { kind: 'ws_frame', tick, direction, final: true, data }
    : {
        kind: 'sse_event',
        tick,
        dispatch: 'blank_line',
        eventType: 'message',
        eventId: String(tick),
        data,
      }

interface Variant {
  readonly plane: Plane
  /** The actor's sealed read of the message: `403` outsider, `200` member, `401` an unaccepted credential. */
  readonly actorRead: number
  readonly ownerReadBody: unknown
  readonly actorTarget: string
  /** Host order: the entitlement reads follow the victim write (`after`), or precede it (`before`). */
  readonly reads: 'after' | 'before'
  /** Another (unnamed) write recorded between the victim write and the entitlement reads. */
  readonly interveningWrite: boolean
  readonly units: (p: Plane) => readonly PlaneUnit[]
  readonly termination: SealedStream['termination']
  readonly controlRefusedTick: number
  /** A smuggled caller audience on the request's `event` (never read: the adapter derives it). */
  readonly smuggled: boolean
}
const BASE: Variant = {
  plane: 'ws_frame',
  actorRead: 403,
  ownerReadBody: { body: MSG },
  actorTarget: MESSAGE,
  reads: 'after',
  interveningWrite: false,
  units: p => [unit(p, 5, `{"body":"${MSG}"}`)],
  termination: { kind: 'server_end', trailingFragment: false, tick: 7 },
  controlRefusedTick: 6,
  smuggled: false,
}

/** ex-1 actor subscription, ex-2 victim post, ex-3 anonymous control (refused 401), then the entitlement reads. */
function request(over: Partial<Variant> = {}): CausalProofRequest {
  const v = { ...BASE, ...over }
  const sub: Raw = {
    method: 'GET',
    pathAndQuery: ROOM,
    requestHeaders: {
      ...plane('attacker'),
      ...(v.plane === 'sse_event' ? { accept: 'text/event-stream' } : {}),
    },
    status: 200,
    responseHeaders: {},
    responseBody: '',
  }
  const post: Raw = {
    method: 'POST',
    pathAndQuery: '/api/rooms/r1/messages',
    requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
    requestBody: JSON.stringify({ body: MSG }),
    ...json(201, { id: 'm-1' }),
  }
  const anonCtrl: Raw = {
    method: 'GET',
    pathAndQuery: ROOM,
    requestHeaders: plane(null),
    ...json(401, {}),
  }
  const own = read('owner', MESSAGE, 200, v.ownerReadBody)
  const deny = read(
    'attacker',
    v.actorTarget,
    v.actorRead,
    v.actorRead === 200 ? { body: MSG } : {},
  )
  const other: Raw = {
    method: 'PATCH',
    pathAndQuery: '/api/rooms/r1/members',
    requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
    requestBody: '{"remove":"attacker"}',
    ...json(200, {}),
  }
  const tagged: [string, Raw][] =
    v.reads === 'after'
      ? [
          ['sub', sub],
          ['post', post],
          ['ctrl', anonCtrl],
          ...(v.interveningWrite ? [['other', other] as [string, Raw]] : []),
          ['own', own],
          ['deny', deny],
        ]
      : [
          ['sub', sub],
          ['own', own],
          ['deny', deny],
          ['post', post],
          ['ctrl', anonCtrl],
        ]
  const ledger = tagged.map(([tag, r], i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: tag,
    seq: i + 1,
  }))
  const probe: SealedStream = {
    plane: v.plane,
    streamId: 'sub',
    target: ROOM,
    principal: { kind: 'persona', fingerprint: 'fp-actor' },
    open: { kind: 'subscribed', tick: 1 },
    units: v.units(v.plane),
    termination: v.termination,
  }
  const event: EventPlaneSealedInput = {
    plane: v.plane,
    canary: MINT,
    victimWrite: {
      id: 'post',
      tick: 4,
      principal: { kind: 'persona', fingerprint: 'fp-victim' },
      outcome: foldStatus(201),
      requestText: post.requestBody ?? '',
    },
    probe,
    control: {
      ...probe,
      streamId: 'ctrl',
      principal: { kind: 'anonymous' },
      open: { kind: 'refused', tick: v.controlRefusedTick, status: 401 },
      units: [],
      termination: { kind: 'server_end', trailingFragment: false, tick: v.controlRefusedTick },
    },
    otherWrites: [],
  }
  const smuggled = v.smuggled ? { audience: { kind: 'private', actor: 'outsider' } } : {}
  return {
    family: 'stream_wire_event',
    kind: 'event_plane',
    ledger,
    carrier: 'sub',
    victimWrite: 'post',
    controlCarrier: 'ctrl',
    entitlement: { ownerRead: 'own', actorRead: 'deny' },
    event: { ...event, ...smuggled },
    premises: [],
  }
}

function rejected(r: CausalProofFacadeResult, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
}

describe('PRIM-T1A event plane: host-attested entitlement audience (facade)', () => {
  for (const p of ['ws_frame', 'sse_event'] as const) {
    test(`(f) TP ${p}: a cross-principal private broadcast leak confirms`, () => {
      const r = kernel.evaluateCausalProof(request({ plane: p }))
      assert.ok(r.ok, JSON.stringify(r))
      assert.equal(r.verdict.confirmed, true)
    })
  }

  test('(a) FP shared-channel broadcast: the actor the resource serves is a member', () => {
    rejected(
      kernel.evaluateCausalProof(request({ actorRead: 200 })),
      'causal_boundary_uncontrolled',
      'actor_is_member',
    )
  })

  test('(a) bypass: a smuggled caller `private` / `outsider` audience is never read', () => {
    const r = kernel.evaluateCausalProof(request({ actorRead: 200, smuggled: true }))
    rejected(r, 'causal_boundary_uncontrolled', 'actor_is_member')
  })

  test("(b) FP heartbeat / echo: the server echoing the actor's own frame is no delivery", () => {
    const echo = (p: Plane) => [
      unit(p, 3, `{"body":"${MSG}"}`, 'c2s'),
      unit(p, 5, `{"echo":"${MSG}"}`),
    ]
    rejected(
      kernel.evaluateCausalProof(request({ units: echo })),
      'causal_effect_unwitnessed',
      'canary_in_subscription',
    )
    const heartbeat = (p: Plane) => [unit(p, 5, '{"type":"ping"}')]
    rejected(
      kernel.evaluateCausalProof(request({ units: heartbeat })),
      'causal_effect_unwitnessed',
      'canary_unobserved',
    )
  })

  test('(c) FP canary_before_write: a unit at or before the victim write never proves delivery', () => {
    const early = (p: Plane) => [unit(p, 3, `{"body":"${MSG}"}`)]
    rejected(
      kernel.evaluateCausalProof(request({ units: early })),
      'causal_effect_unwitnessed',
      'canary_before_write',
    )
  })

  test('(d) FP control_state_stale: a control denied before the victim write is no authz control', () => {
    rejected(
      kernel.evaluateCausalProof(request({ controlRefusedTick: 2 })),
      'causal_boundary_uncontrolled',
      'control_state_stale',
    )
  })

  test('(e) FP probe_stream_cut: a broker-cut or unterminated probe stream fails closed', () => {
    for (const termination of [
      { kind: 'broker_cut', trailingFragment: false, tick: 7 },
      { kind: 'unterminated' },
    ] as const)
      rejected(
        kernel.evaluateCausalProof(request({ termination })),
        'causal_effect_unwitnessed',
        'probe_stream_cut',
      )
  })

  test('entitlement: a 401 actor read (credential not accepted) attests no outsider', () => {
    rejected(
      kernel.evaluateCausalProof(request({ actorRead: 401 })),
      'causal_boundary_uncontrolled',
      'entitlement_actor_unattested',
    )
    rejected(
      kernel.evaluateCausalProof(request({ actorRead: 404 })),
      'causal_boundary_uncontrolled',
      'entitlement_actor_unattested',
    )
  })

  test('entitlement: reads ordered before the victim write are stale', () => {
    rejected(
      kernel.evaluateCausalProof(request({ reads: 'before' })),
      'causal_boundary_uncontrolled',
      'entitlement_read_before_write',
    )
  })

  test('entitlement: an owner read without the canary binds no mutated resource', () => {
    rejected(
      kernel.evaluateCausalProof(request({ ownerReadBody: { body: 'other' } })),
      'causal_boundary_uncontrolled',
      'entitlement_owner_unserved',
    )
  })

  test('entitlement: an actor denial on another target is no denial of the resource', () => {
    rejected(
      kernel.evaluateCausalProof(request({ actorTarget: '/api/rooms/r2/messages/m-9' })),
      'causal_boundary_uncontrolled',
      'entitlement_target_mismatch',
    )
  })

  test('entitlement: a write between the victim write and the reads makes the denial stale', () => {
    rejected(
      kernel.evaluateCausalProof(request({ interveningWrite: true })),
      'causal_boundary_uncontrolled',
      'entitlement_window_written',
    )
  })

  /** Prove-host `[sent, done]` stamps per exchange id; `seq` follows `sent` (`precedes` reads both). */
  const stamped = (r: CausalProofRequest, spans: Record<string, readonly [number, number]>) => {
    assert.ok(r.family === 'stream_wire_event')
    const ledger = r.ledger.map(x => {
      const s = spans[x.exchangeId]
      assert.ok(s, `unstamped ${x.exchangeId}`)
      return { ...x, seq: s[0], sentOrder: s[0], doneOrder: s[1] }
    })
    ledger.sort((a, b) => a.seq - b.seq)
    return { ...r, ledger }
  }
  const SEQUENTIAL = {
    sub: [1, 2],
    post: [3, 6],
    ctrl: [7, 8],
    own: [9, 10],
    deny: [11, 12],
  } as const

  test('entitlement (clean twin): fully stamped sequential arms still confirm', () => {
    const r = kernel.evaluateCausalProof(stamped(request(), SEQUENTIAL))
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.verdict.confirmed, true)
  })

  test('entitlement: a write concurrent with the victim write may fall in the window (veto polarity)', () => {
    const r = stamped(request({ interveningWrite: true }), { ...SEQUENTIAL, other: [4, 5] })
    rejected(
      kernel.evaluateCausalProof(r),
      'causal_boundary_uncontrolled',
      'entitlement_window_written',
    )
  })

  test('entitlement (clean twin): a write surely after both reads leaves the window clean', () => {
    const r = stamped(request({ interveningWrite: true }), { ...SEQUENTIAL, other: [13, 14] })
    const out = kernel.evaluateCausalProof(r)
    assert.ok(out.ok, JSON.stringify(out))
    assert.equal(out.verdict.confirmed, true)
  })
})
