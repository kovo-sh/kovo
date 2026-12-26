/**
 * @kernel
 * Proof (P1 candidate 3, `control-not-state-bound`): `hydrateEconomicOperands` (`hydrate-5.ts`) turns the serial
 * control's delta into the hard `quantity_conservation` ceiling even when a serial write was refused. That delta is a
 * state limit only if the refusal was one AND the probe window starts from the state the control window started from.
 * Three honest apps (every accepted write moves the quantity by exactly one, no limit is ever exceeded) must not
 * confirm; the clean-twin positive (a real seat limit the serial control hits, beaten by a concurrent burst from the
 * same start state) must. Every case runs the whole composite receipt over host-signed, host-clocked exchanges.
 */
import assert from 'node:assert/strict'
import { describe, it, test } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { hydrateV8OracleInput } from '../src/server/kernel/support/hydrate-5.ts'
import '../src/server/terminal-oracle-registry.ts'

const KEY = 'mk-quantity-control-state-binding-13579'
const ORIGIN = 'http://127.0.0.1:4410'
const T0 = 1_796_000_000_000
const WORKSPACE = '/api/v1/workspaces/ws_4c1e'
const INVITES = `${WORKSPACE}/invites`

interface Wire {
  readonly id: string
  readonly arm: 'setup' | 'control' | 'probe'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly json: unknown
  readonly at: number
  readonly requestJson?: unknown
}

const read = (id: string, quantity: number, at: number): Wire => ({
  id,
  arm: 'control',
  method: 'GET',
  path: WORKSPACE,
  status: 200,
  json: { id: 'ws_4c1e', quantity },
  at,
})
const write = (id: string, arm: Wire['arm'], at: number, status = 200, json?: unknown): Wire => ({
  id,
  arm,
  method: 'POST',
  path: INVITES,
  status,
  json: json ?? { status: 'accepted' },
  at,
  requestJson: { role: 'member' },
})

/** A recorded write between the windows that sets the quantity (members removed, stock replenished). */
const reset = (quantity: number): Wire => ({
  id: 'gap_reset',
  arm: 'setup',
  method: 'PUT',
  path: WORKSPACE,
  status: 200,
  json: { status: 'accepted' },
  at: 60_000,
  requestJson: { quantity },
})

function signed(w: Wire, seq: number): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: w.id,
    seq,
    origin: ORIGIN,
    timestampMs: T0 + w.at,
    startedAt: T0 + w.at,
    endedAt: T0 + w.at + 20,
    actorPersona: 'member_a',
    actorRoleLabel: 'member [slug=tenant-a] (tenant-a)',
    cleanSession: true,
    step: {
      id: w.id,
      arm: w.arm,
      method: w.method,
      route: w.path,
      pathAndQuery: w.path,
      status: w.status,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      json: w.json,
      body: JSON.stringify(w.json),
      ...(w.requestJson === undefined ? {} : { requestJson: w.requestJson }),
      requestHeaders: { authorization: 'Bearer member-a-session' },
      responseHeaders: { 'content-type': 'application/json' },
    },
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

interface Round {
  /** Control window: quantity before, the second serial write's refusal, quantity after its one accepted write. */
  readonly control: readonly [before: number, status: number, error: string, after: number]
  /** Probe window: quantity before / after its two accepted writes, and when each write was sent. */
  readonly probe: readonly [before: number, after: number, firstAt: number, secondAt: number]
}

function verdict({ control, probe }: Round) {
  const [cBefore, refusal, error, cAfter] = control
  const [pBefore, pAfter, firstAt, secondAt] = probe
  const wires = [
    read('c_base', cBefore, 100),
    write('c_write_1', 'control', 200),
    write('c_write_2', 'control', 300, refusal, { error }),
    read('c_fin', cAfter, 400),
    // An unrecorded move between the windows is vetoed downstream (`isAggregateQuantityDelta` drift), so it is recorded.
    ...(pBefore === cAfter ? [] : [reset(pBefore)]),
    read('p_base', pBefore, 120_000),
    write('p_write_1', 'probe', firstAt),
    write('p_write_2', 'probe', secondAt),
    read('p_fin', pAfter, 121_000),
  ]
  const claimedDelta =
    'Two writes moved the quantity by more than the identical serial control writes did.'
  const receipt: CompositeProofReceipt = {
    chainId: 'QUANTITY-CONTROL-STATE-BINDING',
    terminalVulnClass: 'economic_conservation',
    causalEdges: [],
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        exchangeIds: ['p_write_1', 'p_write_2'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta,
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: INVITES },
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'p_write_2',
      claimedImpact: claimedDelta,
      summary: claimedDelta,
      preChainControlExchangeIds: ['c_base', 'c_write_1', 'c_write_2', 'c_fin', 'p_base'],
      postChainReadbackExchangeIds: ['p_fin'],
      oracleFamily: 'economic_conservation',
      oracleInput: {
        equation: 'quantity_conservation',
        quantitySelector: '$.quantity',
        baselineReadback: 'p_base',
        actions: ['p_write_1', 'p_write_2'],
        finalReadback: 'p_fin',
        controlBaselineReadback: 'c_base',
        controlFinalReadback: 'c_fin',
      },
    },
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: wires.map((w, i) => signed(w, i + 1)) },
    { signingKey: KEY, attackerPersonas: ['member_a'] },
  )
}

/** Strictly serial probe writes: the second is sent after the first completed. */
const SERIAL = [120_100, 120_200] as const
/** Host-overlapping probe writes. */
const BURST = [120_100, 120_105] as const

describe('quantity_conservation: a serial control bounds the probe only as a state limit', () => {
  it('clean-twin positive: a burst beats the seat limit the serial control hit from the same start', () => {
    const v = verdict({ control: [2, 409, 'seat_limit', 3], probe: [2, 4, ...BURST] })
    assert.equal(v.confirmed, true, v.reason)
  })

  it('an expired per-minute throttle (429) in the control is no quantity limit for later serial writes', () => {
    const v = verdict({ control: [2, 429, 'too_many_requests', 3], probe: [3, 5, ...SERIAL] })
    assert.equal(v.confirmed, false, `clean app confirmed: ${v.reason}`)
  })

  it('a throttled control bounds nothing even when both windows start from the same quantity', () => {
    const v = verdict({ control: [2, 429, 'too_many_requests', 3], probe: [2, 4, ...SERIAL] })
    assert.equal(v.confirmed, false, `clean app confirmed: ${v.reason}`)
  })

  it('a real sold-out refusal (409) at stock 1 bounds no probe that starts after a replenishment', () => {
    const v = verdict({ control: [1, 409, 'sold_out', 0], probe: [5, 3, ...SERIAL] })
    assert.equal(v.confirmed, false, `clean app confirmed: ${v.reason}`)
  })
})

/** The `controlDelta` hydrated over one control window (`[status, quantity after]` per serial write) and a probe start. */
function controlDelta(
  start: number,
  writes: ReadonlyArray<readonly [status: number, after: number]>,
  probeStart: number,
): unknown {
  const wires = [
    read('c_base', start, 100),
    ...writes.map(([status], i) => write(`c_write_${i}`, 'control', 200 + i * 100, status)),
    read('c_fin', writes.at(-1)?.[1] ?? start, 1_000),
    read('p_base', probeStart, 120_000),
    ...writes.map((_, i) => write(`p_write_${i}`, 'probe', 120_100 + i)),
    read('p_fin', probeStart, 121_000),
  ]
  const entries = wires.map((w, i) => signed(w, i + 1))
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'quantity_conservation',
      quantitySelector: '$.quantity',
      baselineReadback: 'p_base',
      actions: writes.map((_, i) => `p_write_${i}`),
      finalReadback: 'p_fin',
      controlBaselineReadback: 'c_base',
      controlFinalReadback: 'c_fin',
    },
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) } as never,
    'fallback-sig-0123456789',
  ).controlDelta
}

test('TP twin: a state limit hit by the serial control bounds a probe that starts inside the control range', () => {
  const seats = [
    [200, 3],
    [200, 4],
    [409, 4],
  ] as const
  for (const probeStart of [2, 3, 4]) assert.equal(controlDelta(2, seats, probeStart), 2)
  const stock = [
    [200, 0],
    [409, 0],
  ] as const
  for (const probeStart of [1, 0]) assert.equal(controlDelta(1, stock, probeStart), -1)
})

test('TP twin: a control without a refusal calibrates the probe from any start', () => {
  assert.equal(controlDelta(2, [[200, 3]], 9), 1)
})

test('FP pin: a refusal that is no state limit binds no ceiling', () => {
  for (const status of [403, 412, 429])
    for (const probeStart of [2, 3])
      assert.equal(
        controlDelta(
          2,
          [
            [200, 3],
            [status, 3],
          ],
          probeStart,
        ),
        undefined,
        `${status} from ${probeStart}`,
      )
})

test('FP pin: a conflict before an accepted write was no quantity limit', () => {
  const conflictFirst = [
    [409, 2],
    [200, 3],
  ] as const
  assert.equal(controlDelta(2, conflictFirst, 2), undefined)
})

test('FP pin: a state limit bounds no probe that starts outside the control range', () => {
  const seats = [
    [200, 3],
    [409, 3],
  ] as const
  for (const probeStart of [1, 4]) assert.equal(controlDelta(2, seats, probeStart), undefined)
})
