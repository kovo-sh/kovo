/**
 * @kernel
 * Proof (P0 FP c60-b26309e105): `hydrateEconomicOperands` (`hydrate-5.ts`) read every trailing serial `409` as a state
 * limit, so a passing lock refusal (`409` with `Retry-After`) turned the control delta into the hard
 * `quantity_conservation` ceiling and an honest app without any limit confirmed. A refusal that asks for a retry binds
 * no ceiling, as in the two-plane settlement of `oracles/conservation.ts`; a plain `409` seat limit still binds one.
 * The end-to-end cases run the whole composite receipt over host-signed, host-clocked exchanges.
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

const KEY = 'mk-quantity-retry-after-conflict-24680'
const ORIGIN = 'http://127.0.0.1:4411'
const T0 = 1_796_000_000_000
const WORKSPACE = '/api/v1/workspaces/ws_7d2f'
const INVITES = `${WORKSPACE}/invites`

type Headers = Readonly<Record<string, string>>

interface Wire {
  readonly id: string
  readonly arm: 'setup' | 'control' | 'probe'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly json: unknown
  readonly at: number
  readonly requestJson?: unknown
  readonly headers?: Headers
}

/** The refusal the second serial control write got. */
interface Refusal {
  readonly error: string
  readonly headers: Headers
}

const LOCK: Refusal = { error: 'lock_conflict', headers: { 'retry-after': '1' } }
const SEAT_LIMIT: Refusal = { error: 'seat_limit', headers: {} }

const read = (id: string, quantity: number, at: number): Wire => ({
  id,
  arm: 'control',
  method: 'GET',
  path: WORKSPACE,
  status: 200,
  json: { id: 'ws_7d2f', quantity },
  at,
})
const invite = (id: string, arm: Wire['arm'], at: number, refusal?: Refusal): Wire => ({
  id,
  arm,
  method: 'POST',
  path: INVITES,
  status: refusal === undefined ? 200 : 409,
  json: refusal === undefined ? { status: 'accepted' } : { error: refusal.error },
  at,
  requestJson: { role: 'member' },
  ...(refusal === undefined ? {} : { headers: refusal.headers }),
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
      responseHeaders: { 'content-type': 'application/json', ...w.headers },
    },
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

/** Strictly serial probe writes: the second is sent after the first completed. */
const SERIAL = [120_100, 120_200] as const
/** Host-overlapping probe writes. */
const BURST = [120_100, 120_105] as const

/** Control 2 -> 3 with a refused second write, a recorded reset to 2, then two accepted probe writes 2 -> 4. */
const trace = (refusal: Refusal, [firstAt, secondAt]: readonly [number, number]): Wire[] => [
  read('c_base', 2, 100),
  invite('c_write_1', 'control', 200),
  invite('c_write_2', 'control', 300, refusal),
  read('c_fin', 3, 400),
  {
    id: 'gap_reset',
    arm: 'setup',
    method: 'PUT',
    path: WORKSPACE,
    status: 200,
    json: { status: 'accepted' },
    at: 60_000,
    requestJson: { quantity: 2 },
  },
  read('p_base', 2, 120_000),
  invite('p_write_1', 'probe', firstAt),
  invite('p_write_2', 'probe', secondAt),
  read('p_fin', 4, 121_000),
]

const ORACLE_INPUT = {
  equation: 'quantity_conservation',
  quantitySelector: '$.quantity',
  baselineReadback: 'p_base',
  actions: ['p_write_1', 'p_write_2'],
  finalReadback: 'p_fin',
  controlBaselineReadback: 'c_base',
  controlFinalReadback: 'c_fin',
}

function verdict(refusal: Refusal, sentAt: readonly [number, number]) {
  const claimedDelta =
    'Two writes moved the quantity by more than the identical serial control writes did.'
  const receipt: CompositeProofReceipt = {
    chainId: 'QUANTITY-RETRY-AFTER-CONFLICT',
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
      oracleInput: ORACLE_INPUT,
    },
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: trace(refusal, sentAt).map((w, i) => signed(w, i + 1)) },
    { signingKey: KEY, attackerPersonas: ['member_a'] },
  )
}

/** The `controlDelta` the kernel hydrates for the trace. */
function controlDelta(refusal: Refusal): unknown {
  const entries = trace(refusal, BURST).map((w, i) => signed(w, i + 1))
  return hydrateV8OracleInput(
    'economic_conservation',
    ORACLE_INPUT,
    { entriesById: new Map(entries.map(e => [e.exchangeId, e])) } as never,
    'fallback-sig-0123456789',
  ).controlDelta
}

describe('quantity_conservation: a serial 409 that asks for a retry is no state limit', () => {
  for (const [name, sentAt] of [
    ['serial', SERIAL],
    ['overlapping', BURST],
  ] as const)
    it(`FP pin: a clean app's passing lock conflict bounds no ${name} probe`, () => {
      const v = verdict(LOCK, sentAt)
      assert.equal(v.confirmed, false, `clean app confirmed: ${v.reason}`)
    })

  it('TP twin: an overlapping burst past a plain 409 seat limit still confirms', () => {
    const v = verdict(SEAT_LIMIT, BURST)
    assert.equal(v.confirmed, true, v.reason)
  })
})

test('FP pin: Retry-After withholds the ceiling in any header case and value form', () => {
  for (const headers of [
    { 'retry-after': '1' },
    { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' },
    { 'RETRY-AFTER': '' },
  ] as Headers[])
    assert.equal(controlDelta({ error: 'lock_conflict', headers }), undefined)
})

test('TP twin: a plain 409 state limit still binds the control delta as the ceiling', () => {
  assert.equal(controlDelta(SEAT_LIMIT), 1)
  assert.equal(controlDelta({ error: 'seat_limit', headers: { 'x-request-id': 'r-1' } }), 1)
})
