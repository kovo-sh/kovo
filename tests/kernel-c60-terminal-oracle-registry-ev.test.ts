/**
 * C60-1FILE-TERMINAL-ORACLE-REGISTRY: `defaultV8FamilyHandler` reads transcript custody only through sealed views.
 *
 * - Request-body backfill: whether a signed entry already records its own request body is judged by that entry's own
 *   sealed view (`rawBodyText`), never a raw `requestJson` read. The carrier frame is set aside for that question: a
 *   rebuilt fact's raw body already decodes it, so a carrier-only entry still hydrates the exact carrier bytes.
 * - Host order: an unstamped exchange fails closed (`v8_host_clock_unplaced`); a final readback recorded before the
 *   action (or stamped before it) never witnesses the action. The corpus twin is
 *   `r305-c60-terminal-oracle-registry-ev-order-inverted-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOraclePointerRef,
} from '../src/server/terminal-oracle-registry.ts'

const KEY = 'c60-terminal-oracle-registry-ev-signing-key-01'
const T0 = 1_700_000_000_000
type Unsigned = Omit<HostTranscriptEntry, 'hostSignature'>
const sign = (u: Unsigned): HostTranscriptEntry => ({ ...u, hostSignature: signHostRecord(u, KEY) })
const evaluate = (entries: HostTranscriptEntry[], ref: TerminalOraclePointerRef) =>
  defaultTerminalOracleRegistry.evaluate(HostFactLog.fromTranscript({ entries }), ref, {
    signingKey: KEY,
  })

// ── Request-body backfill: a carrier-only signed entry hydrates the host fact's exact body ──────────────────────
const JSON_HEADERS = { 'content-type': 'application/json' }
const exportActor = {
  handle: 'alice',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const
const CONTROL_BODY = '{"tenantId":"tenant-b"}'
const REPEATED_KEY_BODY = '{"tenantId":"tenant-a","tenantId":"tenant-b"}'
const exportArm = (
  id: string,
  seq: number,
  arm: 'control' | 'probe',
  status: number,
  body: string,
  request: string,
  custody: 'carrier' | 'inline',
): HostTranscriptEntry =>
  sign({
    exchangeId: id,
    seq,
    timestampMs: T0 + 100 * seq,
    actorPersona: 'alice',
    ...(custody === 'carrier'
      ? { carrierText: `POST /api/reports/export\n${JSON.stringify(JSON_HEADERS)}\n${request}` }
      : {}),
    step: {
      id,
      arm,
      method: 'POST',
      route: '/api/reports/export',
      pathAndQuery: '/api/reports/export',
      status,
      actor: exportActor,
      ...(status === 200 ? { json: JSON.parse(body) as unknown } : {}),
      body,
      ...(custody === 'inline' ? { requestJson: request, requestBody: request } : {}),
      requestHeaders: JSON_HEADERS,
    },
  })
const REPEATED_KEY: TerminalOraclePointerRef = {
  kind: 'v8_family',
  family: 'parser_cache_differential',
  rawInput: {
    mode: 'parser_differential',
    differentialKind: 'duplicate_json_key',
    differentialFeature: 'tenant selector',
    impactKind: 'read',
    cleanControl: 'ctl',
    differentialProbe: 'prb',
  },
}
const repeatedKeyChain = (custody: 'carrier' | 'inline', probeRequest: string) => [
  exportArm('ctl', 1, 'control', 403, '{"error":"denied"}', CONTROL_BODY, custody),
  exportArm(
    'prb',
    2,
    'probe',
    200,
    '{"tenantId":"tenant-b","records":[{"id":"r-1"}]}',
    probeRequest,
    custody,
  ),
]

test('backfill: a carrier-only signed entry hydrates its exact carrier body (repeated key kept) and confirms', () => {
  const res = evaluate(repeatedKeyChain('carrier', REPEATED_KEY_BODY), REPEATED_KEY)
  assert.equal(res.confirmed, true, res.reason)
  // Same verdict as the entries that record the wire text inline.
  const inline = evaluate(repeatedKeyChain('inline', REPEATED_KEY_BODY), REPEATED_KEY)
  assert.equal(inline.confirmed, true, inline.reason)
})

test('backfill clean twin: a carrier-only probe without the repeated key shows no request differential', () => {
  for (const custody of ['carrier', 'inline'] as const) {
    const res = evaluate(repeatedKeyChain(custody, CONTROL_BODY), REPEATED_KEY)
    assert.equal(res.confirmed, false, custody)
    assert.match(res.reason, /no_request_differential/, custody)
  }
})

test('backfill never overwrites a signed record: a folded record beside a repeated-key carrier stays folded', () => {
  // The signed entry keeps its own (folded, single-key) record; the carrier frames the repeated key. The record is
  // what the host signed, so hydration keeps it and no differential appears.
  const folded = repeatedKeyChain('carrier', REPEATED_KEY_BODY).map(e => {
    const { hostSignature: _sig, ...u } = e
    return sign({ ...u, step: { ...u.step, requestJson: { tenantId: 'tenant-b' } } })
  })
  const res = evaluate(folded, REPEATED_KEY)
  assert.equal(res.confirmed, false, res.reason)
})

// R3-05 review: wire text alone is not a recorded record. `econ-binding` reads only the record, so a wire-only refund
// left unhydrated would read bodyless and its store selector would never veto. Corpus near-miss:
// `r305-c60-terminal-oracle-registry-ev-wire-scoped-refund-fp`.
const refundActor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const
const SCOPED_REFUND = '{"amount":60,"store_id":"sto_p9wr"}'
const refundEx = (
  id: string,
  seq: number,
  method: string,
  path: string,
  body: string,
  extra = {},
  top = {},
) =>
  sign({
    exchangeId: id,
    seq,
    timestampMs: T0 + 100 * seq,
    actorPersona: 'member_a',
    ...top,
    step: {
      id,
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      route: path,
      pathAndQuery: path,
      status: 200,
      actor: refundActor,
      json: JSON.parse(body) as unknown,
      body,
      requestHeaders: {},
      ...extra,
    },
  })
/** Both reads show the order's own refund total, which grows from 0 to 120 of 100 paid (c60-7638b12f54). */
const refundChain = (a2: Record<string, unknown>, a2Top: Record<string, unknown> = {}) => [
  refundEx(
    'r_base',
    1,
    'GET',
    '/v1/orders/1001',
    '{"id":"1001","paid_cents":100,"refunded_cents":0}',
  ),
  refundEx('r_a1', 2, 'POST', '/v1/orders/1001/refund', '{"id":"re_1","amount_cents":60}', {
    requestJson: { amount: 60 },
  }),
  refundEx(
    'r_a2',
    3,
    'POST',
    '/v1/orders/1001/refund',
    '{"id":"re_2","amount_cents":60}',
    a2,
    a2Top,
  ),
  refundEx(
    'r_fin',
    4,
    'GET',
    '/v1/orders/1001',
    '{"id":"1001","paid_cents":100,"refunded_cents":120}',
  ),
]
const OVER_REFUND: TerminalOraclePointerRef = {
  kind: 'v8_family',
  family: 'economic_conservation',
  rawInput: {
    equation: 'over_refund',
    baselineReadback: 'r_base',
    actions: ['r_a1', 'r_a2'],
    finalReadback: 'r_fin',
  },
}

test('backfill R3-05: a wire-only signed refund with a body store selector still hydrates and is vetoed', () => {
  const tp = evaluate(refundChain({ requestJson: { amount: 60 } }), OVER_REFUND)
  assert.equal(tp.confirmed, true, tp.reason)
  const carrier = { carrierText: `POST /v1/orders/1001/refund\n{}\n${SCOPED_REFUND}` }
  const wireOnly = evaluate(refundChain({ requestBody: SCOPED_REFUND }, carrier), OVER_REFUND)
  assert.equal(wireOnly.confirmed, false, wireOnly.reason)
  assert.match(wireOnly.reason, /invalid_refund_parameters/)
})

// ── Host order: unstamped / straddled / inverted readbacks fail closed ─────────────────────────────────────────
const invActor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const
const SKU_PATH = '/api/v1/inventory/sku_4c1e'
const readback = (id: string, qty: number): Unsigned => ({
  exchangeId: id,
  seq: 0,
  step: {
    id,
    arm: 'control',
    method: 'GET',
    route: SKU_PATH,
    pathAndQuery: SKU_PATH,
    status: 200,
    actor: invActor,
    json: { sku: 'sku_4c1e', qty },
    body: JSON.stringify({ sku: 'sku_4c1e', qty }),
    requestHeaders: {},
  },
})
const restock = (id: string, arm: 'control' | 'probe'): Unsigned => ({
  exchangeId: id,
  seq: 0,
  step: {
    id,
    arm,
    method: 'POST',
    route: '/api/v1/inventory/restock',
    pathAndQuery: '/api/v1/inventory/restock',
    status: 200,
    actor: invActor,
    json: { status: 'accepted' },
    body: '{"status":"accepted"}',
    requestJson: { sku: 'sku_4c1e', units: 1 },
    requestHeaders: {},
  },
})
const INVENTORY: Readonly<Record<string, Unsigned>> = {
  q_cbase: readback('q_cbase', 7),
  q_crestock: restock('q_crestock', 'control'),
  q_cfin: readback('q_cfin', 8),
  q_base: readback('q_base', 8),
  q_restock: restock('q_restock', 'probe'),
  q_fin: readback('q_fin', 11),
}
const RECORDED_ORDER = ['q_cbase', 'q_crestock', 'q_cfin', 'q_base', 'q_restock', 'q_fin']
/** Signed chain in `order`: `seq` is the position, the host clock 250 ms apart unless `stamps` overrides it. */
const inventoryChain = (
  order: readonly string[] = RECORDED_ORDER,
  stamps: Readonly<Record<string, number | null>> = {},
): HostTranscriptEntry[] =>
  order.map((id, i) => {
    const stamp = id in stamps ? stamps[id]! : T0 + 250 * (i + 1)
    const { timestampMs: _ts, ...base } = { ...INVENTORY[id]!, seq: i + 1 }
    return sign(stamp === null ? base : { ...base, timestampMs: stamp })
  })
const CONSERVATION: TerminalOraclePointerRef = {
  kind: 'v8_family',
  family: 'economic_conservation',
  rawInput: {
    equation: 'quantity_conservation',
    quantitySelector: '$.qty',
    baselineReadback: 'q_base',
    actions: ['q_restock'],
    finalReadback: 'q_fin',
    controlBaselineReadback: 'q_cbase',
    controlFinalReadback: 'q_cfin',
  },
}

test('host order control: the readback after the restock credits the excess quantity', () => {
  const res = evaluate(inventoryChain(), CONSERVATION)
  assert.equal(res.confirmed, true, res.reason)
})

test('host order FP: a final readback recorded before the restock never witnesses it', () => {
  const inverted = ['q_cbase', 'q_crestock', 'q_cfin', 'q_base', 'q_fin', 'q_restock']
  const res = evaluate(inventoryChain(inverted), CONSERVATION)
  assert.equal(res.confirmed, false)
  assert.match(res.reason, /final_readback_precedes_actions/)
})

test('host order FP: a final readback stamped before the restock never witnesses it', () => {
  const res = evaluate(inventoryChain(RECORDED_ORDER, { q_restock: T0 + 1600 }), CONSERVATION)
  assert.equal(res.confirmed, false)
  assert.match(res.reason, /final_readback_precedes_actions/)
})

test('host order FP: an unstamped exchange is unplaced and fails closed (no stand-in stamp)', () => {
  for (const id of ['q_restock', 'q_fin', 'q_base']) {
    const res = evaluate(inventoryChain(RECORDED_ORDER, { [id]: null }), CONSERVATION)
    assert.equal(res.confirmed, false, id)
    assert.match(res.reason, /v8_host_clock_unplaced/, id)
  }
})

test('the terminal oracle registry is off the EvidenceView pending ratchet', () => {
  const pending = JSON.parse(readFileSync('scripts/evidence-view-pending.json', 'utf8')) as {
    pending: string[]
  }
  assert.equal(pending.pending.includes('src/server/terminal-oracle-registry.ts'), false)
})
