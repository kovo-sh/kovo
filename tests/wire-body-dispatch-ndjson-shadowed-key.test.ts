// @kernel
/**
 * Post-merge P0 bf053cbe22ee (R3-05): the declared-only NDJSON decoder `JSON.parse`s each record, folding a repeated
 * object key last-wins. The shadowed value is still request-supplied wire input (a first-wins server may read it), so a
 * lossy record must mark the leaf set `truncated` (every consumer fails closed) instead of silently dropping it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
} from '../src/server/kernel/oracles/universal-impact.ts'
import {
  MAX_WIRE_LEAVES,
  decodeWireBody,
  newSink,
} from '../src/server/kernel/wire-body-dispatch.ts'
import {
  extractWireLeafSet,
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

function decode(body: string) {
  const sink = newSink(MAX_WIRE_LEAVES)
  const read = decodeWireBody(body, 'application/x-ndjson', sink)
  const format = read.kind === 'decoded' ? read.format : read.kind
  return { format, sink, values: sink.leaves.map(l => l.value) }
}

describe('NDJSON repeated-key record is lossy (fail closed)', () => {
  test('FP: a shadowed repeated-key value marks the set truncated', () => {
    const r = decode('{"view":"compact","org_id":"10","org_id":"20"}\n')
    assert.equal(r.format, 'ndjson')
    assert.ok(!r.values.includes('10'), 'JSON.parse drops the shadowed value')
    assert.equal(r.sink.truncated, true)
  })

  test('FP: a repeat in a later record or a nested object also marks the set truncated', () => {
    assert.equal(decode('{"a":1}\n{"q":{"org":"10","org":"20"}}\n').sink.truncated, true)
    assert.equal(decode('{"a":1}\n{"q":[{"\\u006frg":"10","org":"20"}]}\n').sink.truncated, true)
  })

  test('clean twin: same key in sibling records / objects is not a repeat', () => {
    const r = decode('{"org_id":"10"}\n{"org_id":"20","q":[{"k":1},{"k":2}]}\n')
    assert.equal(r.format, 'ndjson')
    assert.equal(r.sink.truncated, false)
    assert.ok(r.values.includes('10') && r.values.includes('20'))
  })

  test('request leaf extraction surfaces the truncation', () => {
    const headers = { 'content-type': 'application/x-ndjson' }
    const lossy = extractWireLeafSet({ body: '{"org_id":10,"org_id":20}\n', headers })
    assert.equal(lossy.bodyFormat, 'ndjson')
    assert.equal(lossy.truncated, true)
    const clean = extractWireLeafSet({ body: '{"org_id":20}\n', headers })
    assert.equal(clean.truncated, false)
  })
})

describe('baseline disclosure: NDJSON shadowed selector echoed upstream (live analyzeCrossTenantTerminalEvidence)', () => {
  const entry = (id: string, step: Record<string, unknown>): HostTranscriptEntry =>
    ({
      exchangeId: id,
      seq: 1,
      origin: 'http://127.0.0.1:4410',
      timestampMs: 1,
      actorPersona: 'member_a',
      step: {
        ...step,
        actor: { handle: 'member_a', role: 'member', tenant: '20', auth: 'bearer', sameSite: null },
      },
    }) as never
  const upstream = (requestBody: string): HostTranscriptEntry => {
    const body = '{"results":[{"id":"inv_77","org_id":"10","amountCents":91000}]}'
    return entry('hop1_ex', {
      id: 'hop1_ex',
      arm: 'probe',
      method: 'POST',
      route: '/api/v1/invoices/search',
      pathAndQuery: '/api/v1/invoices/search',
      status: 200,
      body,
      json: JSON.parse(body),
      requestBody,
      requestHeaders: { 'content-type': 'application/x-ndjson' },
      responseHeaders: { 'content-type': 'application/json' },
    })
  }
  const terminalBody = '{"note":"qa canary summary","total":3}'
  const terminal = entry('hop2_prb', {
    id: 'hop2_prb',
    arm: 'probe',
    method: 'GET',
    route: '/api/v1/reports/summary',
    pathAndQuery: '/api/v1/reports/summary',
    status: 200,
    body: terminalBody,
    json: JSON.parse(terminalBody),
    responseHeaders: { 'content-type': 'application/json' },
  })
  const analyze = (requestBody: string) =>
    analyzeCrossTenantTerminalEvidence(
      terminal,
      new Set(['20']),
      false,
      true,
      [upstream(requestBody)],
      false,
      true,
    )

  test('FP: the echoed tenant named by a shadowed repeated-key value is never non-reflected foreign data', () => {
    assert.equal(
      analyze('{"view":"compact","org_id":"10","org_id":"20"}\n').hasForeignTenantData,
      false,
    )
  })

  test('clean twin: a request naming only the own tenant keeps the upstream foreign evidence', () => {
    assert.equal(analyze('{"view":"compact","org_id":"20"}\n').hasForeignTenantData, true)
  })
})

const CASE_ID = 'r305-wc-pack3b-ndjson-shadowed-key-upstream-echo-bf053cbe22ee-fp'
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
interface C23Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly request: UniversalImpactInput
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const pinCase = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as { id: string; side: string; expected: { confirmed: boolean }; c23Pins: readonly C23Pin[] }

/** Replace every JSON `witness` handle with a host-sealed witnessed exchange (the c23 corpus convention). */
function brand<V>(v: V): V {
  if (Array.isArray(v)) return v.map(brand) as V
  if (!v || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  const id = (v as Record<string, unknown>).witness
  for (const [k, x] of Object.entries(v)) {
    if (k === 'witness') {
      if (typeof x === 'string') out.hostWitness = createHostVerifiedExchangeWitness(x)
      continue
    }
    out[k] = brand(x)
  }
  return (
    typeof id === 'string' && typeof out.seq === 'number'
      ? sealWitnessedWireExchange(out as unknown as WitnessedWireExchange)
      : out
  ) as V
}

describe(`${CASE_ID} c23Pins: NDJSON anonymous CORS control with a shadowed private leaf (@kernel)`, () => {
  test('the corpus case is a rejecting FP case with FP variants and a confirming clean twin', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.c23Pins.some(p => p.side === 'fp'))
    assert.ok(pinCase.c23Pins.some(p => p.side === 'tp'))
  })
  for (const p of pinCase.c23Pins) {
    test(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})
