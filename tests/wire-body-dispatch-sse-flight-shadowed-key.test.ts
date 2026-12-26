// @kernel
/**
 * Independent R3-05 review of the NDJSON repeated-key fix-forward: the sibling stream decoders in the same codec (SSE event
 * `data`, Flight rows) `JSON.parse` with the same last-wins fold, so a JSON payload that repeats a key inside one object
 * must mark the leaf set `truncated` too (absence fails closed). The rejecting corpus case
 * `r305-wc-pack3b-review-sse-flight-shadowed-key-anon-control-fp` carries the FP variants and the confirming clean twins;
 * this file is its `c23Pins` runner.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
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
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

function decode(body: string, contentType: string) {
  const sink = newSink(MAX_WIRE_LEAVES)
  const read = decodeWireBody(body, contentType, sink)
  const format = read.kind === 'decoded' ? read.format : read.kind
  return { format, truncated: sink.truncated, values: sink.leaves.map(l => l.value) }
}

describe('SSE / Flight JSON payload that repeats a key is lossy (fail closed)', () => {
  test('FP: SSE event data repeating a key (also escaped / nested / later event) marks the set truncated', () => {
    const r = decode('data: {"org":"10","org":"20"}\n\n', 'text/event-stream')
    assert.equal(r.format, 'sse')
    assert.ok(!r.values.includes('10'), 'JSON.parse drops the shadowed value')
    assert.equal(r.truncated, true)
    const nested = decode(
      'data: {"a":1}\n\ndata: {"q":[{"\\u006frg":"10","org":"20"}]}\n\n',
      'text/event-stream',
    )
    assert.equal(nested.truncated, true)
  })

  test('FP: a Flight row repeating a key marks the set truncated', () => {
    const r = decode('0:{"a":1}\n1:{"q":{"org":"10","org":"20"}}\n', 'text/x-component')
    assert.equal(r.format, 'flight')
    assert.equal(r.truncated, true)
  })

  test('clean twin: the same key in sibling events / rows / objects is not a repeat', () => {
    const sse = decode(
      'data: {"org":"10"}\n\ndata: {"org":"20","q":[{"k":1},{"k":2}]}\n\n',
      'text/event-stream',
    )
    assert.equal(sse.truncated, false)
    assert.ok(sse.values.includes('10') && sse.values.includes('20'))
    const flight = decode(
      '0:{"org":"10"}\n1:{"org":"20","q":[{"k":1},{"k":2}]}\n',
      'text/x-component',
    )
    assert.equal(flight.format, 'flight')
    assert.equal(flight.truncated, false)
    assert.ok(flight.values.includes('10') && flight.values.includes('20'))
  })
})

const CASE_ID = 'r305-wc-pack3b-review-sse-flight-shadowed-key-anon-control-fp'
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

describe(`${CASE_ID} c23Pins: SSE / Flight anonymous CORS control with a shadowed private leaf (@kernel)`, () => {
  test('the corpus case is a rejecting FP case with FP variants and confirming clean twins', () => {
    assert.equal(pinCase.id, CASE_ID)
    assert.equal(pinCase.side, 'fp')
    assert.equal(pinCase.expected.confirmed, false)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'fp').length >= 3)
    assert.ok(pinCase.c23Pins.filter(p => p.side === 'tp').length >= 2)
  })
  for (const p of pinCase.c23Pins) {
    test(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateUniversalImpact(brand(p.request))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.rejectedBy} (${v.reason})`)
      assert.equal(v.rejectedBy, p.expected.rejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})
