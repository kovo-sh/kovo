/**
 * A minted handle substituted into an `application/x-www-form-urlencoded` body is percent-encoded like a query-string
 * handle: a tab- or space-delimited template plaintext stays one form field value, so the body decodes as `form:*`
 * leaves (never `opaque`) and challenge rounds share the control's slot path. JSON bodies keep JSON escaping.
 */
import { noAnswerError } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  decodeWireBody,
  MAX_WIRE_LEAVES,
  newSink,
} from '../src/server/kernel/wire-body-dispatch.ts'
import { resolveProveWire } from '../src/server/verify/coding-prove/prove-chain-ablation.ts'
import { substituteBodyHandles } from '../src/server/verify/coding-prove/prove-handle-subst.ts'

const FORM = 'application/x-www-form-urlencoded'
const h = '__KOVO_MINT_0123456789abcdef__'

function decodeForm(body: string): { format: string; leaves: Map<string, unknown> } {
  const sink = newSink(MAX_WIRE_LEAVES)
  const read = decodeWireBody(body, FORM, sink)
  const format = read.kind === 'decoded' ? read.format : read.kind
  return { format, leaves: new Map(sink.leaves.map(l => [l.path, l.value])) }
}

for (const [label, plaintext] of [
  ['tab', 'col\tval'],
  ['space', 'a b'],
  ['form delimiters', 'x&y=z+1%'],
] as const) {
  test(`form body: a ${label}-carrying handle decodes as one form leaf`, () => {
    const mints = new Map([[h, { plaintext }]])
    const body = substituteBodyHandles(`name=${h}&role=user`, { 'Content-Type': FORM }, mints)
    assert.equal(body, `name=${encodeURIComponent(plaintext)}&role=user`)
    const decoded = decodeForm(body!)
    assert.equal(decoded.format, 'form')
    assert.equal(decoded.leaves.get('form:name'), plaintext)
    assert.equal(decoded.leaves.get('form:role'), 'user')
  })
}

test('form body: content-type parameters and case are ignored; unknown handles stay verbatim', () => {
  const other = '__KOVO_MINT_fedcba9876543210__'
  const mints = new Map([[h, { plaintext: 'a\tb' }]])
  assert.equal(
    substituteBodyHandles(
      `a=${h}&b=${other}`,
      { 'content-type': `${FORM.toUpperCase()}; charset=UTF-8` },
      mints,
    ),
    `a=a%09b&b=${other}`,
  )
})

test('resolveProveWire threads the hop content-type into body substitution', () => {
  const mints = new Map([[h, { handle: h, kind: 'mutationCanary' as const, plaintext: 'p q' }]])
  const resolved = unwrapOrThrow(
    resolveProveWire(
      'http://127.0.0.1',
      mints,
      { kind: 'anonymous' },
      {
        method: 'POST',
        url: '/submit',
        headers: asRawCallerHeaders({ 'content-type': FORM }),
        wireBody: undefined,
        body: `q=${h}`,
      },
    ),
    noAnswerError,
  )
  assert.equal(resolved.resolvedBody, 'q=p%20q')
  assert.equal(decodeForm(resolved.resolvedBody!).format, 'form')
})

test('JSON bodies stay JSON-escaped; non-form text bodies stay raw', () => {
  const mints = new Map([[h, { plaintext: 'a\tb "c"' }]])
  const json = { 'content-type': 'application/json' }
  assert.equal(substituteBodyHandles(`{"v":"${h}"}`, json, mints), '{"v":"a\\tb \\"c\\""}')
  assert.equal(substituteBodyHandles(`{"v":"${h}"}`, {}, mints), '{"v":"a\\tb \\"c\\""}')
  assert.equal(
    substituteBodyHandles(`x ${h}`, { 'content-type': 'text/plain' }, mints),
    'x a\tb "c"',
  )
})
