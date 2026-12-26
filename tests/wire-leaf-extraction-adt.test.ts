/** The wire-leaf extraction union: one arm per (read / opaque) x (whole / cut), and one numeral spelling. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractWireLeafSet,
  MAX_WIRE_BODY_CHARS,
  wholeWireLeaves,
} from '../src/server/kernel/wire-leaves.ts'

const JSON_CT = 'application/json'

test('each arm fixes its own truncated / bodyFormat pair; only a complete set has whole leaves', () => {
  const rows = [
    [{ body: '{"id":"a"}', contentType: JSON_CT }, 'complete', 'json', 1],
    [{ body: null }, 'complete', 'none', 0],
    [{ body: 'plain words only' }, 'opaque', 'opaque', null],
    [{ body: '{"id":"a","id":"b"}', contentType: JSON_CT }, 'cut', 'json', null],
    [{ body: '{"id":"a', contentType: JSON_CT }, 'opaque_cut', 'opaque', null],
    [{ body: 'x'.repeat(MAX_WIRE_BODY_CHARS + 1) }, 'opaque_cut', 'opaque', null],
  ] as const
  for (const [input, kind, bodyFormat, whole] of rows) {
    const set = extractWireLeafSet(input)
    assert.deepEqual([set.kind, set.bodyFormat], [kind, bodyFormat])
    assert.equal(set.truncated, kind === 'cut' || kind === 'opaque_cut')
    assert.equal(wholeWireLeaves(set)?.length ?? null, whole)
  }
})

test('a number leaf keeps the double spelling JSON.parse gives it', () => {
  for (const raw of ['0', '-0', '1.0', '1e21', '1e-7', '9007199254740993', '0.1']) {
    const { leaves } = extractWireLeafSet({ body: `{"n":${raw}}`, contentType: JSON_CT })
    assert.deepEqual(
      leaves.map(l => [l.kind, l.value]),
      [['number', String(JSON.parse(raw))]],
    )
  }
})
