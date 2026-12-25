/** Lossless JSON decode + own-property path reads (`protocol/json-path-helpers.ts`). */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  getJsonAtPath,
  isPlainObj,
  parseJsonSafe,
} from '../src/server/protocol/json-path-helpers.ts'

test('unsafe 64-bit integers keep their exact lexeme and are never read as objects', () => {
  const text = '{"id":12345678901234567890,"neg":-9007199254740993,"safe":42,"flt":1.5}'
  const parsed = parseJsonSafe(text)
  assert.ok(parsed.ok)
  assert.equal(JSON.stringify(parsed.value), text)
  assert.equal(isPlainObj(getJsonAtPath(parsed.value, ['id'])), false)
  assert.equal(getJsonAtPath(parsed.value, ['safe']), 42)
})

test('missing, blank, malformed and oversized texts fail closed', () => {
  for (const raw of [undefined, '', '  ', '{"a":', `"${'x'.repeat(1_048_576)}"`])
    assert.deepEqual(parseJsonSafe(raw), { ok: false })
  assert.deepEqual(parseJsonSafe('null'), { ok: true, value: null })
})

test('path reads follow own properties and in-range array indices only', () => {
  const root = { items: [{ id: 'a' }, { id: 'b' }] }
  assert.equal(getJsonAtPath(root, ['items', 1, 'id']), 'b')
  assert.equal(getJsonAtPath(root, ['items', '0', 'id']), 'a')
  for (const path of [
    ['items', 2],
    ['items', -1],
    ['items', 'length'],
    ['constructor'],
    ['items', 0, 'id', 'x'],
  ])
    assert.equal(getJsonAtPath(root, path), undefined, path.join('.'))
})
