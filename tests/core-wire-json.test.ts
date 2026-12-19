/**
 * Lossless wire-JSON decoder contract (`src/server/core/json/wire-json.ts`, council c79 W0-C):
 *  1. Repeated keys (including escape-decoded collisions) yield `duplicate_key` with first-wins AND last-wins readings,
 *     and the credit projection fails closed on them.
 *  2. Numerals the double cannot carry keep their verbatim wire text in `exactNumerals` (JSON Pointer keyed).
 *  3. Truncated / malformed / over-ceiling text yields `invalid_or_truncated` with the precise reason.
 *  4. Unique documents parse with exact `JSON.parse` parity (value, member order, `__proto__`, accept/reject set).
 *  5. Nesting depth is unbounded (explicit stack, no depth ceiling).
 */
import assert from 'node:assert/strict'
import { Buffer } from 'node:buffer'
import { describe, it } from 'node:test'

import {
  creditReading,
  parseWireJsonText,
  type WireJson,
} from '../src/server/core/json/wire-json.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'

function expectKind<K extends WireJson['kind']>(
  wj: WireJson,
  kind: K,
): Extract<WireJson, { kind: K }> {
  if (wj.kind !== kind)
    assert.fail(`expected ${kind}, got ${JSON.stringify({ ...wj, rawText: undefined })}`)
  return wj as Extract<WireJson, { kind: K }>
}

describe('wire-json duplicate keys', () => {
  it('keeps both readings of a repeated key and fails credit closed', () => {
    const wj = expectKind(parseWireJsonText('{"amount":100,"amount":-5}'), 'duplicate_key')
    assert.deepEqual(wj.firstWins, { amount: 100 })
    assert.deepEqual(wj.lastWins, { amount: -5 })
    assert.deepEqual(wj.duplicatePaths, ['/amount'])
    assert.equal(creditReading(wj), null)
  })

  it('detects keys that collide only after unicode-escape decoding', () => {
    const wj = expectKind(parseWireJsonText('{"name":1,"na\\u006de":2}'), 'duplicate_key')
    assert.deepEqual(wj.firstWins, { name: 1 })
    assert.deepEqual(wj.lastWins, { name: 2 })
    assert.deepEqual(wj.duplicatePaths, ['/name'])
  })

  it('reports nested duplicate pointers with RFC 6901 escaping and JSON.parse last-wins parity', () => {
    const text = '{"a/b":[{"x~y":1,"z":0,"x~y":2,"x~y":3}],"ok":true}'
    const wj = expectKind(parseWireJsonText(text), 'duplicate_key')
    assert.deepEqual(wj.duplicatePaths, ['/a~1b/0/x~0y', '/a~1b/0/x~0y'])
    assert.deepEqual(wj.lastWins, JSON.parse(text))
    assert.deepEqual(Object.keys((wj.lastWins as { 'a/b': object[] })['a/b'][0]), ['x~y', 'z'])
    assert.deepEqual(wj.firstWins, { 'a/b': [{ 'x~y': 1, z: 0 }], ok: true })
  })

  it('treats a repeated __proto__ member as data, never a prototype write', () => {
    const text = '{"__proto__":{"polluted":1},"__proto__":{"polluted":2}}'
    const wj = expectKind(parseWireJsonText(text), 'duplicate_key')
    assert.deepEqual(wj.lastWins, JSON.parse(text))
    assert.equal(Object.getPrototypeOf(wj.firstWins), Object.prototype)
    assert.deepEqual(Object.getOwnPropertyDescriptor(wj.firstWins, '__proto__')?.value, {
      polluted: 1,
    })
    assert.equal(({} as { polluted?: unknown }).polluted, undefined)
  })
})

describe('wire-json exact numerals', () => {
  it('preserves an IEEE-754 inexact integer verbatim beside its double reading', () => {
    const wj = expectKind(
      parseWireJsonText('{"id":9007199254740993,"n":[1,9007199254740993]}'),
      'unique',
    )
    assert.deepEqual(
      [...wj.exactNumerals],
      [
        ['/id', '9007199254740993'],
        ['/n/1', '9007199254740993'],
      ],
    )
    assert.equal((wj.value as { id: number }).id, 9007199254740992)
    assert.deepStrictEqual(creditReading(wj), { value: JSON.parse(wj.rawText) })
  })

  it('records the top-level numeral under the root pointer', () => {
    const wj = expectKind(parseWireJsonText(' 9007199254740993 '), 'unique')
    assert.deepEqual([...wj.exactNumerals], [['', '9007199254740993']])
  })

  it('flags overflow, underflow and excess digits; leaves lossless spellings alone', () => {
    const lossy = [
      '1e400',
      '-1e400',
      '1e-400',
      '0.1000000000000000000000000001',
      '123456789012345678901234567890',
    ]
    const lossless = [
      '0',
      '-0',
      '1.0',
      '1e2',
      '1E+2',
      '0.1',
      '-19.99',
      '9007199254740992',
      '1.5e-7',
      '1e21',
      '0e99999',
    ]
    const wj = expectKind(parseWireJsonText(JSON.stringify(lossy).replaceAll('"', '')), 'unique')
    assert.deepEqual([...wj.exactNumerals.values()], lossy)
    const clean = expectKind(parseWireJsonText(`[${lossless.join(',')}]`), 'unique')
    assert.equal(clean.exactNumerals.size, 0)
    assert.deepEqual(clean.value, JSON.parse(`[${lossless.join(',')}]`))
    assert.ok(Object.is((clean.value as number[])[1], -0))
  })
})

describe('wire-json invalid and truncated', () => {
  it('classifies end-of-input inside a value as truncated and everything else as malformed', () => {
    for (const text of [
      '{',
      '{"a"',
      '{"a":',
      '{"a":1',
      '[1,',
      '"ab',
      '"\\u00',
      '-',
      '1.',
      '1e',
      '1e+',
      'tr',
      'nul',
    ]) {
      assert.equal(
        expectKind(parseWireJsonText(text), 'invalid_or_truncated').reason,
        'truncated',
        text,
      )
    }
    for (const text of [
      '',
      '  ',
      '[1,]',
      '{"a":1,}',
      '01',
      'trux',
      '{"a" 1}',
      '"\\x"',
      '"\\u00zz"',
      '[1]x',
      ' []',
    ]) {
      assert.equal(
        expectKind(parseWireJsonText(text), 'invalid_or_truncated').reason,
        'malformed',
        text,
      )
    }
  })

  it('admits text exactly at the registered broker body ceiling, counting UTF-8 bytes', () => {
    const fill = (bytes: number, unit: string): string =>
      unit.repeat(bytes / Buffer.byteLength(unit))
    for (const unit of ['a', 'é', '€', '\u{1F600}']) {
      const body = fill(
        BROKER_RESPONSE_BODY_HARD_MAX_BYTES -
          2 -
          ((BROKER_RESPONSE_BODY_HARD_MAX_BYTES - 2) % Buffer.byteLength(unit)),
        unit,
      )
      const pad = 'a'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES - 2 - Buffer.byteLength(body))
      const atCeiling = `"${pad}${body}"`
      assert.equal(Buffer.byteLength(atCeiling), BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
      expectKind(parseWireJsonText(atCeiling), 'unique')
      const over = `"${pad}${body}a"`
      assert.equal(
        expectKind(parseWireJsonText(over), 'invalid_or_truncated').reason,
        'budget_exceeded',
        unit,
      )
    }
    const loneSurrogates = `"${'\ud800'.repeat((BROKER_RESPONSE_BODY_HARD_MAX_BYTES - 2) / 3 + 1)}"`
    assert.ok(Buffer.byteLength(loneSurrogates) > BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
    assert.equal(
      expectKind(parseWireJsonText(loneSurrogates), 'invalid_or_truncated').reason,
      'budget_exceeded',
    )
  })

  it('rejects text past the registered broker body ceiling as budget_exceeded', () => {
    const text = `"${'a'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)}"`
    assert.equal(
      expectKind(parseWireJsonText(text), 'invalid_or_truncated').reason,
      'budget_exceeded',
    )
  })
})

describe('wire-json JSON.parse parity', () => {
  const SAMPLES = [
    '{}',
    '[]',
    'null',
    ' true ',
    '"\\ud83d\\ude00 \\ud800 lone \\"q\\" \\\\ \\/ \\b\\f\\n\\r\\t"',
    '{"b":1,"a":2,"10":3,"2":4,"":5,"__proto__":{"x":1}}',
    '{"nested":{"arr":[[],{},[{"k":"v"}],-0.5e-3,1E3]},"s":"é "}',
    '\t\r\n[1 , 2 ,\n3]\n',
  ]

  it('produces the exact JSON.parse value for unique documents and credits it', () => {
    for (const text of SAMPLES) {
      const wj = expectKind(parseWireJsonText(text), 'unique')
      assert.deepStrictEqual(wj.value, JSON.parse(text), text)
      assert.equal(wj.exactNumerals.size, 0)
      assert.equal(wj.rawText, text)
      assert.deepStrictEqual(creditReading(wj), { value: JSON.parse(text) })
    }
  })

  it('accepts exactly the texts JSON.parse accepts under seeded byte mutations', () => {
    let seed = 0x9e3779b9
    const next = (bound: number): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
      return seed % bound
    }
    const alphabet = '{}[]:,"\\ -.0123456789eE+uatrfnlsx \t\n'
    for (let round = 0; round < 4000; round++) {
      const base = SAMPLES[next(SAMPLES.length)]
      const at = next(base.length + 1)
      const op = next(3)
      const ch = alphabet[next(alphabet.length)]
      const text =
        op === 0
          ? base.slice(0, at) + ch + base.slice(at)
          : op === 1
            ? base.slice(0, at) + base.slice(at + 1)
            : base.slice(0, at)
      let expected: { ok: true; value: unknown } | { ok: false }
      try {
        expected = { ok: true, value: JSON.parse(text) }
      } catch (err) {
        assert.ok(err instanceof SyntaxError, String(err))
        expected = { ok: false }
      }
      const wj = parseWireJsonText(text)
      if (!expected.ok) {
        assert.equal(wj.kind, 'invalid_or_truncated', text)
        continue
      }
      if (wj.kind === 'duplicate_key') assert.deepStrictEqual(wj.lastWins, expected.value, text)
      else assert.deepStrictEqual(expectKind(wj, 'unique').value, expected.value, text)
    }
  })
})

describe('wire-json depth', () => {
  it('decodes nesting far past any native-recursion depth without a depth ceiling', () => {
    const depth = 200_000
    const wj = expectKind(
      parseWireJsonText(`${'['.repeat(depth)}9007199254740993${']'.repeat(depth)}`),
      'unique',
    )
    assert.deepEqual([...wj.exactNumerals.values()], ['9007199254740993'])
    assert.equal([...wj.exactNumerals.keys()][0].length, depth * 2)
    let node: unknown = wj.value
    for (let i = 0; i < depth; i++) node = (node as unknown[])[0]
    assert.equal(node, 9007199254740992)
    const cut = expectKind(parseWireJsonText('['.repeat(depth)), 'invalid_or_truncated')
    assert.equal(cut.reason, 'truncated')
    assert.equal(creditReading(cut), null)
  })
})
