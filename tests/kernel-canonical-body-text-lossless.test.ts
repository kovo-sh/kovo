/**
 * QA d0fc1d6d8 (@kernel, R3-05 rejecting 2^53 FP pin): `canonicalBodyText` keys request bodies through the lossless
 * wire-first identity (`support/wire-body-identity.ts`), never `JSON.parse` -> serialize. Wire-distinct bodies
 * (`2^53 + 1` vs `2^53`, a repeated key vs its last-wins fold, `1.0` vs `1`) never share a key, so the RBAC soft-denial
 * owner exact-input replay (`inputKey`) and every other caller never read them as one input; the corpus case
 * `r305-lossy-canonical-body-text-2p53-fp` rejects while its byte-identical clean twins confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { canonicalBodyText } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const WIRE_DISTINCT: readonly (readonly [string, string])[] = [
  ['{"id":9007199254740992}', '{"id":9007199254740993}'],
  ['{"role":"member","role":"admin"}', '{"role":"admin"}'],
  ['{"n":1.0}', '{"n":1}'],
  ['{"n":-0}', '{"n":0}'],
  ['{"n":1e400}', '{"n":null}'],
  ['null', ''],
  ['"abc"', 'abc'],
  ['\u0000x', '\u0000text:"x"'],
]

describe('@kernel canonicalBodyText: lossless wire-first body identity', () => {
  for (const [a, b] of WIRE_DISTINCT)
    it(`never folds ${JSON.stringify(a)} and ${JSON.stringify(b)} into one key`, () => {
      assert.notEqual(canonicalBodyText(a), canonicalBodyText(b))
    })

  it('never folds the pre-parsed value into an unbound wire text', () => {
    // The parsed view of each lossy text is the fold; it must not equal the wire text's identity.
    assert.notEqual(
      canonicalBodyText({ id: 2 ** 53 }),
      canonicalBodyText('{"id":9007199254740993}'),
    )
    assert.notEqual(
      canonicalBodyText({ role: 'admin' }),
      canonicalBodyText('{"role":"member","role":"admin"}'),
    )
    assert.notEqual(canonicalBodyText({ n: 1 }), canonicalBodyText('{"n":1.0}'))
  })

  it('keeps one key for one wire value (clean twins stay equal)', () => {
    assert.equal(
      canonicalBodyText('{"id":9007199254740992}'),
      canonicalBodyText('{"id":9007199254740992}'),
    )
    assert.equal(canonicalBodyText('{"a":1,"b":2}'), canonicalBodyText(' {"b":2,"a":1} '))
    assert.equal(canonicalBodyText({ b: 2, a: 1 }), canonicalBodyText('{"a":1,"b":2}'))
    assert.equal(canonicalBodyText(undefined), canonicalBodyText(''))
  })

  it('keeps a non-JSON wire text verbatim (form bodies stay readable to their callers)', () => {
    assert.equal(canonicalBodyText('a=1&b=2'), 'a=1&b=2')
  })
})
