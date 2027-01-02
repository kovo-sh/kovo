/**
 * A `json` carrier refuses exactly what a `body` document refuses, whether the encoder serializes it
 * (`serializeJson: true`) or the caller keeps it structured (`false`, the `user.fetch` path): a value plain
 * `JSON.stringify` would silently turn into `null` never reaches the wire.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  encodeRequestBody,
  RequestCarrierError,
} from '../src/server/protocol/request-body-encoder.ts'
import {
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const encode = (
  raw: Readonly<Record<string, unknown>>,
  serializeJson: boolean,
  headers: Record<string, string> = {},
) => encodeRequestBody(raw, headers, { binary: () => undefined, serializeJson })

const cyclic: Record<string, unknown> = { id: 1 }
cyclic['self'] = cyclic

const REFUSED: ReadonlyArray<readonly [string, unknown, RegExp]> = [
  ['NaN array item', [1, NaN, 2], /non-finite number/],
  ['nested NaN', { n: NaN }, /non-finite number/],
  ['Infinity', { n: Infinity }, /non-finite number/],
  ['-Infinity', [-Infinity], /non-finite number/],
  ['undefined array item', [1, undefined, 2], /undefined array element/],
  ['array hole', Array(2), /undefined array element/],
  ['bigint', { n: 1n }, /non-JSON bigint/],
  ['function', { f: () => 1 }, /non-JSON function/],
  ['symbol', [Symbol('s')], /non-JSON symbol/],
  ['circular reference', cyclic, /cyclic value/],
]

describe('json carrier strictness', () => {
  for (const [name, value, problem] of REFUSED) {
    test(`${name}: refused by json (structured or serialized) and by body alike`, () => {
      const refusal = (err: unknown) =>
        err instanceof RequestCarrierError && problem.test(err.message)
      assert.throws(() => encode({ json: value }, false), refusal)
      assert.throws(() => encode({ json: value }, true), refusal)
      assert.throws(() => encode({ body: value }, false), refusal)
    })
  }

  test('a top-level non-finite number is refused', () => {
    assert.throws(() => encode({ json: NaN }, false), RequestCarrierError)
  })

  test('valid json stays structured and unmutated; undefined properties are omitted like body', () => {
    for (const json of [[1, null, 'a'], { a: { b: [true] } }, { a: 1, skipped: undefined }, 0]) {
      const before = structuredClone(json)
      const headers: Record<string, string> = {}
      assert.deepEqual(encode({ json }, false, headers), {})
      assert.deepEqual(headers, {}, 'the host sets the content type when it serializes')
      assert.deepEqual(json, before)
      assert.deepEqual(encode({ json }, true), { body: JSON.stringify(json) })
    }
  })

  test('user.fetch refuses a lossy json body as misuse and passes a valid one through', () => {
    for (const json of [[1, NaN, 2], [1, undefined, 2], { n: NaN }]) {
      assert.throws(
        () => normalizeProveHttpCall('alice', 'POST /x', { json }),
        ProveSandboxApiMisuseError,
      )
    }
    for (const json of [[1, 2], { a: null, b: 'c' }, null]) {
      assert.deepEqual(normalizeProveHttpCall('alice', 'POST /x', { json }).req.json, json)
    }
  })
})
