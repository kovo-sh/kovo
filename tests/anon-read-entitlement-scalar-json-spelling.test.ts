/**
 * kernel-r305 cec260e51808 (post-merge P0 on c60-6de1f3a4fb): `decodedPlaneSpellings` is a veto-polarity reader, so its
 * spellings stay a superset of every decoding a server could apply. A scalar JSON request body (a number) decodes to a
 * value no raw, form or literal spelling holds (`4829137560281936.99999999999` -> `4829137560281937`); the parsed
 * spelling must cover it, while a repeated-key or malformed document still adds none (no last-wins resurrection). The
 * end-to-end public-readback veto is pinned by `r305-qa-bh-scalar-json-body-public-readback-cec260e51808-fp`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decodedPlaneSpellings } from '../src/server/kernel/causal/anon-read-entitlement.ts'

const spell = (body: string): string => decodedPlaneSpellings(body, body)

test('a scalar JSON number body adds its decoded spelling', () => {
  assert.ok(spell('4829137560281936.99999999999').includes('4829137560281937'))
  assert.ok(spell(' 4.829137560281937e15\n').split('\n').includes('4829137560281937'))
  assert.ok(spell('1e2').split('\n').includes('100'))
})

test('scalar strings and literals keep their decoded spelling', () => {
  assert.ok(spell('"\\u0061bc"').includes('"abc"'))
  assert.ok(spell('true').includes('true'))
})

test('non-JSON and multi-value texts add no parsed spelling', () => {
  assert.deepEqual(spell('1,2').split('\n'), ['1,2', '1,2', '', '1,2'])
  assert.deepEqual(spell('1],[2').split('\n'), ['1],[2', '1],[2', '', '1],[2'])
  assert.deepEqual(spell('').split('\n'), ['', '', '', ''])
})

test('repeated-key and malformed documents still add no parsed spelling', () => {
  assert.ok(!spell('{"n":1e3,"n":2e3}').includes('2000'))
  assert.ok(!spell('{"n":1e3,}').includes('1000'))
  assert.ok(spell('{"n":1e3}').includes('{"n":1000}'))
})

/** Single-reading JSON texts (no repeated key) of every shape, in leading / trailing whitespace too. */
const SINGLE_READING: readonly string[] = [
  '0',
  '-0',
  '1E+2',
  '0.1e1',
  '1e999',
  '-12.500',
  '12345678901234567891',
  '"\\u004b\\u004f"',
  '"a\\/b"',
  'null',
  'false',
  '[1e2,"\\u0041"]',
  '{"n":1e2,"s":"\\u0042"}',
  '[]',
  '{}',
]

test('class guard: every single-reading JSON text keeps its strict parsed spelling (superset of the base reader)', () => {
  for (const core of SINGLE_READING)
    for (const text of [core, ` ${core}`, `\n${core}\t`]) {
      const want = JSON.stringify(JSON.parse(text)).toLowerCase()
      assert.ok(
        spell(text).split('\n').includes(want),
        `${JSON.stringify(text)} lost spelling ${want}`,
      )
    }
})
