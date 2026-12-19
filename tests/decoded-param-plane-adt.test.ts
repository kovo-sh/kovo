/**
 * `DecodedParamPlane` ADT (`src/server/core/http/decoded-param-plane.ts`): lossless percent-decoding, duplicate-key
 * detection (decoded and case-folded spellings) instead of last-wins, fail-closed malformed escapes, and the
 * `FormFieldKey` / `FormFieldValue` nominal split (compile-time pinned by `@ts-expect-error`, enforced by `tsc`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  allDecodedValues,
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../src/server/core/http/decoded-param-plane.ts'
import type {
  DecodedParamPlane,
  DecodedParamPlaneParse,
  FormFieldKey,
  FormFieldValue,
} from '../src/server/core/http/decoded-param-plane.ts'

function expectPlane(parse: DecodedParamPlaneParse): DecodedParamPlane {
  assert.notEqual(
    parse.kind,
    'malformed_percent_encoding',
    `unexpected malformed parse: ${JSON.stringify(parse)}`,
  )
  if (parse.kind === 'malformed_percent_encoding') throw new Error('unreachable')
  return parse
}

test('form plane percent-decodes keys and values, + is a space, %2B stays a plus', () => {
  const plane = expectPlane(
    parseDecodedFormUrlEncodedPlane('na%6De=a+b%2Bc&caf%C3%A9=%E2%9C%93&flag&&empty='),
  )
  assert.equal(plane.kind, 'unique')
  if (plane.kind !== 'unique') return
  assert.deepEqual(
    plane.entries.map(([k, v]) => [String(k), String(v)]),
    [
      ['name', 'a b+c'],
      ['café', '✓'],
      ['flag', ''],
      ['empty', ''],
    ],
  )
  assert.equal(plane.values.get('name' as FormFieldKey), 'a b+c')
})

test('query plane keeps + literal and ignores one leading ?', () => {
  const plane = expectPlane(parseDecodedQueryPlane('?q=a+b%20c'))
  assert.equal(plane.kind, 'unique')
  assert.deepEqual(allDecodedValues(plane), ['a+b c'])
})

test('percent-encoded spelling of a key is detected as a duplicate (%69%64=1 + id=2)', () => {
  for (const parse of [
    parseDecodedFormUrlEncodedPlane('%69%64=1&id=2'),
    parseDecodedQueryPlane('%69%64=1&id=2'),
  ]) {
    const plane = expectPlane(parse)
    assert.equal(plane.kind, 'ambiguous_duplicate_key')
    if (plane.kind !== 'ambiguous_duplicate_key') return
    assert.deepEqual(plane.duplicateKeys, ['id'])
    // Lossless: both wire occurrences survive, nothing is overwritten.
    assert.deepEqual(plane.entries, [
      ['id', '1'],
      ['id', '2'],
    ])
  }
})

test('case-folded duplicate detection (ID=1&id=2) only when caseFoldKeys is set', () => {
  const exact = expectPlane(parseDecodedQueryPlane('ID=1&id=2'))
  assert.equal(exact.kind, 'unique')

  const folded = expectPlane(parseDecodedQueryPlane('ID=1&id=2&Id=3&x=1', { caseFoldKeys: true }))
  assert.equal(folded.kind, 'ambiguous_duplicate_key')
  if (folded.kind !== 'ambiguous_duplicate_key') return
  assert.deepEqual(folded.duplicateKeys, ['id'])
  assert.deepEqual(
    folded.entries.map(([k]) => k),
    ['id', 'id', 'id', 'x'],
  )

  const formFolded = expectPlane(
    parseDecodedFormUrlEncodedPlane('%49D=1&id=2', { caseFoldKeys: true }),
  )
  assert.equal(formFolded.kind, 'ambiguous_duplicate_key')
})

test('malformed percent escapes fail closed with the raw segment', () => {
  for (const [input, segment] of [
    ['a=1&b=%ZZ', 'b=%ZZ'],
    ['a=1&%Z1=2', '%Z1=2'],
    ['a=%', 'a=%'],
    ['a=%4', 'a=%4'],
    // Well-formed %XX escapes that are not valid UTF-8.
    ['a=%FF', 'a=%FF'],
    ['a=%C3', 'a=%C3'],
  ] as const) {
    assert.deepEqual(parseDecodedFormUrlEncodedPlane(input), {
      kind: 'malformed_percent_encoding',
      rawSegment: segment,
    })
    assert.deepEqual(parseDecodedQueryPlane(input), {
      kind: 'malformed_percent_encoding',
      rawSegment: segment,
    })
  }
})

test('allDecodedValues returns only values, never keys, duplicates in wire order', () => {
  const plane = expectPlane(parseDecodedFormUrlEncodedPlane('secret_key=v1&other=v2&secret_key=v3'))
  assert.equal(plane.kind, 'ambiguous_duplicate_key')
  const values = allDecodedValues(plane)
  assert.deepEqual(values, ['v1', 'v2', 'v3'])
  for (const [key] of plane.entries) assert.ok(!values.includes(key as string as FormFieldValue))
})

test('FormFieldKey and FormFieldValue are not mutually assignable (compile-time)', () => {
  const plane = expectPlane(parseDecodedQueryPlane('k=v'))
  const [key, value] = plane.entries[0]!
  // @ts-expect-error a FormFieldKey is never a FormFieldValue
  const keyAsValue: FormFieldValue = key
  // @ts-expect-error a FormFieldValue is never a FormFieldKey
  const valueAsKey: FormFieldKey = value
  // @ts-expect-error a bare string is neither brand
  const bare: FormFieldValue = 'v'
  assert.deepEqual([keyAsValue, valueAsKey, bare], ['k', 'v', 'v'])
})
