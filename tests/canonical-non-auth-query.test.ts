/**
 * QA-8E3EA2A05-DUP-QUERY-KEY-ORDER & R3-05 review pins for `canonicalNonAuthQuery`.
 *
 * Defensive QA verification only: every query canonicalization comparison must fail closed
 * whenever standard servers (first-wins, last-wins, case-sensitive, case-insensitive,
 * form `+`-space vs RFC 3986 literal `+`, semicolon-splitting, or strict `%XX` parsers)
 * can read two query strings differently.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { canonicalNonAuthQuery } from '../src/server/kernel/support/hydrate-5.ts'

describe('@kernel canonicalNonAuthQuery', () => {
  it('keeps repeated-key value order and encoded separators distinct (QA-8E3EA2A05)', () => {
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?id=A&id=B'),
      canonicalNonAuthQuery('/api/items?id=B&id=A'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?a=1%26b%3D2'),
      canonicalNonAuthQuery('/api/items?a=1&b=2'),
    )
    assert.equal(
      canonicalNonAuthQuery('/api/items?sort=asc&id=A&id=B'),
      canonicalNonAuthQuery('/api/items?id=A&sort=asc&id=B'),
    )
  })

  it('preserves wire key case while stably ordering case-variant repeated keys (BH79 form)', () => {
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?view=restricted&VIEW=public'),
      canonicalNonAuthQuery('/api/items?VIEW=restricted&view=public'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?view=restricted&VIEW=public'),
      canonicalNonAuthQuery('/api/items?VIEW=public&view=restricted'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?VIEW=public'),
      canonicalNonAuthQuery('/api/items?view=public'),
    )
  })

  it('preserves leading question marks, whitespace, bare-key equals, plus/space/%2B, semicolons, and malformed escapes', () => {
    // Leading double-? vs single-? vs %3F vs ?&?
    const q1 = canonicalNonAuthQuery('/api/items?view=public')
    const q2 = canonicalNonAuthQuery('/api/items??view=public')
    const q3 = canonicalNonAuthQuery('/api/items?%3Fview=public')
    const q4 = canonicalNonAuthQuery('/api/items?&?view=public')
    assert.equal(new Set([q1, q2, q3]).size, 3)
    assert.equal(q3, q4)
    assert.notEqual(q1, q2)
    assert.notEqual(q2, q3)
    assert.notEqual(q2, q4)

    // Whitespace is never trimmed on keys or values
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?view=%20public'),
      canonicalNonAuthQuery('/api/items?view=public'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?%20view=public'),
      canonicalNonAuthQuery('/api/items?view=public'),
    )

    // + vs %20 vs %2B stay mutually distinct, and +/space key variants stay wire-ordered
    const pPlus = canonicalNonAuthQuery('/api/items?q=a+b')
    const pSpace = canonicalNonAuthQuery('/api/items?q=a%20b')
    const pEnc = canonicalNonAuthQuery('/api/items?q=a%2Bb')
    assert.equal(new Set([pPlus, pSpace, pEnc]).size, 3)
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?a+b=1&a%20b=2'),
      canonicalNonAuthQuery('/api/items?a%20b=2&a+b=1'),
    )

    // Bare key vs empty value
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?public'),
      canonicalNonAuthQuery('/api/items?public='),
    )

    // Raw semicolon vs %3B
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?a=1;b=2'),
      canonicalNonAuthQuery('/api/items?a=1%3Bb%3D2'),
    )

    // Malformed percent-escapes never collapse to U+FFFD or empty
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?mode=%FE'),
      canonicalNonAuthQuery('/api/items?mode=%FF'),
    )
    assert.notEqual(
      canonicalNonAuthQuery('/api/items?mode=%FE'),
      canonicalNonAuthQuery('/api/items?mode=%EF%BF%BD'),
    )
    assert.notEqual(canonicalNonAuthQuery('/api/items?mode=%ZZ'), '')
  })

  it('drops genuine auth query keys (case-insensitive) without dropping leading-? or padded lookalikes', () => {
    assert.equal(
      canonicalNonAuthQuery('/api/items?a=1&sig=deadbeef&TOKEN=xyz&b=2'),
      canonicalNonAuthQuery('/api/items?b=2&a=1'),
    )
    // Each key carries a credential or a per-request value, never the operation.
    for (const key of 'sig signature hmac mac token access_token state nonce ts timestamp expires exp'.split(
      ' ',
    ))
      assert.equal(canonicalNonAuthQuery(`/api/items?${key}=abc`), '', key)
    assert.notEqual(canonicalNonAuthQuery('/api/items??token=abc'), '')
    assert.notEqual(canonicalNonAuthQuery('/api/items?%20token=abc'), '')
    assert.notEqual(canonicalNonAuthQuery('/api/items?+token=abc'), '')
  })
})
