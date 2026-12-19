/**
 * coding-prove host contract: the `adoptRecordedValue` text-span tie miss names its tied spans by offset (never by
 * text).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { textSpanValue } from '../src/server/verify/coding-prove/prove-adopt-text-span.ts'

describe('adoptRecordedValue text-span tie miss', () => {
  const read = (body: string, near: string) => {
    let focus: number | null = null
    try {
      textSpanValue(body, { before: '[id=', until: ']', near }, 'ex_tie', (what, f) => {
        focus = f
        return new Error(what)
      })
    } catch (err) {
      return { msg: (err as Error).message, focus: focus as number | null }
    }
    return null
  }

  test('names every tied span by offset, centres the preview between them, never echoes their text', () => {
    const body = '<p>[id=SECRETA]kv_anchor[id=SECRETB]</p>'
    const miss = read(body, 'kv_anchor')
    assert.ok(miss)
    assert.match(miss.msg, /equally near/)
    assert.match(miss.msg, new RegExp(`tied spans at chars 3-15, 24-36 of ${body.length}`))
    assert.doesNotMatch(miss.msg, /SECRET/)
    assert.equal(miss.focus, Math.floor((3 + 36) / 2))
  })

  test('clean twin: one nearest span adopts with no miss', () => {
    const body = '<p>[id=SECRETA]kv_anchor xx [id=SECRETB]</p>'
    assert.equal(read(body, 'kv_anchor'), null)
    const value = textSpanValue(
      body,
      { before: '[id=', until: ']', near: 'kv_anchor' },
      'ex',
      w => new Error(w),
    )
    assert.equal(value.value, 'SECRETA')
  })
})
