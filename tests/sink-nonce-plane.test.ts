/** `sinkNoncePlaneMayCarry`: every encoding a browser or an app may decode hands the nonce over; ordinary text does not. */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sinkNoncePlaneMayCarry } from '../src/server/core/http/sink-nonce-plane.ts'

const NONCE = 'tq7-Vx_9kLmN2pRsUwYzAbCdEfGhJ4K6'
const hex = (c: string, width: number) => c.charCodeAt(0).toString(16).padStart(width, '0')
const each = (spell: (c: string) => string) => [...NONCE].map(spell).join('')
const percent = each(c => `%${hex(c, 2)}`)
const base64 = (text: string) => Buffer.from(text).toString('base64')

const CARRYING: Readonly<Record<string, string>> = {
  verbatim: `<img src=x onerror="x('${NONCE}')">`,
  'percent-encoded': `/items#${percent}`,
  'percent-encoded twice': encodeURIComponent(percent),
  'legacy %u escapes': each(c => `%u${hex(c, 4)}`),
  'JS \\x escapes': each(c => `\\x${hex(c, 2)}`),
  'JSON \\u escapes': JSON.stringify({ v: 1 }) + each(c => `\\u${hex(c, 4)}`),
  'JS \\u{} escapes': each(c => `\\u{${hex(c, 1)}}`),
  'JS octal escapes': each(c => `\\${c.charCodeAt(0).toString(8).padStart(3, '0')}`),
  'HTML decimal references': each(c => `&#${c.charCodeAt(0)};`),
  'HTML hex references without a semicolon': each(c => `&#x${hex(c, 6)}`),
  'HTML references percent-encoded': encodeURIComponent(each(c => `&#${c.charCodeAt(0)};`)),
  'CSS escapes': each(c => `\\${hex(c, 6)}`),
  'zero-width characters between letters': each(c => `${c}\u200b`),
  'zero-width references between letters': each(c => `${c}&#8203;`),
  'Base64 at alignment 0': base64(NONCE),
  'Base64 at alignment 1': base64(`a${NONCE}z`),
  'Base64 at alignment 2': base64(`ab${NONCE}zz`),
  Base64URL: Buffer.from(`??${NONCE}`).toString('base64url'),
  'Base64 percent-encoded': encodeURIComponent(base64(`x${NONCE}`)),
  'verbatim beside a legacy Latin-1 escape': `/uploads/caf%E9.png?ref=${NONCE}`,
  'percent-encoded in one run with bytes that are not UTF-8': `/a?q=%ff%e2%82${percent}%c3`,
  'percent-encoded around bytes a lenient reader drops': `/a?q=${each(c => `%${hex(c, 2)}%ff`)}`,
  'percent-encoded around Latin-1 soft hyphens': `/a?q=${each(c => `${c}%AD`)}`,
  'Base64 percent-encoded beside a legacy escape': `/caf%E9?q=${encodeURIComponent(base64(`x${NONCE}`))}`,
}

const CLEAN: Readonly<Record<string, string>> = {
  empty: '',
  'a clean url': 'http://127.0.0.1:9/items/9f2c?tab=all&q=caf%C3%A9#top',
  'a legacy Latin-1 file name': '/uploads/caf%E9.png',
  'a percent run that is not UTF-8': '/search?q=%ff%fe',
  'a cut UTF-8 sequence before plain text': '/search?q=%e2%82abc',
  'a truncated nonce beside a legacy escape': `/caf%E9?q=${percent.slice(0, -3)}`,
  'a literal percent': 'save 100% today, 50 % off',
  'a truncated nonce': NONCE.slice(0, -1),
  'the nonce reversed': [...NONCE].reverse().join(''),
  'another nonce in Base64': base64('Zz8-Qw_1aSdFgHjKlPoIuYtReWqMnBvC'),
  'markup and escapes': '<p>a &amp; b</p>\\n{"k":"\\u00e9\\t"}\\',
}

describe('sinkNoncePlaneMayCarry', () => {
  for (const [name, raw] of Object.entries(CARRYING))
    test(`carries: ${name}`, () => assert.equal(sinkNoncePlaneMayCarry(raw, NONCE), true))
  for (const [name, raw] of Object.entries(CLEAN))
    test(`clean: ${name}`, () => assert.equal(sinkNoncePlaneMayCarry(raw, NONCE), false))
  test('a nonce whose first letter is a JS escape letter still reads through HTML references', () => {
    const nonce = `n${NONCE}`
    const raw = `\\${[...nonce].map(c => `&#${c.charCodeAt(0)};`).join('')}`
    assert.equal(sinkNoncePlaneMayCarry(raw, nonce), true)
  })
  test('an empty nonce is never carried', () => {
    assert.equal(sinkNoncePlaneMayCarry('anything %ff', ''), false)
  })
})
