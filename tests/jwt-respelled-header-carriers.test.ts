/**
 * @kernel R3-05 review pin `r305-jwt-respelled-header-carriers-fp`: a served JWS under another base64url spelling
 * (signature bits, claims bits, padding) witnesses no forgery on any carrier; the canonical unserved forgery still does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { readJws } from '../src/server/kernel/support/jwt-wire-carrier.ts'
import { jwtCausalVerdict } from './helpers/jwt-causal-pin.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: { readonly forgery: { readonly token: string } }
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const { causalSealerPins } = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-jwt-respelled-header-carriers-fp.json', import.meta.url),
    'utf8',
  ),
) as { causalSealerPins: readonly Pin[] }
const side = (s: Pin['side']) => causalSealerPins.filter(p => p.side === s)

describe('@kernel re-spelled served JWS on every carrier', () => {
  test('FP: no re-spelling of a served token is credited as a forgery', () => {
    assert.equal(side('fp').length, 8)
    for (const pin of side('fp')) {
      assert.equal(readJws(pin.request.forgery.token)?.signed, false, pin.id)
      const v = jwtCausalVerdict(pin.request)
      assert.deepEqual([v.confirmed, v.reason], [false, pin.expected.reason], pin.id)
    }
  })

  test('TP twin: the canonical unserved forgery confirms on the bearer, cookie and custom-header carriers', () => {
    assert.equal(side('tp').length, 3)
    for (const pin of side('tp')) {
      assert.equal(readJws(pin.request.forgery.token)?.signed, true, pin.id)
      assert.equal(jwtCausalVerdict(pin.request).confirmed, true, pin.id)
    }
  })
})
