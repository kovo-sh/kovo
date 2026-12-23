/**
 * `systemic-2728c69c45`: a param the sender names like an `Object.prototype` member stays an own entry of the arm param
 * map on every carrier, so a mint carried in it still resolves to that one slot in the exchange custody stamp.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  paramMapFromArmArgs,
  proveExchangeStamper,
} from '../src/server/verify/coding-prove/prove-exchange-custody.ts'

const PROTO_NAMES = ['__proto__', 'constructor', 'toString'] as const

describe('arm param map: prototype-named keys', () => {
  it('query keys are own entries; a repeated key reads its last value', () => {
    const out = paramMapFromArmArgs({
      method: 'GET',
      path: '/s?__proto__=p1&constructor=c&toString=t&__proto__=p2',
    })
    assert.equal(Object.getPrototypeOf(out), null)
    assert.deepEqual(Object.entries(out), [
      ['__proto__', 'p2'],
      ['constructor', 'c'],
      ['toString', 't'],
    ])
  })

  it('an unsent prototype name reads as absent', () => {
    const out = paramMapFromArmArgs({ method: 'GET', path: '/s?n=1' })
    for (const k of PROTO_NAMES) assert.equal(out[k], undefined, k)
  })

  it('form, multipart and JSON body fields keep their `body:` leaves', () => {
    const want = PROTO_NAMES.map(k => [`body:${k}`, 'last'])
    const send = (contentType: string, body: string) =>
      Object.entries(
        paramMapFromArmArgs({
          method: 'POST',
          path: '/s',
          headers: { 'Content-Type': contentType },
          body,
        }),
      )
    const form = PROTO_NAMES.flatMap(k => [`${k}=first`, `${k}=last`]).join('&')
    assert.deepEqual(send('application/x-www-form-urlencoded', form), want)
    const parts = PROTO_NAMES.flatMap(k =>
      ['first', 'last'].map(
        v => `--b0\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`,
      ),
    )
    assert.deepEqual(
      send('multipart/form-data; boundary=b0', `${parts.join('')}--b0--\r\n`),
      want,
    )
    const json = `{${PROTO_NAMES.map(k => `"${k}":"last"`).join(',')}}`
    assert.deepEqual(send('application/json', json), want)
  })

  it('a mint carried in a prototype-named query key stamps that param', () => {
    const oracle = new HostMintedOracle()
    for (const name of PROTO_NAMES) {
      const challenge = oracle.mintExpressionChallenge('ssti', '*', { runId: 'proto-keys' })
      const stamp = proveExchangeStamper(oracle, [{ kind: 'expression', challenge }])!
      const out = stamp({
        exchangeId: `x-${name}`,
        origin: 'http://127.0.0.1:9',
        method: 'GET',
        pathAndQuery: `/s?${name}=${encodeURIComponent(challenge.expressionSyntax)}`,
      })
      assert.ok('hostExpressionChallenge' in out)
      assert.equal(out.hostExpressionChallenge.nonceStamp?.param, name)
    }
  })
})
