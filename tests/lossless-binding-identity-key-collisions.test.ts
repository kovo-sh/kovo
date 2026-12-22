/**
 * QA lossy-identity-keys (`c60-53a02e2513`, `c60-cb8f06550f`): identity keys built from decoded parts must stay
 * injective. Two wire-distinct requests never share one key:
 *   - `normalizedReadTarget`: `?id=7&scope=org` (two pairs) vs `?id=7%26scope%3Dorg` (one pair, `id = '7&scope=org'`);
 *   - Socket.IO `opId`: namespace `/a:b` + event `c` vs namespace `/a` + event `b:c`.
 * Clean twins (one wire request spelled two equivalent ways) still share the key. Rung-1, zero I/O.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  normalizedReadTarget,
  sameReadTarget,
} from '../src/server/kernel/invariants/impact-step-binding.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const target = (pathAndQuery: string) => ({ pathAndQuery })

describe('normalizedReadTarget re-encodes every decoded query pair', () => {
  it('an encoded `&` / `=` inside one value never collides with two pairs', () => {
    const two = target('/v1/orders?id=7&scope=org')
    const one = target('/v1/orders?id=7%26scope%3Dorg')
    assert.notEqual(normalizedReadTarget(two), normalizedReadTarget(one))
    assert.equal(sameReadTarget(two, one), false)
  })

  it('an encoded `=` inside a key never collides with the split pair', () => {
    assert.equal(sameReadTarget(target('/q?a%3Db=c'), target('/q?a=b%3Dc')), false)
  })

  it('clean twin: key order and equivalent percent spellings still bind one target', () => {
    assert.equal(
      sameReadTarget(target('/v1/orders?scope=org&id=7'), target('/v1/orders?id=7&scope=org')),
      true,
    )
    assert.equal(sameReadTarget(target('/q?name=a%20b'), target('/q?name=a b')), true)
    assert.equal(normalizedReadTarget(target('/v1/orders/?id=7')), '/v1/orders?id=7')
  })
})

describe('Socket.IO opIds escape the namespace before the event join', () => {
  const opId = (frame: string) =>
    decodeProtocolRequest({ method: 'WS', path: '/ws', headers: {}, body: frame }).opId

  it('`/a:b` + `c` never aliases `/a` + `b:c`', () => {
    const left = opId('42/a:b,["c",1]')
    const right = opId('42/a,["b:c",1]')
    assert.notEqual(left, right)
    assert.equal(left, 'msg:/a\\:b:c')
    assert.equal(right, 'msg:/a:b\\:c')
  })

  it('a backslash in the namespace cannot forge an escaped separator', () => {
    assert.notEqual(opId('42/a\\,["b:c",1]'), opId('42/a:b,["c",1]'))
    assert.notEqual(opId('42/a\\:b,["c",1]'), opId('42/a\\,["b:c",1]'))
  })

  it('clean twin: colon-free tokens keep their spelling; an event `:` is escaped like any op-id token', () => {
    assert.equal(opId('42["chat:join",{"room":"r1"}]'), 'msg:chat\\:join')
    assert.equal(opId('42["chat:join",{"room":"r1"}]'), opId('{"type":"chat:join","room":"r1"}'))
    assert.notEqual(opId('42["jsonrpc:a"]'), opId('{"jsonrpc":"2.0","id":1,"method":"a"}'))
    assert.equal(opId('42/ops,7["evt",1]'), 'msg:/ops:evt')
    assert.equal(opId('42/ops,["evt",1]'), opId('42/ops,9["evt",2]'))
  })
})
