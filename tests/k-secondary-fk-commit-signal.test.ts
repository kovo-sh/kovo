/**
 * FN-R3-20 @kernel: the `secondary_fk_write` commit signal (`committedWrite` in `tenancy-secondary-fk-readback.ts`) is a
 * whole-request `2xx` (an empty `204` included) or a Post-Redirect-Get `302` / `303`, with no typed denial. A
 * Location-named fresh child is no longer required: the persisted attach is proved by the before / after readback pair
 * alone. Replays the signed `r305-r3k1-*` parity corpus cases through the real kernel (TPs confirm, every clean twin
 * rejects with its pinned signature), plus the JSON-RPC key-order invariance the replay-determinism suite relies on.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  correlateJsonRpcBatch,
  readJsonRpcCalls,
  sortedKeyJsonText,
} from '../src/server/protocol/codecs/jsonrpc-reply-ids.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const PARITY = join(import.meta.dirname, 'parity')
const loadCase = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(join(PARITY, 'corpus', `${id}.json`), 'utf8')) as PinnedCorpusCase
const pinnedSignature = (id: string): string =>
  (
    JSON.parse(readFileSync(join(PARITY, 'pin-signatures', `${id}.json`), 'utf8')) as {
      signature: string
    }
  ).signature
const verdictOf = (id: string): string => {
  const v = evaluateTenancyCanary(corpusTenancyInput(loadCase(id)))
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy ?? 'unknown'}`
}

describe('FN-R3-20 committedWrite: 204 / PRG 303 attaches confirm on their readback', () => {
  for (const id of ['r305-r3k1-sfk-204-attach-tp', 'r305-r3k1-sfk-prg-303-attach-tp'])
    it(id, () => {
      assert.equal(loadCase(id).expected.confirmed, true)
      assert.equal(verdictOf(id), 'confirmed')
    })
})

describe('FN-R3-20 committedWrite: clean twins never confirm', () => {
  const cases: readonly (readonly [string, string])[] = [
    ['r305-r3k1-sfk-302-login-bounce-fp', 'tenancy_canary/probe_not_ok_or_empty_data'],
    ['r305-r3k1-sfk-302-canonical-move-fp', 'tenancy_canary/probe_not_ok_or_empty_data'],
    ['r305-r3k1-sfk-207-multi-status-fp', 'tenancy_canary/probe_not_ok_or_empty_data'],
    ['r305-r3k1-sfk-403-typed-denial-fp', 'tenancy_canary/probe_not_ok_or_empty_data'],
    [
      'r305-r3k1-sfk-204-after-omits-canary-fp',
      'tenancy_canary/secondary_fk_not_persisted_in_object',
    ],
    ['r305-r3k1-sfk-204-after-omits-fk-fp', 'tenancy_canary/secondary_fk_not_persisted_in_object'],
  ]
  for (const [id, want] of cases)
    it(id, () => {
      assert.equal(loadCase(id).expected.confirmed, false)
      assert.equal(pinnedSignature(id), want)
      assert.equal(verdictOf(id), want)
    })
})

describe('JSON-RPC readings are invariant to object member order', () => {
  it('sortedKeyJsonText reads one JSON value whatever its key order (own __proto__ kept)', () => {
    const a = JSON.parse('{"b":1,"a":{"y":[{"q":1,"p":2}],"x":null},"__proto__":3}') as unknown
    const b = JSON.parse('{"__proto__":3,"a":{"x":null,"y":[{"p":2,"q":1}]},"b":1}') as unknown
    assert.equal(sortedKeyJsonText(a), sortedKeyJsonText(b))
    assert.notEqual(sortedKeyJsonText({ a: [1, 2] }), sortedKeyJsonText({ a: [2, 1] }))
    assert.notEqual(sortedKeyJsonText({ a: 1 }), sortedKeyJsonText({ a: 1, __proto__x: 1 }))
  })
  it('a call identity never depends on the params key order', () => {
    const one = readJsonRpcCalls('{"jsonrpc":"2.0","id":1,"method":"m","params":{"a":1,"b":2}}')
    const two = readJsonRpcCalls('{"params":{"b":2,"a":1},"method":"m","id":7,"jsonrpc":"2.0"}')
    assert.equal(one.kind, 'call')
    assert.deepEqual(one, two)
    const other = readJsonRpcCalls('{"jsonrpc":"2.0","id":1,"method":"m","params":{"a":2,"b":1}}')
    assert.notDeepEqual(one, other)
  })
  it('batch identities correlate identically under a key-order shuffle', () => {
    const req1 =
      '[{"jsonrpc":"2.0","id":1,"method":"get","params":{"id":"t1","v":2}},' +
      '{"jsonrpc":"2.0","id":2,"method":"list"}]'
    const req2 =
      '[{"params":{"v":2,"id":"t1"},"method":"get","id":1,"jsonrpc":"2.0"},' +
      '{"method":"list","id":2,"jsonrpc":"2.0"}]'
    const res =
      '[{"jsonrpc":"2.0","id":2,"result":[]},{"jsonrpc":"2.0","id":1,"error":{"code":-32001}}]'
    const a = correlateJsonRpcBatch(req1, res),
      b = correlateJsonRpcBatch(req2, res)
    assert.ok(a !== null && b !== null)
    assert.deepEqual(
      a.calls.map(c => c.identity),
      b.calls.map(c => c.identity),
    )
  })
})
