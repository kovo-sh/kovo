/**
 * Strict-JSON soundness for array-rooted bodies: `JSON.parse` keeps the LAST duplicate key, so a
 * batch element such as `{"method":"x.delete","method":"x.update"}` used to hide its destructive copy
 * from the lease body walk and the lease-side JSON-RPC / GraphQL classifiers. Every classifier now
 * shares one strict validator for object AND array roots; clean twins stay lease-eligible (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import { inspectJsonRpcPayload } from '../src/server/boundary/transport/request-admission-mutation.ts'
import { scanLeaseBody } from '../src/server/core/scope/lease-body-walk.ts'
import {
  parseStrictJson,
  parseStrictJsonObject,
  validateStrictJson,
} from '../src/server/core/scope/policy-strict-json.ts'

const ORIGIN = 'https://app.example.test'
const JSON_CT = { 'content-type': 'application/json' }

function lease(scope: 'route' | 'host_nondestructive', body: string) {
  return evaluateLeaseEligibility({
    scope,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/notes/42',
    body,
    headers: JSON_CT,
  })
}

describe('strict JSON validator (object and array roots)', () => {
  test('accepts well-formed objects and arrays, parses them identically to JSON.parse', () => {
    for (const raw of [
      '{"a":[1,2,{"b":null}]}',
      '[{"a":1},{"a":2}]',
      '[]',
      ' {"x":-1.5e3,"y":true} ',
    ]) {
      assert.equal(validateStrictJson(raw), true, raw)
      assert.deepEqual(parseStrictJson(raw), JSON.parse(raw))
    }
    assert.deepEqual(parseStrictJsonObject('{"q":"v"}'), { q: 'v' })
    assert.equal(parseStrictJsonObject('[{"q":"v"}]'), undefined)
  })

  test('rejects duplicate keys inside array elements at every depth', () => {
    assert.equal(validateStrictJson('[{"k":1,"k":2}]'), false)
    assert.equal(validateStrictJson('[[{"k":1,"k":2}]]'), false)
    assert.equal(validateStrictJson('{"list":[{"k":1,"k":2}]}'), false)
  })

  test('envelope objects (root, or root-array elements) reject escaped and case-folded duplicate keys', () => {
    assert.equal(validateStrictJson('[{"\\u006Ba":1}]'), false)
    assert.equal(validateStrictJson('[{"Key":1,"key":2}]'), false)
    assert.equal(validateStrictJson('{"Key":1,"key":2}'), false)
    // Below envelope depth only exact duplicates are rejected.
    assert.equal(validateStrictJson('{"inner":{"Key":1,"key":2}}'), true)
  })

  test('rejects malformed tokens, scalar roots, and trailing bytes', () => {
    for (const raw of ['', '1', '"s"', '[1,]', '{"a":1}x', '[01]', '{"a":tru}']) {
      assert.equal(validateStrictJson(raw), false, raw)
      assert.equal(parseStrictJson(raw), undefined, raw)
    }
  })
})

describe('array-rooted duplicate keys fail closed across lease and admission', () => {
  test('lease body walk: a duplicate key inside a batch element is ambiguous, never safe', () => {
    const visitor = (key: string, value: unknown) =>
      key === 'flagged' && value === 1 ? 'flagged key' : null
    assert.equal(
      scanLeaseBody('[{"flagged":1,"flagged":0}]', 'application/json', visitor).kind,
      'ambiguous',
    )
    assert.equal(scanLeaseBody('[{"flagged":0}]', 'application/json', visitor).kind, 'safe')
    assert.equal(scanLeaseBody('[{"flagged":1}]', 'application/json', visitor).kind, 'destructive')
  })

  test('host lease: duplicated destructive action key in an array body is refused; clean twin passes', () => {
    const bypass = lease('host_nondestructive', '[{"op":"purge","op":"view"}]')
    assert.equal(bypass.eligible, false)
    assert.equal(bypass.code, 'body_unscannable')
    const clean = lease('host_nondestructive', '[{"op":"view"}]')
    assert.equal(clean.eligible, true, clean.reason ?? '')
  })

  test('route lease: duplicated JSON-RPC method in a batch is refused; clean twin passes', () => {
    const bypass = lease(
      'route',
      '[{"jsonrpc":"2.0","method":"notes.delete","method":"notes.update","id":1}]',
    )
    assert.equal(bypass.eligible, false)
    assert.equal(bypass.code, 'jsonrpc_mutation')
    const clean = lease('route', '[{"jsonrpc":"2.0","method":"notes.update","id":1}]')
    assert.equal(clean.eligible, true, clean.reason ?? '')
  })

  test('route lease: duplicated GraphQL query in a batch is refused; read-only twin passes', () => {
    const bypass = lease(
      'route',
      '[{"query":"mutation { wipe { id } }","query":"query { viewer { id } }"}]',
    )
    assert.equal(bypass.eligible, false)
    assert.equal(bypass.code, 'graphql_mutation')
    const clean = lease('route', '[{"query":"query { viewer { id } }"}]')
    assert.equal(clean.eligible, true, clean.reason ?? '')
  })

  test('admission JSON-RPC inspection shares the validator: duplicate batch methods are malformed', () => {
    const dup = inspectJsonRpcPayload(
      '[{"jsonrpc":"2.0","method":"a.delete","method":"a.get","id":1}]',
      JSON_CT,
    )
    assert.equal(dup.malformed, true)
    assert.equal(dup.hasMutationMethod, true)
    const clean = inspectJsonRpcPayload('[{"jsonrpc":"2.0","method":"a.get","id":1}]', JSON_CT)
    assert.equal(clean.malformed, false)
    assert.deepEqual(clean.methods, ['a.get'])
  })
})
