/**
 * The five kernel-manifest leaf helpers outside `kernel/` and `proof-kernel/` fold runtime keys through a `Map` /
 * `Object.fromEntries` (CreateDataProperty), never `out[k] = v` on a plain `{}`: a wire name equal to an
 * `Object.prototype` member (`__proto__`, `constructor`, `toString`) round-trips as an own key, never hits the
 * inherited `__proto__` setter, and an unsent `constructor` / `toString` never reads as a prior value.
 * Unmocked: every case drives the real decoder or helper.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { HostFactLog, type HostExchangeFactInput } from '../src/server/host-fact-log.ts'
import { buildImpactClassCwes, buildImpactClassLabels } from '../src/server/oracle-spec.ts'
import { decodeFormFields } from '../src/server/protocol/codecs/rest.ts'
import {
  decodeRequestArgsMeta,
  lowerHeaders,
  toRequestView,
} from '../src/server/protocol/operation-args.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { queryPlaneOf } from '../src/server/protocol/wire-payload.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const RESERVED = ['__proto__', 'constructor', 'toString'] as const
const ownKeys = (o: object): string[] => Object.keys(o).sort()
const isPlain = (o: object): boolean => Object.getPrototypeOf(o) === Object.prototype

test('protocol/codecs/rest decodeFormFields keeps reserved form keys own and never reads inherited prev', () => {
  const { fields, dup } = decodeFormFields('__proto__=1&constructor=2&toString=3', null)
  assert.equal(dup, false, 'an unsent constructor / toString is no prior value')
  assert.ok(isPlain(fields))
  assert.deepEqual(ownKeys(fields), [...RESERVED].sort())
  assert.equal(Object.getOwnPropertyDescriptor(fields, '__proto__')?.value, '1')
  assert.equal(fields.constructor, '2')
  assert.equal(fields.toString, '3')

  const repeated = decodeFormFields('__proto__=1&__proto__=2', null)
  assert.equal(repeated.dup, true)
  assert.deepEqual(Object.getOwnPropertyDescriptor(repeated.fields, '__proto__')?.value, ['1', '2'])

  const shadow = decodeFormFields('constructor=b', queryPlaneOf('exact', [['constructor', 'a']]))
  assert.equal(shadow.dup, true, 'a query arg named constructor is shadowed, not inherited')
  assert.deepEqual(shadow.fields.constructor, ['a', 'b'])
})

test('protocol/operation-args lowerHeaders and toRequestView keep reserved names as own keys', () => {
  const headers = lowerHeaders(
    JSON.parse('{"__proto__":"a","Constructor":"b","constructor":"c","toString":"d"}'),
  )
  assert.ok(isPlain(headers))
  assert.deepEqual(ownKeys(headers), ['__proto__', 'constructor', 'tostring'])
  assert.equal(Object.getOwnPropertyDescriptor(headers, '__proto__')?.value, 'a')
  assert.equal(headers.constructor, 'b, c', 'case-variant duplicates comma-join (RFC 9110)')

  const view = toRequestView({ method: 'GET', path: '/x?__proto__=1&constructor=2&toString=3' })
  assert.deepEqual(view.query.pairs, [
    ['__proto__', '1'],
    ['constructor', '2'],
    ['toString', '3'],
  ])
  assert.equal(view.query.hasRepeatedKey, false, 'an unsent reserved name is no duplicate')

  const dup = toRequestView({ method: 'GET', path: '/x?__proto__=1&__proto__=2' })
  assert.equal(dup.query.hasRepeatedKey, true)
})

test('protocol/operation-args decodeRequestArgsMeta folds GraphQL inline args with reserved names as own keys', () => {
  const req = {
    method: 'POST',
    origin: 'http://app.local',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      query: 'query { node(__proto__: "a", constructor: "b", toString: "c") { id } }',
    }),
  }
  const meta = decodeRequestArgsMeta(req, decodeProtocolRequest(req))
  assert.equal(meta.decodeSucceeded, true)
  assert.ok(isPlain(meta.args))
  assert.deepEqual(ownKeys(meta.args), RESERVED.map(k => `node.${k}`).sort())
  assert.equal(meta.args['node.__proto__'], 'a')
})

test('host-fact-log recordExchange never copies a reserved input key onto the sealed fact', () => {
  const input = JSON.parse(
    '{"exchangeId":"ex_1","method":"GET","origin":"http://app.local","pathAndQuery":"/","status":200,' +
      '"actor":"alice","__proto__":{"polluted":true},"constructor":"c","toString":"t"}',
  ) as HostExchangeFactInput
  const fact = new HostFactLog().recordExchange(input)
  assert.ok(isPlain(fact))
  assert.equal(fact.actor, 'alice')
  for (const k of RESERVED) assert.equal(Object.hasOwn(fact, k), false, k)
  assert.equal((fact as unknown as { polluted?: unknown }).polluted, undefined)
})

test('oracle-spec impact-class tables are plain records with own registry keys only', () => {
  const labels = buildImpactClassLabels()
  const cwes = buildImpactClassCwes()
  assert.ok(isPlain(labels) && isPlain(cwes))
  assert.ok(Object.keys(labels).length > 0)
  assert.deepEqual(ownKeys(labels), ownKeys(cwes))
  for (const k of RESERVED)
    assert.equal(Object.hasOwn(labels, k) || Object.hasOwn(cwes, k), false, k)
  for (const [k, v] of Object.entries(cwes)) {
    assert.ok(Array.isArray(v), k)
    assert.equal(typeof labels[k]?.vulnClass, 'string', k)
  }
})

test('terminal-oracle-registry results stay plain and fail closed on a receipt carrying reserved keys', () => {
  const receipt = JSON.parse(
    '{"__proto__":{"confirmed":true},"constructor":"x","toString":"y"}',
  ) as unknown
  const result = defaultTerminalOracleRegistry.evaluate(
    new HostFactLog(),
    { kind: 'single_hop', receipt },
    { signingKey: 'proto-key-fold-manifest-leaves-key' },
  )
  assert.equal(result.confirmed, false)
  assert.ok(isPlain(result))
  for (const k of RESERVED) assert.equal(Object.hasOwn(result, k), false, k)
  assert.equal(Object.hasOwn(result, 'evidence'), result.evidence !== undefined)
})
