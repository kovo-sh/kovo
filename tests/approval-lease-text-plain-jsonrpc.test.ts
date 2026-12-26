/**
 * JSON-RPC framing is read from the body, not from the `Content-Type` label: the same bytes sent as `text/plain` get the
 * verdict they get as `application/json`, on request admission and on approval leases. Bodies without a `jsonrpc` marker
 * keep their plain-HTTP reading. Pure, in-process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { readJsonRpcCarrier } from '../src/server/approval-lease-carriers.ts'
import {
  deriveOperatorPrefixPattern,
  evaluateLeaseCarrierEligibility,
  evaluateLeaseEligibility,
} from '../src/server/approval-pattern.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission-mutation.ts'

const CALL = '{"jsonrpc":"2.0","method":"users.setRole","params":{"id":5,"value":"admin"}}'
const NON_JSON_TYPES = [
  'text/plain',
  'text/plain;charset=UTF-8',
  'application/x-www-form-urlencoded',
  'application/octet-stream',
]

const request = (body: string, contentType: string) => ({
  method: 'POST',
  pathAndQuery: '/rpc',
  body,
  headers: { 'Content-Type': contentType },
})
const read = (body: string, contentType: string) =>
  readJsonRpcCarrier(body, { 'content-type': contentType })
const kindOf = (body: string, contentType: string) =>
  classifyRequestMutation(request(body, contentType)).kind
const hostLease = (body: string, contentType: string) =>
  evaluateLeaseEligibility({ ...request(body, contentType), scope: 'host_nondestructive' })
const PREFIX_PATH = '/api/v1/rpc/call'
const prefixLease = (body: string, contentType: string) =>
  evaluateLeaseEligibility({
    ...request(body, contentType),
    pathAndQuery: PREFIX_PATH,
    scope: 'prefix',
    routePattern: deriveOperatorPrefixPattern(PREFIX_PATH),
  })

describe('a JSON-RPC call is refused whatever its Content-Type', () => {
  for (const contentType of ['application/json', ...NON_JSON_TYPES]) {
    test(contentType, () => {
      assert.deepEqual(read(CALL, contentType), {
        kind: 'calls',
        methods: ['users.setRole'],
        hasDestructiveMethod: false,
      })
      assert.equal(kindOf(CALL, contentType), 'jsonrpc_mutation')
      for (const lease of [hostLease, prefixLease]) {
        const verdict = lease(CALL, contentType)
        assert.equal(verdict.eligible, false)
        assert.equal(verdict.code, 'jsonrpc_mutation')
        assert.deepEqual(verdict, lease(CALL, 'application/json'))
      }
    })
  }

  test('batches and destructive methods keep their sub-class', () => {
    assert.equal(kindOf(`[${CALL}]`, 'text/plain'), 'jsonrpc_mutation')
    const destructive = '{"jsonrpc":"2.0","id":1,"method":"items.delete"}'
    assert.equal(kindOf(destructive, 'text/plain'), 'jsonrpc_destructive')
  })
})

describe('framed text/plain bodies that do not decode fail closed', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['repeated method', '{"jsonrpc":"2.0","method":"items.list","method":"items.delete"}'],
    ['repeated marker', '{"jsonrpc":"2.0","jsonrpc":"2.0","method":"items.list"}'],
    ['escaped key', '{"j\\u0073onrpc":"2.0","method":"items.list"}'],
    ['cut envelope', '{"jsonrpc":"2.0","method":'],
    ['cut escaped envelope', '{"j\\u0073onrpc":"2.0","method":'],
    ['bad escape before the marker', '{"a":"\\u","jsonrpc":"2.0","method":"items.list"}'],
    ['trailing text', `${CALL} trailing`],
    ['mixed batch', `[${CALL},{"id":2,"method":"items.list"}]`],
    [
      'over-cap body',
      JSON.stringify({ jsonrpc: '2.0', method: 'a', params: ['x'.repeat(1 << 20)] }),
    ],
  ]
  for (const [label, body] of cases) {
    test(label, () => {
      assert.deepEqual(read(body, 'text/plain'), { kind: 'malformed' })
      assert.equal(kindOf(body, 'text/plain'), 'jsonrpc_malformed')
      assert.equal(hostLease(body, 'text/plain').eligible, false)
    })
  }
})

describe('clean twins without a marker are unaffected', () => {
  test('text/plain bodies read as none', () => {
    for (const body of [
      '{"id":42,"method":"get","params":{}}',
      '{"meta":{"jsonrpc":"2.0"}}',
      '{"note":"docs mention \\"jsonrpc\\" here"}',
      '[draft] ship the release notes',
      '{placeholder} is not JSON',
      '{see \\"jsonrpc\\" docs}',
      'hello world',
      '',
    ]) {
      assert.deepEqual(read(body, 'text/plain'), { kind: 'none' }, body)
      assert.equal(kindOf(body, 'text/plain'), 'http_mutation', body)
    }
  })

  test('a benign JSON body stays lease-eligible under either type', () => {
    for (const contentType of ['application/json', 'text/plain']) {
      const input = {
        ...request('{"title":"a"}', contentType),
        scope: 'host_nondestructive' as const,
      }
      assert.deepEqual(read(input.body, contentType), { kind: 'none' })
      assert.deepEqual(evaluateLeaseCarrierEligibility(input), { eligible: true })
      assert.equal(evaluateLeaseEligibility(input).eligible, true)
      assert.deepEqual(prefixLease(input.body, contentType), { eligible: true })
    }
  })

  test('undecodable text declared as JSON still fails closed without a marker', () => {
    assert.deepEqual(read('{placeholder} is not JSON', 'application/json'), { kind: 'malformed' })
  })
})
