/**
 * Request admission and approval leases read JSON-RPC and multipart bodies through the shared protocol decoders, so an
 * escaped key, a JSON-RPC 1.0 call or a multipart GraphQL upload gets one verdict on both planes. Every refusal is paired
 * with a clean twin that stays eligible. Pure, in-process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { detectLeaseMultipartKind } from '../src/server/approval-lease-carriers.ts'
import {
  evaluateLeaseCarrierEligibility,
  evaluateLeaseEligibility,
} from '../src/server/approval-pattern.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission-mutation.ts'

const JSON_CT = 'application/json'
const FORM_CT = 'multipart/form-data; boundary=QaBound'

const request = (body: string, contentType: string | null, pathAndQuery = '/api/items') => ({
  method: 'POST',
  pathAndQuery,
  body,
  ...(contentType === null ? {} : { headers: { 'Content-Type': contentType } }),
})
const carrier = (body: string, contentType: string | null, path?: string) =>
  evaluateLeaseCarrierEligibility({
    ...request(body, contentType, path),
    scope: 'host_nondestructive',
  })
const kindOf = (body: string, contentType: string) =>
  classifyRequestMutation(request(body, contentType)).kind

const field = (name: string, value: string, extra = ''): string =>
  `--QaBound\r\nContent-Disposition: form-data; name="${name}"${extra}\r\n\r\n${value}\r\n`
const form = (...fields: string[]): string => `${fields.join('')}--QaBound--\r\n`

describe('JSON-RPC: admission and leases agree', () => {
  const refused: ReadonlyArray<readonly [string, string, string, string]> = [
    ['plain call', JSON_CT, '{"jsonrpc":"2.0","id":1,"method":"items.list"}', 'jsonrpc_mutation'],
    ['escaped key', JSON_CT, '{"j\\u0073onrpc":"2.0","method":"items.list"}', 'jsonrpc_malformed'],
    [
      'escaped key in a batch',
      JSON_CT,
      '[{"jsonrp\\u0063":"2.0","method":"items.list"}]',
      'jsonrpc_malformed',
    ],
    [
      'repeated method',
      JSON_CT,
      '{"jsonrpc":"2.0","method":"items.list","method":"items.delete"}',
      'jsonrpc_malformed',
    ],
    ['cut envelope', JSON_CT, '{"jsonrpc":"2.0","method":', 'jsonrpc_malformed'],
    ['cut escaped envelope', JSON_CT, '{"j\\u0073onrpc":"2.0","method":', 'jsonrpc_malformed'],
    [
      '1.0 call',
      'application/json-rpc',
      '{"method":"items.list","params":[],"id":1}',
      'jsonrpc_mutation',
    ],
    [
      '1.0 destructive call',
      'application/json-rpc; charset=utf-8',
      '{"method":"items.delete","params":[1],"id":1}',
      'jsonrpc_destructive',
    ],
    [
      'declared but not a call',
      'application/json-rpc',
      '{"name":"widget"}',
      'jsonrpc_malformed',
    ],
  ]
  for (const [label, contentType, body, kind] of refused) {
    test(`${label}: ${kind}`, () => {
      assert.equal(kindOf(body, contentType), kind)
      assert.equal(carrier(body, contentType).code, 'jsonrpc_mutation')
    })
  }

  test('a batch the codec cannot fully decode is malformed on both planes, even for a route lease', () => {
    const body = JSON.stringify(
      Array.from({ length: 33 }, (_, id) => ({ jsonrpc: '2.0', id, method: 'items.list' })),
    )
    assert.equal(kindOf(body, JSON_CT), 'jsonrpc_malformed')
    const lease = evaluateLeaseEligibility({ ...request(body, JSON_CT), scope: 'route' })
    assert.equal(lease.code, 'jsonrpc_mutation')
  })

  test('clean twins stay plain HTTP bodies', () => {
    for (const body of [
      '{"id":42,"method":"get","params":{}}',
      '{"note":"docs mention \\"jsonrpc\\" here"}',
      '{"meta":{"jsonrpc":"2.0"}}',
    ]) {
      assert.equal(kindOf(body, JSON_CT), 'http_mutation', body)
      assert.deepEqual(carrier(body, JSON_CT), { eligible: true }, body)
    }
    // A quoted mention inside an ambiguous REST body is not an envelope: refused as unscannable, not as JSON-RPC.
    const ambiguous = '{"a":1,"a":2,"note":"\\"jsonrpc\\""}'
    assert.equal(kindOf(ambiguous, JSON_CT), 'http_mutation')
    assert.equal(carrier(ambiguous, JSON_CT).code, 'body_unscannable')
  })
})

describe('multipart: lease carriers are judged per field', () => {
  const mutation = '{"query":"mutation{archiveOrg{id}}"}'

  test('GraphQL mutations in operations or query fields are refused on a custom mount', () => {
    for (const body of [
      form(field('operations', mutation), field('map', '{}')),
      form(field('operations', `[{"query":"{me{id}}"},${mutation}]`)),
      form(field('query', 'mutation{archiveOrg{id}}')),
      form(field('query', '{me{id}}'), field('query', 'mutation{archiveOrg{id}}')),
      form(field('extensions', '{"persistedQuery":{"version":1,"sha256Hash":"aa"}}')),
    ]) {
      assert.equal(carrier(body, FORM_CT, '/api/gql').code, 'graphql_mutation', body)
      // A header-less capture of the same bytes reads the same.
      assert.equal(carrier(body, null, '/api/gql').code, 'graphql_mutation', body)
    }
  })

  test('destructive, privilege and unjudgeable parts are refused', () => {
    const cases: ReadonlyArray<readonly [string, string]> = [
      [form(field('role', 'x')), 'body_destructive_mutation'],
      [form(field('action', 'delete')), 'body_destructive_mutation'],
      [form(field('payload', '{"nested":{"action":"delete"}}')), 'body_destructive_mutation'],
      [form(field('payload', '{"a":1,"a":2}')), 'body_unscannable'],
      [form(field('operations', '{"query":"{me}","query":"{you}"}')), 'body_unscannable'],
      // An embedded request (`multipart/mixed` batch) has no field name.
      [
        '--QaBound\r\nContent-Type: application/http\r\n\r\nDELETE /items/1 HTTP/1.1\r\n--QaBound--\r\n',
        'body_unscannable',
      ],
      // Cut before the close delimiter.
      [field('title', 'a=b'), 'body_unscannable'],
    ]
    for (const [body, code] of cases) assert.equal(carrier(body, FORM_CT).code, code, body)
  })

  test('clean twins stay eligible', () => {
    for (const body of [
      form(field('title', 'a=b'), field('note', 'please delete the draft wording')),
      form(field('query', 'red shoes')),
      form(field('operations', 'bulk')),
      form(field('operations', '{"query":"{me{id}}"}'), field('map', '{}')),
      form(field('doc', '{"a":1,"a":2}', '; filename="doc.json"')),
    ]) {
      assert.deepEqual(carrier(body, FORM_CT), { eligible: true }, body)
    }
  })

  test('undeclared framing never hides the reading the declared type gets', () => {
    const body = form(field('title', 'x\r\n&role=admin&y=1'))
    const urlencoded = 'application/x-www-form-urlencoded'
    assert.equal(carrier(body, urlencoded).code, 'body_destructive_mutation')
  })

  test('detectLeaseMultipartKind reads through the shared envelope decoder', () => {
    const kind = (body: string | null, contentType?: string, hasMultipart = false) =>
      detectLeaseMultipartKind({
        body,
        hasMultipart,
        ...(contentType === undefined ? {} : { headers: { 'content-type': contentType } }),
      })
    const good = form(field('title', 'x'))
    assert.equal(kind(good, FORM_CT), 'multipart')
    assert.equal(kind(good), 'multipart')
    assert.equal(kind(null, FORM_CT), 'multipart')
    assert.equal(kind(null, undefined, true), 'multipart')
    assert.equal(kind(good, 'multipart/form-data'), 'malformed_multipart')
    assert.equal(kind(field('title', 'x'), FORM_CT), 'malformed_multipart')
    assert.equal(kind(field('title', 'x')), 'malformed_multipart')
    assert.equal(kind('{"title":"a -- b"}', JSON_CT), 'none')
    assert.equal(kind('title=a--b', 'application/x-www-form-urlencoded'), 'none')
    assert.equal(kind('see Content-Disposition: form-data docs', 'text/plain'), 'none')
  })

  test('a route lease refuses multipart unless the operator approved that exact route', () => {
    const input = { ...request(form(field('title', 'x')), FORM_CT), scope: 'route' as const }
    assert.equal(evaluateLeaseEligibility(input).code, 'structural_mutation')
    const approved = { ...input, allowExplicitRouteStructural: true }
    assert.deepEqual(evaluateLeaseEligibility(approved), { eligible: true })
    const cut = { ...approved, body: field('title', 'x') }
    assert.equal(evaluateLeaseEligibility(cut).code, 'non_overridable_structural')
  })
})
