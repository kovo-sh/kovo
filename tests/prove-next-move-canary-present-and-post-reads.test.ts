/**
 * Rung-1 guard (<1s, `$0`, pure): read classification and wire-diff visibility for host-side misreadings.
 *   b. reads are classified by the shared protocol decoder, never by method: a POST GraphQL query probe is a read and
 *      the tenancy route follows the decoded operation;
 *   c. the wire diff names the probe's response media type, a non-ok HTML probe serving the owner seed
 *      (`probeSeed`), and an HTML afterRead's canary as `markup_text` (never the JSON `substring_only` fix).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  tenancyRouteForMethod,
  tenancyRouteForOperation,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import {
  proveWireDiffOf,
  renderProveWireDiff,
} from '../src/server/verify/coding-prove/prove-wire-diff.ts'
import { diagTextSanitizerOf } from '../src/server/verify/coding-prove/unsat-diagnostic-ir.ts'

const SEED = 'kovo_tc_00112233445566778899aabbccddeeff'
const HANDLE = '__KOVO_MINT_seed__'
const scrub = (text: string): string => text.split(SEED).join(HANDLE)

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: `x${over.seq ?? 1}`,
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/items/1',
  pathAndQuery: '/items/1',
  query: {},
  rawRequestUrl: '/items/1',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'owner',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fa',
  usedHandles: [],
  ...over,
})

const gql = (seq: number, query: string, over: Partial<RecordedProveExchange> = {}) =>
  ex({
    seq,
    method: 'POST',
    path: '/graphql',
    pathAndQuery: '/graphql',
    rawRequestUrl: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestJson: { query },
    requestBody: JSON.stringify({ query }),
    ...over,
  })
const GQL_READ = 'query Item { item(id: "1") { id title } }'
const GQL_WRITE = 'mutation Up { updateItem(id: "1", title: "t") { id } }'

describe('b) reads are classified by the shared protocol decoder, never by method', () => {
  it('a POST GraphQL query is a read; a POST GraphQL mutation is not', () => {
    assert.equal(decodedRequestOf(gql(2, GQL_READ)).isReadOperation, true)
    assert.equal(decodedRequestOf(gql(2, GQL_WRITE)).isReadOperation, false)
  })

  it('the tenancy route follows the decoded operation; a bare method keeps the method rule', () => {
    assert.equal(tenancyRouteForOperation({ isReadOperation: true }).canonical, 'cross_tenant_read')
    assert.equal(
      tenancyRouteForOperation({ isReadOperation: false }).canonical,
      'cross_tenant_write',
    )
    assert.equal(tenancyRouteForMethod('POST').canonical, 'cross_tenant_write')
    assert.equal(tenancyRouteForMethod('GET').canonical, 'cross_tenant_read')
  })
})

describe('c) wire diff: media type, probe seed visibility, HTML readback canary', () => {
  const html = { 'content-type': 'text/html; charset=utf-8' }
  const input = (exchanges: RecordedProveExchange[]) => ({
    rejecting: { exchanges, scrub },
    settledRound1: null,
    beforeTags: ['beforeRead'],
    afterTags: ['afterRead'],
    probeTags: ['probe'],
  })

  it('a 403 HTML probe serving the owner seed is visible with its media type', () => {
    const owner = ex({ seq: 1, roleTag: 'beforeRead', usedHandles: [HANDLE] })
    const control = ex({ seq: 2, actorPersona: 'attacker' })
    const probe = ex({
      seq: 3,
      actorPersona: 'attacker',
      roleTag: 'probe',
      status: 403,
      responseHeaders: html,
      responseBody: `<p>forbidden</p><pre>${SEED}</pre>`,
      responseJson: undefined,
    })
    const wi = input([owner, control, probe])
    const diff = proveWireDiffOf(wi)
    assert.equal(diff.probeSeed, `probeSeed #3: HTTP 403 text/html serves [${HANDLE}]`)
    assert.match(diff.controlVsProbe ?? '', /media application\/json -> text\/html,/)
    const rendered = renderProveWireDiff(diff, diagTextSanitizerOf([wi.rejecting.scrub], undefined))
    assert.match(rendered, /probeSeed #3: HTTP 403 text\/html/)
    assert.doesNotMatch(rendered, new RegExp(SEED))
  })

  it('a probe that sent the handle itself never reads as serving the seed', () => {
    const probe = ex({
      seq: 2,
      roleTag: 'probe',
      usedHandles: [HANDLE],
      responseBody: `{"echo":"${SEED}"}`,
    })
    const diff = proveWireDiffOf(input([ex({ seq: 1, usedHandles: [HANDLE] }), probe]))
    assert.equal(diff.probeSeed, null)
  })

  it('an HTML afterRead carrying the probe handle is markup_text, never the JSON substring_only fix', () => {
    const before = ex({ seq: 1, roleTag: 'beforeRead' })
    const probe = ex({ seq: 2, method: 'PUT', roleTag: 'probe', usedHandles: [HANDLE] })
    const after = ex({
      seq: 3,
      roleTag: 'afterRead',
      responseHeaders: html,
      responseBody: `<h1>${SEED}</h1>`,
      responseJson: undefined,
    })
    const state = proveWireDiffOf(input([before, probe, after])).stateDelta
    assert.equal(state?.canaryMatch, 'markup_text')
    assert.equal(state?.substringPath, 'body (text/html)')
  })
})
