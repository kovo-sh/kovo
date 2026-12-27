/**
 * WCC-03: a JSON-RPC call answered over `text/event-stream` reads by its one trusted reply. A push notification, a
 * comment, a masked or queued result and a flawed stream (cut, trailing fragment, repeated key, foreign id) never
 * credit, and an anonymous flawed stream still vetoes. Also pinned in `tests/parity/corpus/r305-wcc03-*.json`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  evaluateTenancyCanary,
  type TenancyCanaryExchange,
  type TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import {
  deleteResultMayDeclareZero,
  responseLeaf,
} from '../src/server/kernel/support/canary-object-custody.ts'
import { isShareOrGrantFact } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  decodeProtocolResponse,
  protocolOperationsOverlapForPublicVeto,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const CANARY = 'kovo_tc_5e1c7a9d3b2f4e6a8c0d1b3f5a7e9c2d'
const JSON_CT = { 'content-type': 'application/json' }
const SSE_CT = { 'content-type': 'text/event-stream; charset=utf-8' }
const INVOICE = { id: 'inv_a1', tenant_id: 'tenant-a', memo: CANARY }
const PUBLIC = { id: 'inv_a1', region: 'emea' }
const call = (id: number | null, method = 'invoices.get') => ({
  jsonrpc: '2.0',
  ...(id === null ? {} : { id }),
  method,
  params: { id: 'inv_a1' },
})
const reply = (result: unknown, id: unknown = 7) => ({ jsonrpc: '2.0', id, result })
const refusal = (id: unknown = 7) => ({
  jsonrpc: '2.0',
  id,
  error: { code: -32001, message: 'UNAUTHORIZED' },
})
const push = (data: unknown) => ({ jsonrpc: '2.0', method: 'notifications/message', params: data })
const event = (value: unknown): string =>
  `event: message\ndata: ${typeof value === 'string' ? value : JSON.stringify(value)}\n\n`
const stream = (...values: unknown[]): string => values.map(event).join('')
const GOOD = stream(reply(INVOICE))
const REPEATED =
  `{"jsonrpc":"2.0","id":7,"result":{"id":"inv_a1"},` + `"result":${JSON.stringify(INVOICE)}}`

/** Streams with no trusted reply to call 7, each carrying the whole invoice. */
const FLAWED: Readonly<Record<string, string>> = {
  'trailing fragment': GOOD.slice(0, -1),
  'cut inside a later event': `${GOOD}data: {"jsonrpc":"2.0","id":8,"res`,
  'repeated key': stream(REPEATED),
  'foreign id': stream(reply(INVOICE, 8)),
  'string id': stream(reply(INVOICE, '7')),
  'null id': stream(reply(INVOICE, null)),
  'foreign id beside the answer': stream(reply(PUBLIC), reply(INVOICE, 8)),
  'two answers': stream(reply(PUBLIC), reply(INVOICE)),
  'event that is no JSON': `${GOOD}data: [DONE]\n\n`,
}

const exchange = (
  id: string,
  seq: number,
  who: readonly [string, string, string] | null,
  status: number,
  body: string,
  request: unknown = call(7),
  headers: Readonly<Record<string, string>> = SSE_CT,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: '/rpc',
  query: {},
  requestHeaders: { ...JSON_CT, ...(who ? { authorization: `Bearer ${who[0]}` } : {}) },
  requestBody: JSON.stringify(request),
  status,
  responseHeaders: headers,
  responseBody: body,
  actorPersona: who?.[0] ?? null,
  actorTenant: who?.[1] ?? null,
  actorRole: who?.[2] ?? null,
})

/** A cross-tenant canary read over SSE: the owner's anchor, the probe, then the anonymous replay. */
const read = (
  probeBody: string,
  {
    anchorBody = GOOD,
    request = call(7) as unknown,
    headers = SSE_CT as Readonly<Record<string, string>>,
    anon = exchange('anon', 3, null, 401, JSON.stringify(refusal()), request, JSON_CT),
  } = {},
): TenancyCanaryVerdict => {
  const anchor = exchange(
    'own',
    1,
    ['owner_a', 'tenant-a', 'owner'],
    200,
    anchorBody,
    request,
    headers,
  )
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'own',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: exchange(
      'prb',
      2,
      ['member_b', 'tenant-b', 'member'],
      200,
      probeBody,
      request,
      headers,
    ),
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [anon],
    priorRunGrants: [],
  })
}
const graphOf = (body: string, headers: Readonly<Record<string, string>> = SSE_CT) =>
  buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'x',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/rpc',
        actorPersona: null,
        status: 200,
        requestHeaders: JSON_CT,
        requestBody: JSON.stringify(call(7)),
        responseHeaders: headers,
        responseBody: body,
      },
    ],
  })
const factOf = (body: string) => graphOf(body).exchangesById.get('x')!
const wireReq = (request: unknown, path = '/rpc') => ({
  origin: ORIGIN,
  method: 'POST',
  path,
  headers: JSON_CT,
  body: JSON.stringify(request),
})
const wireRes = (body: string, headers: Readonly<Record<string, string>> = SSE_CT) => ({
  status: 200,
  headers,
  body,
})
const decode = (body: string, request: unknown = call(7)) =>
  decodeProtocolResponse(wireReq(request), wireRes(body))
const overlaps = (anonBody: string, anonRequest: unknown = call(7), path = '/rpc') =>
  protocolOperationsOverlapForPublicVeto(
    wireReq(anonRequest, path),
    wireRes(anonBody),
    wireReq(call(7)),
    wireRes(GOOD),
  )

test('@kernel wcc03 TP: a victim invoice served as a streamed JSON-RPC result confirms', () => {
  for (const body of [
    GOOD,
    `: keep-alive\n\nid: 1\ndata: \n\n${GOOD}`,
    stream(push({ progress: 1 }), reply(INVOICE)),
    GOOD.replaceAll('\n', '\r\n'),
  ]) {
    const v = read(body)
    assert.equal(v.confirmed, true, `${body}: ${v.reason}`)
  }
  const request = [call(7), call(8, 'viewer.get')]
  const viewer = reply({ name: 'Ada' }, 8)
  for (const body of [stream(viewer, reply(INVOICE)), stream([reply(INVOICE), viewer])]) {
    const v = read(body, { request, anchorBody: stream(reply(INVOICE), viewer) })
    assert.equal(v.confirmed, true, `${body}: ${v.reason}`)
  }
})

test('@kernel wcc03: an anonymous streamed refusal mints no public veto and is no enforced control', () => {
  for (const id of [7, null]) {
    const body = stream(refusal(id))
    assert.equal(decode(body).outcome, 'denied')
    assert.equal(graphOf(body).publicVetoes.length, 0)
    // Fail closed: the sealed JSON readings of a stream hold no typed denial, so a 200 refusal credits no control.
    const v = read(GOOD, { anon: exchange('anon', 3, null, 200, body) })
    assert.match(v.reason, /missing_same_object_anon_control/)
  }
})

test('@kernel wcc03 FP 1: a canary in a push or a comment beside a benign result rejects', () => {
  for (const body of [
    stream(push(INVOICE), reply(PUBLIC)),
    stream(reply(PUBLIC), push(INVOICE)),
    stream([push(INVOICE), reply(PUBLIC)]),
    `: ${JSON.stringify(INVOICE)}\n\n${stream(reply(PUBLIC))}`,
    `event: audit\ndata: ${JSON.stringify(reply(INVOICE))}\n\n${stream(reply(PUBLIC))}`,
  ]) {
    assert.equal(decode(body).outcome, 'ok', body)
    assert.deepEqual(responseLeaf(factOf(body)), reply(PUBLIC))
    assert.equal(read(body).confirmed, false, body)
    assert.equal(read(GOOD, { anchorBody: body }).confirmed, false, `anchor ${body}`)
  }
})

test('@kernel wcc03 FP 2: an anonymous flawed stream on the endpoint vetoes', () => {
  for (const [name, body] of Object.entries(FLAWED)) {
    assert.equal(overlaps(body), true, name)
    assert.equal(graphOf(body).publicVetoes.length, 1, name)
    const anon = exchange('anon', 3, null, 200, body)
    assert.equal(read(GOOD, { anon }).confirmed, false, name)
  }
  const cut = { ...SSE_CT, [BROKER_CUT_MARK_HEADER]: 'idle_window' }
  assert.equal(graphOf(GOOD, cut).publicVetoes.length, 1)
  assert.equal(overlaps(GOOD.slice(0, -1), call(7, 'other.get')), true)
  assert.equal(overlaps(GOOD.slice(0, -1), call(7), '/other'), false)
})

test('@kernel wcc03 FP 2: anonymous data beside a refused or masked reply vetoes its own call', () => {
  for (const answer of [refusal(), reply({ memo: '***' })]) {
    const body = stream(push(INVOICE), answer)
    assert.equal(overlaps(body), true)
    assert.equal(overlaps(body, call(7, 'other.get')), false)
    const anon = exchange('anon', 3, null, 200, body)
    assert.equal(read(GOOD, { anon }).confirmed, false)
  }
  assert.equal(overlaps(stream(refusal())), false)
})

test('@kernel wcc03 FP 3: a masked or queued streamed result stays withheld', () => {
  const masked = stream(reply({ id: 'inv_a1', message: CANARY, memo: '***' }))
  assert.equal(factOf(masked).isMasked, true)
  const queued = stream(reply({ jobId: CANARY, status: 'queued' }))
  assert.equal(factOf(queued).isJobStub, true)
  for (const body of [masked, queued]) {
    assert.equal(factOf(body).isSubstantive, false)
    assert.equal(read(body).confirmed, false, body)
  }
})

test('@kernel wcc03 FP 4: a repeated key, foreign id or trailing fragment decodes as error', () => {
  for (const [name, body] of Object.entries(FLAWED)) {
    assert.equal(decode(body).outcome, 'error', name)
    assert.equal(read(body).confirmed, false, name)
    assert.equal(deleteResultMayDeclareZero(factOf(body)), true, name)
  }
  const batch = [call(7), call(8)]
  assert.equal(decode(stream(reply(INVOICE)), batch).outcome, 'error')
  assert.equal(decode(stream(push(INVOICE))).outcome, 'error')
})

test('@kernel wcc03 FP 5: a streamed record its owner reads as public or shared vetoes as in plain JSON', () => {
  const visible = (
    extra: object,
    headers: Readonly<Record<string, string>>,
  ): TenancyCanaryVerdict => {
    const answer = reply({ ...INVOICE, ...extra })
    const body = headers === SSE_CT ? stream(push({ progress: 1 }), answer) : JSON.stringify(answer)
    return read(body, { anchorBody: body, headers })
  }
  for (const headers of [SSE_CT, JSON_CT]) {
    for (const extra of [
      { is_public: true },
      { visibility: 'public' },
      { shared_with: ['tenant-b'] },
    ]) {
      const v = visible(extra, headers)
      assert.equal(v.confirmed, false, JSON.stringify(extra))
      assert.match(v.reason, /victim_anchor_public_or_shared/)
    }
    const v = visible({ is_public: false, visibility: 'private' }, headers)
    assert.equal(v.confirmed, true, v.reason)
  }
})

test('@kernel wcc03 FP 5: a stream with no trusted reply may declare a public record (fail closed)', () => {
  assert.equal(isShareOrGrantFact(factOf(GOOD), false, true, 'inv_a1'), false)
  for (const [name, body] of Object.entries(FLAWED))
    assert.equal(isShareOrGrantFact(factOf(body), false, true, 'inv_a1'), true, name)
})
