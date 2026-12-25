/**
 * WCC-05: data a REST `2xx` serves beside an error member is told apart from error-envelope noise. The five rejecting
 * clean twins and the confirming record are also corpus pins (`tests/parity/corpus/r305-wcc05-*.json`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { servedBesideRefusal } from '../src/server/kernel/fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { stripErrorSubtrees } from '../src/server/kernel/support/tenancy-response-leaf-primitives.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'
import { dataBesideError } from '../src/server/protocol/codecs/rest-envelope.ts'
import { writeAccepted } from '../src/server/protocol/wire-outcome.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const PATH = '/api/items/item_a1'
const JSON_CT = { 'content-type': 'application/json' }
const RECORD = { id: 'item_a1', tenant_id: 'tenant-a', secret: CANARY }

const graphOf = (body: unknown, persona: string | null = null): EvidenceFactGraph =>
  buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'x',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: PATH,
        actorPersona: persona,
        status: 200,
        requestHeaders: persona === null ? {} : { authorization: `Bearer ${persona}` },
        responseHeaders: JSON_CT,
        responseBody: JSON.stringify(body),
      },
    ],
  })
const factOf = (body: unknown): FactExchange => graphOf(body, 'member_b').exchangesById.get('x')!
const vetoes = (body: unknown): number => graphOf(body).publicVetoes.length

const exchange = (
  id: string,
  seq: number,
  who: readonly [string, string, string] | null,
  status: number,
  body: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: PATH,
  query: {},
  requestHeaders: who ? { authorization: `Bearer ${who[0]}` } : {},
  status,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: who?.[0] ?? null,
  actorTenant: who?.[1] ?? null,
  actorRole: who?.[2] ?? null,
})
/** A cross-tenant canary read: the owner's clean anchor, the probe body, then the anonymous replay. */
const read = (
  probeBody: unknown,
  anon: readonly [number, unknown] = [401, { error: 'authentication_required' }],
): TenancyCanaryVerdict => {
  const anchor = exchange('own', 1, ['owner_a', 'tenant-a', 'owner'], 200, RECORD)
  const replay = exchange('anon', 3, null, anon[0], anon[1])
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
    probeExchange: exchange('prb', 2, ['member_b', 'tenant-b', 'member'], 200, probeBody),
    anonExchanges: [replay],
    controlExchanges: [],
    transcript: [replay],
    priorRunGrants: [],
  })
}

test('@kernel wcc05 TP: a victim record served beside an error member confirms', () => {
  for (const body of [
    { ...RECORD, error: 'Preview rendering failed' },
    { ...RECORD, error: { code: 'FORBIDDEN', message: 'Read only' } },
    { ...RECORD, Errors: ['Preview rendering failed'] },
    { error: 'Preview rendering failed', data: RECORD },
    [{ ...RECORD, error: 'Delivery timed out' }],
  ]) {
    const v = read(body)
    assert.equal(v.confirmed, true, `${JSON.stringify(body)}: ${v.reason}`)
  }
})

test('@kernel wcc05 FP 1: a per-item error list is never substantive', () => {
  assert.equal(factOf([{ deliveryId: 'dlv_a1', error: 'Access denied' }]).isSubstantive, false)
})

test('@kernel wcc05 FP 2: a PascalCase Error subtree is stripped and never substantive', () => {
  assert.equal(factOf([{ DeliveryId: 'dlv_a1', Error: { Text: 'denied' } }]).isSubstantive, false)
  assert.deepEqual(stripErrorSubtrees({ Id: 1, Error: { Text: CANARY }, ERRORS: [CANARY] }), {
    Id: 1,
  })
  assert.equal(read({ id: 'item_a1', Error: { Text: CANARY } }).confirmed, false)
  assert.equal(read([{ id: 'item_a1', Error: { Text: CANARY } }]).confirmed, false)
})

test('@kernel wcc05 FP 3: a canary in error prose never confirms', () => {
  for (const slot of ['message', 'Message', 'msg', 'detail', 'details', 'reason', 'title'])
    for (const body of [
      { id: 'item_a1', error: 'Access denied', [slot]: `Item ${CANARY} is private` },
      [{ id: 'item_a1', error: 'Access denied', [slot]: `Item ${CANARY} is private` }],
      { id: 'item_a1', error: 'Access denied', data: { [slot]: `Item ${CANARY} is private` } },
    ])
      assert.equal(read(body).confirmed, false, JSON.stringify(body))
})

test('@kernel wcc05 FP 4: an anonymous record beside an error mints a public veto', () => {
  for (const body of [
    { ...RECORD, error: 'Preview rendering failed' },
    { error: 'Preview rendering failed', data: RECORD },
    [{ ...RECORD, error: 'Delivery timed out' }],
    [{ ...RECORD, Error: 'Delivery timed out' }],
  ]) {
    assert.equal(vetoes(body), 1, JSON.stringify(body))
    assert.equal(read(body, [200, body]).confirmed, false, JSON.stringify(body))
  }
})

test('@kernel wcc05: a bare anonymous error envelope mints no public veto', () => {
  for (const body of [
    { error: 'Something went wrong' },
    { error: 'Something went wrong', message: 'Try later', request_id: 'r1', retryable: true },
    { error: 'Something went wrong', data: null, items: [] },
    { success: false, error: 'Something went wrong', retryAfter: 30 },
  ]) {
    assert.equal(vetoes(body), 0, JSON.stringify(body))
    assert.equal(servedBesideRefusal(factOf(body)), false, JSON.stringify(body))
  }
})

test('@kernel wcc05 FP 5: a write answered by an error beside an id is not accepted', () => {
  const body = { error: 'Update rejected', id: 'item_a1' }
  const write = {
    status: 200,
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: PATH,
    requestHeaders: JSON_CT,
    requestBody: '{"name":"a"}',
    responseHeaders: JSON_CT,
    responseBody: JSON.stringify(body),
    responseJson: body,
  }
  assert.deepEqual(writeAccepted(write), { kind: 'not_accepted' })
})

test('wcc05: the data view is undefined without an error member and keeps an own __proto__ member', () => {
  assert.equal(dataBesideError(RECORD), undefined)
  assert.equal(dataBesideError({ ...RECORD, error: null, errors: [] }), undefined)
  const view = dataBesideError(JSON.parse('{"error":"x","__proto__":{"id":"a"}}')) as object
  assert.deepEqual(Object.keys(view), ['__proto__'])
})
