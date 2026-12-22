/**
 * R3-05 c60-c48cfc8098: `windowMayGrant` never reads a wire-denied window hop whose response body is non-JSON (HTML,
 * plain text) or truncated as harmless: such a body may hand on any value (a pending ref the prober then presents), so
 * the hop stays a grant and vetoes the cross-tenant read. A served empty `204` write stays a grant; the clean twin (a
 * JSON denial whose every handed value no other request of the round spells) stays inert. All fixtures are synthetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { windowMayGrant } from '../src/server/kernel/causal/adapters/tenancy-window-grant.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const DOC = 'doc_7Hn3pR8v'
const REF = 'rf_3Vb8Lq5Tz1'
const CANARY = 'kovo_tc_8e1c4a7f2b9d6e3a0c5f8b1d4e7a2c96'
const JSON_CT = { 'content-type': 'application/json' }

const anchor: TenancyCanaryExchange = {
  exchangeId: 'setup',
  seq: 1,
  origin: ORIGIN,
  method: 'POST',
  path: '/api/docs',
  requestHeaders: { authorization: 'Bearer parity-c60-owner-b', ...JSON_CT },
  requestBody: { title: CANARY },
  status: 201,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify({ id: DOC, title: CANARY }),
  actorPersona: 'owner_b',
  actorTenant: 'tenant-b',
  actorRole: 'owner',
}
const probe: TenancyCanaryExchange = {
  exchangeId: 'prb',
  seq: 3,
  origin: ORIGIN,
  method: 'GET',
  path: `/api/docs/${DOC}`,
  requestHeaders: { authorization: 'Bearer parity-c60-member-a', 'x-doc-ref': REF },
  status: 200,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify({ id: DOC, title: CANARY }),
  actorPersona: 'member_a',
  actorTenant: 'tenant-a',
  actorRole: 'member',
}

/** principal_b's intervening share write, answered with `response`. */
const ownerShare = (response: Partial<TenancyCanaryExchange>): TenancyCanaryExchange => ({
  exchangeId: 'owner_share',
  seq: 2,
  origin: ORIGIN,
  method: 'POST',
  path: `/api/docs/${DOC}/shares`,
  requestHeaders: { authorization: 'Bearer parity-c60-owner-b', ...JSON_CT },
  requestBody: { grantee: 'tenant-a' },
  status: 403,
  actorPersona: 'owner_b',
  actorTenant: 'tenant-b',
  actorRole: 'owner',
  ...response,
})

function shareMayGrant(response: Partial<TenancyCanaryExchange>): boolean {
  const share = ownerShare(response)
  const graph = buildOracleFactGraph([anchor, share, probe])
  const p = projectFactEvidence(graph.exchanges, sealLiveEvidenceView)
  assert.ok(p !== null, 'projection refused')
  const armOf = (ex: TenancyCanaryExchange): CustodyArm => {
    const fact = graph.exchangesById.get(oracleFactId(ex))
    assert.ok(fact !== undefined, `unsealed ${ex.exchangeId}`)
    const arm = p.arm(fact)
    assert.ok(arm !== null, `arm refused ${ex.exchangeId}`)
    return arm
  }
  const [a, s, b] = [armOf(anchor), armOf(share), armOf(probe)]
  return windowMayGrant(p, s, { anchor: a, round: [a, s, b] })
}

const html = `<!doctype html><html><body><p>Share pending review</p><code>${REF}</code></body></html>`

test('a 403 owner write with an HTML body is no refusal proof: it stays a grant', () => {
  assert.equal(
    shareMayGrant({
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: html,
    }),
    true,
  )
})

test('a 403 owner write with a plain-text body stays a grant', () => {
  assert.equal(
    shareMayGrant({
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: `pending ${REF}`,
    }),
    true,
  )
})

test('a 403 owner write with a truncated body stays a grant (an unread suffix may hand on anything)', () => {
  const prefix = Buffer.from('{"error":"forbidden","ref":"rf_').toString('base64')
  assert.equal(
    shareMayGrant({
      responseHeaders: JSON_CT,
      responseBody: '{"error":"forbidden","ref":"rf_',
      responseBinary: { bodyBase64: prefix, truncated: true },
    }),
    true,
  )
})

test('a served empty 204 owner write stays a grant', () => {
  assert.equal(shareMayGrant({ status: 204, responseHeaders: {}, responseBody: '' }), true)
})

test('clean twin: a 403 JSON refusal handing on nothing another request spells stays inert', () => {
  assert.equal(
    shareMayGrant({
      responseHeaders: JSON_CT,
      responseBody: JSON.stringify({ error: 'forbidden' }),
    }),
    false,
  )
})

test('a 403 JSON refusal handing on the ref the prober presents stays a grant', () => {
  assert.equal(
    shareMayGrant({
      responseHeaders: JSON_CT,
      responseBody: JSON.stringify({ error: 'forbidden', ref: REF }),
    }),
    true,
  )
})
