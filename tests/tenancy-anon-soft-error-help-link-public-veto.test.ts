/**
 * recall-53d3ebc908: an anonymous `200 { error, login_url }` is a refusal, not a public sighting of the record. The veto
 * is scoped out only when the reply shows nothing a credentialed reader gets at the same address; any record member,
 * value, id, canary or structured payload beside the error keeps it (0.0% FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const PATH = '/api/items/item_a1'
const JSON_CT = { 'content-type': 'application/json' }
const RECORD = {
  id: 'item_a1',
  tenant_id: 'tenant-a',
  secret: CANARY,
  balance: 500,
  overdue: true,
  customer: 'Acme Holdings',
}
const HELP = 'https://docs.example.test/errors/17'

/** Anonymous refusals carrying only their own scalars. */
const REFUSALS: readonly object[] = [
  { error: 'Something went wrong', help_url: HELP },
  { error: 'Please sign in', login_url: '/login' },
  { error: 'Please sign in', login_url: `/login?next=${PATH}` },
  { error: 'Please sign in', login_url: `/login?next=${encodeURIComponent(PATH)}` },
  { error: 'Something went wrong', retry_after: 30 },
  { Error: 'Something went wrong', message: 'Try later', HelpLink: HELP, retryAfter: 30 },
  { error: { message: 'Something went wrong' }, docs: HELP },
]
/** Anonymous replies serving record data (or something that may be record data) beside the error. */
const SERVED: readonly unknown[] = [
  { ...RECORD, error: 'Preview failed' },
  { error: 'Preview failed', help_url: HELP, secret: CANARY },
  { error: 'Preview failed', help_url: HELP, note: `ref ${CANARY}` },
  { error: `Preview of ${CANARY} failed`, help_url: HELP },
  { error: 'Preview failed', help_url: HELP, balance: 500 },
  { error: 'Preview failed', help_url: HELP, balance: 499 },
  { error: 'Preview failed', help_url: HELP, amount: 500 },
  { error: 'Preview failed', help_url: HELP, amount: '500' },
  { error: 'Preview failed', help_url: HELP, heading: 'Acme Hold' },
  { error: 'Preview failed', help_url: HELP, summary: 'Invoice for Acme Holdings, due' },
  { error: 'Preview failed', help_url: HELP, title: 'Acme Holdings' },
  { error: 'Preview failed', help_url: HELP, overdue: true },
  { error: 'Preview failed', help_url: HELP, id: 'item_a1' },
  { error: 'Preview failed', help_url: HELP, data: { views: 7 } },
  { error: 'Preview failed', help_url: HELP, details: { views: 7 } },
  { error: 'Preview failed', help_url: HELP, links: { views: 7 } },
  [{ error: 'Preview failed', views: 7 }],
]

type Who = readonly [persona: string, tenant: string, role: string]
const exchange = (
  id: string,
  seq: number,
  who: Who | null,
  status: number,
  body: unknown,
  path = PATH,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path,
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
/** The owner's anchor, the cross-tenant probe, an anonymous 401, then the anonymous soft reply. */
const read = (anonBody: unknown): TenancyCanaryVerdict => {
  const anchor = exchange('own', 1, ['owner_a', 'tenant-a', 'owner'], 200, RECORD)
  const anon = [
    exchange('anon401', 3, null, 401, { error: 'authentication_required' }),
    exchange('anon200', 4, null, 200, anonBody),
  ]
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
    probeExchange: exchange('prb', 2, ['member_b', 'tenant-b', 'member'], 200, RECORD),
    anonExchanges: anon,
    controlExchanges: [],
    transcript: anon,
    priorRunGrants: [],
  })
}

/** `hasPublicAccessVeto` alone: a credentialed probe of `probePath`, then the raw anonymous reply on {@link PATH}. */
const vetoed = (responseBody: string, probePath = PATH): boolean => {
  const x = { origin: ORIGIN, method: 'GET', status: 200, responseHeaders: JSON_CT }
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        ...x,
        exchangeId: 'prb',
        seq: 1,
        pathAndQuery: probePath,
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        responseBody: JSON.stringify(RECORD),
      },
      {
        ...x,
        exchangeId: 'anon',
        seq: 2,
        pathAndQuery: PATH,
        actorPersona: null,
        requestHeaders: {},
        responseBody,
      },
    ],
  })
  return !hasPublicAccessVeto(graph, { probeExchangeId: 'prb', targetObjectId: 'item_a1' }).ok
}

test('@kernel rec53d TP: an anonymous refusal with a help / login link or retry hint is no public sighting', () => {
  for (const body of REFUSALS) {
    const v = read(body)
    assert.equal(v.confirmed, true, `${JSON.stringify(body)}: ${v.reason}`)
    assert.equal(vetoed(JSON.stringify(body)), false, JSON.stringify(body))
  }
})

test('@kernel rec53d FP: record data beside an anonymous error still vetoes', () => {
  for (const body of SERVED) {
    const v = read(body)
    assert.equal(v.confirmed, false, JSON.stringify(body))
    assert.equal(v.rejectedBy, 'public_route_or_anon_canary_leak', JSON.stringify(body))
  }
})

test('@kernel rec53d FP: without a credentialed record at the same address the veto holds', () => {
  const soft = JSON.stringify({ error: 'Please sign in', login_url: '/login' })
  assert.equal(vetoed(soft), false)
  assert.equal(vetoed(soft, `${PATH}?view=full`), true)
})

test('@kernel rec53d FP: a repeated key never hides a served record', () => {
  assert.equal(vetoed(`{"error":"x","note":"Acme Holdings","note":"${HELP}"}`), true)
  assert.equal(vetoed(`{"error":"x","note":"${HELP}","note":"Acme Holdings"}`), true)
})
