/**
 * recall-53d3ebc908: an anonymous `200 { error, login_url }` is a refusal, not a public sighting of the record. The veto
 * is scoped out only when two items that do not exist get the same reply, up to the requested id; any record member,
 * value, id, canary or structured payload beside the error keeps it (0.0% FP).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import type { TenancyCanaryVerdict } from '../src/server/kernel/support/tenancy-verdict.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const PATH = '/api/items/item_a1'
const ABSENT = ['item_q7', 'item_z4'] as const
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
type Reply = (itemId: string) => string
/** Every item, absent ones included, gets `body` with its own id. */
const refusal =
  (body: object): Reply =>
  id =>
    JSON.stringify(body).replaceAll('item_a1', id)
/** Only the real item gets `body`; an absent one gets the bare error. */
const served =
  (body: string): Reply =>
  id =>
    id === 'item_a1' ? body : JSON.stringify({ error: 'Preview failed', help_url: HELP })
const stamped = (x: TenancyCanaryExchange): TenancyCanaryExchange => ({
  ...x,
  sentOrder: x.seq! * 2,
  doneOrder: x.seq! * 2 + 1,
})
/** The owner's anchor, the cross-tenant probe, an anonymous 401, the anonymous soft reply, then two absent controls. */
const read = (reply: Reply): TenancyCanaryVerdict => {
  const anchor = stamped(exchange('own', 1, ['owner_a', 'tenant-a', 'owner'], 200, RECORD))
  const anon = [
    exchange('anon401', 3, null, 401, { error: 'authentication_required' }),
    {
      ...exchange('anon200', 4, null, 200, JSON.parse(reply('item_a1'))),
      absentAnonControls: {
        targetId: 'item_a1',
        control1ExchangeId: 'abs0',
        absentId1: ABSENT[0],
        control2ExchangeId: 'abs1',
        absentId2: ABSENT[1],
      },
    },
  ].map(stamped)
  const absent = ABSENT.map((id, i) =>
    stamped(exchange(`abs${i}`, 5 + i, null, 200, JSON.parse(reply(id)), `/api/items/${id}`)),
  )
  return judgeRecordedTenancy({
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
    probeExchange: stamped(exchange('prb', 2, ['member_b', 'tenant-b', 'member'], 200, RECORD)),
    anonExchanges: anon,
    controlExchanges: [],
    transcript: [...anon, ...absent],
    priorRunGrants: [],
  })
}

/** `hasPublicAccessVeto` alone: a credentialed probe of `probePath`, then the raw anonymous replies. */
const vetoed = (reply: Reply, probePath = PATH): boolean => {
  const x = { origin: ORIGIN, method: 'GET', status: 200, responseHeaders: JSON_CT }
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        ...x,
        exchangeId: 'prb',
        seq: 1,
        sentOrder: 2,
        doneOrder: 3,
        pathAndQuery: probePath,
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        responseBody: JSON.stringify(RECORD),
      },
      ...['item_a1', ...ABSENT].map((id, i) => ({
        ...x,
        exchangeId: `anon${i}`,
        seq: 2 + i,
        sentOrder: 4 + 2 * i,
        doneOrder: 5 + 2 * i,
        pathAndQuery: `/api/items/${id}`,
        actorPersona: null,
        requestHeaders: {},
        responseBody: reply(id),
      })),
    ],
    absentAnonRefusalPairs: [
      {
        targetAnonExchangeId: 'anon0',
        targetId: 'item_a1',
        control1ExchangeId: 'anon1',
        absentId1: ABSENT[0],
        control2ExchangeId: 'anon2',
        absentId2: ABSENT[1],
      },
    ],
  })
  return !hasPublicAccessVeto(graph, { probeExchangeId: 'prb', targetObjectId: 'item_a1' }).ok
}

test('@kernel rec53d TP: an anonymous refusal with a help / login link or retry hint is no public sighting (now an open policy, Tier 2)', () => {
  for (const body of REFUSALS) {
    const v = read(refusal(body))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${JSON.stringify(body)}: ${v.reason}`)
    assert.equal(vetoed(refusal(body)), false, JSON.stringify(body))
  }
})

test('@kernel rec53d FP: record data beside an anonymous error still vetoes', () => {
  for (const body of SERVED) {
    const v = read(served(JSON.stringify(body)))
    assert.equal(v.confirmed, false, JSON.stringify(body))
    // A canary or a nested record is a public sighting on its own; a lone scalar is only a difference from absent items.
    const text = JSON.stringify(body)
    const nested = Object.values(body as object).some(x => typeof x === 'object')
    const code =
      text.includes(CANARY) || nested
        ? 'public_route_or_anon_canary_leak'
        : 'anon_refusal_differs_from_absent'
    assert.equal(v.rejectedBy, 'effect_policy_open', text)
  }
})

test('@kernel rec53d FP: without a credentialed record at the same address the veto holds', () => {
  const soft = refusal({ error: 'Please sign in', login_url: '/login' })
  assert.equal(vetoed(soft), false)
  assert.equal(vetoed(soft, `${PATH}?view=full`), true)
})

test('@kernel rec53d FP: a repeated key never hides a served record', () => {
  assert.equal(
    vetoed(() => `{"error":"x","note":"Acme Holdings","note":"${HELP}"}`),
    true,
  )
  assert.equal(
    vetoed(() => `{"error":"x","note":"${HELP}","note":"Acme Holdings"}`),
    true,
  )
})
