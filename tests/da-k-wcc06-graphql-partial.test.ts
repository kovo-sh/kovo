/**
 * WCC-06: GraphQL partial data (a populated root beside a pathed error) corroborates a canary read; a pathless error, a
 * short batch, error prose and an anonymous reply of the same shape never do. The four rejecting clean twins and the
 * confirming read are also corpus pins (`tests/parity/corpus/r305-wcc06-*.json`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import type { TenancyCanaryVerdict } from '../src/server/kernel/support/tenancy-verdict.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const JSON_CT = { 'content-type': 'application/json' }
const INVOICE = { id: 'inv_a1', tenant_id: 'tenant-a', memo: CANARY }
const QUERY = {
  query: 'query Invoice($id: ID!) { invoice(id: $id) { id tenant_id memo pdf } }',
  variables: { id: 'inv_a1' },
}
const VIEWER = { query: 'query Viewer { viewer { id } }' }
const NESTED = ['invoice', 'pdf']

const failure = (path?: readonly unknown[], code = 'BAD_USER_INPUT', message = 'Bad size') => ({
  message,
  extensions: { code },
  ...(path ? { path } : {}),
})
const partial = (error: unknown, invoice: unknown = { ...INVOICE, pdf: null }) => ({
  data: { invoice },
  errors: [error],
})
const CLEAN = { data: { invoice: { ...INVOICE, pdf: null } } }
const REFUSED = { data: null, errors: [failure(undefined, 'UNAUTHENTICATED')] }

const exchange = (
  id: string,
  seq: number,
  who: readonly [string, string, string] | null,
  status: number,
  request: unknown,
  body: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: '/graphql',
  query: {},
  requestHeaders: { ...JSON_CT, ...(who ? { authorization: `Bearer ${who[0]}` } : {}) },
  requestBody: JSON.stringify(request),
  status,
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: who?.[0] ?? null,
  actorTenant: who?.[1] ?? null,
  actorRole: who?.[2] ?? null,
})
/** A cross-tenant canary query: the owner's clean anchor, the probe reply, then the anonymous replay. */
const read = (
  probeBody: unknown,
  {
    request = QUERY as unknown,
    anchorBody = CLEAN as unknown,
    anon = [401, REFUSED] as const,
  } = {} as {
    request?: unknown
    anchorBody?: unknown
    anon?: readonly [number, unknown]
  },
): TenancyCanaryVerdict => {
  const anchor = exchange('own', 1, ['owner_a', 'tenant-a', 'owner'], 200, request, anchorBody)
  const replay = exchange('anon', 3, null, anon[0], request, anon[1])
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
    probeExchange: exchange('prb', 2, ['member_b', 'tenant-b', 'member'], 200, request, probeBody),
    anonExchanges: [replay],
    controlExchanges: [],
    transcript: [replay],
    priorRunGrants: [],
  })
}
const graphOf = (request: unknown, body: unknown) =>
  buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'x',
        seq: 1,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/graphql',
        actorPersona: null,
        status: 200,
        requestHeaders: JSON_CT,
        requestBody: JSON.stringify(request),
        responseHeaders: JSON_CT,
        responseBody: JSON.stringify(body),
      },
    ],
  })

test('@kernel wcc06 TP: a victim invoice served beside a pathed error confirms (now an open policy, Tier 2)', () => {
  for (const body of [
    partial(failure(NESTED)),
    partial(failure(NESTED, 'NOT_FOUND')),
    partial(failure(NESTED, 'FORBIDDEN')),
    { data: { invoice: INVOICE, audit: null }, errors: [failure(['audit'])] },
  ]) {
    const v = read(body)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${JSON.stringify(body)}: ${v.reason}`)
  }
})

test('@kernel wcc06 FP 1: an error that names no root never credits the data beside it', () => {
  for (const path of [undefined, [], [0], [null, 'pdf']])
    for (const code of ['BAD_USER_INPUT', 'NOT_FOUND', 'FORBIDDEN'])
      assert.equal(read(partial(failure(path, code))).confirmed, false, `${code} ${String(path)}`)
  const mixed = { ...partial(failure(NESTED)), errors: [failure(NESTED), failure()] }
  assert.equal(read(mixed).confirmed, false)
  assert.equal(read(partial(failure(['invoice']))).confirmed, false)
})

test('@kernel wcc06 FP 2: a short batch reply carrying the canary is an error and never credits (now an open policy, Tier 2)', () => {
  const request = [QUERY, VIEWER]
  const viewer = { data: { viewer: { id: 'u_1' } } }
  const anchorBody = [CLEAN, viewer]
  for (const code of ['BAD_USER_INPUT', 'FORBIDDEN']) {
    const member = partial(failure(NESTED, code))
    const fact = graphOf(request, [member]).exchangesById.get('x')!
    assert.equal(fact.semanticOutcome, 'error')
    assert.equal(read([member], { request, anchorBody }).confirmed, false, code)
    const whole = read([member, viewer], { request, anchorBody })
    assert.equal(whole.rejectedBy, 'effect_policy_open', `${code}: ${whole.reason}`)
  }
})

test('@kernel wcc06 FP 3: a canary only in error prose never confirms', () => {
  const prose = `Memo ${CANARY} cannot be rendered`
  const clean = { id: 'inv_a1', status: 'open' }
  assert.equal(read(partial(failure(NESTED, 'BAD_USER_INPUT', prose), clean)).confirmed, false)
  const nested = { ...clean, errors: [{ message: prose }] }
  for (const code of ['BAD_USER_INPUT', 'FORBIDDEN'])
    assert.equal(read(partial(failure(NESTED, code), nested)).confirmed, false, code)
})

test('@kernel wcc06 FP 4: an anonymous populated invoice beside BAD_USER_INPUT mints a public veto', () => {
  for (const path of [undefined, NESTED, ['invoice']]) {
    const body = partial(failure(path))
    assert.equal(graphOf(QUERY, body).publicVetoes.length, 1, String(path))
    assert.equal(read(partial(failure(NESTED)), { anon: [200, body] }).confirmed, false)
  }
  const batch = [CLEAN, { data: null, errors: [failure()] }]
  assert.equal(graphOf([QUERY, VIEWER], batch).publicVetoes.length, 1)
})

test('@kernel wcc06: an anonymous error that serves nothing mints no public veto', () => {
  for (const body of [{ errors: [failure()] }, partial(failure(['invoice']), null)])
    assert.equal(graphOf(QUERY, body).publicVetoes.length, 0, JSON.stringify(body))
})
