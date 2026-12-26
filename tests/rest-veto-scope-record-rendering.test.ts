/**
 * P0 9d364fe007: the anonymous soft-error scoping keeps the public-access veto for every display rendering of a record
 * leaf (shortened, escaped, regrouped, rounded, re-dated), not only an equal or quoted one.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  R305_BE_FACTORIES,
  R305_BE_VARIANTS,
  softReplyBeside,
} from '../scripts/lib/clean-twin-mutators-r305-be-anon-record-rendering.mts'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../src/server/kernel/oracles/tenancy-canary.ts'

const CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const ORIGIN = 'http://127.0.0.1:4410'
const PATH = '/api/items/item_a1'
const RECORD = {
  id: 'item_a1',
  tenant_id: 'tenant-a',
  secret: CANARY,
  overdue: true,
  fee: 8000.5,
  cap: 99.96,
}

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
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: who?.[0] ?? null,
  actorTenant: who?.[1] ?? null,
  actorRole: who?.[2] ?? null,
})
const seed = (): TenancyCanaryInput => {
  const anon = [exchange('anon401', 3, null, 401, { error: 'authentication_required' })]
  return {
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
    victimSetupExchange: exchange('own', 1, ['owner_a', 'tenant-a', 'owner'], 200, RECORD),
    probeExchange: exchange('prb', 2, ['member_b', 'tenant-b', 'member'], 200, RECORD),
    anonExchanges: anon,
    controlExchanges: [],
    transcript: anon,
    priorRunGrants: [],
  }
}
type Mutate = ReturnType<typeof softReplyBeside>
const judge = (mutate: Mutate): TenancyCanaryVerdict => {
  const out = mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: seed() })
  assert.ok(out.applied)
  assert.ok(out.mutated.kind === 'oracle_input')
  return evaluateTenancyCanary(out.mutated.input as unknown as TenancyCanaryInput)
}
const vetoed = (mutate: Mutate, label: string): void => {
  const v = judge(mutate)
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'public_route_or_anon_canary_leak', label)
}

test('@kernel P0 9d364fe007 FP: a record leaf rendered beside an anonymous error keeps the veto', () => {
  for (const variant of R305_BE_VARIANTS.renderRecordBesideAnonError)
    vetoed(R305_BE_FACTORIES.renderRecordBesideAnonError(variant), variant)
})

test('@kernel P0 9d364fe007 FP: cents, a compact amount, an accent and a renamed flag keep the veto', () => {
  for (const more of [
    { cents: 123456750 },
    { at: 1773050400 },
    { at: 1773050400000 },
    { price: '$1.2M' },
    { rounded: 8001 },
    { rounded: 100 },
    { heading: 'Quàrterly' },
    { link: 'https://quarterly.example.test/' },
    { past_due: true, login_url: '/login' },
  ])
    vetoed(softReplyBeside({ error: 'Please sign in', ...more }), JSON.stringify(more))
})

test('@kernel P0 9d364fe007 TP: a refusal with its own links, numbers and flags still confirms', () => {
  for (const reply of [
    { error: 'Please sign in', login_url: '/login', retry_after: 30 },
    { error: 'Please sign in', login_url: `${ORIGIN}/login?next=${encodeURIComponent(PATH)}` },
    { error: 'Something went wrong', message: 'Try later', help: 'https://docs.example.test/e/77' },
    { error: 'Please sign in', authenticated: false, login_url: '/login' },
  ]) {
    const v = judge(softReplyBeside(reply))
    assert.equal(v.confirmed, true, `${JSON.stringify(reply)}: ${v.reason}`)
  }
})
