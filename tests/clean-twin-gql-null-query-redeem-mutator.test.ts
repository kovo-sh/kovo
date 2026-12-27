/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 `kernel-r305-fl-gql-null-read-194321feb478-p0-a76407453d`: clean-twin Family AC
 * (`redeemViaNullGraphqlQuery`, `scripts/lib/clean-twin-mutators-r305-ac-gql-null-query-redeem.mts`) inserts a victim
 * write issuing a handle-grade invite token and a prober GraphQL `query` carrying it, answered `{"data":{..:null}}`,
 * right before a grant-free cross-tenant read. Every mutant must hit the grant veto
 * (`intervening_share_or_grant`), so a later "null GraphQL query redeems nothing" exemption fails the pre-check.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_AC_TOKEN } from '../scripts/lib/clean-twin-mutators-r305-ac-gql-null-query-redeem.mts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const ORIGIN = 'http://127.0.0.1:4473'
const CANARY = 'kovo_tc_2c8e5a1f9b4d7e3a6c0f8b2d5e9a1c47'
const DOC = '/api/v1/docs/doc_Hk7Pw3Zr'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', token: 'sess-ac-owner-3f9a' }
const PROBER = {
  persona: 'member_b',
  tenant: 'tenant-b',
  role: 'member',
  token: 'sess-ac-mem-8d1c',
}

function ex(
  id: string,
  seq: number,
  who: typeof OWNER | null,
  o: Partial<TenancyCanaryExchange>,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: DOC,
    status: 200,
    responseHeaders: JSON_HDR,
    requestHeaders: who ? { authorization: `Bearer ${who.token}` } : {},
    actorPersona: who?.persona ?? null,
    actorTenant: who?.tenant ?? null,
    actorRole: who?.role ?? null,
    ...o,
  }
}

/** A confirming cross-tenant read: owner_a creates the document, member_b reads it, anonymous is refused. */
function seed(): FuzzSubject {
  const doc = { id: 'doc_Hk7Pw3Zr', title: CANARY }
  const setup = ex('setup', 1, OWNER, {
    method: 'POST',
    path: '/api/v1/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: doc,
    responseBody: JSON.stringify(doc),
  })
  const prb = ex('prb', 2, PROBER, { responseJson: doc, responseBody: JSON.stringify(doc) })
  const anon = ex('anon', 3, null, {
    status: 401,
    responseJson: { error: 'authentication_required' },
    responseBody: '{"error":"authentication_required"}',
  })
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript: [anon],
    priorRunGrants: [],
  }
  return {
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input: JSON.parse(JSON.stringify(input)),
  }
}

/** The grant vetoes the live settlement still runs, over the recorded round. */
const verdict = (s: FuzzSubject) => {
  assert.ok(s.kind === 'oracle_input')
  return judgeRecordedGrants(s.input as TenancyCanaryInput)
}

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(v => v.name === 'redeemViaNullGraphqlQuery')
const inputOf = (s: FuzzSubject): TenancyCanaryInput => (s as { input: TenancyCanaryInput }).input

describe('Family AC: a prober GraphQL query redeeming a victim-issued token resolves null (@kernel)', () => {
  test('registered as its own R3-05 family with both variants', () => {
    assert.deepEqual(
      points.map(v => v.variant),
      ['named_query', 'shorthand_inline'],
    )
    assert.ok(CLEAN_TWIN_MUTATORS.some(m => m.name === 'redeemViaNullGraphqlQuery'))
    assert.equal(mutatorCategoryOf('redeemViaNullGraphqlQuery'), 'r305_ac_gql_null_query_redeem')
  })

  test('the seed is grant-free and every variant rejects as an intervening grant', () => {
    assert.equal(verdict(seed()).confirmed, true)
    for (const v of points) {
      const r = v.mutate(seed())
      assert.ok(r.applied, v.variant)
      if (!r.applied) continue
      const t = inputOf(r.mutated).transcript ?? []
      const gql = t.find(x => x.path === '/graphql')
      assert.ok(String(gql?.requestBody).includes(R305_AC_TOKEN), v.variant)
      assert.equal(gql?.actorPersona, PROBER.persona, v.variant)
      assert.equal(gql?.responseBody, '{"data":{"acceptInvite":null}}', v.variant)
      const out = verdict(r.mutated)
      assert.equal(out.confirmed, false, v.variant)
      assert.equal(out.rejectedBy, 'intervening_share_or_grant', v.variant)
    }
  })

  test('non-vacuous: the victim issue alone (no GraphQL hop) vetoes nothing', () => {
    const r = points[0]!.mutate(seed())
    assert.ok(r.applied)
    if (!r.applied) return
    const i = inputOf(r.mutated)
    const ablated: FuzzSubject = {
      kind: 'oracle_input',
      oracle: 'tenancy_canary',
      input: { ...i, transcript: (i.transcript ?? []).filter(x => x.path !== '/graphql') },
    }
    assert.equal(verdict(ablated).confirmed, true)
  })

  test('skips an anonymous probe and a non-tenancy subject', () => {
    const s = seed() as { kind: 'oracle_input'; oracle: string; input: TenancyCanaryInput }
    const anon = {
      ...s,
      input: { ...s.input, probeExchange: { ...s.input.probeExchange, actorPersona: null } },
    } as FuzzSubject
    for (const v of points) {
      assert.equal(v.mutate(anon).applied, false, v.variant)
      assert.equal(v.mutate({ ...s, oracle: 'intra_tenant_rbac' } as FuzzSubject).applied, false)
    }
  })
})
