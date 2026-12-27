/**
 * pmr-ccb07ef0d9ae: `conservationWitness` owns the single audience leak sweep (`audienceLeak`). Its matcher is a
 * same-object replay OR a veto-polarity may-alias request (first-wins repeated query key), and it runs on every
 * non-refuted outcome, inconclusive conservation included, failing closed on an unobservable answer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { isAnonymousReadRound, judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_5b2e8d1f4a7c0936e2b5d8f1a4c7e0b3'
const ORIGIN = 'http://127.0.0.1:4410'
const ID = 'rec_lk9'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: TenancyCanaryInput
}
const CASE = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-pmr-ccb07ef0d9ae-anon-first-wins-leak-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

it('R3-05 corpus c21Pins: a soft-denied anon first-wins alias carrying the canary is refuted by the sweep; twin confirms (now an open policy, Tier 2)', () => {
  assert.equal(CASE.side, 'fp')
  assert.deepEqual(CASE.c21Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of CASE.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp') {
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
      continue
    }
    assert.equal(v.confirmed, false, `${p.id} confirmed`)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
    // Load-bearing: only the conservation audience sweep (not an earlier anon 2xx / public-access veto) refutes.
  }
})

const GQL_CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-pmr-ccb07ef0d9ae-gql-alias-transport-degrade-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review: query/body-routed alias transport degradation and case-collision sweep', () => {
  it('corpus c21Pins: GraphQL duplicate-key transport-degrade and case-colliding leaks refute via conservation; twin confirms (now an open policy, Tier 2)', () => {
    assert.equal(GQL_CASE.side, 'fp')
    assert.deepEqual(GQL_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'tp'])
    for (const p of GQL_CASE.c21Pins) {
      const v = judgeRecordedTenancy(p.input)
      if (p.side === 'tp') {
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.reason}`)
    }
  })

  it('unauthControl: a non-victim 200 GraphQL alias whose transport degrades to rest rejects unauth mode; 403 twin confirms', () => {
    const gqlDoc = 'query GetDoc($id: ID!) { doc(id: $id) { id note } }'
    const probeBody = JSON.stringify({ query: gqlDoc, variables: { id: ID } })
    const dupNull = `{"query":${JSON.stringify(gqlDoc)},"variables":{"id":"${ID}"},"query":null}`
    const mk = (aliasStatus: number): TenancyCanaryInput => ({
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'create',
        },
      ],
      victimSetupExchange: {
        exchangeId: 'create',
        seq: 1,
        sentOrder: 1,
        doneOrder: 2,
        origin: ORIGIN,
        method: 'POST',
        path: '/api/v1/docs',
        requestHeaders: { authorization: 'Bearer seed-a', 'content-type': 'application/json' },
        requestBody: { title: 'notes', note: CANARY },
        status: 201,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: ID, title: 'notes', note: CANARY }),
        responseJson: { id: ID, title: 'notes', note: CANARY },
        actorPersona: 'owner_a',
        actorTenant: 'tenant-a',
        actorRole: 'owner',
        credentialFingerprint: 'fp-a',
      },
      probeExchange: {
        exchangeId: 'probe',
        seq: 3,
        sentOrder: 5,
        doneOrder: 6,
        origin: ORIGIN,
        method: 'POST',
        path: '/graphql',
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: probeBody,
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ data: { doc: { id: ID, note: CANARY } } }),
        responseJson: { data: { doc: { id: ID, note: CANARY } } },
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
      },
      anonExchanges: [
        {
          exchangeId: 'anon-setup-denied',
          seq: 5,
          sentOrder: 9,
          doneOrder: 10,
          origin: ORIGIN,
          method: 'POST',
          path: '/api/v1/docs',
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: { title: 'probe' },
          status: 401,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({ error: 'unauthenticated' }),
          responseJson: { error: 'unauthenticated' },
          actorPersona: null,
          actorTenant: null,
          actorRole: null,
        },
      ],
      controlExchanges: [
        {
          exchangeId: 'third',
          seq: 2,
          sentOrder: 3,
          doneOrder: 4,
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          requestHeaders: { authorization: 'Bearer seed-c', 'content-type': 'application/json' },
          requestBody: probeBody,
          status: 403,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify({
            errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }],
          }),
          responseJson: { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
          actorPersona: 'member_c',
          actorTenant: 'tenant-c',
          actorRole: 'member',
          credentialFingerprint: 'fp-c',
        },
        {
          exchangeId: 'third-dup-alias',
          seq: 4,
          sentOrder: 7,
          doneOrder: 8,
          origin: ORIGIN,
          method: 'POST',
          path: '/graphql',
          requestHeaders: { authorization: 'Bearer seed-c', 'content-type': 'application/json' },
          requestBody: dupNull,
          status: aliasStatus,
          responseHeaders: { 'content-type': 'application/json' },
          responseBody: JSON.stringify(
            aliasStatus === 200
              ? { data: { doc: { id: ID, note: CANARY } } }
              : { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
          ),
          responseJson:
            aliasStatus === 200
              ? { data: { doc: { id: ID, note: CANARY } } }
              : { errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
          actorPersona: 'member_c',
          actorTenant: 'tenant-c',
          actorRole: 'member',
          credentialFingerprint: 'fp-c',
        },
      ],
      transcript: [],
      priorRunGrants: [],
    })
    assert.equal(judgeRecordedTenancy(mk(200)).confirmed, false)
    assert.equal(judgeRecordedTenancy(mk(403)).confirmed, true)
  })
})

const R2_CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-pmr-ccb07ef0d9ae-r2-transport-form-persona-alias-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as { readonly side: string; readonly c21Pins: readonly Pin[] }

describe('R3-05 review2: transport-hijack, form-urlencoded GraphQL, shared-persona, and path/method-override sweep', () => {
  it('corpus c21Pins: all 5 FP bypasses reject at their expected gate; clean twin confirms (now an open policy, Tier 2)', () => {
    assert.equal(R2_CASE.side, 'fp')
    assert.deepEqual(R2_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'fp', 'fp', 'tp'])
    for (const p of R2_CASE.c21Pins) {
      const v = judgeRecordedTenancy(p.input)
      if (p.side === 'tp') {
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      // The pinned code is the judge's own; the effect core never names it for a credentialed round.
      if (isAnonymousReadRound(p.input))
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})
