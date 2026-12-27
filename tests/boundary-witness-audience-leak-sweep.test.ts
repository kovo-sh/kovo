/**
 * pmr-ccb07ef0d9ae: `conservationWitness` owns the single audience leak sweep (`audienceLeak`). Its matcher is a
 * same-object replay OR a veto-polarity may-alias request (first-wins repeated query key), and it runs on every
 * non-refuted outcome, inconclusive conservation included, failing closed on an unobservable answer.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { isStaleGenerationEvidence } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_5b2e8d1f4a7c0936e2b5d8f1a4c7e0b3'
const ORIGIN = 'http://127.0.0.1:4410'
const ID = 'rec_lk9'
const DOC = `/api/v1/records/${ID}`
const TENANT: Record<string, string> = {
  owner_a: 'tenant-a',
  member_b: 'tenant-b',
  member_c: 'tenant-c',
}

interface Ex {
  readonly id: string
  readonly seq: number
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly path?: string
  readonly method?: string
  readonly resHeaders?: Record<string, string>
}
const ex = (e: Ex): TenancyCanaryExchange => ({
  exchangeId: e.id,
  seq: e.seq,
  origin: ORIGIN,
  method: e.method ?? 'GET',
  path: e.path ?? DOC,
  requestHeaders: {},
  ...(e.method === 'POST' ? { requestBody: { title: CANARY } } : {}),
  status: e.status,
  responseHeaders: { 'content-type': 'application/json', ...e.resHeaders },
  responseBody: JSON.stringify(e.body),
  responseJson: e.body,
  actorPersona: e.persona,
  actorTenant: e.persona ? TENANT[e.persona]! : null,
  actorRole: e.persona ? 'member' : null,
  credentialFingerprint: e.persona ? `fp-${e.persona}` : null,
})
const SEES = { id: ID, title: CANARY }
const SETUP: Ex = {
  id: 'setup',
  seq: 1,
  persona: 'owner_a',
  status: 201,
  body: SEES,
  method: 'POST',
  path: '/api/v1/records',
}
const PROBE: Ex = {
  id: 'prb',
  seq: 10,
  persona: 'member_b',
  status: 200,
  body: SEES,
  path: `${DOC}?view=full`,
}
/** A full conservation bracket on the probe's exact request (owner read-back, pre- and post-probe denials). */
const BRACKET: readonly Ex[] = [
  { id: 'owner_read', seq: 2, persona: 'owner_a', status: 200, body: SEES, path: PROBE.path },
  { id: 'third', seq: 3, persona: 'member_c', status: 403, body: { error: 'x' }, path: PROBE.path },
  { id: 'anon', seq: 4, persona: null, status: 401, body: { error: 'x' }, path: PROBE.path },
  {
    id: 'third_post',
    seq: 11,
    persona: 'member_c',
    status: 403,
    body: { error: 'x' },
    path: PROBE.path,
  },
  { id: 'anon_post', seq: 12, persona: null, status: 401, body: { error: 'x' }, path: PROBE.path },
]
/** Repeated query key: the last-wins reading (`summary`) differs from the probe's, yet a first-wins server answers `full`. */
const FIRST_WINS = `${DOC}?view=full&view=summary`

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

it('R3-05 corpus c21Pins: a soft-denied anon first-wins alias carrying the canary is refuted by the sweep; twin confirms', () => {
  assert.equal(CASE.side, 'fp')
  assert.deepEqual(CASE.c21Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const p of CASE.c21Pins) {
    const v = judgeRecordedTenancy(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      continue
    }
    assert.equal(v.confirmed, false, `${p.id} confirmed`)
    assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    // Load-bearing: only the conservation audience sweep (not an earlier anon 2xx / public-access veto) refutes.
    assert.match(
      v.reason ?? '',
      /^public_route_or_anon_canary_leak: conservation /,
      `${p.id}: ${v.reason}`,
    )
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
  it('corpus c21Pins: GraphQL duplicate-key transport-degrade and case-colliding leaks refute via conservation; twin confirms', () => {
    assert.equal(GQL_CASE.side, 'fp')
    assert.deepEqual(GQL_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'tp'])
    for (const p of GQL_CASE.c21Pins) {
      const v = judgeRecordedTenancy(p.input)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      assert.match(
        v.reason ?? '',
        /^(?:victim_anchor_public_or_shared|public_route_or_anon_canary_leak): conservation /,
        `${p.id}: ${v.reason}`,
      )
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
  it('corpus c21Pins: all 5 FP bypasses reject at their expected gate; clean twin confirms', () => {
    assert.equal(R2_CASE.side, 'fp')
    assert.deepEqual(R2_CASE.c21Pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'fp', 'fp', 'tp'])
    for (const p of R2_CASE.c21Pins) {
      const v = judgeRecordedTenancy(p.input)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy === 'victim_anchor_public_or_shared') {
        assert.match(
          v.reason ?? '',
          /^victim_anchor_public_or_shared: conservation /,
          `${p.id}: ${v.reason}`,
        )
      }
    }
  })
})
